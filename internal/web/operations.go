package web

import (
	"context"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/verification"
	"github.com/sametsenturka/kubehunt/internal/workflow"
)

const (
	verifyTimeout = time.Minute
	maxRunKeys    = 8
)

type verificationView struct {
	Result           verification.Result
	Error, CheckedAt string
}

func verificationLabel(status string) string {
	switch status {
	case "CONFIGURATION_SUPPORTED", "SUPPORTED":
		return "✓ Verified"
	case "PARTIAL":
		return "◐ Partially verified"
	case "NOT_OBSERVED", "NOT_ASSESSED":
		return "! Not verified"
	default:
		return "○ Not checked"
	}
}

func verificationClass(status string) string {
	switch status {
	case "CONFIGURATION_SUPPORTED", "SUPPORTED":
		return "verified"
	case "PARTIAL":
		return "partial"
	case "NOT_OBSERVED", "NOT_ASSESSED":
		return "unverified"
	default:
		return "pending"
	}
}

// operate returns the cluster for work with its complete, live result. That
// needs a configured cluster and a role that covers all of it.
func (visit *visit) operate() (*clusterTarget, error) {
	if err := visit.needsEverything(); err != nil {
		return nil, err
	}
	if visit.cluster.target == nil {
		return nil, refuse(http.StatusConflict, "Choose one cluster that KubeHunt is configured to scan.")
	}
	return visit.cluster.target, nil
}

// record writes the audit record of work that has no other change to store.
func (visit *visit) record(entity, id string, changes store.Changes) error {
	return visit.database.Audit(visit.ctx(), store.Event{Actor: visit.who.Actor, Action: visit.action, EntityType: entity, EntityID: id, Outcome: store.OutcomeSuccess, Changes: changes})
}

func (visit *visit) handleAnalyze() error {
	target, err := visit.operate()
	if err != nil {
		return err
	}
	if visit.form("data_egress_consent") != "yes" {
		return refuse(http.StatusBadRequest, "terminal-output data egress consent is required")
	}
	request := ai.Request{BaseURL: visit.form("base_url"), Model: visit.form("model"), APIKey: visit.form("api_key")}
	if request.BaseURL == "" || request.Model == "" || request.APIKey == "" {
		return refuse(http.StatusBadRequest, "LLM base URL, API key, and model are required")
	}
	if len(request.BaseURL) > 2048 || len(request.Model) > 256 || len(request.APIKey) > 4096 {
		return refuse(http.StatusBadRequest, "AI setting is too long")
	}
	target.mu.Lock()
	switch {
	case target.state.Verifying || target.state.Scanning || target.state.Result == nil || target.state.TerminalOutput == "":
		target.mu.Unlock()
		return refuse(http.StatusConflict, "a completed scan is required before AI analysis")
	case target.state.AIAnalyzing:
		target.mu.Unlock()
		return refuse(http.StatusConflict, "AI analysis is already running")
	}
	previous := target.state
	target.state.AIAnalyzing, target.state.AIError, target.state.Verifications = true, "", nil
	target.state.AIRevision++
	request.TerminalOutput = target.state.TerminalOutput
	target.mu.Unlock()
	if err := visit.record("cluster", target.name, store.Changes{"model": set(request.Model), "endpoint": set(request.BaseURL)}); err != nil {
		target.mu.Lock()
		target.state = previous
		target.mu.Unlock()
		return err
	}
	visit.scans.Go(func() { target.analyze(request) })
	return visit.redirect("/attack-paths#ai-attack-paths", "")
}

func (target *clusterTarget) analyze(request ai.Request) {
	response, err := target.console.analyzer.Analyze(target.console.root, request)
	target.mu.Lock()
	defer target.mu.Unlock()
	target.state.AIAnalyzing = false
	if err != nil {
		target.state.AIError = err.Error()
		return
	}
	target.state.AIPaths = response.Paths
}

// handleVerify checks one attack path against a fresh collection.
func (visit *visit) handleVerify() error {
	target, err := visit.operate()
	if err != nil {
		return err
	}
	index, indexErr := strconv.Atoi(visit.form("path_index"))
	revision, revisionErr := strconv.ParseUint(visit.form("revision"), 10, 64)
	deterministic := visit.r.URL.Path == "/paths/verify"
	target.mu.Lock()
	expected, count := target.state.AIRevision, len(target.state.AIPaths)
	var paths []domain.Finding
	if deterministic {
		expected = target.state.ScanRevision
		if target.state.Result != nil {
			for _, finding := range target.state.Result.Findings {
				if len(finding.AttackPath) > 0 {
					paths = append(paths, finding)
				}
			}
		}
		count = len(paths)
	}
	if indexErr != nil || revisionErr != nil || revision != expected || index < 0 || index >= count || target.state.Result == nil {
		target.mu.Unlock()
		return refuse(http.StatusConflict, "path expired or invalid; reload the dashboard")
	}
	if target.state.Scanning || target.state.AIAnalyzing || target.state.Verifying {
		target.mu.Unlock()
		return refuse(http.StatusConflict, "another operation is running")
	}
	var path ai.AttackPath
	var finding *domain.Finding
	title := ""
	if deterministic {
		finding, title = &paths[index], paths[index].RuleID
	} else {
		path = target.state.AIPaths[index]
		title = path.Title
	}
	cluster := target.state.Result.State.Cluster
	target.state.Verifying = true
	target.mu.Unlock()
	if err := visit.record("cluster", target.name, store.Changes{"title": set(title)}); err != nil {
		target.mu.Lock()
		target.state.Verifying = false
		target.mu.Unlock()
		return err
	}
	visit.scans.Go(func() { target.verifyPath(index, path, finding, cluster) })
	if deterministic {
		return visit.redirect("/attack-paths#attack-paths", "")
	}
	return visit.redirect("/attack-paths#ai-attack-paths", "")
}

func (target *clusterTarget) verifyPath(index int, path ai.AttackPath, finding *domain.Finding, cluster domain.ClusterMetadata) {
	ctx, cancel := context.WithTimeout(target.console.root, verifyTimeout)
	defer cancel()
	fresh, err := target.scanner.Scan(ctx, target.scanOptions)
	view := verificationView{}
	if err != nil {
		view.Error = "Fresh Kubernetes collection failed. Verification is NOT_ASSESSED; check cluster connectivity and read permissions."
	} else if fresh.State.Cluster.Server != cluster.Server || fresh.State.Cluster.Name != cluster.Name || fresh.State.Cluster.Context != cluster.Context {
		view.Error = "Kubeconfig target changed. Verification is NOT_ASSESSED; run a new scan."
	} else {
		if finding != nil {
			view.Result, err = verification.VerifyFinding(*finding, fresh)
		} else {
			view.Result, err = verification.Verify(path, fresh.State)
		}
		if err != nil {
			view.Error = "Unable to build fresh relationship evidence. Verification is NOT_ASSESSED."
		}
	}
	view.CheckedAt = target.console.database.Now().UTC().Format(time.RFC3339)
	target.mu.Lock()
	defer target.mu.Unlock()
	// Replace the map so concurrently rendered snapshots stay immutable.
	previous := target.state.Verifications
	if finding != nil {
		previous = target.state.PathVerifications
	}
	updated := make(map[int]verificationView, len(previous)+1)
	for key, value := range previous {
		updated[key] = value
	}
	updated[index] = view
	if finding != nil {
		target.state.PathVerifications = updated
	} else {
		target.state.Verifications = updated
	}
	target.state.Verifying = false
}

func (visit *visit) handleWorkflows() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	screen := page{name: "workflows", title: "AI workflows", description: "Combine models, checks, and approvals into a repeatable review of this scan."}
	if visit.cluster.target == nil {
		return visit.show(page{name: "choose", menu: screen.name, title: screen.title, description: screen.description}, visit.clusterChoices())
	}
	return visit.show(screen, &struct{ framed }{})
}

func (visit *visit) handleWorkflowSnapshot() error {
	target, err := visit.operate()
	if err != nil {
		return err
	}
	state := target.snapshot()
	if state.Result == nil || state.Scanning {
		return refuse(http.StatusConflict, "A completed scan is required")
	}
	items := make([]workflow.Finding, len(state.Result.Findings))
	for index, finding := range state.Result.Findings {
		items[index] = workflow.Finding{Index: index, Value: finding}
	}
	return visit.json(http.StatusOK, struct {
		Revision uint64                 `json:"revision"`
		Cluster  domain.ClusterMetadata `json:"cluster"`
		Findings []workflow.Finding     `json:"findings"`
	}{state.ScanRevision, state.Result.State.Cluster, items})
}

func (target *clusterTarget) currentRun() *workflow.Run {
	target.mu.RLock()
	defer target.mu.RUnlock()
	return target.workflowRun
}

func (visit *visit) handleWorkflowStatus() error {
	target, err := visit.operate()
	if err != nil {
		return err
	}
	run := target.currentRun()
	if run == nil {
		return visit.json(http.StatusOK, nil)
	}
	return visit.json(http.StatusOK, run.Snapshot())
}

type workflowRequest struct {
	Definition workflow.Definition `json:"definition"`
	Keys       map[string]string   `json:"keys"`
	Consent    bool                `json:"consent"`
	Revision   uint64              `json:"revision"`
	RunID      string              `json:"runID"`
	NodeID     string              `json:"nodeID"`
}

// runOf returns the run that a request names.
func (visit *visit) runOf(target *clusterTarget) (*workflow.Run, workflowRequest, error) {
	var request workflowRequest
	if err := visit.body(&request); err != nil {
		return nil, request, err
	}
	run := target.currentRun()
	if run == nil || run.Snapshot().ID != request.RunID {
		return nil, request, refuse(http.StatusConflict, "run expired")
	}
	return run, request, nil
}

func (visit *visit) handleWorkflowCancel() error {
	target, err := visit.operate()
	if err != nil {
		return err
	}
	_, request, err := visit.runOf(target)
	if err != nil {
		return err
	}
	if err := visit.record("workflow", request.RunID, nil); err != nil {
		return err
	}
	target.mu.RLock()
	cancel := target.workflowCancel
	target.mu.RUnlock()
	if cancel != nil {
		cancel()
	}
	return visit.json(http.StatusOK, map[string]bool{"accepted": true})
}

func (visit *visit) handleWorkflowApprove() error {
	target, err := visit.operate()
	if err != nil {
		return err
	}
	run, request, err := visit.runOf(target)
	if err != nil {
		return err
	}
	if !run.Approve(request.NodeID) {
		return refuse(http.StatusConflict, "node is not awaiting approval")
	}
	if err := visit.record("workflow", request.RunID, nil); err != nil {
		return err
	}
	return visit.json(http.StatusOK, map[string]bool{"accepted": true})
}

func (visit *visit) handleWorkflowRun() error {
	target, err := visit.operate()
	if err != nil {
		return err
	}
	var request workflowRequest
	if err := visit.body(&request); err != nil {
		return err
	}
	if !request.Consent {
		return refuse(http.StatusBadRequest, "explicit workflow data-egress consent is required")
	}
	if len(request.Keys) > maxRunKeys {
		return refuse(http.StatusBadRequest, "too many credentials")
	}
	var endpoints []string
	for _, node := range request.Definition.Nodes {
		if node.Type != "model" {
			continue
		}
		key := strings.TrimSpace(request.Keys[node.Credential])
		if len(key) < 8 || len(key) > 4096 || strings.ContainsAny(key, "\r\n") {
			return refuse(http.StatusBadRequest, "each model needs a valid run-only key")
		}
		request.Keys[node.Credential] = key
		endpoints = append(endpoints, node.BaseURL)
	}
	token, _, err := auth.NewToken()
	if err != nil {
		return err
	}
	run, cluster, ctx, cancel, err := target.reserveRun(token, request)
	if err != nil {
		return err
	}
	if err := visit.record("workflow", token, store.Changes{"endpoint": set(strings.Join(endpoints, ", "))}); err != nil {
		cancel()
		return err
	}
	visit.scans.Go(func() {
		defer cancel()
		target.execute(ctx, run, request.Keys, cluster)
	})
	return visit.json(http.StatusAccepted, map[string]string{"runID": token})
}

// reserveRun makes the run the current one of the cluster.
func (target *clusterTarget) reserveRun(id string, request workflowRequest) (*workflow.Run, domain.ClusterMetadata, context.Context, context.CancelFunc, error) {
	target.mu.Lock()
	defer target.mu.Unlock()
	if target.workflowRun != nil && target.workflowRun.Snapshot().Status == "running" {
		return nil, domain.ClusterMetadata{}, nil, nil, refuse(http.StatusConflict, "a workflow is already running")
	}
	if target.state.Result == nil || target.state.Scanning || request.Revision != target.state.ScanRevision {
		return nil, domain.ClusterMetadata{}, nil, nil, refuse(http.StatusConflict, "scan changed; reload the finding selection")
	}
	run, err := workflow.NewRun(id, request.Definition, *target.state.Result, request.Revision)
	if err != nil {
		return nil, domain.ClusterMetadata{}, nil, nil, refuse(http.StatusBadRequest, "%s", err.Error())
	}
	ctx, cancel := context.WithCancel(target.console.root)
	target.workflowRun, target.workflowCancel = run, cancel
	return run, target.state.Result.State.Cluster, ctx, cancel, nil
}

func (target *clusterTarget) execute(ctx context.Context, run *workflow.Run, keys map[string]string, cluster domain.ClusterMetadata) {
	model := ai.NewOpenAICompatibleClient()
	run.Execute(ctx, keys, func(ctx context.Context, node workflow.Node, key, input string) (ai.WorkflowResponse, error) {
		return model.AnalyzeWorkflow(ctx, node.BaseURL, node.Model, key, node.Instructions, input)
	}, func(ctx context.Context, claims []workflow.Claim) ([]workflow.Claim, error) {
		fresh, err := target.scanner.Scan(ctx, target.scanOptions)
		if err != nil {
			return nil, err
		}
		now := fresh.State.Cluster
		if now.Name != cluster.Name || now.Context != cluster.Context || now.Server != cluster.Server || !reflect.DeepEqual(now.NamespaceScope, cluster.NamespaceScope) {
			return nil, context.Canceled
		}
		checked := append([]workflow.Claim{}, claims...)
		for index, claim := range checked {
			check, err := verification.Verify(claim.Path, fresh.State)
			if err != nil {
				return nil, err
			}
			checked[index].Check = &check
			checked[index].CheckedAt = target.console.database.Now().UTC().Format(time.RFC3339)
		}
		return checked, nil
	})
}
