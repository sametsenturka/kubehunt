package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/report/terminal"
	"github.com/sametsenturka/kubehunt/internal/schedule"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/version"
	"github.com/sametsenturka/kubehunt/internal/workflow"
)

// clusterTarget is one configured cluster with its latest result.
type clusterTarget struct {
	console     *console
	name        string
	scanner     app.ClusterScanner
	scanOptions app.ScanOptions
	csrfToken   string

	mu             sync.RWMutex
	state          targetState
	workflowRun    *workflow.Run
	workflowCancel context.CancelFunc
}

type targetState struct {
	// ClusterID is empty until a scan has reached the cluster.
	ClusterID string
	// ScanID is the scan that produced Result.
	ScanID            int64
	ScanRevision      uint64
	PathVerifications map[int]verificationView
	Verifying         bool
	AIRevision        uint64
	Verifications     map[int]verificationView
	Scanning          bool
	Attempted         bool
	Result            *domain.ScanResult
	TerminalOutput    string
	AIAnalyzing       bool
	AIPaths           []ai.AttackPath
	AIError           string
	LastError         string
	StartedAt         time.Time
	CompletedAt       time.Time
}

func (target *clusterTarget) snapshot() targetState {
	target.mu.RLock()
	defer target.mu.RUnlock()
	return target.state
}

// begin reserves the cluster for one scan and records that it started. A
// request passes its audit event, so that both are stored together.
func (target *clusterTarget) begin(ctx context.Context, trigger string, actor store.Actor, options app.ScanOptions, event *store.Event) (int64, error) {
	target.mu.Lock()
	if target.state.Scanning || target.state.AIAnalyzing || target.state.Verifying {
		target.mu.Unlock()
		return 0, schedule.ErrBusy
	}
	previous := target.state
	target.state = targetState{
		ClusterID: previous.ClusterID, ScanID: previous.ScanID, ScanRevision: previous.ScanRevision + 1, AIRevision: previous.AIRevision + 1, Scanning: true, Attempted: true,
		Result: previous.Result, TerminalOutput: previous.TerminalOutput, StartedAt: target.console.database.Now(), CompletedAt: previous.CompletedAt,
	}
	target.mu.Unlock()
	var id int64
	err := target.console.database.Write(ctx, func(tx *store.Tx) (err error) {
		if id, err = tx.StartScan(store.Scan{Target: target.name, Scope: options.Namespaces, Trigger: trigger, Actor: actor.Name, Version: version.Version}); err != nil || event == nil {
			return err
		}
		event.EntityID = fmt.Sprint(id)
		return tx.Audit(*event)
	})
	if err != nil {
		target.mu.Lock()
		target.state = previous
		target.mu.Unlock()
	}
	return id, err
}

// perform runs a scan that begin has reserved, and stores the result.
func (target *clusterTarget) perform(ctx context.Context, id int64, options app.ScanOptions) error {
	options.Rules = target.console.activeRules(ctx)
	result, err := target.scanner.Scan(ctx, options)
	// The outcome must be stored even if the process is stopping.
	saving := context.WithoutCancel(ctx)
	database := target.console.database
	var output string
	var recorded store.Scan
	if err == nil {
		if output, err = terminalText(result); err == nil {
			recorded, err = history.Record(saving, database, id, result)
		}
	}
	if err != nil {
		status, message := store.ScanFailed, err.Error()
		if ctx.Err() != nil {
			status, message = store.ScanInterrupted, "KubeHunt stopped before the scan ended."
		}
		if failure := database.Write(saving, func(tx *store.Tx) error { return tx.EndScan(id, status, message) }); failure != nil {
			slog.Error("cannot record a failed scan", "error", failure)
		}
	}
	defer target.console.connections.Wake()
	defer target.console.watcher.Scanned()
	target.mu.Lock()
	defer target.mu.Unlock()
	target.state.Scanning = false
	target.state.CompletedAt = database.Now()
	if err != nil {
		target.state.LastError = err.Error()
		return err
	}
	target.state.LastError = ""
	target.state.Result, target.state.TerminalOutput, target.state.ClusterID, target.state.ScanID = &result, output, recorded.ClusterID, id
	return nil
}

func terminalText(result domain.ScanResult) (string, error) {
	var output bytes.Buffer
	if err := (terminal.ScanReporter{}).Render(&output, result); err != nil {
		return "", fmt.Errorf("render terminal output: %w", err)
	}
	return output.String(), nil
}

// restore loads the last successful scan, so the console shows data right after
// a restart.
func (target *clusterTarget) restore(ctx context.Context) error {
	database := target.console.database
	scans, err := database.Scans(ctx, store.ScanFilter{Targets: []string{target.name}, Statuses: []string{store.ScanSucceeded}, Limit: 1})
	if err != nil || len(scans) == 0 {
		return err
	}
	result, err := database.Snapshot(ctx, scans[0].ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	output, err := terminalText(*result)
	if err != nil {
		return err
	}
	target.mu.Lock()
	defer target.mu.Unlock()
	target.state.Result, target.state.TerminalOutput = result, output
	target.state.ClusterID, target.state.ScanID, target.state.CompletedAt = scans[0].ClusterID, scans[0].ID, scans[0].EndedAt
	return nil
}

// runSchedule is what the scheduler does for each due scan.
func (console *console) runSchedule(ctx context.Context, item store.Schedule) (int64, error) {
	index := slices.IndexFunc(console.targets, func(target *clusterTarget) bool { return target.name == item.Target })
	if index < 0 {
		return 0, fmt.Errorf("cluster %q is not configured", item.Target)
	}
	target := console.targets[index]
	options := target.scanOptions
	if len(item.Namespaces) > 0 {
		options.Namespaces = item.Namespaces
	}
	options.Images.Enabled = item.Images
	if !item.Code {
		options.CodePath = ""
	}
	id, err := target.begin(ctx, "schedule", store.System, options, nil)
	if err != nil {
		return 0, err
	}
	return id, target.perform(ctx, id, options)
}

// launch runs a reserved scan in the background.
func (target *clusterTarget) launch(id int64) {
	target.console.scans.Go(func() { _ = target.perform(target.console.root, id, target.scanOptions) })
}

// StartScan starts a scan that nobody asked for, such as the one at startup.
func (target *clusterTarget) StartScan() bool {
	id, err := target.begin(target.console.root, "startup", store.System, target.scanOptions, nil)
	if err != nil {
		if !errors.Is(err, schedule.ErrBusy) {
			slog.Error("cannot start a scan", "error", err)
		}
		return false
	}
	target.launch(id)
	return true
}

// sees decides what a scoped person can see in a complete scan result.
type sees struct {
	access store.Access
	owners *ownership.Index
}

func (sees sees) object(resource domain.ResourceReference) bool {
	return sees.access.Allows(resource.Namespace, sees.owners.Of(resource).Team)
}

// path hides a whole path if a part of it lies in a hidden namespace.
func (sees sees) path(steps []domain.AttackPathStep) bool {
	for _, step := range steps {
		for _, node := range []domain.AttackPathNode{step.From, step.To} {
			if node.Resource != nil && node.Resource.Namespace != "" && !sees.object(*node.Resource) {
				return false
			}
		}
	}
	return true
}

func keep[T any](items []T, wanted func(T) bool) []T {
	return slices.DeleteFunc(slices.Clone(items), func(item T) bool { return !wanted(item) })
}

// ownership returns what decides about the owners in a cluster next to its labels.
func (visit *visit) ownership(cluster string) (ownership.Settings, error) {
	known, err := visit.database.Ownership(visit.ctx(), cluster)
	if err != nil {
		return ownership.Settings{}, err
	}
	return visit.tables.Settings(known, func(id int64) (store.OwnershipTable, error) {
		return visit.database.OwnershipTable(visit.ctx(), id)
	})
}

// limit returns the part of a scan result that a person can see.
func (visit *visit) limit(result *domain.ScanResult, cluster string) (*domain.ScanResult, error) {
	if result == nil || visit.access().All {
		return result, nil
	}
	settings, err := visit.ownership(cluster)
	if err != nil {
		return nil, err
	}
	return limit(result, visit.access(), ownership.New(result.State, settings)), nil
}

func limit(result *domain.ScanResult, access store.Access, owners *ownership.Index) *domain.ScanResult {
	sees := sees{access, owners}
	visible := &domain.ScanResult{State: domain.ClusterState{Cluster: result.State.Cluster, Gaps: result.State.Gaps}}
	for _, finding := range result.Findings {
		if !sees.object(finding.Resource) || !sees.path(finding.AttackPath) {
			continue
		}
		finding.AffectedResources = keep(finding.AffectedResources, sees.object)
		finding.SupportingFindings = keep(finding.SupportingFindings, func(item domain.SupportingFinding) bool { return sees.object(item.Resource) })
		visible.Findings = append(visible.Findings, finding)
	}
	visible.Workloads = keep(result.Workloads, func(item domain.WorkloadRisk) bool { return sees.object(item.Resource) })
	counts := map[string]int{}
	for _, finding := range visible.Findings {
		counts[finding.PrimaryOWASP.ID]++
	}
	for _, item := range result.Coverage {
		item.Findings = counts[item.Category.ID]
		item.Rules = slices.Clone(item.Rules)
		for index, rule := range item.Rules {
			if len(rule.Unassessed) > 0 {
				item.Rules[index].Unassessed = keep(rule.Unassessed, func(object domain.UnassessedObject) bool { return sees.object(object.Resource) })
			}
		}
		visible.Coverage = append(visible.Coverage, item)
	}
	if result.Network != nil {
		graph := *result.Network
		seen := map[string]bool{}
		graph.WorkloadsCount, graph.ExposedCount, graph.IsolatedCount = 0, 0, 0
		graph.Nodes = keep(graph.Nodes, func(node domain.NetworkNode) bool {
			seen[node.ID] = sees.object(node.Resource)
			if !seen[node.ID] {
				return false
			}
			graph.WorkloadsCount++
			if node.IngressIsolated {
				graph.IsolatedCount++
			}
			if node.PubliclyExposed() {
				graph.ExposedCount++
			}
			return true
		})
		graph.Edges = keep(graph.Edges, func(edge domain.NetworkEdge) bool { return seen[edge.From] && seen[edge.To] })
		graph.TotalEdges = len(graph.Edges)
		visible.Network = &graph
	}
	if result.Images != nil {
		images := *result.Images
		images.Images = nil
		for _, image := range result.Images.Images {
			if image.Workloads = keep(image.Workloads, sees.object); len(image.Workloads) > 0 {
				images.Images = append(images.Images, image)
			}
		}
		visible.Images = &images
	}
	if result.Insights != nil {
		insights := *result.Insights
		insights.Insights = keep(insights.Insights, func(item domain.Insight) bool { return sees.object(item.Resource) })
		visible.Insights = &insights
	}
	return visible
}
