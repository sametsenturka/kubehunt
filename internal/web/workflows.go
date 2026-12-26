package web

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/verification"
	"github.com/sametsenturka/kubehunt/internal/workflow"
)

func workflowJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}
func (d *dashboard) handleWorkflows(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == "/workflows" && r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = d.template.ExecuteTemplate(w, "workflows.html", newPageData(d.snapshot(), d.csrfToken, page{name: "workflows", title: "AI workflows"}))
		return
	}
	if (path == "/workflows/snapshot" || path == "/workflows/status") && r.Method == http.MethodGet {
		d.mu.RLock()
		scan, revision, run := d.state.Result, d.state.ScanRevision, d.workflowRun
		scanning := d.state.Scanning
		d.mu.RUnlock()
		if path == "/workflows/status" {
			if run == nil {
				workflowJSON(w, nil)
			} else {
				workflowJSON(w, run.Snapshot())
			}
			return
		}
		if scan == nil || scanning {
			http.Error(w, "A completed scan is required", 409)
			return
		}
		items := make([]workflow.Finding, 0, len(scan.Findings))
		for i, f := range scan.Findings {
			items = append(items, workflow.Finding{Index: i, Value: f})
		}
		workflowJSON(w, struct {
			Revision uint64             `json:"revision"`
			Cluster  any                `json:"cluster"`
			Findings []workflow.Finding `json:"findings"`
		}{revision, scan.State.Cluster, items})
		return
	}
	if path != "/workflows/run" && path != "/workflows/approve" && path != "/workflows/cancel" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", 405)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(d.csrfToken)) != 1 {
		http.Error(w, "invalid request token", 403)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var request struct {
		Definition workflow.Definition `json:"definition"`
		Keys       map[string]string   `json:"keys"`
		Consent    bool                `json:"consent"`
		Revision   uint64              `json:"revision"`
		RunID      string              `json:"runID"`
		NodeID     string              `json:"nodeID"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		http.Error(w, "invalid workflow request", 400)
		return
	}
	d.mu.Lock()
	if path != "/workflows/run" {
		run := d.workflowRun
		if run == nil || run.Snapshot().ID != request.RunID {
			d.mu.Unlock()
			http.Error(w, "run expired", 409)
			return
		}
		if path == "/workflows/cancel" {
			if d.workflowCancel != nil {
				d.workflowCancel()
			}
			d.mu.Unlock()
			workflowJSON(w, map[string]bool{"accepted": true})
			return
		}
		d.mu.Unlock()
		if !run.Approve(request.NodeID) {
			http.Error(w, "node is not awaiting approval", 409)
			return
		}
		workflowJSON(w, map[string]bool{"accepted": true})
		return
	}
	if d.workflowRun != nil && d.workflowRun.Snapshot().Status == "running" {
		d.mu.Unlock()
		http.Error(w, "a workflow is already running", 409)
		return
	}
	if d.state.Result == nil || d.state.Scanning || request.Revision != d.state.ScanRevision {
		d.mu.Unlock()
		http.Error(w, "scan changed; reload the finding selection", 409)
		return
	}
	if !request.Consent {
		d.mu.Unlock()
		http.Error(w, "explicit workflow data-egress consent is required", 400)
		return
	}
	if len(request.Keys) > 8 {
		d.mu.Unlock()
		http.Error(w, "too many credentials", 400)
		return
	}
	for _, n := range request.Definition.Nodes {
		if n.Type == "model" {
			key := strings.TrimSpace(request.Keys[n.Credential])
			if len(key) < 8 || len(key) > 4096 || strings.ContainsAny(key, "\r\n") {
				d.mu.Unlock()
				http.Error(w, "each model needs a valid run-only key", 400)
				return
			}
			request.Keys[n.Credential] = key
		}
	}
	id, err := randomToken()
	if err != nil {
		d.mu.Unlock()
		http.Error(w, "cannot initialize run", 500)
		return
	}
	run, err := workflow.NewRun(id, request.Definition, *d.state.Result, request.Revision)
	if err != nil {
		d.mu.Unlock()
		http.Error(w, err.Error(), 400)
		return
	}
	cluster := d.state.Result.State.Cluster
	ctx, cancel := context.WithCancel(d.rootContext)
	d.workflowRun = run
	d.workflowCancel = cancel
	d.mu.Unlock()
	model := ai.NewOpenAICompatibleClient()
	go func() {
		defer cancel()
		run.Execute(ctx, request.Keys, func(ctx context.Context, n workflow.Node, key, input string) (ai.WorkflowResponse, error) {
			return model.AnalyzeWorkflow(ctx, n.BaseURL, n.Model, key, n.Instructions, input)
		}, func(ctx context.Context, claims []workflow.Claim) ([]workflow.Claim, error) {
			fresh, err := d.scanner.Scan(ctx, d.scanOptions)
			if err != nil {
				return nil, err
			}
			target := fresh.State.Cluster
			if target.Name != cluster.Name || target.Context != cluster.Context || target.Server != cluster.Server || !reflect.DeepEqual(target.NamespaceScope, cluster.NamespaceScope) {
				return nil, context.Canceled
			}
			out := append([]workflow.Claim{}, claims...)
			for i, c := range out {
				check, err := verification.Verify(c.Path, fresh.State)
				if err != nil {
					return nil, err
				}
				out[i].Check = &check
				out[i].CheckedAt = time.Now().UTC().Format(time.RFC3339)
			}
			return out, nil
		})
	}()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	workflowJSON(w, map[string]string{"runID": id})
}
