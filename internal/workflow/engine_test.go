package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/verification"
)

func basic() Definition {
	return Definition{Version: 1, Nodes: []Node{{ID: "s", Type: "source"}, {ID: "r", Type: "report"}}, Edges: []Edge{{From: "s", To: "r"}}}
}

func models() Definition {
	return Definition{Version: 1, Nodes: []Node{{ID: "s", Type: "source"}, {ID: "a", Type: "model", BaseURL: "https://example.com/v1", Model: "test", Credential: "key"}, {ID: "b", Type: "model", BaseURL: "https://example.com/v1", Model: "test", Credential: "key"}, {ID: "c", Type: "compare"}, {ID: "v", Type: "verify"}, {ID: "r", Type: "report"}}, Edges: []Edge{{"s", "a"}, {"s", "b"}, {"a", "c"}, {"b", "c"}, {"c", "v"}, {"v", "r"}}}
}
func TestParallelModelsProvenanceVerificationAndKeyRedaction(t *testing.T) {
	run, err := NewRun("test", models(), domain.ScanResult{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	var count atomic.Int32
	gate := make(chan struct{})
	keys := map[string]string{"key": "sensitive-api-key"}
	model := func(ctx context.Context, n Node, key, input string) (ai.WorkflowResponse, error) {
		if count.Add(1) == 2 {
			close(gate)
		}
		select {
		case <-gate:
		case <-ctx.Done():
			return ai.WorkflowResponse{}, ctx.Err()
		}
		return ai.WorkflowResponse{Analysis: key, Paths: []ai.AttackPath{{Title: n.ID, Steps: []ai.Step{{From: "Pod/default/test", Relationship: "uses", To: "ServiceAccount/default/test"}}}}}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	run.Execute(ctx, keys, model, func(_ context.Context, claims []Claim) ([]Claim, error) {
		out := append([]Claim{}, claims...)
		for i := range out {
			out[i].Check = &verification.Result{Status: "NOT_ASSESSED"}
		}
		return out, nil
	})
	s := run.Snapshot()
	if s.Status != "completed" {
		t.Fatalf("run %s", s.Status)
	}
	out := s.Steps["r"].Output
	if len(out.Claims) != 2 || out.Claims[0].Producer == out.Claims[1].Producer {
		t.Fatal("lost provenance")
	}
	for _, c := range out.Claims {
		if c.Check.Status != "NOT_ASSESSED" {
			t.Fatal("invented verification")
		}
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "sensitive-api-key") || len(keys) != 0 {
		t.Fatal("credential leaked or retained")
	}
}
func TestFailureSkipsDownstreamAndNoRetry(t *testing.T) {
	run, _ := NewRun("test", models(), domain.ScanResult{}, 1)
	var calls atomic.Int32
	run.Execute(context.Background(), map[string]string{"key": "test-api-key"}, func(context.Context, Node, string, string) (ai.WorkflowResponse, error) {
		calls.Add(1)
		return ai.WorkflowResponse{}, errors.New("sensitive provider error")
	}, nil)
	s := run.Snapshot()
	if s.Status != "failed" || s.Steps["r"].Status != "skipped" || calls.Load() != 2 {
		t.Fatalf("unexpected state %+v", s)
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "sensitive provider error") {
		t.Fatal("leaked external error")
	}
}
func TestApprovalReleasesOnlyWaitingNode(t *testing.T) {
	d := basic()
	d.Nodes[1].Type = "approval"
	d.Nodes = append(d.Nodes, Node{ID: "out", Type: "report"})
	d.Edges = append(d.Edges, Edge{"r", "out"})
	run, _ := NewRun("test", d, domain.ScanResult{}, 1)
	if run.Approve("r") {
		t.Fatal("premature approval")
	}
	done := make(chan struct{})
	go func() { run.Execute(context.Background(), nil, nil, nil); close(done) }()
	deadline := time.After(time.Second)
	for run.Snapshot().Steps["r"].Status != "waiting_approval" {
		select {
		case <-deadline:
			t.Fatal("did not pause")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if run.Approve("unknown") || !run.Approve("r") || run.Approve("r") {
		t.Fatal("invalid approval behavior")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("did not resume")
	}
	if run.Snapshot().Status != "completed" {
		t.Fatal("not completed")
	}
}
func TestOversizedInputPreventsModelCall(t *testing.T) {
	scan := domain.ScanResult{Findings: []domain.Finding{{Description: strings.Repeat("x", 25<<10)}}}
	run, _ := NewRun("test", models(), scan, 1)
	run.Execute(context.Background(), map[string]string{"key": "test-api-key"}, func(context.Context, Node, string, string) (ai.WorkflowResponse, error) {
		t.Error("oversized data sent")
		return ai.WorkflowResponse{}, nil
	}, nil)
	if run.Snapshot().Status != "failed" {
		t.Fatal("size limit not enforced")
	}
}
func TestEmptySelectionDoesNotSendAllFindings(t *testing.T) {
	d := basic()
	d.Nodes[1].Type = "selection"
	d.Nodes = append(d.Nodes, Node{ID: "out", Type: "report"})
	d.Edges = append(d.Edges, Edge{"r", "out"})
	run, _ := NewRun("test", d, domain.ScanResult{Findings: []domain.Finding{{Title: "private"}}}, 1)
	run.Execute(context.Background(), nil, nil, nil)
	if len(run.Snapshot().Steps["out"].Output.Findings) != 0 {
		t.Fatal("empty selection exposed all data")
	}
}
func TestValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Definition)
	}{
		{"cycle", func(d *Definition) { d.Edges = append(d.Edges, Edge{From: "r", To: "s"}) }},
		{"missing endpoint", func(d *Definition) { d.Edges[0].To = "missing" }},
		{"duplicate", func(d *Definition) { d.Nodes = append(d.Nodes, d.Nodes[0]) }},
		{"unknown type", func(d *Definition) { d.Nodes[1].Type = "shell" }},
		{"disconnected", func(d *Definition) { d.Edges = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := basic()
			tc.change(&d)
			if Validate(d) == nil {
				t.Fatal("accepted invalid graph")
			}
		})
	}
	if err := Validate(basic()); err != nil {
		t.Fatal(err)
	}
}
func TestSelectionAndFilter(t *testing.T) {
	d := Definition{Version: 1, Nodes: []Node{{ID: "s", Type: "source"}, {ID: "f", Type: "filter", Namespace: "production", Severity: "high"}, {ID: "r", Type: "report"}}, Edges: []Edge{{"s", "f"}, {"f", "r"}}}
	scan := domain.ScanResult{Findings: []domain.Finding{{Severity: domain.SeverityHigh, Resource: domain.ResourceReference{Namespace: "production"}}, {Severity: domain.SeverityLow, Resource: domain.ResourceReference{Namespace: "production"}}}}
	run, err := NewRun("test", d, scan, 1)
	if err != nil {
		t.Fatal(err)
	}
	run.Execute(context.Background(), nil, nil, nil)
	state := run.Snapshot()
	if state.Status != "completed" || len(state.Steps["r"].Output.Findings) != 1 {
		t.Fatalf("unexpected result: %+v", state)
	}
}
func TestApprovalAndCancel(t *testing.T) {
	d := basic()
	d.Nodes[1].Type = "approval"
	d.Nodes = append(d.Nodes, Node{ID: "out", Type: "report"})
	d.Edges = append(d.Edges, Edge{"r", "out"})
	run, err := NewRun("test", d, domain.ScanResult{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { run.Execute(ctx, nil, nil, nil); close(done) }()
	deadline := time.After(time.Second)
	for run.Snapshot().Steps["r"].Status != "waiting_approval" {
		select {
		case <-deadline:
			t.Fatal("approval did not pause")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cancel stuck")
	}
	if run.Snapshot().Status != "cancelled" {
		t.Fatal("not cancelled")
	}
}
