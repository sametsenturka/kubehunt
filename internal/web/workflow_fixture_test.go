package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
)

func workflowFixture(t *testing.T) (*dashboard, *httptest.Server) {
	t.Helper()
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		content := `{"analysis":"Fixture review only, not a real model response.","paths":[{"title":"Fixture service account relationship","summary":"Configuration relationship only; not exploitability.","confidence":"low","steps":[{"from":"Pod/prod/app","relationship":"uses","to":"ServiceAccount/prod/app"}],"evidence":["fixture observation"],"assumptions":["Credential use is not tested."]}]}`
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]string{"content": content}}}, "usage": map[string]int{"total_tokens": 12}})
	}))
	t.Cleanup(provider.Close)
	scan := domain.ScanResult{State: domain.ClusterState{Cluster: domain.ClusterMetadata{Name: "TEST FIXTURE — not a real cluster", Context: "fixture", Server: "https://fixture.invalid"}, Pods: []domain.Pod{{Metadata: domain.Metadata{Name: "app", Namespace: "prod"}, Spec: domain.PodSpec{ServiceAccountName: "app"}}}, ServiceAccounts: []domain.ServiceAccount{{Metadata: domain.Metadata{Name: "app", Namespace: "prod"}}}}, Findings: []domain.Finding{{Title: "Fixture finding", Severity: domain.SeverityHigh, RuleID: "FIXTURE-001", Resource: domain.ResourceReference{Kind: "Pod", Namespace: "prod", Name: "app"}, PrimaryOWASP: domain.OWASPCategory{ID: "K01", Version: "2025"}, Description: "Synthetic browser-test data."}}}
	d, err := newDashboard(context.Background(), &sequenceScanner{responses: []scannerResponse{{result: scan}, {result: scan}}}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d.state.Result = &scan
	d.state.ScanRevision = 1
	return d, provider
}

func TestWorkflowEndToEndWithFakeProvider(t *testing.T) {
	d, provider := workflowFixture(t)
	body := `{"definition":{"version":1,"nodes":[{"id":"s","type":"source"},{"id":"m","type":"model","baseURL":"` + provider.URL + `","model":"fixture","credential":"test","instructions":"review"},{"id":"v","type":"verify"},{"id":"r","type":"report"}],"edges":[{"from":"s","to":"m"},{"from":"m","to":"v"},{"from":"v","to":"r"}]},"revision":1,"consent":true,"keys":{"test":"fixture-key"}}`
	r := httptest.NewRequest("POST", "/workflows/run", strings.NewReader(body))
	r.Header.Set("X-CSRF-Token", d.csrfToken)
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, r)
	if w.Code != 202 {
		t.Fatal(w.Body.String())
	}
	deadline := time.After(3 * time.Second)
	for d.workflowRun.Snapshot().Status == "running" {
		select {
		case <-deadline:
			t.Fatal("run timed out")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	s := d.workflowRun.Snapshot()
	if s.Status != "completed" {
		t.Fatalf("%+v", s)
	}
	if got := s.Steps["r"].Output.Claims[0].Check.Status; got != "CONFIGURATION_SUPPORTED" {
		t.Fatal(got)
	}
}

// Opt-in browser fixture. Normal unit tests do not start a persistent server.
func TestWorkflowBrowserFixture(t *testing.T) {
	if os.Getenv("KUBEHUNT_BROWSER_FIXTURE") != "1" {
		t.Skip("manual browser fixture")
	}
	d, provider := workflowFixture(t)
	server := httptest.NewServer(d.Handler())
	defer server.Close()
	t.Logf("FIXTURE DASHBOARD %s/workflows ; FAKE PROVIDER %s", server.URL, provider.URL)
	<-time.After(4 * time.Minute)
}
