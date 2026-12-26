package web

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/report/terminal"
)

type scannerResponse struct {
	result domain.ScanResult
	err    error
}

type sequenceScanner struct {
	mu        sync.Mutex
	responses []scannerResponse
	calls     int
	called    chan struct{}
}

type staticAIAnalyzer struct {
	response ai.Response
	request  chan ai.Request
}

func (analyzer staticAIAnalyzer) Analyze(_ context.Context, request ai.Request) (ai.Response, error) {
	if analyzer.request != nil {
		analyzer.request <- request
	}
	return analyzer.response, nil
}

func (scanner *sequenceScanner) Scan(_ context.Context, _ app.ScanOptions) (domain.ScanResult, error) {
	scanner.mu.Lock()
	index := scanner.calls
	scanner.calls++
	if scanner.called != nil {
		select {
		case scanner.called <- struct{}{}:
		default:
		}
	}
	if index >= len(scanner.responses) {
		scanner.mu.Unlock()
		return domain.ScanResult{}, errors.New("unexpected scan")
	}
	response := scanner.responses[index]
	scanner.mu.Unlock()
	return response.result, response.err
}

func TestDashboardRendersInventoryFindingsAndTerminalOutput(t *testing.T) {
	t.Parallel()

	started := time.Date(2026, 8, 24, 9, 0, 0, 0, time.UTC)
	result := domain.ScanResult{
		State: domain.ClusterState{
			Cluster: domain.ClusterMetadata{
				Name:           "<script>alert(1)</script>",
				Context:        "kind-kubehunt",
				Server:         "https://127.0.0.1:6443",
				NamespaceScope: []string{"production"},
				StartedAt:      started,
				EndedAt:        started.Add(1250 * time.Millisecond),
			},
			Pods:        make([]domain.Pod, 3),
			Deployments: make([]domain.Workload, 1),
		},
		Findings: []domain.Finding{{
			RuleID:      "KSCAN-K01-001",
			Title:       "Privileged container",
			Severity:    domain.SeverityHigh,
			Resource:    domain.ResourceReference{Kind: "Deployment", Namespace: "production", Name: "payment-api"},
			Namespace:   "production",
			Evidence:    []domain.Evidence{{Message: "container <api>: securityContext.privileged=true"}},
			Description: "A container is privileged.",
			Remediation: "Set privileged to false.",
			PrimaryOWASP: domain.OWASPCategory{
				ID: "K01", Version: "2025", Title: "Insecure Workload Configurations",
			},
			AttackPath: []domain.AttackPathStep{{
				From:         domain.AttackPathNode{Kind: "Deployment", Resource: &domain.ResourceReference{Kind: "Deployment", Namespace: "production", Name: "payment-api"}},
				Relationship: "uses",
				To:           domain.AttackPathNode{Kind: "ServiceAccount", Resource: &domain.ResourceReference{Kind: "ServiceAccount", Namespace: "production", Name: "payment-api"}},
				Confidence:   "confirmed",
			}},
		}},
	}
	scanner := &sequenceScanner{responses: []scannerResponse{{result: result}}}
	dashboard, err := newDashboard(context.Background(), scanner, app.ScanOptions{})
	if err != nil {
		t.Fatalf("newDashboard() error = %v", err)
	}
	runScanSynchronously(dashboard)
	var expectedTerminal bytes.Buffer
	if err := (terminal.ScanReporter{}).Render(&expectedTerminal, result); err != nil {
		t.Fatalf("terminal Render() error = %v", err)
	}
	if actual := dashboard.snapshot().TerminalOutput; actual != expectedTerminal.String() {
		t.Fatalf("terminal output mismatch:\nactual:\n%s\nexpected:\n%s", actual, expectedTerminal.String())
	}

	var body string
	var recorder *httptest.ResponseRecorder
	for path, wanted := range map[string][]string{
		"/":             {"KubeHunt | Security posture", "&lt;script&gt;alert(1)&lt;/script&gt;"},
		"/findings":     {"KSCAN-K01-001", "Deployment/production/payment-api", "Privileged container", "High"},
		"/attack-paths": {"ServiceAccount/production/payment-api", "confirmed"},
		"/inventory":    {"Pods", ">3<"},
		"/terminal":     {"HIGH KSCAN-K01-001", "Cluster: &lt;script&gt;alert(1)&lt;/script&gt;"},
	} {
		recorder = httptest.NewRecorder()
		dashboard.Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, body = %s", path, recorder.Code, recorder.Body.String())
		}
		body = recorder.Body.String()
		for _, expected := range wanted {
			if !strings.Contains(body, expected) {
				t.Errorf("%s does not contain %q", path, expected)
			}
		}
		if strings.Contains(body, "<script>alert(1)</script>") {
			t.Fatalf("%s: cluster-controlled HTML was not escaped", path)
		}
	}
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatalf("cluster-controlled HTML was not escaped:\n%s", body)
	}
	if recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q", recorder.Header().Get("Cache-Control"))
	}
	if !strings.Contains(recorder.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("Content-Security-Policy = %q", recorder.Header().Get("Content-Security-Policy"))
	}
}

func TestDashboardRejectsRescanWithoutValidCSRFToken(t *testing.T) {
	t.Parallel()

	scanner := &sequenceScanner{responses: []scannerResponse{{}}}
	dashboard, err := newDashboard(context.Background(), scanner, app.ScanOptions{})
	if err != nil {
		t.Fatalf("newDashboard() error = %v", err)
	}
	form := url.Values{"csrf_token": {"wrong-token"}}
	request := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	dashboard.Handler().ServeHTTP(recorder, request)

	if recorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusForbidden)
	}
	if scanner.calls != 0 {
		t.Fatalf("scanner calls = %d, want 0", scanner.calls)
	}
}

func TestDashboardAcceptsValidRescanRequest(t *testing.T) {
	t.Parallel()

	called := make(chan struct{}, 1)
	scanner := &sequenceScanner{responses: []scannerResponse{{}}, called: called}
	dashboard, err := newDashboard(context.Background(), scanner, app.ScanOptions{})
	if err != nil {
		t.Fatalf("newDashboard() error = %v", err)
	}
	form := url.Values{"csrf_token": {dashboard.csrfToken}}
	request := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	dashboard.Handler().ServeHTTP(recorder, request)

	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusSeeOther)
	}
	select {
	case <-called:
	case <-time.After(time.Second):
		t.Fatal("scanner was not called")
	}
}

func TestDashboardRendersSeparateAIPathsWithoutPersistingAPIKey(t *testing.T) {
	t.Parallel()

	requests := make(chan ai.Request, 1)
	scanner := &sequenceScanner{responses: []scannerResponse{{
		result: domain.ScanResult{State: domain.ClusterState{Cluster: domain.ClusterMetadata{Name: "cluster"}}},
	}}}
	analyzer := staticAIAnalyzer{request: requests, response: ai.Response{Paths: []ai.AttackPath{{
		Title:      "AI Secret access hypothesis",
		Summary:    "The terminal output suggests a possible route.",
		Confidence: "medium",
		Steps:      []ai.Step{{From: "ServiceAccount/app", Relationship: "may read", To: "Secrets"}},
		Evidence:   []string{"Cluster: cluster"},
	}}}}
	dashboard, err := newDashboardWithAnalyzer(context.Background(), scanner, analyzer, app.ScanOptions{})
	if err != nil {
		t.Fatalf("newDashboardWithAnalyzer() error = %v", err)
	}
	runScanSynchronously(dashboard)

	form := url.Values{
		"csrf_token":          {dashboard.csrfToken},
		"base_url":            {"https://api.example.test/v1"},
		"model":               {"test-model"},
		"api_key":             {"sensitive-key"},
		"data_egress_consent": {"yes"},
	}
	request := httptest.NewRequest(http.MethodPost, "/ai/analyze", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	dashboard.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusSeeOther {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusSeeOther)
	}
	select {
	case captured := <-requests:
		if captured.TerminalOutput == "" || captured.APIKey != "sensitive-key" {
			t.Fatalf("AI request = %#v", captured)
		}
	case <-time.After(time.Second):
		t.Fatal("AI analyzer was not called")
	}
	for deadline := time.Now().Add(time.Second); dashboard.snapshot().AIAnalyzing && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	pageRequest := httptest.NewRequest(http.MethodGet, "/attack-paths", nil)
	pageRecorder := httptest.NewRecorder()
	dashboard.Handler().ServeHTTP(pageRecorder, pageRequest)
	body := pageRecorder.Body.String()
	if !strings.Contains(body, "AI Secret access hypothesis") {
		t.Fatalf("AI path is missing from dashboard: %s", body)
	}
	if strings.Contains(body, "sensitive-key") {
		t.Fatalf("API key was rendered into dashboard state: %s", body)
	}
	if !strings.Contains(body, `data-ai-analyzing="false"`) {
		t.Fatalf("AI analysis state was not rendered: %s", body)
	}
}

func TestDashboardRejectsAIAnalysisWithoutEgressConsent(t *testing.T) {
	t.Parallel()

	scanner := &sequenceScanner{responses: []scannerResponse{{
		result: domain.ScanResult{State: domain.ClusterState{Cluster: domain.ClusterMetadata{Name: "cluster"}}},
	}}}
	dashboard, err := newDashboardWithAnalyzer(context.Background(), scanner, staticAIAnalyzer{}, app.ScanOptions{})
	if err != nil {
		t.Fatalf("newDashboardWithAnalyzer() error = %v", err)
	}
	runScanSynchronously(dashboard)
	form := url.Values{"csrf_token": {dashboard.csrfToken}, "base_url": {"https://api.example.test/v1"}, "model": {"test"}, "api_key": {"key"}}
	request := httptest.NewRequest(http.MethodPost, "/ai/analyze", strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	dashboard.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}
}

func TestDashboardRetainsLastSuccessfulResultWhenRefreshFails(t *testing.T) {
	t.Parallel()

	result := domain.ScanResult{State: domain.ClusterState{Cluster: domain.ClusterMetadata{Name: "last-good"}}}
	scanner := &sequenceScanner{responses: []scannerResponse{
		{result: result},
		{err: errors.New("cluster unavailable")},
	}}
	dashboard, err := newDashboard(context.Background(), scanner, app.ScanOptions{})
	if err != nil {
		t.Fatalf("newDashboard() error = %v", err)
	}
	runScanSynchronously(dashboard)
	runScanSynchronously(dashboard)

	state := dashboard.snapshot()
	if state.Result == nil || state.Result.State.Cluster.Name != "last-good" {
		t.Fatalf("last successful result was not retained: %#v", state.Result)
	}
	if state.LastError != "cluster unavailable" {
		t.Fatalf("last error = %q", state.LastError)
	}
}

func TestValidateListenAddressAllowsOnlyLiteralLoopback(t *testing.T) {
	t.Parallel()

	for _, address := range []string{"127.0.0.1:8080", "[::1]:0"} {
		if err := validateListenAddress(address); err != nil {
			t.Errorf("validateListenAddress(%q) error = %v", address, err)
		}
	}
	for _, address := range []string{"0.0.0.0:8080", "192.0.2.10:8080", "localhost:8080", "127.0.0.1", "127.0.0.1:70000"} {
		if err := validateListenAddress(address); err == nil {
			t.Errorf("validateListenAddress(%q) error = nil", address)
		}
	}
}

func runScanSynchronously(dashboard *dashboard) {
	dashboard.mu.Lock()
	dashboard.state.Scanning = true
	dashboard.state.Attempted = true
	dashboard.state.StartedAt = time.Now().UTC()
	dashboard.mu.Unlock()
	dashboard.performScan()
}
