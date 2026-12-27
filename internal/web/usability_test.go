package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/store"
)

func TestTriageControlsAndEscapedFilterMetadata(t *testing.T) {
	d, err := newDashboard(context.Background(), &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	give(t, d, &domain.ScanResult{Findings: []domain.Finding{
		{Severity: domain.SeverityHigh, RuleID: "KSCAN-K01-001", Resource: domain.ResourceReference{Kind: "Pod", Namespace: `"><script>bad</script>`, Name: "test"}, PrimaryOWASP: domain.OWASPCategory{ID: "K01"}},
		{Severity: domain.SeverityLow, RuleID: "KSCAN-K01-002", Resource: domain.ResourceReference{Kind: "Deployment", Namespace: "other", Name: "test"}, PrimaryOWASP: domain.OWASPCategory{ID: "K01"}},
	}})
	for _, route := range []string{"/findings", "/attack-paths", "/terminal"} {
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, httptest.NewRequest("GET", route, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d", route, w.Code)
		}
		body := w.Body.String()
		ids := []string{"skip-link", "interaction-status"}
		switch route {
		case "/findings":
			ids = append(ids, "page-search", "Severity", "Namespace", "Cluster", "query-suggestions", "export-menu")
		case "/attack-paths":
			ids = append(ids, "path-search", "path-source", "path-verification", "provider-setup", "up to 12 KiB")
		case "/terminal":
			ids = append(ids, "copy-terminal", "download-terminal")
		}
		for _, id := range ids {
			if !strings.Contains(body, id) {
				t.Errorf("%s missing %s", route, id)
			}
		}
		if strings.Contains(body, "<script>bad</script>") {
			t.Fatal("unsafe metadata")
		}
	}
}

func TestBusyDashboardDisablesConflictingActions(t *testing.T) {
	d, err := newDashboard(context.Background(), &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	give(t, d, &domain.ScanResult{})
	d.state.Verifying = true
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/attack-paths", nil))
	for _, button := range []string{`disabled>Run scan`, `disabled>Generate AI-assisted paths`} {
		if !strings.Contains(w.Body.String(), button) {
			t.Errorf("missing busy guard %s", button)
		}
	}
}

func TestEveryPageRendersWithAndWithoutOptionalModules(t *testing.T) {
	d, err := newDashboard(context.Background(), &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	resource := domain.ResourceReference{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "shop", Name: "web"}
	full := &domain.ScanResult{
		Network: &domain.NetworkGraph{
			Nodes:      []domain.NetworkNode{{ID: "shop/Deployment/web", Resource: resource, InternetEgress: true, Exposures: []domain.NetworkExposure{{Via: "Service/shop/web", Kind: "LoadBalancer", Ports: "TCP/8080", Status: domain.ExposureOpen}}}, {ID: "shop/Deployment/db", Resource: domain.ResourceReference{Kind: "Deployment", Namespace: "shop", Name: "db"}}},
			Edges:      []domain.NetworkEdge{{From: "shop/Deployment/web", To: "shop/Deployment/db", Ports: "TCP/5432"}},
			TotalEdges: 1, WorkloadsCount: 2, ExposedCount: 1,
		},
		Images:    &domain.ImageScan{Images: []domain.ImageReport{{Reference: "web:1", Workloads: []domain.ResourceReference{resource}, Vulnerabilities: []domain.Vulnerability{{ID: "CVE-2024-1", Severity: domain.SeverityCritical, CVSS: 9.8, KnownExploited: true, Package: "openssl"}}}, {Reference: "db:1", Error: "pull image: denied"}}},
		Code:      &domain.CodeScan{Files: 1, Findings: []domain.CodeFinding{{Fingerprint: "f1", RuleID: "KSCAN-GO-001", Title: "Command", Severity: domain.SeverityCritical, Confidence: "high", Path: "a.go", Line: 3, Trace: []domain.CodeLocation{{Line: 1, Message: "in"}}}}},
		Insights:  &domain.InsightReport{Populations: []domain.InsightPopulation{{Name: "Workloads", Reason: "too few"}}, Insights: []domain.Insight{{Resource: resource, Score: .7, Drivers: []domain.InsightDriver{{Feature: "Host namespaces", Value: 3}}}}},
		Coverage:  []domain.CategoryCoverage{{Category: domain.OWASPCategory{ID: "K01"}, Status: domain.CoveragePartial, Rules: []domain.RuleCoverage{{RuleID: "KSCAN-K01-001"}}}},
		Workloads: []domain.WorkloadRisk{{Resource: resource, Score: 80, Factors: []domain.RiskFactor{{Label: "Severity is high", Points: 50}}}},
		Findings:  []domain.Finding{{Fingerprint: "abc", RuleID: "KSCAN-K01-001", Title: "Privileged container", Severity: domain.SeverityHigh, Resource: resource, RiskScore: &domain.RiskScore{Score: 60, Factors: []domain.RiskFactor{{Label: "Severity is high", Points: 50}}}}},
	}
	get := func(path string) string {
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		// A report is one file, so its policy allows its own script by hash.
		if strings.Contains(w.Body.String(), "style=") || strings.Contains(w.Body.String(), "<script>") && !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'sha256-") {
			t.Errorf("%s has inline code that the content security policy blocks", path)
		}
		return w.Body.String()
	}
	// The empty result comes first, because findings of an earlier scan would stay.
	for _, name := range []string{"empty", "full"} {
		result := map[string]*domain.ScanResult{"empty": {}, "full": full}[name]
		give(t, d, result)
		for _, route := range d.console.routes {
			path := strings.TrimSuffix(route.pattern, "{$}")
			if route.method != http.MethodGet || strings.ContainsAny(path, "{.") || strings.HasPrefix(path, "/login") || strings.HasPrefix(path, apiPrefix) || slices.Contains([]string{"/healthz", "/metrics", "/findings/suggest", "/catalog/suggest", "/signals/suggest", "/images/suggest", "/packages/suggest", "/packages/package", "/scans/compare", "/dashboards/rotate", "/workflows/snapshot", "/workflows/status", "/findings/change", "/settings/channels/new", "/settings/connections/new", "/investigations/new", "/rules/export"}, path) {
				continue
			}
			body := get(path)
			if !strings.Contains(body, "</html>") {
				t.Errorf("%s %s is cut off", name, path)
			}
			if strings.Contains(body, `id="query-suggestions"`) && !strings.Contains(body, "/static/search.js") {
				t.Errorf("%s suggests nothing in its search box", path)
			}
		}
		id := "none"
		for _, item := range history.Findings(d.snapshot().ClusterID, *result) {
			if item.Source == store.SourcePosture {
				id = item.ID
			}
		}
		for path, want := range map[string][2]string{
			"/vulnerabilities":                 {"kubehunt serve --images", "CVE-2024-1"},
			"/code":                            {"kubehunt serve --code", "a.go:3"},
			"/network":                         {"No network data", "TCP/5432"},
			"/network?focus=nothing":           {"No network data", "Deployment/shop/db"},
			"/findings?open=" + id:             {"This covers only the checks that ran", "How to fix"},
			"/findings?q=severity:low":         {"No findings match these filters", "No findings match these filters"},
			"/findings?as=table&by=rule":       {"This covers only the checks that ran", "Privileged container"},
			"/findings.json?q=severity:high":   {`"findings": []`, "KSCAN-K01-001"},
			"/vulnerabilities?exploited=yes":   {"kubehunt serve --images", "Known exploited"},
			"/code?open=f1":                    {"kubehunt serve --code", "How the data gets there"},
			"/findings?page=99&unknown=%22%3E": {"This covers only the checks that ran", "Privileged container"},
		} {
			expected := want[0]
			if name == "full" {
				expected = want[1]
			}
			body := ""
			if w := httptest.NewRecorder(); strings.HasPrefix(path, "/findings.json") {
				d.Handler().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
				body = w.Body.String()
			} else {
				body = get(path)
			}
			if !strings.Contains(body, expected) {
				t.Errorf("%s %s does not contain %q", name, path, expected)
			}
		}
	}
}

func TestScanReturnsToTheSameFilteredPage(t *testing.T) {
	for given, want := range map[string]string{
		"/findings?severity=critical&severity=high": "/findings?severity=critical&severity=high",
		"/network":                    "/network",
		"https://example.com/":        "/",
		"//example.com":               "/",
		"/findings/../../other?x=1":   "/",
		"/findings?x=%zz":             "/findings",
		"/findings?q=a%0d%0aLocation": "/findings?q=a%0D%0ALocation",
	} {
		if got := safePath(given); got != want {
			t.Errorf("safePath(%q) = %q, want %q", given, got, want)
		}
	}
}

func TestOverviewNeverShowsZeroWithoutAScan(t *testing.T) {
	d, err := newDashboard(context.Background(), &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if body := get(t, d.Handler(), "/").Body.String(); strings.Contains(body, "<strong>0</strong>") || !strings.Contains(body, "No scan yet") {
		t.Error("an empty console looks like a secure cluster")
	}
	give(t, d, &domain.ScanResult{})
	if body := get(t, d.Handler(), "/").Body.String(); !strings.Contains(body, "Images were not scanned") || strings.Contains(body, "No scan yet") {
		t.Error("the page does not say that images were not scanned")
	}
}
