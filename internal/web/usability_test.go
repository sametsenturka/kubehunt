package web

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
)

func TestTriageControlsAndEscapedFilterMetadata(t *testing.T) {
	d, err := newDashboard(context.Background(), &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d.state.Result = &domain.ScanResult{Findings: []domain.Finding{{Resource: domain.ResourceReference{Kind: "Pod", Namespace: `"><script>bad</script>`, Name: "test"}, PrimaryOWASP: domain.OWASPCategory{ID: "K01"}}}}
	for _, route := range []string{"/", "/attack-paths"} {
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, httptest.NewRequest("GET", route, nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d", route, w.Code)
		}
		body := w.Body.String()
		ids := []string{"skip-link", "interaction-status"}
		if route == "/" {
			ids = append(ids, "namespace-filter", "owasp-filter", "kind-filter", "finding-sort", "page-size", "previous-page", "next-page", "expand-findings", "collapse-findings", "export-findings", "download-terminal")
		} else {
			ids = append(ids, "path-search", "path-source", "path-verification", "provider-setup", "up to 12 KiB")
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
	d.state.Result = &domain.ScanResult{}
	d.state.Verifying = true
	w := httptest.NewRecorder()
	d.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/attack-paths", nil))
	for _, button := range []string{`disabled>Run scan`, `disabled>Generate AI-assisted paths`} {
		if !strings.Contains(w.Body.String(), button) {
			t.Errorf("missing busy guard %s", button)
		}
	}
}
