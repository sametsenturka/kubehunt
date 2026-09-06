package web

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
)

func TestWorkflowRoutesAndSecurity(t *testing.T) {
	d, err := newDashboard(context.Background(), &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d.state.Result = &domain.ScanResult{}
	d.state.ScanRevision = 7
	valid := `{"definition":{"version":1,"nodes":[{"id":"s","type":"source"},{"id":"r","type":"report"}],"edges":[{"from":"s","to":"r"}]},"revision":7,"consent":true}`
	for _, tc := range []struct {
		name, body, token string
		want              int
	}{
		{"csrf", valid, "", 403},
		{"consent", strings.Replace(valid, `"consent":true`, `"consent":false`, 1), d.csrfToken, 400},
		{"stale", strings.Replace(valid, `"revision":7`, `"revision":6`, 1), d.csrfToken, 409},
		{"unknown credential field", strings.Replace(valid, `"version":1`, `"apiKey":"bad","version":1`, 1), d.csrfToken, 400},
		{"trailing JSON", valid + `{}`, d.csrfToken, 400},
		{"valid", valid, d.csrfToken, 202},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/workflows/run", strings.NewReader(tc.body))
			r.Header.Set("X-CSRF-Token", tc.token)
			w := httptest.NewRecorder()
			d.Handler().ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
		})
	}
	for _, path := range []string{"/workflows", "/workflows/snapshot", "/workflows/status"} {
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %d", path, w.Code)
		}
	}
	page := httptest.NewRecorder()
	d.Handler().ServeHTTP(page, httptest.NewRequest("GET", "/workflows", nil))
	if !strings.Contains(page.Body.String(), `id="select-all-findings"`) || !strings.Contains(page.Body.String(), "Select all findings") {
		t.Fatal("workflow page does not expose the select-all findings control")
	}
	deadline := time.After(time.Second)
	for d.workflowRun.Snapshot().Status == "running" {
		select {
		case <-deadline:
			t.Fatal("workflow stuck")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if d.workflowRun.Snapshot().Status != "completed" {
		t.Fatal("failed local workflow")
	}
	for _, path := range []string{"/workflows/approve", "/workflows/cancel"} {
		r := httptest.NewRequest("POST", path, strings.NewReader(`{"runID":"wrong","nodeID":"r"}`))
		r.Header.Set("X-CSRF-Token", d.csrfToken)
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, r)
		if w.Code != 409 {
			t.Fatal("accepted stale run action")
		}
	}
}
