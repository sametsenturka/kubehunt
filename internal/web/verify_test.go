package web

import (
	"context"
	"errors"
	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestVerifyActionUsesFreshScanAndRejectsStaleForms(t *testing.T) {
	for _, fail := range []bool{false, true} {
		scanner := &sequenceScanner{responses: []scannerResponse{{result: domain.ScanResult{}}}}
		if fail {
			scanner.responses[0].err = errors.New("forbidden")
		}
		d, err := newDashboard(context.Background(), scanner, app.ScanOptions{Context: "test"})
		if err != nil {
			t.Fatal(err)
		}
		d.state.Result = &domain.ScanResult{}
		d.state.AIPaths = []ai.AttackPath{{Title: "test", Steps: []ai.Step{{From: "Pod/prod/app", Relationship: "uses", To: "ServiceAccount/prod/app"}}}}
		d.state.AIRevision = 2
		form := url.Values{"csrf_token": {d.csrfToken}, "path_index": {"0"}, "revision": {"1"}}
		post := func() int {
			r := httptest.NewRequest(http.MethodPost, "/ai/verify", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			d.Handler().ServeHTTP(w, r)
			return w.Code
		}
		if post() != 409 {
			t.Fatal("stale form accepted")
		}
		form.Set("revision", "2")
		form.Set("csrf_token", "wrong")
		if post() != 403 {
			t.Fatal("invalid CSRF accepted")
		}
		form.Set("csrf_token", d.csrfToken)
		if post() != 303 {
			t.Fatal("verification did not start")
		}
		for deadline := time.Now().Add(2 * time.Second); d.snapshot().Verifying && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		state := d.snapshot()
		if state.Verifying || state.Verifications[0].CheckedAt == "" {
			t.Fatal("verification did not finish")
		}
		if fail && state.Verifications[0].Error == "" {
			t.Fatal("collection error hidden")
		}
		scanner.mu.Lock()
		calls := scanner.calls
		scanner.mu.Unlock()
		if calls != 1 {
			t.Fatalf("fresh scan calls = %d", calls)
		}
		w := httptest.NewRecorder()
		d.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/attack-paths", nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "Verify</button>") {
			t.Fatalf("render failed: %s", w.Body.String())
		}
	}
}
