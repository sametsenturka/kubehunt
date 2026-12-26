package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// write is one request that changes something.
type write struct {
	route, path string
	form        url.Values
	json        string
	headers     []string
}

// notHere are writes with a reason to be missing below.
var notHere = map[string]string{
	"POST /login":              "TestPasswordSignIn reads its records",
	"POST /dashboards/preview": "a preview stores nothing",
	"POST /ai/analyze":         "TestOperationsAreRecorded",
	"POST /ai/verify":          "TestOperationsAreRecorded",
	"POST /paths/verify":       "TestOperationsAreRecorded",
	"POST /workflows/run":      "TestOperationsAreRecorded",
	"POST /workflows/approve":  "TestOperationsAreRecorded",
	"POST /workflows/cancel":   "TestOperationsAreRecorded",
}

// TestEveryWriteLeavesAnAuditRecord makes one change through every address.
func TestEveryWriteLeavesAnAuditRecord(t *testing.T) {
	console, people := newAccounts(t, everyone)
	target, err := console.addTarget("test", &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	give(t, target, &domain.ScanResult{})
	admin := people["admin"]
	definition := `{"schema":1,"title":"Mine","widgets":[]}`
	viewer := fmt.Sprint(people["viewer"].id)
	secret := "a password that must not be stored"
	writes := []write{
		{route: "/expected", form: url.Values{"series": {"a"}, "day": {"2026-01-02"}}},
		{route: "/views", form: url.Values{"name": {"Mine"}, "address": {"/findings?q=risk:>50"}}},
		{route: "/views/{id}/delete", path: "/views/1/delete"},
		{route: "/dashboards", form: url.Values{"title": {"First"}}},
		{route: "/dashboards/widgets", form: url.Values{"dashboard": {"1"}, "widget": {`{"type":"value","width":3,"height":2,"metrics":["open"]}`}}},
		{route: "/dashboards/{id}", path: "/dashboards/1", json: `{"version":2,"definition":` + definition + `}`},
		{route: "/dashboards/{id}/restore", path: "/dashboards/1/restore", form: url.Values{"version": {"1"}}},
		{route: "/dashboards/{id}/favorite", path: "/dashboards/1/favorite", form: url.Values{"marked": {"yes"}}},
		{route: "/dashboards/{id}/delete", path: "/dashboards/1/delete", form: url.Values{"confirm": {"First"}}},
		{route: "/scan"},
		{route: "/settings/scans", form: url.Values{"target": {"test"}, "expression": {"6h"}}},
		{route: "/settings/scans/{id}/enable", path: "/settings/scans/1/enable", form: url.Values{"enabled": {"no"}}},
		{route: "/settings/scans/{id}/delete", path: "/settings/scans/1/delete"},
		{route: "/settings/users", form: url.Values{"username": {"new"}, "password": {secret}, "role": {"viewer"}}},
		{route: "/settings/users/{id}", path: "/settings/users/" + viewer, form: url.Values{"role": {"analyst"}, "version": {"1"}}},
		{route: "/settings/users/{id}/sign-out", path: "/settings/users/" + viewer + "/sign-out"},
		{route: "/settings/users/{id}/password", path: "/settings/users/" + viewer + "/password", form: url.Values{"password": {secret}}},
		{route: "/settings/users/{id}/delete", path: "/settings/users/" + viewer + "/delete", form: url.Values{"confirm": {"viewer"}}},
		{route: "/settings/groups", form: url.Values{"group": {"security"}, "role": {"analyst"}}},
		{route: "/settings/groups/{id}/delete", path: "/settings/groups/GROUP/delete"},
		{route: "/settings/teams", form: url.Values{"name": {"finance"}, "members": {"analyst"}}},
		{route: "/settings/teams/{id}/delete", path: "/settings/teams/1/delete"},
		{route: "/settings/keys", form: url.Values{"name": {"ci"}, "days": {"30"}, "scope": {"view"}}},
		{route: "/settings/keys/{id}/revoke", path: "/settings/keys/1/revoke"},
		{route: "/settings/retention", form: url.Values{"snapshots": {"30"}, "measurements": {"400"}, "audit": {"200"}}},
		{route: apiPrefix + "dashboards", json: `{"definition":` + definition + `}`},
		{route: "PUT " + apiPrefix + "dashboards/{id}", path: apiPrefix + "dashboards/2", json: `{"definition":` + definition + `}`, headers: []string{"If-Match", `"1"`}},
		{route: "DELETE " + apiPrefix + "dashboards/{id}", path: apiPrefix + "dashboards/2", json: "{}", headers: []string{"If-Match", `"2"`}},
		{route: apiPrefix + "scans", json: "{}"},
		{route: "/account/password", form: url.Values{"current": {testPassword}, "password": {secret}, "repeat": {secret}}},
		{route: "/logout"},
	}
	actions := map[string]string{}
	for _, route := range console.routes {
		if route.method != http.MethodGet {
			actions[route.method+" "+route.pattern] = route.action
		}
	}
	var last int64
	for _, item := range writes {
		method, pattern, found := strings.Cut(item.route, " ")
		if !found {
			method, pattern = http.MethodPost, item.route
		}
		path := item.path
		if path == "" {
			path = pattern
		}
		if strings.Contains(path, "GROUP") {
			groups, err := console.database.GroupBindings(t.Context())
			if err != nil || len(groups) != 1 {
				t.Fatal(groups, err)
			}
			path = strings.Replace(path, "GROUP", fmt.Sprint(groups[0].ID), 1)
		}
		console.scans.Wait()
		var answer *httptest.ResponseRecorder
		if item.json != "" {
			answer = admin.json(method, path, item.json, item.headers...)
		} else {
			answer = admin.post(path, item.form)
		}
		if answer.Code >= 400 {
			t.Fatalf("%s %s = %d %s", method, path, answer.Code, answer.Body)
		}
		events, err := console.database.AuditEvents(t.Context(), store.AuditFilter{Limit: 5})
		if err != nil || len(events) == 0 || events[0].Seq <= last {
			t.Fatalf("%s %s left no audit record: %v", method, path, err)
		}
		action, known := actions[method+" "+pattern]
		event := events[0]
		if event.Action == "session.login" && events[1].Seq > last {
			event = events[1] // A new password also starts a new session.
		}
		if !known || event.Action != action || event.Actor.Name != "admin" || event.EntityID == "" || event.Actor.Address == "" || event.Outcome != store.OutcomeSuccess {
			t.Errorf("%s %s left the record %+v, expected %q", method, path, event, action)
		}
		if text, _ := json.Marshal(event); strings.Contains(string(text), secret) {
			t.Errorf("%s stores the password", path)
		}
		last = events[0].Seq
		delete(actions, method+" "+pattern)
		if pattern == "/account/password" {
			// The new password ended the session.
			admin.enter(t)
		}
	}
	for pattern := range actions {
		if notHere[pattern] == "" {
			t.Errorf("%s has no test", pattern)
		}
	}
	report, err := console.database.VerifyAudit(t.Context())
	if err != nil || report.Broken != 0 || report.Checked < int64(len(writes)) {
		t.Errorf("chain = %+v %v", report, err)
	}
}

func TestOperationsAreRecorded(t *testing.T) {
	target, provider := workflowFixture(t)
	defer provider.Close()
	database := target.console.database
	count := func(action string) int {
		events, err := database.AuditEvents(t.Context(), store.AuditFilter{Actions: []string{action}, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range events {
			if text, _ := json.Marshal(event); strings.Contains(string(text), "secret-key") {
				t.Errorf("%s stores the key", action)
			}
		}
		return len(events)
	}
	form := url.Values{"csrf_token": {target.csrfToken}, "data_egress_consent": {"yes"}, "base_url": {provider.URL}, "model": {"m"}, "api_key": {"secret-key"}}
	if answer := submit(t, target.Handler(), "/ai/analyze", form); answer.Code != http.StatusSeeOther || count("ai.analyze") != 1 {
		t.Errorf("analysis = %d %s", answer.Code, answer.Body)
	}
	target.console.scans.Wait()

	target.mu.Lock()
	target.state.AIPaths, target.state.AIRevision = []ai.AttackPath{{Title: "test"}}, 1
	target.mu.Unlock()
	form = url.Values{"csrf_token": {target.csrfToken}, "path_index": {"0"}, "revision": {"1"}}
	if answer := submit(t, target.Handler(), "/ai/verify", form); answer.Code != http.StatusSeeOther || count("path.verify") != 1 {
		t.Errorf("verification = %d %s", answer.Code, answer.Body)
	}
	target.console.scans.Wait()
	target.mu.Lock()
	target.state.Result.Findings[0].AttackPath = []domain.AttackPathStep{{}}
	target.mu.Unlock()
	if answer := submit(t, target.Handler(), "/paths/verify", form); answer.Code != http.StatusSeeOther || count("path.verify") != 2 {
		t.Errorf("deterministic verification = %d %s", answer.Code, answer.Body)
	}
	target.console.scans.Wait()

	local := &person{console: target.console, csrf: target.csrfToken}
	send := func(path, body string) *httptest.ResponseRecorder {
		return local.json(http.MethodPost, path, body, "X-CSRF-Token", target.csrfToken)
	}
	revision := fmt.Sprint(target.snapshot().ScanRevision)
	if answer := send("/workflows/run", `{"definition":{"version":1,"nodes":[{"id":"s","type":"source"},{"id":"a","type":"approval"},{"id":"r","type":"report"}],"edges":[{"from":"s","to":"a"},{"from":"a","to":"r"}]},"revision":`+revision+`,"consent":true}`); answer.Code != http.StatusAccepted || count("workflow.run") != 1 {
		t.Fatalf("run = %d %s", answer.Code, answer.Body)
	}
	run := target.currentRun()
	body := `{"runID":"` + run.Snapshot().ID + `","nodeID":"a"}`
	for range 1000 {
		if answer := send("/workflows/approve", body); answer.Code == http.StatusOK {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if count("workflow.approve") != 1 {
		t.Error("the approval left no record")
	}
	if answer := send("/workflows/cancel", body); answer.Code != http.StatusOK || count("workflow.cancel") != 1 {
		t.Errorf("cancel = %d %s", answer.Code, answer.Body)
	}
}
