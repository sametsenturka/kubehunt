package web

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	rulecatalog "github.com/sametsenturka/kubehunt/internal/rules/catalog"
	"github.com/sametsenturka/kubehunt/internal/rules/engine"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// frameworkText is a small framework with one control of each kind.
const frameworkText = `{"id":"house","name":"House rules","version":"3","sections":[{"id":"A","title":"Pods","controls":[{"id":"A.1","title":"No privileged containers","rules":["KSCAN-K01-001"]},{"id":"A.2","title":"Somebody is on call","note":"Ask the team."}]}]}`

func definitionOf(text string) string { return `{"definition":` + text + `}` }

func TestComplianceShowsTheLastScan(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 5, &shop{name: "production", seed: 1}, &shop{name: "staging", seed: 40})
	for _, person := range people {
		person.enter(t)
	}
	admin := people["admin"]
	page := admin.get("/compliance?cluster=all").Body.String()
	for _, text := range []string{"/compliance/cis-2.0.0?cluster=uid-production", "/compliance/cis-1.12.0?cluster=uid-staging", "does not replace a certificate"} {
		if !strings.Contains(page, text) {
			t.Errorf("the page of all clusters misses %q", text)
		}
	}
	if page := admin.get("/compliance/cis-2.0.0?cluster=all").Body.String(); !strings.Contains(page, "Choose a cluster") {
		t.Error("a framework is shown without a cluster")
	}
	page = admin.get("/compliance/cis-2.0.0?cluster=production").Body.String()
	for _, text := range []string{"chart-donut", "chart-time", "5.2.2", "does not replace a certificate", "https://www.cisecurity.org/benchmark/kubernetes", "How the score is calculated", "0 failed, 0 passed", "Only controls that the Kubernetes API can show"} {
		if !strings.Contains(page, text) {
			t.Errorf("the framework page misses %q", text)
		}
	}
	page = admin.get("/compliance/cis-2.0.0?cluster=production&result=not_assessed").Body.String()
	if strings.Contains(page, "<strong>5.2.2</strong>") || !strings.Contains(page, "<strong>1.2.1</strong>") {
		t.Error("the filter by result does not work")
	}
	if page := admin.get("/compliance/cis-1.12.0?cluster=production").Body.String(); !strings.Contains(page, "fits the Kubernetes version of the cluster better") {
		t.Error("the page does not say that the benchmark is for another version")
	}
	for path, want := range map[string]int{"/compliance/nothing": 404, "/compliance/cis-2.0.0/report": 200, "/compliance/cis-2.0.0/controls.csv": 200} {
		if answer := admin.get(path + "?cluster=production"); answer.Code != want {
			t.Errorf("%s = %d", path, answer.Code)
		}
	}
	for _, path := range []string{"/compliance", "/compliance/cis-2.0.0", "/compliance/cis-2.0.0/controls.csv", "/compliance/cis-2.0.0/report", apiPrefix + "compliance", apiPrefix + "compliance/cis-2.0.0"} {
		if answer := people["scoped"].get(path + "?cluster=production"); answer.Code != http.StatusForbidden {
			t.Errorf("%s for a person with one namespace = %d", path, answer.Code)
		}
		if answer := people["viewer"].get(path + "?cluster=production"); answer.Code != http.StatusOK {
			t.Errorf("%s for a viewer = %d", path, answer.Code)
		}
	}
}

func TestEvidenceNamesTheScanAndTheObjects(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 3, &shop{name: "production", seed: 1})
	admin := people["admin"]
	admin.enter(t)
	scans, err := console.database.Scans(t.Context(), store.ScanFilter{Limit: 1})
	if err != nil || len(scans) != 1 {
		t.Fatal(scans, err)
	}
	rows, err := csv.NewReader(admin.get("/compliance/cis-2.0.0/controls.csv").Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	columns := map[string]int{}
	for index, name := range rows[0] {
		columns[name] = index
	}
	failing := ""
	for _, row := range rows[1:] {
		if row[columns["scan_id"]] != "3" || row[columns["scan_ended_at"]] != scans[0].EndedAt.UTC().Format(time.RFC3339) || row[columns["kubernetes_version"]] != "v1.35.1" {
			t.Fatalf("the row does not name its scan: %v", row)
		}
		if row[columns["control"]] == "5.2.2" {
			failing = row[columns["objects_failing"]]
		}
	}
	if len(rows) != 43 || failing == "" || failing == "0" {
		t.Errorf("%d rows, 5.2.2 fails for %q objects", len(rows), failing)
	}
	report := admin.get("/compliance/cis-2.0.0/report").Body.String()
	for _, text := range []string{"scan 3, ended", "Kubernetes v1.35.1", "does not replace a certificate", `class="objects"`, "KSCAN-K01-001, since", "Print or save as PDF"} {
		if !strings.Contains(report, text) {
			t.Errorf("the report misses %q", text)
		}
	}
	if file := admin.get("/compliance/cis-2.0.0/report?format=html"); !strings.Contains(file.Header().Get("Content-Disposition"), "kubehunt-cis-2.0.0.html") || strings.Contains(file.Body.String(), "Back to KubeHunt") {
		t.Errorf("the file = %v", file.Header())
	}
	events, err := console.database.AuditEvents(t.Context(), store.AuditFilter{Actions: []string{"compliance.export"}, Limit: 10})
	if err != nil || len(events) != 3 {
		t.Errorf("%d exports are in the audit records, %v", len(events), err)
	}
}

// A muted finding becomes an exception at once, without another scan.
func TestMutedFindingsAreExceptions(t *testing.T) {
	console, people := newAccounts(t, everyone)
	target, err := console.addTarget("test", &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	give(t, target, &domain.ScanResult{
		Findings: []domain.Finding{{RuleID: "KSCAN-K01-001", Title: "Privileged", Severity: domain.SeverityHigh, Resource: domain.ResourceReference{Kind: "Deployment", Namespace: "shop", Name: "web"}}},
		Coverage: []domain.CategoryCoverage{{Rules: []domain.RuleCoverage{{RuleID: "KSCAN-K01-001", Severity: domain.SeverityHigh, Status: domain.CoverageEvaluated, Checked: 4}}}},
	})
	admin := people["admin"]
	if answer := admin.json(http.MethodPost, apiPrefix+"frameworks", definitionOf(frameworkText)); answer.Code != http.StatusCreated {
		t.Fatal(answer.Code, answer.Body)
	}
	read := func() (result struct {
		Score          *int `json:"score"`
		WithExceptions *int `json:"score_with_exceptions"`
		Coverage       int  `json:"coverage"`
		Controls       []struct {
			Result   string `json:"result"`
			Excepted bool   `json:"excepted"`
			Reason   string `json:"reason"`
		} `json:"control_results"`
	}) {
		answer := admin.get(apiPrefix + "compliance/house")
		if err := json.Unmarshal(answer.Body.Bytes(), &result); err != nil || answer.Code != http.StatusOK || len(result.Controls) != 2 {
			t.Fatal(answer.Code, answer.Body, err)
		}
		return result
	}
	before := read()
	if *before.Score != 0 || *before.WithExceptions != 0 || before.Coverage != 50 || before.Controls[1].Result != "manual" || before.Controls[1].Reason != "Ask the team." {
		t.Errorf("before = %+v", before)
	}
	items, _, err := console.database.Findings(t.Context(), store.FindingQuery{Access: store.Everything, Now: console.now()}, store.Page{Limit: 1})
	if err != nil || len(items) != 1 {
		t.Fatal(items, err)
	}
	if answer := admin.post("/findings/triage", url.Values{"id": {items[0].ID}, "mute_reason": {"accepted_risk"}, "mute_note": {"The owner accepts this until the release."}, "mute_until": {console.now().AddDate(0, 0, 5).Format(time.DateOnly)}}); answer.Code >= 400 {
		t.Fatal(answer.Code, answer.Body)
	}
	after := read()
	if *after.Score != 0 || *after.WithExceptions != 100 || !after.Controls[0].Excepted {
		t.Errorf("after = %+v", after)
	}
}

func TestOwnFrameworksCanBeChanged(t *testing.T) {
	_, people := newAccounts(t, everyone)
	admin := people["admin"]
	if page := admin.get("/settings/frameworks/new?from=nsa-cisa").Body.String(); !strings.Contains(page, "my-nsa-cisa") {
		t.Error("a builtin framework cannot be the start")
	}
	answer := admin.post("/settings/frameworks", url.Values{"definition": {strings.Replace(frameworkText, "K01-001", "K01-999", 1)}})
	if body := answer.Body.String(); answer.Code != http.StatusUnprocessableEntity || !strings.Contains(body, "There is no rule") && !strings.Contains(body, "there is no rule") || !strings.Contains(body, "Somebody is on call") {
		t.Errorf("an unknown rule = %d", answer.Code)
	}
	if answer := admin.post("/settings/frameworks", url.Values{"definition": {strings.Replace(frameworkText, `"house"`, `"nsa-cisa"`, 1)}}); answer.Code != http.StatusUnprocessableEntity {
		t.Errorf("the id of a builtin framework = %d", answer.Code)
	}
	if answer := admin.post("/settings/frameworks", url.Values{"definition": {frameworkText}}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	if answer := admin.post("/settings/frameworks", url.Values{"definition": {frameworkText}}); answer.Code != http.StatusConflict {
		t.Errorf("the same id again = %d", answer.Code)
	}
	if page := admin.get("/settings/frameworks").Body.String(); !strings.Contains(page, "House rules") {
		t.Error("the list misses the framework")
	}
	if answer := admin.post("/settings/frameworks/house", url.Values{"version": {"7"}, "definition": {frameworkText}}); answer.Code != http.StatusConflict {
		t.Errorf("an old version = %d", answer.Code)
	}
	if answer := admin.post("/settings/frameworks/house", url.Values{"version": {"1"}, "definition": {strings.Replace(frameworkText, `"house"`, `"home"`, 1)}}); answer.Code != http.StatusUnprocessableEntity {
		t.Errorf("another id = %d", answer.Code)
	}
	// A large framework fits, although other forms are much smaller.
	large := strings.Replace(frameworkText, `"Ask the team."`, `"Ask the team."`+strings.Repeat(" ", 900<<10), 1)
	if answer := admin.post("/settings/frameworks/house", url.Values{"version": {"1"}, "definition": {large}}); answer.Code != http.StatusSeeOther {
		t.Errorf("a large framework = %d", answer.Code)
	}
	if answer := people["analyst"].get("/settings/frameworks"); answer.Code != http.StatusForbidden {
		t.Errorf("an analyst sees the settings: %d", answer.Code)
	}
}

// The rules of the engine and of the compliance pages are the same.
func TestConsoleKnowsEveryRule(t *testing.T) {
	console, _ := newAccounts(t, everyone)
	if _, err := engine.New(rulecatalog.Rules()...); err != nil {
		t.Fatal(err)
	}
	if len(console.knownRules) != len(rulecatalog.Rules()) || len(console.builtin) != 5 {
		t.Errorf("%d rules, %d frameworks", len(console.knownRules), len(console.builtin))
	}
}
