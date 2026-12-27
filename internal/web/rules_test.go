package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/store"
)

// seccompRule fails for the workloads of payments that nobody has hardened yet.
const seccompRule = `id: ORG-001
title: Payments must not run as root
severity: high
match:
  kinds: [Deployment]
  namespaces: [payments]
expression: object.containers.all(c, c.securityContext.runAsNonRoot)
message: '"Container of " + object.name + " can run as root."'
remediation: Set runAsNonRoot.
frameworks: ["custom:house/A.2"]
tests:
  - name: not set
    object: { containers: [{ name: app }] }
    expect: fail
  - name: set
    object: { containers: [{ name: app, securityContext: { runAsNonRoot: true } }] }
    expect: pass
`

func definitionJSON(definition string) string {
	data, _ := json.Marshal(map[string]string{"definition": definition})
	return string(data)
}

type sentRuleDetail struct {
	checkRow
	Definition string
	Digest     string
	Clusters   []store.RuleResult
}

func (person *person) rule(t *testing.T, id string) (sentRuleDetail, string) {
	t.Helper()
	answer := person.get(apiPrefix + "rules/" + id)
	var detail sentRuleDetail
	if err := json.Unmarshal(answer.Body.Bytes(), &detail); err != nil || answer.Code != http.StatusOK {
		t.Fatalf("rule %s = %d %s", id, answer.Code, answer.Body)
	}
	return detail, answer.Header().Get("ETag")
}

func (person *person) setRule(t *testing.T, id, state string) {
	t.Helper()
	_, version := person.rule(t, id)
	if answer := person.json(http.MethodPut, apiPrefix+"rules/"+id+"/state", `{"state":"`+state+`"}`, "If-Match", version); answer.Code != http.StatusOK {
		t.Fatalf("%s = %d %s", state, answer.Code, answer.Body)
	}
}

func (console *console) ownFindings(t *testing.T, rule string) map[string]store.Finding {
	t.Helper()
	items, _, err := console.database.Findings(t.Context(), store.FindingQuery{Access: store.Everything, Now: console.now()}, store.Page{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]store.Finding{}
	for _, item := range items {
		if item.Rule == rule {
			result[item.ID] = item
		}
	}
	return result
}

func TestARuleFromDraftToRetirement(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 2, &shop{name: "production", seed: 1})
	target := console.targets[0]
	now := console.now()
	console.database.Now = func() time.Time { now = now.Add(time.Second); return now }
	admin, analyst := people["admin"], people["analyst"]
	admin.enter(t)
	analyst.enter(t)

	if answer := admin.json(http.MethodPost, apiPrefix+"frameworks", definitionOf(frameworkText)); answer.Code != http.StatusCreated {
		t.Fatal(answer.Body)
	}
	if answer := analyst.json(http.MethodPost, apiPrefix+"rules", definitionJSON(seccompRule)); answer.Code != http.StatusCreated {
		t.Fatalf("an analyst writes a draft: %d %s", answer.Code, answer.Body)
	}
	runScanSynchronously(target)
	if detail, _ := admin.rule(t, "ORG-001"); detail.State != store.RuleDraft || len(detail.Clusters) != 0 {
		t.Errorf("a draft runs: %+v", detail)
	}

	// A monitored rule shows what it would find, and nothing else changes.
	before := target.snapshot().Result
	admin.setRule(t, "ORG-001", "monitoring")
	runScanSynchronously(target)
	detail, _ := admin.rule(t, "ORG-001")
	if len(detail.Clusters) != 1 || !detail.Clusters[0].Monitored || detail.Failed == 0 || len(detail.Clusters[0].Examples) == 0 {
		t.Fatalf("the monitored rule = %+v", detail)
	}
	if found := console.ownFindings(t, "ORG-001"); len(found) != 0 {
		t.Errorf("a monitored rule has %d findings", len(found))
	}
	if after := target.snapshot().Result; len(after.Findings) != len(before.Findings) || len(after.Coverage) != len(before.Coverage) {
		t.Error("a monitored rule changes the result of the scan")
	}

	admin.setRule(t, "ORG-001", "on")
	runScanSynchronously(target)
	found := console.ownFindings(t, "ORG-001")
	detail, _ = admin.rule(t, "ORG-001")
	if len(found) == 0 || len(found) != detail.Failed || detail.Result != ruleFailing {
		t.Fatalf("%d findings, but the rule = %+v", len(found), detail)
	}
	for _, item := range found {
		if item.Severity != "high" || item.Namespace != "payments" || item.Title != "Payments must not run as root" {
			t.Errorf("finding = %+v", item)
		}
	}
	// The control names nobody else, and needs a person too.
	if page := admin.get("/compliance/house?cluster=production").Body.String(); !strings.Contains(page, "Payments must not run as root") {
		t.Error("the framework does not show the rule")
	}

	// A new version waits until it is published.
	_, version := admin.rule(t, "ORG-001")
	second := strings.Replace(strings.Replace(seccompRule, "severity: high", "severity: critical", 1), "all(c, c.", "all(c, true && c.", 1)
	if answer := analyst.json(http.MethodPut, apiPrefix+"rules/ORG-001", definitionJSON(second), "If-Match", version); answer.Code != http.StatusOK {
		t.Fatal(answer.Body)
	}
	if answer := analyst.json(http.MethodPut, apiPrefix+"rules/ORG-001", definitionJSON(seccompRule), "If-Match", version); answer.Code != http.StatusConflict {
		t.Errorf("a lost update = %d", answer.Code)
	}
	runScanSynchronously(target)
	detail, _ = admin.rule(t, "ORG-001")
	if detail.Latest != 2 || detail.Active != 1 || detail.Clusters[0].Version != 1 {
		t.Errorf("the new version runs already: %+v", detail)
	}
	if page := admin.get("/rules/ORG-001").Body.String(); !strings.Contains(page, "Scans still run version 1") || !strings.Contains(page, "Publish version 2") {
		t.Error("the page does not say that a version waits")
	}
	admin.setRule(t, "ORG-001", "on")
	runScanSynchronously(target)
	changed := console.ownFindings(t, "ORG-001")
	if len(changed) != len(found) {
		t.Errorf("a new expression changes the number of findings from %d to %d", len(found), len(changed))
	}
	for id, item := range changed {
		if _, same := found[id]; !same || item.Severity != "critical" {
			t.Errorf("finding %s = %s, the same %v", id, item.Severity, same)
		}
		events, err := console.database.FindingEvents(t.Context(), id)
		if err != nil || !slices.ContainsFunc(events, func(event store.FindingEvent) bool {
			return event.Type == store.EventSeverityChanged && event.Before == "high" && event.After == "critical"
		}) {
			t.Errorf("the history misses the new severity: %+v %v", events, err)
		}
		break
	}

	// Turning the rule off closes its findings at once.
	admin.setRule(t, "ORG-001", "off")
	if left := console.ownFindings(t, "ORG-001"); slices.ContainsFunc(slicesOf(left), func(item store.Finding) bool { return item.State == store.StateOpen }) {
		t.Error("findings stay open after the rule is off")
	}
	_, version = admin.rule(t, "ORG-001")
	if answer := admin.json(http.MethodDelete, apiPrefix+"rules/ORG-001", "", "If-Match", version); answer.Code != http.StatusNoContent {
		t.Errorf("delete = %d %s", answer.Code, answer.Body)
	}
	runScanSynchronously(target)
	if message := target.snapshot().LastError; message != "" {
		t.Error(message)
	}
}

func slicesOf(items map[string]store.Finding) []store.Finding {
	var result []store.Finding
	for _, item := range items {
		result = append(result, item)
	}
	return result
}

func TestWhoCanDoWhatWithRules(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 1, &shop{name: "production", seed: 1})
	for _, person := range people {
		person.enter(t)
	}
	admin, analyst := people["admin"], people["analyst"]
	for name, want := range map[string]int{"viewer": http.StatusForbidden, "scoped": http.StatusForbidden, "analyst": http.StatusCreated} {
		if answer := people[name].json(http.MethodPost, apiPrefix+"rules", definitionJSON(seccompRule)); answer.Code != want {
			t.Errorf("%s writes a rule: %d", name, answer.Code)
		}
	}
	for _, path := range []string{"/rules", "/rules/ORG-001", "/rules/ORG-001/file", "/rules/export", apiPrefix + "rules", apiPrefix + "rules/ORG-001/versions", apiPrefix + "rules/export"} {
		if answer := people["scoped"].get(path); answer.Code != http.StatusForbidden {
			t.Errorf("%s for a person with one namespace = %d", path, answer.Code)
		}
		if answer := people["viewer"].get(path); answer.Code != http.StatusOK {
			t.Errorf("%s for a viewer = %d", path, answer.Code)
		}
	}
	if page := analyst.get("/rules/ORG-001").Body.String(); strings.Contains(page, "Turn on") || !strings.Contains(page, "Only an administrator") {
		t.Error("an analyst sees the switch")
	}
	_, version := admin.rule(t, "ORG-001")
	for _, name := range []string{"viewer", "scoped", "analyst"} {
		if answer := people[name].json(http.MethodPut, apiPrefix+"rules/ORG-001/state", `{"state":"on"}`, "If-Match", version); answer.Code != http.StatusForbidden {
			t.Errorf("%s turns a rule on: %d", name, answer.Code)
		}
	}

	// A rule needs tests of both kinds that succeed.
	for number, tests := range []string{"", seccompRule[strings.Index(seccompRule, "tests:"):strings.Index(seccompRule, "  - name: set")], strings.Replace(seccompRule[strings.Index(seccompRule, "tests:"):], "expect: pass", "expect: fail", 1)} {
		id := fmt.Sprintf("ORG-T%d", number)
		text := strings.Replace(seccompRule[:strings.Index(seccompRule, "tests:")], "ORG-001", id, 1) + tests
		if answer := admin.json(http.MethodPost, apiPrefix+"rules", definitionJSON(text)); answer.Code != http.StatusCreated {
			t.Fatal(answer.Body)
		}
		_, version := admin.rule(t, id)
		if answer := admin.json(http.MethodPut, apiPrefix+"rules/"+id+"/state", `{"state":"on"}`, "If-Match", version); answer.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s without good tests is on: %d", id, answer.Code)
		}
		if page := admin.get("/rules/" + id).Body.String(); !strings.Contains(page, "disabled>Turn on") {
			t.Errorf("the page of %s lets the person turn it on", id)
		}
	}
	if answer := admin.json(http.MethodPost, apiPrefix+"rules", definitionJSON(strings.Replace(seccompRule, "ORG-001", "KSCAN-K01-001", 1))); answer.Code != http.StatusUnprocessableEntity || !strings.Contains(answer.Body.String(), `"line":1`) {
		t.Errorf("a rule with the name of a builtin rule: %d %s", answer.Code, answer.Body)
	}
}

func TestRuleEditorKeepsTheText(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 1, &shop{name: "production", seed: 1})
	analyst := people["analyst"]
	analyst.enter(t)
	wrong := strings.Replace(seccompRule, "runAsNonRoot)", "runAsNonRot)", 1)
	for _, path := range []string{"/rules", "/rules/try"} {
		answer := analyst.post(path, url.Values{"definition": {strings.ReplaceAll(wrong, "\n", "\r\n")}, "note": {"First try"}})
		body := answer.Body.String()
		if answer.Code != http.StatusUnprocessableEntity || !strings.Contains(body, `data-line="7"`) || !strings.Contains(body, "runAsNonRot)") || !strings.Contains(body, "First try") {
			t.Errorf("%s = %d without the text or the place", path, answer.Code)
		}
	}
	answer := analyst.post("/rules/try", url.Values{"definition": {seccompRule}, "part": {"result"}})
	body := answer.Body.String()
	if answer.Code != http.StatusOK || strings.Contains(body, "<html") {
		t.Fatalf("a try = %d %s", answer.Code, body)
	}
	for _, text := range []string{"Tried on the last scan of production", "ready to be turned on", "Deployment/payments/", "can run as root."} {
		if !strings.Contains(body, text) {
			t.Errorf("the try misses %q", text)
		}
	}
	if rules, err := console.database.CustomRules(t.Context(), ""); err != nil || len(rules) != 0 {
		t.Errorf("a try stores %d rules, %v", len(rules), err)
	}
	// A costly expression ends at the limit, and the others are not affected.
	costly := strings.Replace(seccompRule, "expression: object.containers.all(c, c.securityContext.runAsNonRoot)", "expression: object.containers.all(a, "+strings.Repeat("[1,2,3,4,5,6,7,8,9,10].all(x, ", 9)+"true"+strings.Repeat(")", 9)+")", 1)
	body = analyst.post("/rules/try", url.Values{"definition": {costly}, "part": {"result"}}).Body.String()
	if !strings.Contains(body, "Objects that could not be checked") {
		t.Errorf("a costly rule = %s", body)
	}
}

func TestVersionsOfARule(t *testing.T) {
	_, people := newAccounts(t, everyone)
	admin := people["admin"]
	admin.enter(t)
	second := strings.Replace(seccompRule, "severity: high", "severity: low", 1)
	if answer := admin.post("/rules", url.Values{"definition": {seccompRule}, "note": {"The start"}}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Body)
	}
	if answer := admin.post("/rules/ORG-001", url.Values{"definition": {second}, "version": {"1"}, "note": {"Less urgent"}}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Body)
	}
	body := admin.get("/rules/ORG-001/compare?from=1&to=2").Body.String()
	for _, text := range []string{"<del>severity: high</del>", "<ins>severity: low</ins>"} {
		if !strings.Contains(body, text) {
			t.Errorf("the comparison misses %s", text)
		}
	}
	if strings.Count(body, "<ins>") != 1 {
		t.Error("the comparison marks lines that are the same")
	}
	if answer := admin.post("/rules/ORG-001/restore", url.Values{"number": {"1"}, "version": {"2"}}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Body)
	}
	var versions struct{ Data []store.RuleVersion }
	if err := json.Unmarshal(admin.get(apiPrefix+"rules/ORG-001/versions").Body.Bytes(), &versions); err != nil {
		t.Fatal(err)
	}
	if len(versions.Data) != 3 || versions.Data[0].Digest != versions.Data[2].Digest || versions.Data[1].Definition != second || versions.Data[2].Note != "The start" || versions.Data[2].Author != "admin" {
		t.Errorf("versions = %+v", versions.Data)
	}
}

func TestRulesSurviveExportAndImport(t *testing.T) {
	_, people := newAccounts(t, everyone)
	admin := people["admin"]
	admin.enter(t)
	first := "# Agreed in May.\n" + seccompRule
	second := strings.Replace(seccompRule, "ORG-001", "ORG-002", 1)
	send := func(text string) (int, []importedRule) {
		data, _ := json.Marshal(map[string]string{"definitions": text})
		answer := admin.json(http.MethodPost, apiPrefix+"rules/import", string(data))
		var page struct{ Data []importedRule }
		_ = json.Unmarshal(answer.Body.Bytes(), &page)
		return answer.Code, page.Data
	}
	code, made := send(first + "---\n" + second)
	if code != http.StatusOK || len(made) != 2 || made[0].Result != "created" {
		t.Fatalf("import = %d %+v", code, made)
	}
	before, _ := admin.rule(t, "ORG-001")
	exported := admin.get("/rules/export").Body.String()
	if !strings.Contains(exported, "# Agreed in May.") {
		t.Error("the export loses the comments")
	}
	for _, id := range []string{"ORG-001", "ORG-002"} {
		_, version := admin.rule(t, id)
		if answer := admin.json(http.MethodDelete, apiPrefix+"rules/"+id, "", "If-Match", version); answer.Code != http.StatusNoContent {
			t.Fatal(answer.Body)
		}
	}
	if code, made = send(exported); code != http.StatusOK || made[0].Digest != before.Digest {
		t.Errorf("the digest changed from %s: %+v", before.Digest, made)
	}
	if after, _ := admin.rule(t, "ORG-001"); after.State != store.RuleDraft || after.Digest != before.Digest {
		t.Errorf("imported = %+v", after)
	}
	if _, made = send(exported); made[0].Result != "unchanged" || made[1].Version != 1 {
		t.Errorf("the same file again = %+v", made)
	}
	// One wrong rule stops the whole file.
	broken := strings.Replace(second, "severity: high", "severity: huge", 1) + "---\n" + strings.Replace(seccompRule, "ORG-001", "ORG-003", 1)
	if code, _ = send(broken); code != http.StatusUnprocessableEntity {
		t.Errorf("a wrong file = %d", code)
	}
	if answer := admin.get(apiPrefix + "rules/ORG-003"); answer.Code != http.StatusNotFound {
		t.Error("a part of the wrong file is stored")
	}
}

func TestSideBySide(t *testing.T) {
	lines := sideBySide("a\nb\nc\nd\n", "a\nc\nx\nd\n")
	want := []ruleLine{{"a", "a", 1, 1, false}, {"b", "", 2, 0, true}, {"c", "c", 3, 2, false}, {"", "x", 0, 3, true}, {"d", "d", 4, 4, false}}
	if !slices.Equal(lines, want) {
		t.Errorf("lines = %+v", lines)
	}
	if lines := sideBySide(seccompRule, seccompRule); slices.ContainsFunc(lines, func(line ruleLine) bool { return line.Changed }) {
		t.Error("the same text has changes")
	}
}
