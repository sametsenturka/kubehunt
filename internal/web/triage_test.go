package web

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

// pick returns the IDs that a person with this access can see.
func (console *console) pick(t testing.TB, text string, access store.Access) []string {
	t.Helper()
	items, _, err := console.database.Findings(t.Context(), store.FindingQuery{Query: mustParse(text), Access: access, Now: console.now()}, store.Page{Sort: "severity", Limit: 1000})
	if err != nil || len(items) == 0 {
		t.Fatal(text, len(items), err)
	}
	ids := make([]string, len(items))
	for index, item := range items {
		ids[index] = item.ID
	}
	return ids
}

func (console *console) finding(t testing.TB, id string) store.Finding {
	t.Helper()
	item, err := console.database.Finding(t.Context(), id, store.Everything)
	if err != nil {
		t.Fatal(err)
	}
	return item
}

func TestPanelChangesOnlyWhatThePersonChanged(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 2, &shop{name: "production", seed: 1})
	id := console.pick(t, "state:open severity:critical", store.Everything)[0]
	admin := people["admin"]
	admin.enter(t)
	if page := admin.get("/findings?open=" + id).Body.String(); !strings.Contains(page, `action="/findings/triage"`) || !strings.Contains(page, `id="triage-assignee"`) {
		t.Fatal("the panel has no triage form")
	}
	form := url.Values{"id": {id}, "return": {"/findings?open=" + id}, "status": {"investigating"}, "was_status": {"new"}, "assignee": {""}, "was_assignee": {""}, "team": {""}, "was_team": {""}, "disposition": {"undetermined"}, "was_disposition": {"undetermined"}, "note": {"# Finding\n- <script>alert(1)</script>\n[link](https://example.com)"}}
	answer := admin.post("/findings/triage", form)
	if answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	decisions, err := console.database.FindingDecisions(t.Context(), id)
	if err != nil || len(decisions) != 1 || decisions[store.FieldStatus].Value != store.StatusInvestigating {
		t.Errorf("decisions = %v %v", decisions, err)
	}
	page := admin.get(answer.Header().Get("Location")).Body.String()
	for _, want := range []string{"Status changed from New to Investigating", "&lt;script&gt;", "Note added", "/findings/undo/"} {
		if !strings.Contains(page, want) {
			t.Errorf("the panel lacks %q", want)
		}
	}
	if strings.Contains(page, "<script>alert") || strings.Contains(page, `href="https://example.com"`) {
		t.Error("a note became HTML")
	}

	// The change can be taken back by the same person only.
	undo := regexp.MustCompile(`/findings/undo/(\d+)`).FindStringSubmatch(page)
	analyst := people["analyst"]
	analyst.enter(t)
	if answer := analyst.post(undo[0], url.Values{}); answer.Code != http.StatusNotFound {
		t.Errorf("somebody else took it back: %d", answer.Code)
	}
	if answer := admin.post(undo[0], url.Values{"return": {"https://example.com"}}); answer.Code != http.StatusSeeOther || strings.Contains(answer.Header().Get("Location"), "example.com") {
		t.Errorf("undo = %d %s", answer.Code, answer.Header().Get("Location"))
	}
	if item := console.finding(t, id); item.Status != store.StatusNew {
		t.Errorf("status after undo = %s", item.Status)
	}
	if answer := admin.post(undo[0], url.Values{}); answer.Code != http.StatusConflict {
		t.Errorf("a second undo = %d", answer.Code)
	}
	viewer := people["viewer"]
	viewer.enter(t)
	if page := viewer.get("/findings?open=" + id).Body.String(); strings.Contains(page, `action="/findings/triage"`) || strings.Contains(page, `form="pick"`) {
		t.Error("a viewer gets the triage form")
	}
	if answer := viewer.post("/findings/triage", form); answer.Code != http.StatusForbidden {
		t.Errorf("a viewer changed a finding: %d", answer.Code)
	}
}

func TestBulkChangeStaysInTheScope(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 2, &shop{name: "production", seed: 1})
	scoped := people["scoped"]
	scoped.enter(t)
	inside := console.pick(t, "state:open namespace:checkout", store.Everything)
	outside := console.pick(t, "state:open namespace:payments", store.Everything)
	answer := scoped.post("/findings/triage", url.Values{"id": {inside[0], outside[0]}, "status": {"fixing"}})
	if answer.Code != http.StatusForbidden || console.finding(t, inside[0]).Status != store.StatusNew {
		t.Errorf("a mixed selection = %d", answer.Code)
	}
	if page := scoped.get("/findings/change?q=-state:resolved+severity:*"); page.Code != http.StatusOK || strings.Contains(page.Body.String(), "payments") {
		t.Errorf("the change page = %d, or it shows other namespaces", page.Code)
	}
	if page := scoped.get("/findings/change?id=" + outside[0]); page.Code != http.StatusNotFound {
		t.Errorf("a hidden finding = %d", page.Code)
	}

	// People who cannot see a finding cannot get it.
	if answer := people["admin"]; answer != nil {
		answer.enter(t)
		if refused := answer.post("/findings/triage", url.Values{"id": {outside[0]}, "assignee": {"scoped"}}); refused.Code != http.StatusBadRequest {
			t.Errorf("a person without access was assigned: %d", refused.Code)
		}
		if page := answer.get("/findings?open=" + outside[0]).Body.String(); strings.Contains(page, "<option >scoped</option>") {
			t.Error("the panel offers a person without access")
		}
		if page := answer.get("/findings?open=" + inside[0]).Body.String(); !strings.Contains(page, "<option >scoped</option>") {
			t.Error("the panel does not offer the person with access")
		}
	}
}

func TestMutedFindingsLeaveTheListsAndAreCounted(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 2, &shop{name: "production", seed: 1})
	admin := people["admin"]
	admin.enter(t)
	ids := console.pick(t, "state:open severity:critical", store.Everything)
	until := console.now().AddDate(0, 0, 5).Format(time.DateOnly)
	form := url.Values{"id": ids, "mute_reason": {"accepted_risk"}, "mute_note": {"short"}, "mute_until": {until}}
	if answer := admin.post("/findings/triage", form); answer.Code != http.StatusBadRequest {
		t.Errorf("a short explanation = %d", answer.Code)
	}
	form.Set("mute_note", "The owner accepts this until the release.")
	form.Set("mute_until", console.now().AddDate(2, 0, 0).Format(time.DateOnly))
	if answer := admin.post("/findings/triage", form); answer.Code != http.StatusBadRequest {
		t.Errorf("two years = %d", answer.Code)
	}
	form.Set("mute_until", until)
	if answer := admin.post("/findings/triage", form); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	for _, path := range []string{"/findings", "/inbox"} {
		page := admin.get(path).Body.String()
		if !strings.Contains(page, fmt.Sprintf("%d muted", len(ids))) || strings.Contains(page, `cell-title"><a class="row-link" data-panel href="/findings?open=`+ids[0]) {
			t.Errorf("%s does not count the muted findings, or it lists them", path)
		}
	}
	if page := admin.get("/findings?q=muted:yes").Body.String(); !strings.Contains(page, ids[0]) {
		t.Error("the muted findings are gone")
	}
}

func TestInboxViews(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 2, &shop{name: "production", seed: 1})
	admin := people["admin"]
	admin.enter(t)
	page := admin.get("/inbox").Body.String()
	items := regexp.MustCompile(`href="(/inbox\?open=([0-9a-f]{24})[^"]*)"`).FindAllStringSubmatch(page, -1)
	if len(items) == 0 || len(items) > work.InboxSize || !strings.Contains(page, work.LabelExploited) {
		t.Fatalf("%d items", len(items))
	}
	if page := admin.get(items[0][1]).Body.String(); !strings.Contains(page, "How to fix") || !strings.Contains(page, `class="inbox-item selected"`) {
		t.Error("the item does not open beside the list")
	}
	if part := admin.send(http.MethodGet, items[0][1], "", "", "X-Kubehunt-Part", "detail").Body.String(); !strings.HasPrefix(strings.TrimSpace(part), "<aside") {
		t.Error("the panel is not sent alone")
	}
	if page := admin.get("/inbox?view=me").Body.String(); !strings.Contains(page, "Nothing is waiting for you") {
		t.Error("work of others is in my view")
	}
	if answer := admin.post("/findings/triage", url.Values{"id": {items[0][2]}, "assignee": {"admin"}}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code)
	}
	if page := admin.get("/inbox?view=me").Body.String(); strings.Count(page, "data-row") != 1 || !strings.Contains(page, items[0][2]) {
		t.Error("my view lacks my item")
	}
	if answer := admin.get("/inbox?view=team"); answer.Code != http.StatusNotFound {
		t.Errorf("a person without a team = %d", answer.Code)
	}
}

func TestRulePages(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 2, &shop{name: "production", seed: 1})
	admin := people["admin"]
	admin.enter(t)
	form := url.Values{"kind": {"mute"}, "name": {"Quiet"}, "q": {"severity:*"}, "reason": {"other"}, "note": {"Nobody looks at these."}, "days": {"30"}}
	page := admin.post("/automation/preview", form).Body.String()
	open := len(console.pick(t, "-state:resolved", store.Everything))
	if !strings.Contains(page, fmt.Sprintf("<strong>%s</strong> of %[1]s open findings", exactly(open))) || !strings.Contains(page, `name="confirm"`) {
		t.Error("the preview does not warn about a wide mute")
	}
	if answer := admin.post("/automation", form); answer.Code != http.StatusConflict {
		t.Errorf("a wide mute without a confirmation = %d", answer.Code)
	}
	if rules, _ := console.database.AutomationRules(t.Context()); len(rules) != 0 {
		t.Error("the preview stored a rule")
	}
	form.Set("confirm", "yes")
	if answer := admin.post("/automation", form); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	if page := admin.get("/automation?kind=mute").Body.String(); !strings.Contains(page, "Mute for 30 days: other") || !strings.Contains(page, exactly(open)) {
		t.Error("the list does not show what the rule did")
	}
	id := console.pick(t, "muted:yes", store.Everything)[0]
	if page := admin.get("/findings?open=" + id).Body.String(); !strings.Contains(page, "Rule: Quiet") {
		t.Error("the panel does not name the rule")
	}
	if answer := admin.post("/automation/1/delete", url.Values{}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code)
	}
	if console.finding(t, id).Muted {
		t.Error("the mute of a deleted rule stays")
	}
	if page := admin.post("/automation/preview", url.Values{"kind": {"tag"}, "name": {"Bad"}, "q": {"severty:high"}, "tags": {"a"}}).Body.String(); !strings.Contains(page, `role="alert"`) || !strings.Contains(page, `value="severty:high"`) {
		t.Error("a wrong condition loses the form")
	}
	analyst := people["analyst"]
	analyst.enter(t)
	if answer := analyst.get("/automation"); answer.Code != http.StatusForbidden {
		t.Errorf("an analyst opened the rules: %d", answer.Code)
	}
}

func TestTargetPages(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 40, &shop{name: "production", seed: 1})
	if err := console.database.Write(t.Context(), work.Refresh); err != nil {
		t.Fatal(err)
	}
	admin, viewer := people["admin"], people["viewer"]
	admin.enter(t)
	viewer.enter(t)
	page := admin.get("/targets").Body.String()
	if strings.Count(page, `class="calendar-`)+strings.Count(page, `class="none"`) != calendarDays {
		t.Error("the calendar does not have 14 days")
	}
	late := len(console.pick(t, "-state:resolved -muted:yes target:late", store.Everything))
	if !strings.Contains(page, "<strong>"+exactly(late)+"</strong>") {
		t.Errorf("the page does not show the %d overdue findings", late)
	}
	if answer := admin.post("/targets/goals", url.Values{"name": {"Critical"}, "q": {"severity:critical"}, "goal": {"99"}, "days": {"30"}}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	page = viewer.get("/targets/goals/1").Body.String()
	if !strings.Contains(page, "<svg") || strings.Count(page, `<th scope="row">`) != 30 || strings.Contains(page, "Delete goal") {
		t.Error("the goal lacks its chart or days, or a viewer can delete it")
	}
	if page := viewer.get("/targets/policy").Body.String(); strings.Contains(page, `name="severity"`) || !strings.Contains(page, "exploited:yes") {
		t.Error("a viewer can edit the policy, or cannot read it")
	}
	// A shorter time moves the dates of open findings.
	id := console.pick(t, "state:open target:late", store.Everything)[0]
	if answer := admin.post("/targets/policy", url.Values{"severity": {console.finding(t, id).Severity, ""}, "query": {"", ""}, "days": {"3000", ""}, "start": {"first_seen", "first_seen"}}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	if item := console.finding(t, id); item.DueState != store.DueOnTime {
		t.Errorf("due state after a longer target = %s", item.DueState)
	}
	if answer := admin.post("/targets/policy", url.Values{"severity": {"critical"}, "query": {"nothing:1"}, "days": {"3"}, "start": {"first_seen"}}); answer.Code != http.StatusBadRequest {
		t.Errorf("a wrong condition = %d", answer.Code)
	}
}

func exactly(value int) string {
	text := fmt.Sprint(value)
	for index := len(text) - 3; index > 0; index -= 3 {
		text = text[:index] + "," + text[index:]
	}
	return text
}

func TestDueText(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	for want, triage := range map[string]store.Triage{
		"3 days left":            {DueState: store.DueOnTime, DueAt: now.AddDate(0, 0, 3)},
		"1 day past":             {DueState: store.DueLate, DueAt: now.AddDate(0, 0, -1)},
		"less than an hour left": {DueState: store.DueSoon, DueAt: now.Add(time.Minute)},
		"Paused, 2 days left":    {DueState: store.DuePaused, DueLeft: 48 * time.Hour},
		"Paused, 5 hours past":   {DueState: store.DuePaused, DueLeft: -5 * time.Hour},
		"Waiting for a fix":      {DueState: store.DueWaiting},
		"":                       {DueState: store.DueNone},
	} {
		if view := newDue(store.Finding{Triage: triage}, now); view.Text != want || (want != "") != (view.Icon != "") {
			t.Errorf("%+v = %+v", triage, view)
		}
	}
	if !slices.Contains(store.DueStates, store.DueNone) {
		t.Error("a state is missing")
	}
}
