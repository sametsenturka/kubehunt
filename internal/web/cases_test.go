package web

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

func TestOneClickAddsAnAttackPath(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 1, &shop{name: "production", seed: 1})
	admin := people["admin"]
	admin.enter(t)
	id := console.pick(t, "source:path", store.Everything)[0]
	panel := admin.get("/findings?open=" + id).Body.String()
	link := regexp.MustCompile(`href="(/cases/new\?[^"]*)"`).FindStringSubmatch(panel)
	if link == nil {
		t.Fatal("the panel cannot open a case")
	}
	address := strings.ReplaceAll(link[1], "&amp;", "&")
	if page := admin.get("/attack-paths?cluster=production").Body.String(); !strings.Contains(page, strings.ReplaceAll(address, "&", "&amp;")) {
		t.Error("the page of attack paths has another selection")
	}
	parsed, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	wanted := parsed.Query()["id"]
	page := admin.get(address).Body.String()
	var ids []string
	for _, match := range regexp.MustCompile(`name="id" value="([0-9a-f]+)"`).FindAllStringSubmatch(page, -1) {
		ids = append(ids, match[1])
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	slices.Sort(wanted)
	if len(wanted) < 2 || !slices.Equal(ids, slices.Compact(wanted)) {
		t.Fatalf("the path has the findings %v, the form %v", wanted, ids)
	}
	answer := admin.post("/cases", url.Values{"id": ids, "title": {"Path"}, "plan": {"1"}})
	if answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	linked, err := console.database.CaseFindings(t.Context(), 1)
	if err != nil || !slices.Equal(linked, ids) {
		t.Errorf("the case has %v %v", linked, err)
	}
	if panel := admin.get("/findings?open=" + ids[0]).Body.String(); !strings.Contains(panel, `href="/cases/1"`) {
		t.Error("the finding does not name its case")
	}
	for _, path := range []string{"/cases", "/cases?as=board", "/cases?view=mine&as=board", "/cases?view=ready", "/cases?view=closed&as=board", "/cases/1", "/cases/1?close=yes", "/plans", "/plans/1", "/plans/new", "/cases/new"} {
		if answer := admin.get(path); answer.Code != http.StatusOK {
			t.Errorf("%s = %d", path, answer.Code)
		}
	}
}

func TestSecondSaveSeesTheDifference(t *testing.T) {
	console, people := newAccounts(t, everyone)
	admin, analyst := people["admin"], people["analyst"]
	admin.enter(t)
	analyst.enter(t)
	if answer := admin.post("/cases", url.Values{"title": {"Shop"}}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	form := func(title string) url.Values {
		return url.Values{"version": {"1"}, "was_title": {"Shop"}, "title": {title}, "was_priority": {"P3"}, "priority": {"P3"}}
	}
	if answer := admin.post("/cases/1", form("Shop is open")); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	answer := analyst.post("/cases/1", form("<b>Checkout</b>"))
	page := answer.Body.String()
	if answer.Code != http.StatusConflict || !strings.Contains(page, "<del>Shop is open</del>") || !strings.Contains(page, "<ins>&lt;b&gt;Checkout&lt;/b&gt;</ins>") || strings.Contains(page, "Priority</th>") {
		t.Fatalf("second save = %d %s", answer.Code, page)
	}
	again := url.Values{}
	for _, field := range regexp.MustCompile(`<input type="hidden" name="([a-z_]+)" value="([^"]*)"`).FindAllStringSubmatch(page[strings.Index(page, "conflict-actions"):], -1) {
		again.Add(field[1], strings.NewReplacer("&lt;", "<", "&gt;", ">").Replace(field[2]))
	}
	if answer := analyst.post("/cases/1", again); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	if item, err := console.database.Case(t.Context(), store.AllCases, 1); err != nil || item.Title != "<b>Checkout</b>" || item.Priority != "P3" {
		t.Errorf("case = %+v %v", item, err)
	}

	// A note is text, and an edit keeps the earlier one.
	admin.post("/cases/1/notes", url.Values{"text": {"<script>alert(1)</script>"}})
	if answer := analyst.post("/cases/1/notes", url.Values{"text": {"Mine"}, "note": {"1"}}); answer.Code != http.StatusForbidden {
		t.Errorf("the note of somebody else = %d", answer.Code)
	}
	admin.post("/cases/1/notes", url.Values{"text": {"Better text"}, "note": {"1"}})
	page = admin.get("/cases/1").Body.String()
	if strings.Contains(page, "<script>alert") || !strings.Contains(page, "&lt;script&gt;alert") || !strings.Contains(page, "Better text") {
		t.Error("the note is not safe, or a text is missing")
	}
}

func TestCaseHidesOtherTeams(t *testing.T) {
	console, people := newAccounts(t, everyone)
	target, err := console.addTarget("test", &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	give(t, target, &domain.ScanResult{Findings: []domain.Finding{
		{RuleID: "KH-1", Title: "Visible problem", Severity: domain.SeverityHigh, Resource: domain.ResourceReference{Kind: "Deployment", Namespace: "checkout", Name: "web"}},
		{RuleID: "KH-2", Title: "Hidden problem", Severity: domain.SeverityHigh, Resource: domain.ResourceReference{Kind: "Deployment", Namespace: "bank", Name: "ledger"}},
	}})
	admin := people["admin"]
	admin.enter(t)
	if answer := admin.post("/cases", url.Values{"id": console.pick(t, "severity:high", store.Everything), "title": {"Both"}, "owner": {"scoped"}}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	if answer := admin.post("/cases", url.Values{"title": {"Secret case"}}); answer.Code != http.StatusSeeOther {
		t.Fatal(answer.Code, answer.Body)
	}
	scoped := people["scoped"]
	scoped.enter(t)
	page := scoped.get("/cases/1").Body.String()
	if !strings.Contains(page, "Visible problem") || strings.Contains(page, "Hidden problem") || strings.Contains(page, "ledger") || !strings.Contains(page, "outside your namespaces") {
		t.Error(page)
	}
	if list := scoped.get("/cases").Body.String(); !strings.Contains(list, "Both") || strings.Contains(list, "Secret case") {
		t.Error("the list shows other cases")
	}
	if answer := scoped.get("/cases/2"); answer.Code != http.StatusNotFound {
		t.Errorf("a hidden case = %d", answer.Code)
	}
}
