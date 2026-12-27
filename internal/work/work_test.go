package work

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// bench is a database with a movable clock.
type bench struct {
	*testing.T
	*store.Store
	now     time.Time
	cluster string
}

func newBench(t *testing.T) *bench {
	t.Helper()
	database, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	bench := &bench{T: t, Store: database, now: time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)}
	database.Now = func() time.Time { return bench.now }
	bench.do(func(tx *store.Tx) (err error) {
		bench.cluster, err = tx.SaveCluster("uid", "", domain.ClusterMetadata{Name: "production"})
		return err
	})
	return bench
}

func (bench *bench) do(change func(*store.Tx) error) {
	bench.Helper()
	if err := bench.Write(bench.Context(), change); err != nil {
		bench.Fatal(err)
	}
}

func (bench *bench) pass(days float64) { bench.now = bench.now.Add(time.Duration(days * float64(day))) }

// find stores an open finding and applies the rules to it.
func (bench *bench) find(id string, edit func(*store.Finding)) {
	bench.Helper()
	item := store.Finding{ID: id, ClusterID: bench.cluster, Key: id, Source: store.SourcePosture, Rule: "KH-1", Title: "Problem " + id, Severity: "high", Kind: "Deployment", Namespace: "shop", Name: id, Object: "Deployment/shop/" + id, State: store.StateOpen, FirstSeen: bench.now, LastSeen: bench.now, Risk: 50, Payload: json.RawMessage("{}")}
	if edit != nil {
		edit(&item)
	}
	item.SeverityRank = domain.Severity(item.Severity).Rank()
	bench.do(func(tx *store.Tx) error {
		err := tx.SaveFinding(item)
		if item.FirstSeen.Equal(bench.now) {
			err = errors.Join(err, tx.OpenPeriod(id, false))
		}
		return errors.Join(err, Refresh(tx))
	})
}

func (bench *bench) resolve(id string) {
	bench.Helper()
	bench.do(func(tx *store.Tx) error {
		return errors.Join(tx.SetFindingState(id, store.StateResolved, tx.Now), tx.ClosePeriod(id))
	})
}

func (bench *bench) get(id string) store.Finding {
	bench.Helper()
	item, err := bench.Finding(bench.Context(), id, store.Everything)
	if err != nil {
		bench.Fatal(err)
	}
	return item
}

func (bench *bench) history(id string) []string {
	bench.Helper()
	events, err := bench.FindingEvents(bench.Context(), id)
	if err != nil {
		bench.Fatal(err)
	}
	var kinds []string
	for _, event := range events {
		kinds = append(kinds, event.Type)
	}
	return kinds
}

var ada = Person{UserID: 1, Name: "ada", Access: store.Everything}

func (bench *bench) apply(change Change, ids ...string) (result Result, err error) {
	err = bench.Write(bench.Context(), func(tx *store.Tx) error {
		result, err = Apply(tx, ada, ids, change)
		return err
	})
	return result, err
}

func (bench *bench) must(change Change, ids ...string) Result {
	bench.Helper()
	result, err := bench.apply(change, ids...)
	if err != nil {
		bench.Fatal(err)
	}
	return result
}

func (bench *bench) rule(kind, name, query string, action Action) store.AutomationRule {
	bench.Helper()
	rule := store.AutomationRule{Kind: kind, Name: name, Query: query, Action: json.RawMessage(encode(action)), Enabled: true}
	bench.do(func(tx *store.Tx) (err error) {
		rule.ID, err = SaveRule(tx, rule, "admin")
		return err
	})
	rule.Version = 1
	return rule
}

func (bench *bench) advance() {
	bench.Helper()
	bench.do(func(tx *store.Tx) error {
		_, err := Advance(tx)
		return err
	})
}

func value[T any](item T) *T { return &item }

func status(err error) int {
	var problem *Problem
	if errors.As(err, &problem) {
		return problem.Status
	}
	return 0
}

func mute(reason string, until time.Time) *Mute {
	return &Mute{Reason: reason, Note: "The team decided this in March.", Until: until}
}

func TestTriageOfOneFinding(t *testing.T) {
	bench := newBench(t)
	bench.find("a", nil)
	if item := bench.get("a"); item.Status != store.StatusNew || item.Disposition != store.DispositionUndetermined || item.WorkingSeverity != "high" {
		t.Fatalf("a new finding = %+v", item.Triage)
	}
	due := bench.now.Add(3 * day)
	bench.must(Change{Status: value("fixing"), Disposition: value("real_problem"), Team: value("platform"), Due: &due, AddTags: []string{"audit-2026"}, Note: "Ask the owner."}, "a")
	item := bench.get("a")
	if item.Status != "fixing" || item.AssignedTeam != "platform" || !item.DueAt.Equal(due) || !slices.Equal(item.Tags, []string{"audit-2026"}) || item.Version < 2 {
		t.Errorf("triage = %+v version %d", item.Triage, item.Version)
	}
	if notes, err := bench.Notes(t.Context(), "a"); err != nil || len(notes) != 1 || notes[0].Actor != "ada" {
		t.Errorf("notes = %+v %v", notes, err)
	}
	for _, kind := range []string{EventStatus, EventDisposition, EventTeam, EventDue, EventTagged, EventNote} {
		if !slices.Contains(bench.history("a"), kind) {
			t.Errorf("the history has no %q", kind)
		}
	}
	for name, change := range map[string]Change{
		"nothing": {}, "resolved by a person": {Status: value("resolved")}, "unknown disposition": {Disposition: value("maybe")}, "tag with a space": {AddTags: []string{"two words"}},
		"mute without a reason": {Mute: mute("", due)}, "short explanation": {Mute: &Mute{Reason: "other", Note: "ok", Until: due}}, "accepted risk without an end": {Mute: mute(store.ReasonAcceptedRisk, time.Time{})},
		"mute for two years": {Mute: mute("other", bench.now.AddDate(2, 0, 0))}, "mute in the past": {Mute: mute("other", bench.now.AddDate(0, 0, -1))}, "a person who does not exist": {Assignee: value("nobody")},
	} {
		if _, err := bench.apply(change, "a"); status(err) != http.StatusBadRequest {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := bench.apply(Change{Status: value("done"), Version: 1}, "a"); !errors.Is(err, store.ErrConflict) {
		t.Errorf("an old version gives %v", err)
	}
	bench.resolve("a")
	if _, err := bench.apply(Change{Status: value("new")}, "a"); status(err) != http.StatusConflict {
		t.Errorf("the status of a resolved finding: %v", err)
	}
}

func TestMuteEndsByItself(t *testing.T) {
	bench := newBench(t)
	bench.find("a", nil)
	due := bench.get("a").DueAt
	bench.pass(20)
	left := due.Sub(bench.now)
	bench.must(Change{Mute: mute(store.ReasonAcceptedRisk, bench.now.Add(30*day))}, "a")
	if item := bench.get("a"); !item.Muted || item.DueState != store.DuePaused || item.DueLeft != left || !item.DueAt.IsZero() {
		t.Fatalf("muted = %+v", item.Triage)
	}
	bench.pass(29)
	bench.advance()
	if !bench.get("a").Muted {
		t.Error("the mute ended too early")
	}
	// The process was off when the mute ended.
	end := bench.get("a").MuteUntil
	bench.pass(3)
	bench.advance()
	item := bench.get("a")
	if item.Muted || !item.DueAt.Equal(end.Add(left)) || !slices.Contains(bench.history("a"), EventMuteEnded) {
		t.Errorf("after the end = %+v, due %v, want %v", item.Triage, item.DueAt, end.Add(left))
	}
	before := len(bench.history("a"))
	bench.advance()
	if len(bench.history("a")) != before {
		t.Error("the end of a mute is recorded twice")
	}
}

func TestChangeOfManyFindings(t *testing.T) {
	bench := newBench(t)
	for _, id := range []string{"a", "b", "c"} {
		bench.find(id, func(item *store.Finding) {
			if id == "c" {
				item.Namespace = "payments"
			}
		})
	}
	scoped := Person{UserID: 2, Name: "sam", Access: store.Access{Grants: []store.Grant{{Namespaces: []string{"shop"}}}}}
	err := bench.Write(t.Context(), func(tx *store.Tx) error {
		_, err := Apply(tx, scoped, []string{"a", "b", "c"}, Change{Status: value("done")})
		return err
	})
	if status(err) != http.StatusForbidden || bench.get("a").Status != store.StatusNew {
		t.Errorf("a finding outside the scope: %v, and a is %s", err, bench.get("a").Status)
	}
	if _, err := bench.apply(Change{Status: value("done")}, slices.Repeat([]string{"x"}, 1)...); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a missing finding: %v", err)
	}
	many := make([]string, Largest+1)
	for index := range many {
		many[index] = fmt.Sprint(index)
	}
	if _, err := bench.apply(Change{Status: value("done")}, many...); status(err) != http.StatusBadRequest {
		t.Errorf("too many findings: %v", err)
	}
	bench.must(Change{Team: value("web"), AddTags: []string{"old"}}, "a")
	before := bench.get("a").Triage
	result := bench.must(Change{Status: value("waiting"), Team: value("core"), AddTags: []string{"x"}, RemoveTags: []string{"old"}, Mute: mute("other", bench.now.Add(day))}, "a", "b", "a")
	if result.Count != 2 {
		t.Errorf("changed %d", result.Count)
	}
	bench.must(Change{Status: value("fixing")}, "b")
	bench.pass(0.005)
	undo := func(person Person, id int64) (undone, skipped int, err error) {
		err = bench.Write(t.Context(), func(tx *store.Tx) error {
			undone, skipped, err = Undo(tx, person, id)
			return err
		})
		return undone, skipped, err
	}
	if _, _, err := undo(scoped, result.ID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("another person can undo: %v", err)
	}
	undone, skipped, err := undo(ada, result.ID)
	if err != nil || undone != 1 || skipped != 1 {
		t.Fatalf("undo = %d %d %v", undone, skipped, err)
	}
	if after := bench.get("a").Triage; after.Status != before.Status || after.AssignedTeam != "web" || after.Muted || !after.DueAt.Equal(before.DueAt) || !slices.Equal(after.Tags, before.Tags) {
		t.Errorf("after undo = %+v, before = %+v", after, before)
	}
	if bench.get("b").Status != "fixing" {
		t.Error("undo overwrote a newer change")
	}
	if _, _, err := undo(ada, result.ID); status(err) != http.StatusConflict {
		t.Errorf("second undo: %v", err)
	}
	late := bench.must(Change{Status: value("done")}, "a")
	bench.pass(0.01)
	if _, _, err := undo(ada, late.ID); status(err) != http.StatusConflict {
		t.Errorf("undo after 14 minutes: %v", err)
	}
}

func TestAssigneeMustSeeTheFinding(t *testing.T) {
	bench := newBench(t)
	bench.do(func(tx *store.Tx) error {
		for name, binding := range map[string]store.Binding{"root": {Role: store.RoleAdmin}, "shopkeeper": {Role: store.RoleAnalyst, Namespaces: []string{"shop"}}} {
			if _, err := tx.CreateUser(store.User{Username: name, Bindings: []store.Binding{binding}}); err != nil {
				return err
			}
		}
		_, err := tx.AddGroupBinding(store.Binding{Group: "pay", Role: store.RoleViewer, Namespaces: []string{"payments"}})
		if err != nil {
			return err
		}
		_, err = tx.CreateUser(store.User{Username: "cashier", Groups: []string{"pay"}})
		return err
	})
	bench.find("a", nil)
	bench.find("b", func(item *store.Finding) { item.Namespace = "payments" })
	bench.must(Change{Assignee: value("shopkeeper")}, "a")
	if _, err := bench.apply(Change{Assignee: value("shopkeeper")}, "a", "b"); status(err) != http.StatusBadRequest || bench.get("b").Assignee != "" {
		t.Errorf("an assignee without access: %v", err)
	}
	bench.must(Change{Assignee: value("cashier")}, "b")
	users, err := bench.Users(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	bench.do(func(tx *store.Tx) error {
		return tx.DeleteUser(users[slices.IndexFunc(users, func(user store.User) bool { return user.Username == "shopkeeper" })].ID)
	})
	if bench.get("a").Assignee != "" {
		t.Error("a deleted person still has findings")
	}
}

func TestFirstRuleAndPeopleWin(t *testing.T) {
	bench := newBench(t)
	bench.find("a", nil)
	bench.find("b", nil)
	bench.must(Change{Team: value("by hand")}, "b")
	first := bench.rule(RuleAssign, "First", "namespace:shop", Action{Team: "web"})
	second := bench.rule(RuleAssign, "Second", "namespace:shop", Action{Team: "core"})
	if bench.get("a").AssignedTeam != "web" || bench.get("b").AssignedTeam != "by hand" {
		t.Errorf("a = %q, b = %q", bench.get("a").AssignedTeam, bench.get("b").AssignedTeam)
	}
	bench.do(func(tx *store.Tx) error { return OrderRules(tx, RuleAssign, []int64{second.ID, first.ID}) })
	if bench.get("a").AssignedTeam != "core" {
		t.Error("the order of the rules has no effect")
	}
	if err := bench.Write(t.Context(), func(tx *store.Tx) error { return OrderRules(tx, RuleAssign, []int64{first.ID}) }); !errors.Is(err, store.ErrConflict) {
		t.Errorf("an incomplete order: %v", err)
	}
	decisions, err := bench.FindingDecisions(t.Context(), "a")
	if err != nil || decisions[store.FieldTeam].Actor != "Rule: Second (version 1)" {
		t.Errorf("decision = %+v %v", decisions, err)
	}
	bench.do(func(tx *store.Tx) error { return DeleteRule(tx, second.ID) })
	bench.do(func(tx *store.Tx) error { return DeleteRule(tx, first.ID) })
	if bench.get("a").AssignedTeam == "" {
		t.Error("an assignment must stay when its rule is deleted")
	}
}

func TestRulesRevertWhenTheyEnd(t *testing.T) {
	bench := newBench(t)
	bench.find("a", nil)
	bench.find("b", nil)
	bench.must(Change{Mute: mute("duplicate", bench.now.Add(50*day))}, "b")
	original := bench.get("a").DueAt
	rules := []store.AutomationRule{
		bench.rule(RuleSeverity, "Up", "namespace:shop", Action{Step: 1}),
		bench.rule(RuleTag, "Tag", "working_severity:critical", Action{Tags: []string{"seen"}}),
		bench.rule(RuleDue, "Soon", "tag:seen", Action{Due: map[string]int{"high": 5}}),
		bench.rule(RuleMute, "Quiet", "name:a", Action{Reason: "pending_fix", Note: "The new release fixes this.", Days: 10}),
		bench.rule(RuleInbox, "Out", "name:a", Action{Inbox: "remove"}),
	}
	a := bench.get("a")
	if a.WorkingSeverity != "critical" || a.Severity != "high" || !slices.Equal(a.Tags, []string{"seen"}) || !a.Muted || a.DueLeft != 5*day || a.Inbox != -1 {
		t.Fatalf("a = %+v", a.Triage)
	}
	events := len(bench.history("a"))
	version := a.Version
	bench.do(Refresh)
	if len(bench.history("a")) != events || bench.get("a").Version != version {
		t.Error("a second run changes something")
	}
	stored, _ := bench.AutomationRules(t.Context())
	for _, rule := range stored {
		if rule.Affected == 0 || rule.MatchedAt.IsZero() {
			t.Errorf("%s: affected %d", rule.Name, rule.Affected)
		}
	}
	for _, rule := range rules {
		bench.do(func(tx *store.Tx) error { return DeleteRule(tx, rule.ID) })
	}
	a = bench.get("a")
	if a.WorkingSeverity != "high" || a.Muted || !a.DueAt.Equal(original) || a.Inbox != 0 || !slices.Equal(a.Tags, []string{"seen"}) {
		t.Errorf("after the rules = %+v, due %v, want %v", a.Triage, a.DueAt, original)
	}
	if !bench.get("b").Muted {
		t.Error("the end of a rule removed the mute of a person")
	}
}

func TestMuteRuleLetsTheFindingComeBack(t *testing.T) {
	bench := newBench(t)
	bench.find("a", nil)
	rule := bench.rule(RuleMute, "Quiet", "namespace:shop", Action{Reason: "pending_fix", Note: "The new release fixes this.", Days: 10})
	bench.pass(11)
	bench.advance()
	bench.do(Refresh)
	if bench.get("a").Muted {
		t.Error("the same rule mutes the finding for ever")
	}
	rule.Action = json.RawMessage(encode(Action{Reason: "pending_fix", Note: "The new release fixes this.", Days: 20}))
	bench.do(func(tx *store.Tx) error {
		_, err := SaveRule(tx, rule, "admin")
		return err
	})
	if item := bench.get("a"); !item.Muted || !item.MuteUntil.Equal(bench.now.Add(9*day)) {
		t.Errorf("a longer rule = %+v", item.Triage)
	}
	rule.Version++
	rule.Enabled = false
	bench.do(func(tx *store.Tx) error {
		_, err := SaveRule(tx, rule, "admin")
		return err
	})
	if bench.get("a").Muted {
		t.Error("a rule that is off still mutes")
	}
	versions, err := bench.AutomationVersions(t.Context(), rule.ID)
	if err != nil || len(versions) != 3 || versions[0].Enabled {
		t.Errorf("versions = %+v %v", versions, err)
	}
}

func TestPreviewCountsWhatSavingChanges(t *testing.T) {
	bench := newBench(t)
	for index := range 30 {
		bench.find(fmt.Sprintf("f%02d", index), func(item *store.Finding) {
			if index%3 == 0 {
				item.Namespace = "payments"
			}
		})
	}
	bench.must(Change{Unmute: true}, "f01")
	bench.rule(RuleMute, "Upper", "name:f02", Action{Reason: "other", Note: "Covered by the rule above.", Days: 3})
	rule := store.AutomationRule{Kind: RuleMute, Name: "Wide", Query: "namespace:shop", Action: json.RawMessage(encode(Action{Reason: "other", Note: "The whole shop is quiet.", Days: 3}))}
	preview, err := PreviewRule(t.Context(), bench.Store, rule)
	if err != nil || preview.Matched != 20 || preview.Affected != 18 || preview.Open != 30 || !preview.Wide || len(preview.Examples) != 18 {
		t.Fatalf("preview = %d of %d matched, %d affected, wide %v, %d examples, %v", preview.Matched, preview.Open, preview.Affected, preview.Wide, len(preview.Examples), err)
	}
	if rules, _ := bench.AutomationRules(t.Context()); len(rules) != 1 || bench.get("f04").Muted {
		t.Fatal("the preview changed something")
	}
	rule = bench.rule(RuleMute, "Wide", rule.Query, Action{Reason: "other", Note: "The whole shop is quiet.", Days: 3})
	if saved, err := bench.AutomationRule(t.Context(), rule.ID); err != nil || saved.Affected != preview.Affected {
		t.Errorf("saved = %d, preview = %d", saved.Affected, preview.Affected)
	}
}

func TestRulesThatCannotRun(t *testing.T) {
	bench := newBench(t)
	bench.find("a", nil)
	quiet := Action{Reason: "other", Note: "Long enough to explain.", Days: 3}
	for name, rule := range map[string]store.AutomationRule{
		"own result":          {Kind: RuleMute, Query: "muted:no", Action: json.RawMessage(encode(quiet))},
		"own severity":        {Kind: RuleSeverity, Query: "working_severity:high", Action: json.RawMessage(`{"step":1}`)},
		"two steps":           {Kind: RuleSeverity, Query: "rule:x", Action: json.RawMessage(`{"step":2}`)},
		"no condition":        {Kind: RuleTag, Query: "", Action: json.RawMessage(`{"tags":["x"]}`)},
		"unknown field":       {Kind: RuleTag, Query: "nope:1", Action: json.RawMessage(`{"tags":["x"]}`)},
		"unknown action":      {Kind: RuleTag, Query: "rule:x", Action: json.RawMessage(`{"run":"x"}`)},
		"mute without an end": {Kind: RuleMute, Query: "rule:x", Action: json.RawMessage(`{"reason":"other","note":"Long enough to explain."}`)},
		"mute for two years":  {Kind: RuleMute, Query: "rule:x", Action: json.RawMessage(`{"reason":"other","note":"Long enough to explain.","days":700}`)},
	} {
		rule.Name = name
		if CheckRule(rule, bench.now) == nil {
			t.Errorf("%s is accepted", name)
		}
	}
	rule := bench.rule(RuleMute, "Quiet", "namespace:shop", quiet)
	// An update of KubeHunt can remove a field that a rule uses.
	broken := rule
	broken.Query = "gone:yes"
	bench.do(func(tx *store.Tx) error { return errors.Join(tx.UpdateAutomationRule(broken, "admin"), Refresh(tx)) })
	saved, err := bench.AutomationRule(t.Context(), rule.ID)
	if err != nil || saved.Problem == "" || !bench.get("a").Muted {
		t.Errorf("a broken rule = %+v, muted %v, %v", saved, bench.get("a").Muted, err)
	}
	bench.do(Refresh)
	events, err := bench.SystemEvents(t.Context(), 0, 10)
	if err != nil || len(events) != 1 || events[0].Type != "automation.failed" || !strings.Contains(events[0].Message, "Quiet") {
		t.Errorf("events = %+v %v", events, err)
	}
}

func TestTargets(t *testing.T) {
	bench := newBench(t)
	bench.find("plain", nil)
	bench.find("known", func(item *store.Finding) { item.Severity, item.KnownExploited = "critical", true })
	bench.find("info", func(item *store.Finding) { item.Severity = "info" })
	if got := bench.get("known").DueAt.Sub(bench.now); got != 3*day {
		t.Errorf("a known exploited critical is due in %v", got)
	}
	if got := bench.get("plain").DueAt.Sub(bench.now); got != 30*day {
		t.Errorf("high is due in %v", got)
	}
	if bench.get("info").DueState != store.DueNone {
		t.Error("info has a target")
	}
	state := func(id string) string { bench.advance(); return bench.get(id).DueState }
	bench.pass(23.9)
	if state("plain") != store.DueOnTime {
		t.Error("23.9 of 30 days is not on time")
	}
	bench.pass(0.2)
	if state("plain") != store.DueSoon {
		t.Error("the last fifth is not due soon")
	}
	bench.pass(5.9)
	if state("plain") != store.DueSoon {
		t.Error("the last moment counts as late")
	}
	bench.pass(0.01)
	if state("plain") != store.DueLate {
		t.Error("after 30 days the finding is not late")
	}

	bench.resolve("known")
	kept := bench.get("known").DueAt
	bench.do(func(tx *store.Tx) error {
		return SetPolicy(tx, []Target{{"high", "", 60, StartSeen}, {"critical", "", 1, StartSeen}, {"medium", "source:vulnerability", 10, StartFix}})
	})
	if got := bench.get("plain"); got.DueState != store.DueOnTime || got.DueAt.Sub(got.FirstSeen) != 60*day {
		t.Errorf("a new policy = %+v", got.Triage)
	}
	if !bench.get("known").DueAt.Equal(kept) {
		t.Error("a new policy changed a resolved finding")
	}

	bench.find("cve", func(item *store.Finding) { item.Severity, item.Source = "medium", store.SourceVulnerability })
	if bench.get("cve").DueState != store.DueWaiting {
		t.Errorf("without a fix = %s", bench.get("cve").DueState)
	}
	bench.pass(20)
	first := bench.get("cve").FirstSeen
	bench.find("cve", func(item *store.Finding) {
		item.Severity, item.Source, item.FixAvailable, item.FirstSeen = "medium", store.SourceVulnerability, true, first
	})
	if got := bench.get("cve").DueAt; !got.Equal(bench.now.Add(10 * day)) {
		t.Errorf("due %v, but the fix appeared at %v", got, bench.now)
	}
	for name, policy := range map[string][]Target{"severity": {{"huge", "", 3, StartSeen}}, "days": {{"high", "", 0, StartSeen}}, "start": {{"high", "", 3, "today"}}, "query": {{"high", "status:new", 3, StartSeen}}} {
		if CheckPolicy(policy) == nil {
			t.Errorf("a wrong %s is accepted", name)
		}
	}
}

func TestClockAcrossDaylightSaving(t *testing.T) {
	bench := newBench(t)
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	bench.now = time.Date(2026, 3, 20, 12, 0, 0, 0, berlin)
	bench.find("a", func(item *store.Finding) { item.Severity = "critical" })
	due := bench.get("a").DueAt.In(berlin) // Clocks change on 29 March.
	if due.Format(time.DateOnly) != "2026-03-27" {
		t.Errorf("due %v", due)
	}
	bench.now = time.Date(2026, 3, 27, 12, 0, 0, 0, berlin)
	bench.find("b", func(item *store.Finding) { item.Severity = "critical" })
	if due := bench.get("b").DueAt.In(berlin); due.Format(time.DateOnly) != "2026-04-03" {
		t.Errorf("due %v", due)
	}
}

func TestComplianceAndBudget(t *testing.T) {
	bench := newBench(t)
	severity := func(item *store.Finding) { item.Severity = "critical" }
	bench.find("just", severity)
	bench.find("late", severity)
	bench.find("open", severity)
	bench.find("quiet", severity)
	bench.pass(7)
	bench.advance()
	bench.resolve("just") // The last moment counts.
	bench.must(Change{Mute: mute("other", bench.now.Add(100*day))}, "quiet")
	bench.pass(1)
	bench.advance()
	bench.resolve("late")
	facts, err := bench.TargetFacts(t.Context(), store.FindingQuery{Access: store.Everything, Now: bench.now}, bench.now.AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	result := Measure(facts, bench.now.AddDate(0, 0, -30), bench.now)
	if result != (Compliance{OnTime: 1, Late: 1, Overdue: 1}) {
		t.Errorf("compliance = %+v", result)
	}
	if rate, known := result.Rate(); !known || rate < 33.3 || rate > 33.4 {
		t.Errorf("rate = %v", rate)
	}
	if _, known := (Compliance{}).Rate(); known {
		t.Error("nothing due must not give a rate")
	}
	for _, item := range []struct {
		status, goal, left float64
		strict             bool
	}{{95, 90, 50, false}, {90, 90, 0, false}, {80, 90, -100, false}, {100, 100, 100, true}, {99, 100, 0, true}} {
		if left, strict := Remaining(item.status, item.goal); left != item.left || strict != item.strict {
			t.Errorf("status %v of goal %v leaves %v %v, want %v", item.status, item.goal, left, strict, item.left)
		}
	}
	budget := Judge(facts, 80, 30, bench.now)
	if !budget.Known || budget.Burn < 3.3 || budget.Burn > 3.4 || budget.Left > -233 || budget.Left < -234 {
		t.Errorf("budget = %+v", budget)
	}
	if strict := Judge(facts, 100, 30, bench.now); !strict.Strict || strict.Left != 0 || strict.Burn != 0 {
		t.Errorf("a goal of 100%% = %+v", strict)
	}
}

func TestInboxOrder(t *testing.T) {
	bench := newBench(t)
	severity := func(name string, edit func(*store.Finding)) func(*store.Finding) {
		return func(item *store.Finding) {
			item.Severity, item.Rule = name, item.ID
			if edit != nil {
				edit(item)
			}
		}
	}
	bench.find("medium", severity("medium", nil))
	bench.find("high", severity("high", nil))
	bench.find("exposed", severity("high", func(item *store.Finding) { item.Exposed = true }))
	bench.find("critical", severity("critical", nil))
	bench.find("risky", severity("critical", func(item *store.Finding) { item.Risk = 90 }))
	bench.find("asset", severity("critical", func(item *store.Finding) { item.Exposed = true }))
	bench.find("both", severity("critical", func(item *store.Finding) { item.Exposed, item.Category = true, "K02" }))
	bench.find("low", severity("low", nil))
	bench.find("waits", severity("critical", nil))
	bench.find("quiet", severity("critical", nil))
	for index := range 3 {
		bench.find(fmt.Sprint("same", index), func(item *store.Finding) { item.Rule = "KH-9" })
	}
	bench.must(Change{Status: value("waiting")}, "waits")
	bench.must(Change{Mute: mute("other", bench.now.Add(day))}, "quiet")
	bench.rule(RuleInbox, "Low too", "name:low", Action{Inbox: "add"})
	bench.rule(RuleTag, "Assets", "name:asset", Action{Tags: []string{CriticalAsset}})
	list := func() ([]*InboxItem, []string) {
		items, _, err := Inbox(t.Context(), bench.Store, store.FindingQuery{Access: store.Everything, Now: bench.now})
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, item := range items {
			ids = append(ids, item.ID)
		}
		return items, ids
	}
	items, ids := list()
	if want := []string{"asset", "both", "risky", "critical", "exposed", "same0", "high", "low"}; !slices.Equal(ids, want) {
		t.Errorf("inbox = %v, want %v", ids, want)
	}
	if !slices.Equal(items[0].Labels, []string{LabelExposed, LabelAsset}) || items[5].Count != 3 || len(items[5].IDs) != 3 {
		t.Errorf("labels = %v, same cause = %d", items[0].Labels, items[5].Count)
	}
	for range 5 {
		if _, again := list(); !slices.Equal(ids, again) {
			t.Fatalf("the order changed to %v", again)
		}
	}
	bench.pass(8)
	bench.advance()
	if items, _ := list(); !slices.Contains(items[0].Labels, LabelLate) {
		t.Errorf("labels after the due date = %v", items[0].Labels)
	}
	many := make([]store.Finding, 60)
	for index := range many {
		many[index] = store.Finding{ID: fmt.Sprintf("%03d", 59-index), Rule: fmt.Sprint(index), Triage: store.Triage{WorkingSeverity: "high"}}
	}
	if top, total := Rank(many); len(top) != InboxSize || total != 60 || top[0].ID != "000" {
		t.Errorf("%d of %d items, first %s", len(top), total, top[0].ID)
	}
}
