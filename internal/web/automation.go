package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

// quietRule is the time after which a rule without a match gets a warning.
const quietRule = 30 * 24 * time.Hour

type ruleKind struct{ Name, Label, Help, Order string }

const (
	firstWins = "The first rule that matches a finding decides. Drag a rule, or use the arrows, to change the order."
	allApply  = "Every rule that matches applies, so the order has no effect."
)

var ruleKinds = []ruleKind{
	{work.RuleSeverity, "Severity", "Raise or lower the working severity by one step. The severity of the rule stays, and it still counts for targets, compliance, and CI.", firstWins},
	{work.RuleTag, "Tags", "Add tags, for example " + work.CriticalAsset + " for what the business depends on.", allApply},
	{work.RuleAssign, "Assignment", "Give findings to a person or a team.", firstWins},
	{work.RuleDue, "Due dates", "Set the days to fix a finding, instead of the target policy.", firstWins},
	{work.RuleMute, "Mutes", "Take findings off the lists for a time.", firstWins},
	{work.RuleInbox, "Inbox", "Put findings into the inbox, or keep them out.", firstWins},
}

func findKind(name string) *ruleKind {
	index := slices.IndexFunc(ruleKinds, func(kind ruleKind) bool { return kind.Name == name })
	if index < 0 {
		return nil
	}
	return &ruleKinds[index]
}

// actionText says what a rule does.
func actionText(kind string, action work.Action) string {
	switch kind {
	case work.RuleSeverity:
		if action.Step > 0 {
			return "Raise the working severity by one step"
		}
		return "Lower the working severity by one step"
	case work.RuleTag:
		return "Add the tags " + strings.Join(action.Tags, ", ")
	case work.RuleAssign:
		var parts []string
		if action.Assignee != "" {
			parts = append(parts, action.Assignee)
		}
		if action.Team != "" {
			parts = append(parts, "the team "+action.Team)
		}
		return "Assign to " + strings.Join(parts, " and ")
	case work.RuleDue:
		var parts []string
		for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
			if days := action.Due[severity]; days > 0 {
				parts = append(parts, severity+" in "+plural(days, "day"))
			}
		}
		return "Fix " + strings.Join(parts, ", ")
	case work.RuleMute:
		return "Mute for " + plural(action.Days, "day") + ": " + strings.ToLower(valueLabel("mute_reason", action.Reason))
	case work.RuleInbox:
		if action.Inbox == "remove" {
			return "Keep out of the inbox"
		}
		return "Put into the inbox"
	}
	return ""
}

type ruleRow struct {
	store.AutomationRule
	Does string
	// Up and Down are the orders after moving the rule by one place.
	Up, Down string
	Quiet    bool
	Findings string
}

type automationView struct {
	framed
	Kinds []sortLink
	Kind  ruleKind
	Rows  []ruleRow
	Order string
}

func numbers(ids []int64) string {
	parts := make([]string, len(ids))
	for index, id := range ids {
		parts[index] = strconv.FormatInt(id, 10)
	}
	return strings.Join(parts, ",")
}

func (visit *visit) handleAutomation() error {
	kind := findKind(visit.r.URL.Query().Get("kind"))
	if kind == nil {
		kind = &ruleKinds[0]
	}
	rules, err := visit.database.AutomationRules(visit.ctx())
	if err != nil {
		return err
	}
	view := &automationView{Kind: *kind}
	counts := map[string]int{}
	var ids []int64
	for _, rule := range rules {
		counts[rule.Kind]++
		if rule.Kind == kind.Name {
			ids = append(ids, rule.ID)
		}
	}
	for _, item := range ruleKinds {
		label := item.Label
		if counts[item.Name] > 0 {
			label += " (" + strconv.Itoa(counts[item.Name]) + ")"
		}
		view.Kinds = append(view.Kinds, sortLink{Label: label, URL: "/automation?kind=" + item.Name, Active: item.Name == kind.Name})
	}
	view.Order = numbers(ids)
	swap := func(left, right int) string {
		if left < 0 || right >= len(ids) || kind.Order == allApply {
			return ""
		}
		moved := slices.Clone(ids)
		moved[left], moved[right] = moved[right], moved[left]
		return numbers(moved)
	}
	for _, rule := range rules {
		if rule.Kind != kind.Name {
			continue
		}
		index := len(view.Rows)
		row := ruleRow{AutomationRule: rule, Up: swap(index-1, index), Down: swap(index, index+1), Findings: "/findings?q=" + url.QueryEscape("-state:resolved "+rule.Query)}
		if action, err := work.ParseAction(rule.Action); err == nil {
			row.Does = actionText(rule.Kind, action)
		}
		last := rule.MatchedAt
		if last.IsZero() {
			last = rule.CreatedAt
		}
		row.Quiet = rule.Enabled && visit.now.Sub(last) > quietRule
		view.Rows = append(view.Rows, row)
	}
	return visit.show(page{name: "automation", title: "Automation", description: "Rules that sort findings after every scan. A decision of a person always wins over a rule."}, view)
}

// ruleView is the form of a rule, with a preview once the person asked for it.
type ruleView struct {
	framed
	Rule     store.AutomationRule
	Kind     ruleKind
	Action   work.Action
	Days     []severityDays
	Preview  *work.Preview
	Versions []ruleVersion
	Fields   findingDetail
	Problem  string
	Share    int
}

type severityDays struct {
	Severity string
	Days     int
}

type ruleVersion struct {
	store.AutomationVersion
	Does string
}

func (visit *visit) showRule(view *ruleView) error {
	view.Kind = *findKind(view.Rule.Kind)
	for _, severity := range []string{"critical", "high", "medium", "low"} {
		view.Days = append(view.Days, severityDays{severity, view.Action.Due[severity]})
	}
	var err error
	if view.Fields.People, err = visit.people(); err != nil {
		return err
	}
	if view.Fields.Owners, err = visit.teams(); err != nil {
		return err
	}
	title := "New rule"
	if view.Rule.ID != 0 {
		title = "Rule: " + view.Rule.Name
		versions, err := visit.database.AutomationVersions(visit.ctx(), view.Rule.ID)
		if err != nil {
			return err
		}
		for _, item := range versions {
			row := ruleVersion{AutomationVersion: item}
			if action, err := work.ParseAction(item.Action); err == nil {
				row.Does = actionText(view.Rule.Kind, action)
			}
			view.Versions = append(view.Versions, row)
		}
	}
	return visit.show(page{name: "rule", menu: "automation", title: title, description: view.Kind.Help}, view)
}

func (visit *visit) handleRule() error {
	view := &ruleView{Rule: store.AutomationRule{Kind: visit.r.URL.Query().Get("kind"), Query: visit.r.URL.Query().Get("q"), Enabled: true}}
	if visit.r.PathValue("id") != "" {
		id, err := visit.pathID("id")
		if err != nil {
			return err
		}
		if view.Rule, err = visit.database.AutomationRule(visit.ctx(), id); err != nil {
			return err
		}
		if view.Action, err = work.ParseAction(view.Rule.Action); err != nil {
			view.Problem = view.Rule.Problem
		}
	} else if findKind(view.Rule.Kind) == nil {
		view.Rule.Kind = work.RuleSeverity
	}
	return visit.showRule(view)
}

// ruleForm reads a rule. The kind of an existing rule cannot change.
func (visit *visit) ruleForm() (store.AutomationRule, work.Action, error) {
	rule := store.AutomationRule{Kind: visit.form("kind"), Name: visit.form("name"), Query: visit.form("q"), Enabled: visit.form("enabled") != "no"}
	var action work.Action
	id := visit.r.PathValue("id")
	if id == "" {
		id = visit.form("rule")
	}
	if id != "" {
		number, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			return rule, action, store.ErrNotFound
		}
		existing, err := visit.database.AutomationRule(visit.ctx(), number)
		if err != nil {
			return rule, action, err
		}
		rule.ID, rule.Kind = existing.ID, existing.Kind
		rule.Version, _ = strconv.Atoi(visit.form("version"))
	}
	if findKind(rule.Kind) == nil {
		return rule, action, refuse(http.StatusBadRequest, "Choose what the rule does.")
	}
	number := func(name string) int {
		value, _ := strconv.Atoi(visit.form(name))
		return value
	}
	switch rule.Kind {
	case work.RuleSeverity:
		action.Step = number("step")
	case work.RuleTag:
		tags, err := words(visit.form("tags"))
		if err != nil {
			return rule, action, err
		}
		action.Tags = tags
	case work.RuleAssign:
		action.Assignee, action.Team = visit.form("assignee"), visit.form("team")
	case work.RuleDue:
		action.Due = map[string]int{}
		for _, severity := range []string{"critical", "high", "medium", "low"} {
			if visit.form("days_"+severity) != "" {
				action.Due[severity] = number("days_" + severity)
			}
		}
	case work.RuleMute:
		action.Reason, action.Note, action.Days = visit.form("reason"), visit.form("note"), number("days")
	case work.RuleInbox:
		action.Inbox = visit.form("inbox")
	}
	data, err := json.Marshal(action)
	rule.Action = data
	return rule, action, err
}

func (visit *visit) handlePreviewRule() error {
	rule, action, err := visit.ruleForm()
	if err != nil {
		return err
	}
	view := &ruleView{Rule: rule, Action: action}
	preview, err := work.PreviewRule(visit.ctx(), visit.database, rule)
	if status, message, _ := explain(err); err != nil && status < 500 {
		view.Problem = message
		return visit.showRule(view)
	} else if err != nil {
		return err
	}
	view.Preview = &preview
	if preview.Open > 0 {
		view.Share = preview.Affected * 100 / preview.Open
	}
	return visit.showRule(view)
}

// saveRule is the only way to store a rule. A mute that hides most findings
// needs a second confirmation.
func (visit *visit) saveRule(rule store.AutomationRule, confirmed bool) (int64, error) {
	if rule.Kind == work.RuleMute && rule.Enabled && !confirmed {
		preview, err := work.PreviewRule(visit.ctx(), visit.database, rule)
		if err != nil {
			return 0, err
		}
		if preview.Wide {
			return 0, refuse(http.StatusConflict, "This rule mutes %d of %d open findings. Confirm that you want this.", preview.Affected, preview.Open)
		}
	}
	action, _ := work.ParseAction(rule.Action) // SaveRule reports a wrong one.
	id := rule.ID
	changes := store.Changes{"name": set(rule.Name), "kind": set(rule.Kind), "query": set(rule.Query), "enabled": set(rule.Enabled), "version": set(rule.Version + 1), "action": set(actionText(rule.Kind, action))}
	err := visit.changeNamed("automation", func() string { return strconv.FormatInt(id, 10) }, changes, func(tx *store.Tx) (err error) {
		id, err = work.SaveRule(tx, rule, visit.who.Actor.Name)
		return err
	})
	return id, err
}

func (visit *visit) handleSaveRule() error {
	rule, _, err := visit.ruleForm()
	if err != nil {
		return err
	}
	if _, err := visit.saveRule(rule, visit.form("confirm") == "yes"); err != nil {
		return err
	}
	return visit.redirect("/automation?kind="+rule.Kind, "saved")
}

func (visit *visit) handleEnableRule() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	rule, err := visit.database.AutomationRule(visit.ctx(), id)
	if err != nil {
		return err
	}
	rule.Enabled = visit.form("enabled") == "yes"
	if _, err := visit.saveRule(rule, visit.form("confirm") == "yes"); err != nil {
		return err
	}
	return visit.redirect("/automation?kind="+rule.Kind, "saved")
}

// deleteRule expects a version, or 0 for any.
func (visit *visit) deleteRule(id int64, version int) (store.AutomationRule, error) {
	rule, err := visit.database.AutomationRule(visit.ctx(), id)
	if err != nil {
		return rule, err
	}
	if version != 0 && version != rule.Version {
		return rule, store.ErrConflict
	}
	return rule, visit.change("automation", strconv.FormatInt(id, 10), store.Changes{"name": store.Change{Before: rule.Name}, "query": store.Change{Before: rule.Query}}, func(tx *store.Tx) error { return work.DeleteRule(tx, id) })
}

func (visit *visit) handleDeleteRule() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	rule, err := visit.deleteRule(id, 0)
	if err != nil {
		return err
	}
	return visit.redirect("/automation?kind="+rule.Kind, "deleted")
}

func (visit *visit) handleOrderRules() error {
	kind := findKind(visit.form("kind"))
	if kind == nil {
		return refuse(http.StatusBadRequest, "Choose a kind of rule.")
	}
	var ids []int64
	for part := range strings.SplitSeq(visit.form("order"), ",") {
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil {
			return refuse(http.StatusBadRequest, "The order is a list of rule numbers.")
		}
		ids = append(ids, id)
	}
	if err := visit.change("automation", kind.Name, store.Changes{"order": set(visit.form("order"))}, func(tx *store.Tx) error { return work.OrderRules(tx, kind.Name, ids) }); err != nil {
		return err
	}
	return visit.redirect("/automation?kind="+kind.Name, "ordered")
}
