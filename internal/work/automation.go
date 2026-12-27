package work

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// Kinds of automation rules.
const (
	RuleSeverity = "severity"
	RuleTag      = "tag"
	RuleAssign   = "assign"
	RuleDue      = "due"
	RuleMute     = "mute"
	RuleInbox    = "inbox"
)

// RuleKinds is the order in which the kinds run. A kind can use what an earlier
// one decided.
var RuleKinds = []string{RuleSeverity, RuleTag, RuleAssign, RuleDue, RuleMute, RuleInbox}

const (
	ruleLimit = 200
	examples  = 20
	wideMute  = 0.5
)

// Action is what a rule does. Each kind uses its own fields.
type Action struct {
	// Step raises or lowers the working severity by one.
	Step     int      `json:"step,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Assignee string   `json:"assignee,omitempty"`
	Team     string   `json:"team,omitempty"`
	// Due is a number of days for each severity.
	Due map[string]int `json:"due,omitempty"`
	// Reason, Note, and Days belong to a mute.
	Reason string `json:"reason,omitempty"`
	Note   string `json:"note,omitempty"`
	Days   int    `json:"days,omitempty"`
	// Inbox is "add" or "remove".
	Inbox string `json:"inbox,omitempty"`
}

// ParseAction reads the action of a rule.
func ParseAction(data json.RawMessage) (Action, error) {
	var action Action
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&action); err != nil {
		return action, invalid("The action of the rule is not valid: %s.", err)
	}
	return action, nil
}

func (action Action) check(kind string, now time.Time) error {
	switch kind {
	case RuleSeverity:
		if action.Step != 1 && action.Step != -1 {
			return invalid("A severity rule moves the working severity by exactly one step.")
		}
	case RuleTag:
		if len(action.Tags) == 0 || len(action.Tags) > maxTags {
			return invalid("Enter 1 to %d tags.", maxTags)
		}
		for _, tag := range action.Tags {
			if err := checkTag(tag); err != nil {
				return err
			}
		}
	case RuleAssign:
		if action.Assignee == "" && action.Team == "" || len(action.Team) > 100 {
			return invalid("Choose a person or a team.")
		}
	case RuleDue:
		if len(action.Due) == 0 {
			return invalid("Enter the days for at least one severity.")
		}
		for severity, days := range action.Due {
			if !slices.Contains([]string{"critical", "high", "medium", "low", "info"}, severity) || days < 1 || days > longestTarget {
				return invalid("The days for %q must be between 1 and %d.", severity, longestTarget)
			}
		}
	case RuleMute:
		if action.Days < 1 || action.Days > 365 {
			return invalid("A mute rule needs a duration of 1 to 365 days.")
		}
		return (&Mute{Reason: action.Reason, Note: action.Note, Until: now.Add(time.Duration(action.Days) * day)}).check(now)
	case RuleInbox:
		if action.Inbox != "add" && action.Inbox != "remove" {
			return invalid("An inbox rule adds findings to the inbox or removes them from it.")
		}
	default:
		return invalid("There is no rule of the kind %q.", kind)
	}
	return nil
}

// parseCondition reads a query that rules and targets can use. Fields that hold
// decisions are refused, because the result would change its own condition.
func parseCondition(text string) (query.Query, error) {
	parsed, err := query.Parse(store.FindingSchema, text)
	if err != nil {
		return parsed, err
	}
	for _, field := range store.FindingSchema.Fields {
		if field.Decision && parsed.Mentions(field.Name) {
			return parsed, invalid("The field %s holds a decision of a person or a rule, so it cannot be a condition here.", field.Name)
		}
	}
	return parsed, nil
}

func parseRule(kind, text string) (query.Query, error) {
	parsed, err := parseCondition(text)
	if err != nil {
		return parsed, err
	}
	index := slices.Index(RuleKinds, kind)
	if index <= 0 && parsed.Mentions(store.FieldSeverity) || index <= 1 && parsed.Mentions("tag") {
		return parsed, invalid("Severity rules cannot use the working severity, and severity and tag rules cannot use tags. Use the field severity instead.")
	}
	return parsed, nil
}

// CheckRule explains what is wrong with a rule.
func CheckRule(rule store.AutomationRule, now time.Time) error {
	if strings.TrimSpace(rule.Name) == "" || utf8.RuneCountInString(rule.Name) > 100 {
		return invalid("Give the rule a name with up to 100 characters.")
	}
	if !slices.Contains(RuleKinds, rule.Kind) {
		return invalid("There is no rule of the kind %q.", rule.Kind)
	}
	parsed, err := parseRule(rule.Kind, rule.Query)
	if err != nil {
		return err
	}
	if parsed.Empty() {
		return invalid("Enter a condition. A rule without one would cover every finding.")
	}
	action, err := ParseAction(rule.Action)
	if err != nil {
		return err
	}
	return action.check(rule.Kind, now)
}

// SaveRule creates or changes a rule, and applies it at once.
func SaveRule(tx *store.Tx, rule store.AutomationRule, actor string) (int64, error) {
	if err := CheckRule(rule, tx.Now); err != nil {
		return 0, err
	}
	if rule.ID == 0 {
		rules, err := tx.AutomationRules()
		if err != nil {
			return 0, err
		}
		if len(rules) >= ruleLimit {
			return 0, invalid("There can be at most %d rules.", ruleLimit)
		}
		if rule.ID, err = tx.CreateAutomationRule(rule, actor); err != nil {
			return 0, err
		}
	} else if err := tx.UpdateAutomationRule(rule, actor); err != nil {
		return 0, err
	}
	return rule.ID, Refresh(tx)
}

// DeleteRule removes a rule. Its mutes, due dates, severities, and inbox entries
// end, and its tags and assignments stay.
func DeleteRule(tx *store.Tx, id int64) error {
	if err := tx.DeleteAutomationRule(id); err != nil {
		return err
	}
	return Refresh(tx)
}

// OrderRules changes the order of the rules of one kind.
func OrderRules(tx *store.Tx, kind string, ids []int64) error {
	rules, err := tx.AutomationRules()
	if err != nil {
		return err
	}
	count := 0
	for _, rule := range rules {
		if rule.Kind == kind {
			count++
			if !slices.Contains(ids, rule.ID) {
				return store.ErrConflict
			}
		}
	}
	if count != len(ids) {
		return store.ErrConflict
	}
	if err := tx.OrderAutomationRules(kind, ids); err != nil {
		return err
	}
	return Refresh(tx)
}

// Preview is what a rule would do now.
type Preview struct {
	// Matched is how many open findings meet the condition. Affected leaves out
	// those that a person or a rule above already decided.
	Matched, Affected, Open int
	Examples                []store.Finding
	// Wide is set for a mute of more than half of the open findings.
	Wide bool
}

var errPreview = errors.New("preview")

// PreviewRule applies the rule in a transaction that it takes back, so the
// numbers are the ones that saving gives.
func PreviewRule(ctx context.Context, database *store.Store, rule store.AutomationRule) (Preview, error) {
	var result Preview
	err := database.Write(ctx, func(tx *store.Tx) error {
		rule.Enabled = true
		id, err := SaveRule(tx, rule, "preview")
		if err != nil {
			return err
		}
		if result.Open, err = count(tx, unresolved); err != nil {
			return err
		}
		condition, err := parseRule(rule.Kind, rule.Query)
		if err != nil {
			return err
		}
		if result.Matched, err = count(tx, condition.And(unresolved)); err != nil {
			return err
		}
		affected, err := tx.RuleAffected()
		if err != nil {
			return err
		}
		result.Affected = affected[id]
		ids, err := tx.RuleFindings(id, examples)
		if err != nil {
			return err
		}
		items, err := tx.WorkFindings(store.FindingQuery{Access: store.Everything, IDs: ids, Now: tx.Now})
		if err != nil {
			return err
		}
		for _, item := range items {
			result.Examples = append(result.Examples, item.Finding)
		}
		result.Wide = rule.Kind == RuleMute && float64(result.Affected) > wideMute*float64(result.Open)
		return errPreview
	})
	if errors.Is(err, errPreview) {
		err = nil
	}
	return result, err
}

func mustParse(text string) query.Query {
	parsed, err := query.Parse(store.FindingSchema, text)
	if err != nil {
		panic(err)
	}
	return parsed
}

var unresolved = mustParse("-state:resolved")

func count(tx *store.Tx, selected query.Query) (int, error) {
	ids, err := tx.MatchFindings(store.FindingQuery{Query: selected, Access: store.Everything, Now: tx.Now})
	return len(ids), err
}

// Refresh applies the rules and the targets to every open finding.
func Refresh(tx *store.Tx) error {
	tx.Now = tx.Now.Truncate(time.Millisecond)
	return engine{Tx: tx}.run(store.FindingQuery{})
}

// Scanned updates the findings of a cluster after a scan was recorded. A finding
// that was done before the scan began, and that the scan still found, comes back.
func Scanned(tx *store.Tx, cluster string, scan int64) error {
	ids, err := tx.StillFound(cluster, scan)
	if err != nil {
		return err
	}
	if len(ids) > 0 {
		items, err := tx.WorkFindings(store.FindingQuery{Access: store.Everything, IDs: ids, Now: tx.Now})
		if err != nil {
			return err
		}
		for _, item := range items {
			item.Status, item.NotFixed = store.StatusInvestigating, true
			if err := errors.Join(tx.SaveTriage(item.Finding), tx.Forget(item.ID, store.FieldStatus), tx.AddFindingEvent(store.FindingEvent{FindingID: item.ID, ScanID: scan, Type: EventNotFixed, Before: store.StatusDone, After: item.Status})); err != nil {
				return err
			}
		}
	}
	return engine{Tx: tx, scan: scan}.run(store.FindingQuery{Cluster: cluster})
}

// Reopen starts the work on a finding again. The old due date stays in its
// history.
func Reopen(item *store.Finding, tx *store.Tx) error {
	item.Status, item.NotFixed, item.Paused = store.StatusNew, false, 0
	return errors.Join(tx.SaveTriage(*item), tx.Forget(item.ID, store.FieldStatus), tx.Forget(item.ID, store.FieldDue))
}

// Advance ends mutes and moves targets whose time has come. It reports whether
// anything changed.
func Advance(tx *store.Tx) (bool, error) {
	tx.Now = tx.Now.Truncate(time.Millisecond)
	ended, err := tx.ExpiredMutes()
	if err != nil {
		return false, err
	}
	if len(ended) > 0 {
		if err := (engine{Tx: tx}).run(store.FindingQuery{IDs: ended}); err != nil {
			return false, err
		}
	}
	moved, err := tx.AdvanceTargets()
	return len(ended) > 0 || moved > 0, err
}

type activeRule struct {
	store.AutomationRule
	action  Action
	matches map[string]bool
}

func (rule activeRule) actor() string {
	return fmt.Sprintf("Rule: %s (version %d)", rule.Name, rule.Version)
}

// engine applies the rules and the targets. A second run changes nothing.
type engine struct {
	*store.Tx
	scan int64
}

// batch holds the findings of one run.
type batch struct {
	findings  []*store.WorkFinding
	decisions store.Decisions
	changed   map[string]bool
	// failed rules keep what they decided.
	failed map[int64]bool
}

func (engine engine) event(item *store.WorkFinding, kind, actor, before, after string) error {
	return engine.AddFindingEvent(store.FindingEvent{FindingID: item.ID, ScanID: engine.scan, Type: kind, Actor: actor, Before: before, After: after})
}

func (engine engine) run(selection store.FindingQuery) error {
	selection.Access, selection.Now, selection.Query = store.Everything, engine.Now, unresolved
	batch := &batch{changed: map[string]bool{}, failed: map[int64]bool{}}
	var err error
	if batch.findings, err = engine.WorkFindings(selection); err != nil {
		return err
	}
	if batch.decisions, err = engine.Decisions(selection); err != nil {
		return err
	}
	rules, err := engine.AutomationRules()
	if err != nil {
		return err
	}
	people, err := People(engine.Tx)
	if err != nil {
		return err
	}
	matched := map[int64]bool{}
	due := map[string]int{}
	for _, kind := range RuleKinds {
		var active []activeRule
		for _, rule := range rules {
			if rule.Kind != kind || !rule.Enabled {
				continue
			}
			item, err := engine.match(rule, selection)
			if err != nil {
				batch.failed[rule.ID] = true
				if rule.Problem == "" {
					if err := engine.fail(rule, err); err != nil {
						return err
					}
				}
				continue
			}
			matched[rule.ID] = len(item.matches) > 0
			active = append(active, item)
		}
		for _, item := range batch.findings {
			var first *activeRule
			for index := range active {
				if !active[index].matches[item.ID] {
					continue
				}
				if first == nil {
					first = &active[index]
				}
				if kind == RuleTag {
					if err := engine.tag(item, &active[index]); err != nil {
						return err
					}
				}
			}
			var err error
			switch kind {
			case RuleSeverity:
				err = engine.severity(batch, item, first)
			case RuleAssign:
				err = engine.assign(batch, item, first, people)
			case RuleDue:
				due[item.ID], err = engine.due(batch, item, first)
			case RuleMute:
				err = engine.mute(batch, item, first)
			case RuleInbox:
				err = engine.inbox(batch, item, first)
			}
			if err != nil {
				return err
			}
		}
		if kind == RuleSeverity {
			// The conditions of the next kinds can use the working severity.
			if err := engine.flush(batch); err != nil {
				return err
			}
		}
	}
	clock, err := newClock(engine.Tx, selection)
	if err != nil {
		return err
	}
	for _, item := range batch.findings {
		before := item.Triage
		clock.set(item, batch.decisions[item.ID][store.FieldDue], due[item.ID])
		if before.DueState == item.DueState && before.DueAt.Equal(item.DueAt) && before.SoonAt.Equal(item.SoonAt) && before.DueLeft == item.DueLeft {
			continue
		}
		batch.changed[item.ID] = true
		if !before.DueAt.IsZero() && !item.DueAt.IsZero() && !before.DueAt.Equal(item.DueAt) {
			if decision := batch.decisions[item.ID][store.FieldDue]; decision.Value == "" || decision.Rule != 0 {
				if err := engine.event(item, EventDue, cmp.Or(decision.Actor, "Target policy"), stamp(before.DueAt), stamp(item.DueAt)); err != nil {
					return err
				}
			}
		}
	}
	if err := engine.flush(batch); err != nil {
		return err
	}
	if selection.IDs != nil {
		return nil
	}
	counts, err := engine.RuleAffected()
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if err := engine.CountRule(rule.ID, counts[rule.ID], matched[rule.ID]); err != nil {
			return err
		}
	}
	return nil
}

func (engine engine) flush(batch *batch) error {
	for _, item := range batch.findings {
		if batch.changed[item.ID] {
			if err := engine.SaveTriage(item.Finding); err != nil {
				return err
			}
		}
	}
	clear(batch.changed)
	return nil
}

func (engine engine) match(rule store.AutomationRule, selection store.FindingQuery) (activeRule, error) {
	result := activeRule{AutomationRule: rule, matches: map[string]bool{}}
	parsed, err := parseRule(rule.Kind, rule.Query)
	if err != nil {
		return result, err
	}
	if result.action, err = ParseAction(rule.Action); err != nil {
		return result, err
	}
	if err := result.action.check(rule.Kind, engine.Now); err != nil {
		return result, err
	}
	selection.Query = parsed.And(unresolved)
	ids, err := engine.MatchFindings(selection)
	for _, id := range ids {
		result.matches[id] = true
	}
	return result, err
}

// fail marks a rule and tells the administrators. The scan goes on without it.
func (engine engine) fail(rule store.AutomationRule, cause error) error {
	return errors.Join(
		engine.FailRule(rule.ID, cause.Error()),
		engine.AddSystemEvent(store.SystemEvent{Type: "automation.failed", Level: "error", Subject: rule.Name, Message: fmt.Sprintf("The automation rule %q cannot run, so it is skipped. %s", rule.Name, cause)}),
	)
}

// decide stores a decision of a rule, also in memory for the later steps.
func (engine engine) decide(batch *batch, item *store.WorkFinding, rule *activeRule, field, value string, at time.Time) error {
	decision := store.Decision{Field: field, Rule: rule.ID, Version: rule.Version, Actor: rule.actor(), At: at, Value: value}
	if batch.decisions[item.ID] == nil {
		batch.decisions[item.ID] = map[string]store.Decision{}
	}
	batch.decisions[item.ID][field] = decision
	return engine.Decide(item.ID, decision)
}

// released reports whether a rule decided the field earlier and no rule does so
// now. It then removes the decision.
func (engine engine) released(batch *batch, item *store.WorkFinding, field string) (bool, error) {
	decision, known := batch.decisions[item.ID][field]
	if !known || decision.Rule == 0 || batch.failed[decision.Rule] {
		return false, nil
	}
	delete(batch.decisions[item.ID], field)
	return true, engine.Forget(item.ID, field)
}

// byPerson reports whether a person decided the field.
func (batch *batch) byPerson(item *store.WorkFinding, field string) bool {
	decision, known := batch.decisions[item.ID][field]
	return known && decision.Rule == 0
}

var steps = []string{"info", "low", "medium", "high", "critical"}

func (engine engine) severity(batch *batch, item *store.WorkFinding, rule *activeRule) error {
	wanted, actor := item.Severity, "Automation"
	if rule != nil {
		if index := slices.Index(steps, item.Severity); index >= 0 {
			wanted = steps[min(max(index+rule.action.Step, 0), len(steps)-1)]
		}
		actor = rule.actor()
	} else if decision := batch.decisions[item.ID][store.FieldSeverity]; batch.failed[decision.Rule] {
		return nil
	}
	if rule == nil {
		if _, err := engine.released(batch, item, store.FieldSeverity); err != nil {
			return err
		}
	} else if decision := batch.decisions[item.ID][store.FieldSeverity]; decision.Rule != rule.ID || decision.Value != wanted {
		if err := engine.decide(batch, item, rule, store.FieldSeverity, wanted, engine.Now); err != nil {
			return err
		}
	}
	if item.WorkingSeverity == wanted {
		return nil
	}
	before := item.WorkingSeverity
	item.WorkingSeverity, batch.changed[item.ID] = wanted, true
	return engine.event(item, EventSeverity, actor, before, wanted)
}

func (engine engine) tag(item *store.WorkFinding, rule *activeRule) error {
	for _, tag := range rule.action.Tags {
		added, err := engine.AddTag(item.ID, tag, rule.actor(), rule.ID)
		if err != nil {
			return err
		}
		if added {
			if err := engine.event(item, EventTagged, rule.actor(), "", tag); err != nil {
				return err
			}
		}
	}
	return nil
}

func (engine engine) assign(batch *batch, item *store.WorkFinding, rule *activeRule, people Directory) error {
	if rule == nil {
		return nil // An assignment stays when its rule ends.
	}
	for _, part := range []struct {
		field, kind, value string
		target             *string
	}{{store.FieldAssignee, EventAssigned, rule.action.Assignee, &item.Assignee}, {store.FieldTeam, EventTeam, rule.action.Team, &item.AssignedTeam}} {
		if part.value == "" || batch.byPerson(item, part.field) || part.field == store.FieldAssignee && !people.See(part.value, item.Finding) {
			continue
		}
		if decision := batch.decisions[item.ID][part.field]; decision.Rule != rule.ID || decision.Value != part.value {
			if err := engine.decide(batch, item, rule, part.field, part.value, engine.Now); err != nil {
				return err
			}
		}
		if *part.target == part.value {
			continue
		}
		before := *part.target
		*part.target, batch.changed[item.ID] = part.value, true
		if err := engine.event(item, part.kind, rule.actor(), before, part.value); err != nil {
			return err
		}
	}
	return nil
}

// due returns the days that a rule gives to the finding, or 0.
func (engine engine) due(batch *batch, item *store.WorkFinding, rule *activeRule) (int, error) {
	if batch.byPerson(item, store.FieldDue) {
		return 0, nil
	}
	decision := batch.decisions[item.ID][store.FieldDue]
	if rule == nil || rule.action.Due[item.Severity] == 0 {
		if batch.failed[decision.Rule] {
			var days int
			_, err := fmt.Sscan(decision.Value, &days)
			return days, err
		}
		_, err := engine.released(batch, item, store.FieldDue)
		return 0, err
	}
	days := rule.action.Due[item.Severity]
	if value := fmt.Sprint(days); decision.Rule != rule.ID || decision.Value != value {
		return days, engine.decide(batch, item, rule, store.FieldDue, value, engine.Now)
	}
	return days, nil
}

func (engine engine) mute(batch *batch, item *store.WorkFinding, rule *activeRule) error {
	now := engine.Now
	decision, known := batch.decisions[item.ID][store.FieldMute]
	ended := func() error {
		if !item.Muted || item.MuteUntil.After(now) {
			return nil
		}
		reason, until := item.MuteReason, item.MuteUntil
		stopMute(item, until)
		batch.changed[item.ID] = true
		return engine.event(item, EventMuteEnded, "", reason, stamp(until))
	}
	if known && decision.Rule == 0 || batch.failed[decision.Rule] {
		return ended()
	}
	if rule == nil {
		released, err := engine.released(batch, item, store.FieldMute)
		if err != nil || !released || !item.Muted {
			return err
		}
		if !item.MuteUntil.After(now) {
			return ended()
		}
		stopMute(item, now)
		batch.changed[item.ID] = true
		return engine.event(item, EventUnmuted, "Automation", decision.Actor, "")
	}
	start := now
	if decision.Rule == rule.ID {
		// The duration counts from the first mute, so the finding does come back.
		start = decision.At
	}
	wanted := Mute{Reason: rule.action.Reason, Note: rule.action.Note, Until: start.Add(time.Duration(rule.action.Days) * day)}
	value := encode(rule.action)
	if decision.Rule != rule.ID || decision.Value != value {
		if err := engine.decide(batch, item, rule, store.FieldMute, value, start); err != nil {
			return err
		}
	}
	if !wanted.Until.After(now) {
		if item.Muted {
			item.MuteUntil = wanted.Until
		}
		return ended()
	}
	if item.Muted && item.MuteReason == wanted.Reason && item.MuteNote == wanted.Note && item.MuteUntil.Equal(wanted.Until) {
		return nil
	}
	if item.Muted {
		item.MuteReason, item.MuteNote, item.MuteUntil = wanted.Reason, wanted.Note, wanted.Until
	} else {
		startMute(item, wanted, now)
	}
	batch.changed[item.ID] = true
	return engine.event(item, EventMuted, rule.actor(), "", muteText(wanted))
}

func (engine engine) inbox(batch *batch, item *store.WorkFinding, rule *activeRule) error {
	wanted := 0
	if rule == nil {
		if batch.failed[batch.decisions[item.ID][store.FieldInbox].Rule] {
			return nil
		}
		if _, err := engine.released(batch, item, store.FieldInbox); err != nil {
			return err
		}
	} else {
		wanted = map[string]int{"add": 1, "remove": -1}[rule.action.Inbox]
		if decision := batch.decisions[item.ID][store.FieldInbox]; decision.Rule != rule.ID || decision.Value != rule.action.Inbox {
			if err := engine.decide(batch, item, rule, store.FieldInbox, rule.action.Inbox, engine.Now); err != nil {
				return err
			}
			if err := engine.event(item, EventInbox, rule.actor(), "", rule.action.Inbox); err != nil {
				return err
			}
		}
	}
	if item.Inbox != wanted {
		item.Inbox, batch.changed[item.ID] = wanted, true
	}
	return nil
}

func encode(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		panic(fmt.Sprintf("encode plain data: %v", err))
	}
	return string(data)
}
