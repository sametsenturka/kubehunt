package web

import (
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

// workRoutes are the addresses for the work on findings.
var workRoutes = []route{
	{http.MethodPatch, "findings/{id}", auth.Triage, "finding.triage", (*visit).apiChangeFinding},
	{http.MethodPost, "findings/changes", auth.Triage, "finding.triage", (*visit).apiChangeFindings},
	{http.MethodPost, "findings/changes/{id}/undo", auth.Triage, "finding.undo", (*visit).apiUndo},
	{http.MethodGet, "inbox", auth.View, "", (*visit).apiInbox},

	{http.MethodGet, "automation", auth.Configure, "", (*visit).apiRules},
	{http.MethodPost, "automation", auth.Configure, "automation.create", (*visit).apiCreateRule},
	{http.MethodPost, "automation/preview", auth.Configure, "automation.preview", (*visit).apiPreviewRule},
	{http.MethodGet, "automation/{id}", auth.Configure, "", (*visit).apiRule},
	{http.MethodPut, "automation/{id}", auth.Configure, "automation.update", (*visit).apiUpdateRule},
	{http.MethodDelete, "automation/{id}", auth.Configure, "automation.delete", (*visit).apiDeleteRule},

	{http.MethodGet, "targets", auth.View, "", (*visit).apiTargets},
	{http.MethodPut, "targets/policy", auth.Configure, "target.policy", (*visit).apiSavePolicy},
	{http.MethodPost, "targets/goals", auth.Configure, "target.create", (*visit).apiCreateGoal},
	{http.MethodPut, "targets/goals/{id}", auth.Configure, "target.update", (*visit).apiUpdateGoal},
	{http.MethodDelete, "targets/goals/{id}", auth.Configure, "target.delete", (*visit).apiDeleteGoal},
}

// sentChange is a change of findings. A field that is missing stays as it is.
type sentChange struct {
	Status      *string `json:"status"`
	Disposition *string `json:"disposition"`
	Assignee    *string `json:"assignee"`
	Team        *string `json:"team"`
	// Due is a time, or "policy" to use the target policy again.
	Due        *string    `json:"due"`
	Mute       *work.Mute `json:"mute"`
	Unmute     bool       `json:"unmute"`
	AddTags    []string   `json:"add_tags"`
	RemoveTags []string   `json:"remove_tags"`
	Note       string     `json:"note"`
}

func (sent sentChange) change() (work.Change, error) {
	change := work.Change{Status: sent.Status, Disposition: sent.Disposition, Assignee: sent.Assignee, Team: sent.Team, Mute: sent.Mute, Unmute: sent.Unmute, AddTags: sent.AddTags, RemoveTags: sent.RemoveTags, Note: sent.Note}
	if sent.Due != nil {
		change.Due = &time.Time{}
		if *sent.Due != "policy" {
			due, err := time.Parse(time.RFC3339, *sent.Due)
			if err != nil {
				return change, refuse(http.StatusBadRequest, `The due date is a time such as 2026-01-31T12:00:00Z, or "policy".`)
			}
			change.Due = &due
		}
	}
	return change, nil
}

func (visit *visit) apiChangeFinding() error {
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	var sent sentChange
	if err := visit.body(&sent); err != nil {
		return err
	}
	change, err := sent.change()
	if err != nil {
		return err
	}
	change.Version = version
	if _, err := visit.applyChange([]string{visit.r.PathValue("id")}, change); err != nil {
		return err
	}
	return visit.apiFinding()
}

func (visit *visit) apiChangeFindings() error {
	var sent struct {
		IDs    []string   `json:"ids"`
		Change sentChange `json:"change"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	change, err := sent.Change.change()
	if err != nil {
		return err
	}
	result, err := visit.applyChange(sent.IDs, change)
	if err != nil {
		return err
	}
	return visit.json(http.StatusCreated, map[string]any{"id": result.ID, "count": result.Count, "undo_until": visit.now.Add(work.UndoTime).UTC()})
}

func (visit *visit) apiUndo() error {
	undone, skipped, err := visit.undoChange()
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, map[string]int{"undone": undone, "skipped": skipped})
}

func (visit *visit) apiInbox() error {
	if err := visit.known("view"); err != nil {
		return err
	}
	view := visit.r.URL.Query().Get("view")
	if !slices.Contains([]string{"", "me", "team"}, view) {
		return refuse(http.StatusBadRequest, `The view must be "me" or "team". Without it you get everything.`)
	}
	selected, known := visit.mine(view)
	if !known {
		return visit.json(http.StatusOK, map[string]any{"data": []any{}, "total": 0})
	}
	items, total, err := work.Inbox(visit.ctx(), visit.database, store.FindingQuery{Query: selected, Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now})
	if err != nil {
		return err
	}
	for _, item := range items {
		item.Payload = nil
		item.Labels = append([]string{}, item.Labels...)
	}
	return visit.json(http.StatusOK, map[string]any{"data": append([]*work.InboxItem{}, items...), "total": total})
}

func (visit *visit) apiRules() error {
	if err := visit.known(); err != nil {
		return err
	}
	rules, err := visit.database.AutomationRules(visit.ctx())
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, list{Data: append([]store.AutomationRule{}, rules...)})
}

func (visit *visit) apiRule() error {
	if err := visit.known(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	return visit.sendRule(http.StatusOK, id)
}

func (visit *visit) sendRule(status int, id int64) error {
	rule, err := visit.database.AutomationRule(visit.ctx(), id)
	if err != nil {
		return err
	}
	visit.w.Header().Set("ETag", etag(rule.Version))
	return visit.json(status, rule)
}

func (visit *visit) sentRule() (store.AutomationRule, bool, error) {
	var sent struct {
		Kind    string          `json:"kind"`
		Name    string          `json:"name"`
		Query   string          `json:"query"`
		Action  json.RawMessage `json:"action"`
		Enabled *bool           `json:"enabled"`
		// Confirm is necessary for a rule that mutes more than half of the findings.
		Confirm bool `json:"confirm"`
	}
	err := visit.body(&sent)
	return store.AutomationRule{Kind: sent.Kind, Name: sent.Name, Query: sent.Query, Action: sent.Action, Enabled: sent.Enabled == nil || *sent.Enabled}, sent.Confirm, err
}

func (visit *visit) apiCreateRule() error {
	rule, confirmed, err := visit.sentRule()
	if err != nil {
		return err
	}
	id, err := visit.saveRule(rule, confirmed)
	if err != nil {
		return err
	}
	visit.w.Header().Set("Location", apiPrefix+"automation/"+strconv.FormatInt(id, 10))
	return visit.sendRule(http.StatusCreated, id)
}

func (visit *visit) apiPreviewRule() error {
	rule, _, err := visit.sentRule()
	if err != nil {
		return err
	}
	preview, err := work.PreviewRule(visit.ctx(), visit.database, rule)
	if err != nil {
		return err
	}
	for index := range preview.Examples {
		preview.Examples[index].Payload = nil
	}
	return visit.json(http.StatusOK, map[string]any{"open": preview.Open, "matched": preview.Matched, "affected": preview.Affected, "needs_confirmation": preview.Wide, "examples": append([]store.Finding{}, preview.Examples...)})
}

func (visit *visit) apiUpdateRule() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	existing, err := visit.database.AutomationRule(visit.ctx(), id)
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	rule, confirmed, err := visit.sentRule()
	if err != nil {
		return err
	}
	if cmp.Or(rule.Kind, existing.Kind) != existing.Kind {
		return refuse(http.StatusBadRequest, "The kind of a rule cannot change. Create a new rule.")
	}
	rule.ID, rule.Kind, rule.Version = id, existing.Kind, version
	if _, err := visit.saveRule(rule, confirmed); err != nil {
		return err
	}
	return visit.sendRule(http.StatusOK, id)
}

func (visit *visit) apiDeleteRule() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	if _, err := visit.deleteRule(id, version); err != nil {
		return err
	}
	visit.w.WriteHeader(http.StatusNoContent)
	return nil
}

// apiTargets returns the policy, the goals, and how they are met.
func (visit *visit) apiTargets() error {
	if err := visit.known("days"); err != nil {
		return err
	}
	days := 30
	if text := visit.r.URL.Query().Get("days"); text != "" {
		days, _ = strconv.Atoi(text)
		if !slices.Contains([]int{7, 30, 90}, days) {
			return refuse(http.StatusBadRequest, "The number of days must be 7, 30, or 90.")
		}
	}
	policy, err := work.Policy(visit.ctx(), visit.database)
	if err != nil {
		return err
	}
	from := visit.now.AddDate(0, 0, -days)
	facts, err := visit.facts(query.Query{}, from)
	if err != nil {
		return err
	}
	compliance := work.Measure(facts, from, visit.now)
	rate, known := compliance.Rate()
	goals, err := visit.database.Goals(visit.ctx())
	if err != nil {
		return err
	}
	type status struct {
		store.Goal
		Status   *float64 `json:"status"`
		Left     *float64 `json:"budget_left"`
		BurnRate *float64 `json:"burn_rate"`
	}
	judged := []status{}
	for _, goal := range goals {
		row, err := visit.judge(goal)
		if err != nil {
			return err
		}
		item := status{Goal: goal}
		if row.Known {
			item.Status, item.Left = &row.Status, &row.Left
			if !row.Strict {
				item.BurnRate = &row.Burn
			}
		}
		judged = append(judged, item)
	}
	result := map[string]any{"days": days, "policy": policy, "on_time": compliance.OnTime, "late": compliance.Late, "overdue": compliance.Overdue, "rate": nil, "goals": judged}
	if known {
		result["rate"] = rate
	}
	return visit.json(http.StatusOK, result)
}

func (visit *visit) apiSavePolicy() error {
	var sent struct {
		Policy []work.Target `json:"policy"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	if sent.Policy == nil {
		return refuse(http.StatusBadRequest, "Send the rows of the policy. An empty list turns all targets off.")
	}
	if err := visit.savePolicy(sent.Policy); err != nil {
		return err
	}
	return visit.json(http.StatusOK, map[string]any{"policy": sent.Policy})
}

func (visit *visit) sentGoal() (store.Goal, error) {
	var sent struct {
		Name  string  `json:"name"`
		Query string  `json:"query"`
		Goal  float64 `json:"goal"`
		Days  int     `json:"days"`
	}
	if err := visit.body(&sent); err != nil {
		return store.Goal{}, err
	}
	goal := store.Goal{Name: sent.Name, Query: sent.Query, Goal: sent.Goal, Days: sent.Days, CreatedBy: visit.who.Actor.Name}
	return goal, work.CheckGoal(goal)
}

func (visit *visit) sendGoal(status int, id int64) error {
	goal, err := visit.database.Goal(visit.ctx(), id)
	if err != nil {
		return err
	}
	visit.w.Header().Set("ETag", etag(goal.Version))
	return visit.json(status, goal)
}

func (visit *visit) apiCreateGoal() error {
	goal, err := visit.sentGoal()
	if err != nil {
		return err
	}
	if err := visit.saveGoal(&goal); err != nil {
		return err
	}
	return visit.sendGoal(http.StatusCreated, goal.ID)
}

func (visit *visit) apiUpdateGoal() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if _, err := visit.database.Goal(visit.ctx(), id); err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	goal, err := visit.sentGoal()
	if err != nil {
		return err
	}
	goal.ID, goal.Version = id, version
	if err := visit.saveGoal(&goal); err != nil {
		return err
	}
	return visit.sendGoal(http.StatusOK, id)
}

func (visit *visit) apiDeleteGoal() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	if err := visit.deleteGoal(id, version); err != nil {
		return err
	}
	visit.w.WriteHeader(http.StatusNoContent)
	return nil
}
