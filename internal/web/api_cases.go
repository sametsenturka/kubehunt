package web

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

// caseRoutes are the addresses for cases.
var caseRoutes = []route{
	{http.MethodGet, "cases", auth.View, "", (*visit).apiCases},
	{http.MethodPost, "cases", auth.Triage, "case.create", (*visit).apiCreateCase},
	{http.MethodGet, "cases/{id}", auth.View, "", (*visit).apiCase},
	{http.MethodPatch, "cases/{id}", auth.Triage, "case.update", (*visit).apiChangeCase},
	{http.MethodPost, "cases/{id}/findings", auth.Triage, "case.findings", (*visit).apiAddToCase},
	{http.MethodPost, "cases/{id}/notes", auth.Triage, "case.note", (*visit).apiCaseNote},
	{http.MethodPost, "cases/{id}/tasks", auth.Triage, "case.task", (*visit).apiAddTask},
	{http.MethodPatch, "cases/{id}/tasks/{task}", auth.Triage, "case.task", (*visit).apiChangeTask},
	{http.MethodGet, "plans", auth.View, "", (*visit).apiPlans},
}

// sentCase is a case as the API writes it.
type sentCase struct {
	Number string `json:"number"`
	store.Case
	Ready bool `json:"ready_to_close"`
}

func newSentCase(item store.Case) sentCase { return sentCase{item.Number(), item, item.Ready()} }

func (visit *visit) apiCases() error {
	if err := visit.known("status", "priority", "team", "owner", "finding", "q", "limit", "cursor"); err != nil {
		return err
	}
	values := visit.r.URL.Query()
	for _, status := range values["status"] {
		if !slices.Contains(store.CaseStatuses, status) {
			return refuse(http.StatusBadRequest, "The status must be one of: %s.", strings.Join(store.CaseStatuses, ", "))
		}
	}
	size, err := visit.pageSize()
	if err != nil {
		return err
	}
	filter := store.CaseFilter{Access: visit.caseAccess(auth.View), Statuses: values["status"], Priority: values.Get("priority"), Team: values.Get("team"), Person: values.Get("owner"), Finding: values.Get("finding"), Search: values.Get("q"), Limit: size + 1}
	if filter.Before, err = visit.numberCursor(); err != nil {
		return err
	}
	cases, err := visit.database.Cases(visit.ctx(), filter)
	if err != nil {
		return err
	}
	answer, items := list{}, []sentCase{}
	if len(cases) > size {
		cases = cases[:size]
		answer.Next = strconv.FormatInt(cases[size-1].ID, 10)
	}
	for _, item := range cases {
		items = append(items, newSentCase(item))
	}
	answer.Data = items
	return visit.json(http.StatusOK, answer)
}

// sendCase answers with a case and everything in it. Findings that the key
// cannot see are only counted.
func (visit *visit) sendCase(status int, id int64) error {
	item, err := visit.database.Case(visit.ctx(), visit.caseAccess(auth.View), id)
	if err != nil {
		return err
	}
	ids, err := visit.database.CaseFindings(visit.ctx(), id)
	if err != nil {
		return err
	}
	visible := []string{}
	if len(ids) > 0 {
		page := store.Page{Sort: "severity", Limit: maximumPage}
		for {
			findings, next, err := visit.database.Findings(visit.ctx(), store.FindingQuery{Access: visit.access(), IDs: ids, Now: visit.now}, page)
			if err != nil {
				return err
			}
			for _, finding := range findings {
				visible = append(visible, finding.ID)
			}
			if next == "" {
				break
			}
			page.After = next
		}
	}
	assets, err := visit.database.CaseAssets(visit.ctx(), id, visit.access())
	if err != nil {
		return err
	}
	tasks, err := visit.database.CaseTasks(visit.ctx(), id)
	if err != nil {
		return err
	}
	notes, err := visit.database.CaseNotes(visit.ctx(), id)
	if err != nil {
		return err
	}
	events, err := visit.database.CaseEvents(visit.ctx(), id)
	if err != nil {
		return err
	}
	visit.w.Header().Set("ETag", etag(item.Version))
	return visit.json(status, struct {
		sentCase
		FindingIDs []string          `json:"finding_ids"`
		Hidden     int               `json:"hidden_findings"`
		Assets     []store.CaseAsset `json:"assets"`
		Plan       []store.CaseTask  `json:"plan"`
		Notes      []store.CaseNote  `json:"notes"`
		Events     []store.CaseEvent `json:"events"`
	}{newSentCase(item), visible, len(ids) - len(visible), assets, tasks, notes, events})
}

func (visit *visit) apiCase() error {
	if err := visit.known(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	return visit.sendCase(http.StatusOK, id)
}

func (visit *visit) apiCreateCase() error {
	var sent struct {
		Title    string    `json:"title"`
		Summary  string    `json:"summary"`
		Priority string    `json:"priority"`
		Owner    string    `json:"owner"`
		Team     string    `json:"team"`
		Due      time.Time `json:"due_at"`
		Watchers []string  `json:"watchers"`
		Findings []string  `json:"finding_ids"`
		Plan     int64     `json:"plan_id"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	id, err := visit.openCase(store.Case{Title: sent.Title, Summary: sent.Summary, Priority: sent.Priority, Owner: sent.Owner, Team: sent.Team, Due: sent.Due, Watchers: sent.Watchers}, sent.Findings, sent.Plan)
	if err != nil {
		return err
	}
	visit.w.Header().Set("Location", apiPrefix+"cases/"+strconv.FormatInt(id, 10))
	return visit.sendCase(http.StatusCreated, id)
}

func (visit *visit) apiChangeCase() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	var sent struct {
		Title       *string `json:"title"`
		Summary     *string `json:"summary"`
		Priority    *string `json:"priority"`
		Status      *string `json:"status"`
		Resolution  *string `json:"resolution"`
		Explanation *string `json:"explanation"`
		Owner       *string `json:"owner"`
		Team        *string `json:"team"`
		// Due is a time, or an empty text for no date.
		Due      *string   `json:"due_at"`
		Watchers *[]string `json:"watchers"`
		Confirm  bool      `json:"confirm"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	change := work.CaseChange{Title: sent.Title, Summary: sent.Summary, Priority: sent.Priority, Status: sent.Status, Resolution: sent.Resolution, Explanation: sent.Explanation, Owner: sent.Owner, Team: sent.Team, Watchers: sent.Watchers, Confirm: sent.Confirm, Version: version}
	if sent.Due != nil {
		change.Due = &time.Time{}
		if *sent.Due != "" {
			due, err := time.Parse(time.RFC3339, *sent.Due)
			if err != nil {
				return refuse(http.StatusBadRequest, "The due date is a time such as 2026-01-31T12:00:00Z, or an empty text.")
			}
			change.Due = &due
		}
	}
	if _, err := visit.changeCase(id, change); err != nil {
		return err
	}
	return visit.sendCase(http.StatusOK, id)
}

func (visit *visit) apiAddToCase() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	var sent struct {
		IDs []string `json:"ids"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	added, err := visit.addToCase(id, sent.IDs)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, map[string]int{"added": added})
}

func (visit *visit) apiCaseNote() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	var sent struct {
		Text string `json:"text"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	if err := visit.writeNote(id, 0, sent.Text); err != nil {
		return err
	}
	return visit.sendCase(http.StatusCreated, id)
}

func (visit *visit) sendTask(status int, id, task int64) error {
	item, err := visit.caseTask(id, task)
	if err != nil {
		return err
	}
	visit.w.Header().Set("ETag", etag(item.Version))
	return visit.json(status, item)
}

func (visit *visit) apiAddTask() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	var sent struct {
		Phase     string `json:"phase"`
		Title     string `json:"title"`
		Owner     string `json:"owner"`
		NeedsNote bool   `json:"needs_note"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	task, err := visit.addTask(id, store.CaseTask{Phase: sent.Phase, Title: sent.Title, Owner: sent.Owner, NeedsNote: sent.NeedsNote})
	if err != nil {
		return err
	}
	return visit.sendTask(http.StatusCreated, id, task)
}

func (visit *visit) apiChangeTask() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	number, err := visit.pathID("task")
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	var sent struct {
		Status *string `json:"status"`
		Owner  *string `json:"owner"`
		Note   *string `json:"note"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	task, err := visit.caseTask(id, number)
	if err != nil {
		return err
	}
	task.Version = version
	for _, field := range []struct{ target, value *string }{{&task.Status, sent.Status}, {&task.Owner, sent.Owner}, {&task.Note, sent.Note}} {
		if field.value != nil {
			*field.target = *field.value
		}
	}
	if err := visit.changeTask(id, task); err != nil {
		return err
	}
	return visit.sendTask(http.StatusOK, id, number)
}

func (visit *visit) apiPlans() error {
	if err := visit.known(); err != nil {
		return err
	}
	plans, err := visit.database.Plans(visit.ctx())
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, list{Data: plans})
}
