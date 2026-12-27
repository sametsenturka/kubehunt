package web

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

const (
	caseRows      = 50
	boardClosed   = 10
	boardCards    = 200
	caseTableRows = 100
)

// caseURL is the address that opens a case with findings.
func caseURL(ids ...string) string { return "/cases/new?" + url.Values{"id": ids}.Encode() }

func caseLink(id int64) string { return "/cases/" + strconv.FormatInt(id, 10) }

// caseAccess returns the cases that the person can use with a permission. A
// role for a namespace or a team covers the cases of its teams.
func (visit *visit) caseAccess(permission auth.Permission) store.CaseAccess {
	access := visit.who.Access(permission)
	result := store.CaseAccess{All: access.All, Username: visit.who.Username, Teams: slices.Clone(visit.who.Teams)}
	for _, grant := range access.Grants {
		result.Teams = append(result.Teams, grant.Teams...)
	}
	return result
}

func (visit *visit) caser() work.Caser {
	return work.Caser{Name: visit.who.Actor.Name, Cases: visit.caseAccess(auth.Triage), Findings: visit.who.Access(auth.Triage)}
}

// caseDue is the due date of a case as a text with an icon.
func caseDue(item store.Case, now time.Time) dueView {
	switch {
	case item.Due.IsZero():
		return dueView{}
	case item.Status == store.CaseClosed:
		return dueView{Icon: "clock", Text: item.Due.Format("2 Jan 2006"), State: store.DueNone}
	case item.Late(now):
		return dueView{Icon: "late", Text: span(now.Sub(item.Due)) + " past", State: store.DueLate}
	}
	state := store.DueOnTime
	if item.Due.Sub(now) < 72*time.Hour {
		state = store.DueSoon
	}
	return dueView{Icon: "clock", Text: span(item.Due.Sub(now)) + " left", State: state}
}

// caseEventText describes one step in the timeline of a case.
func caseEventText(event store.CaseEvent) string {
	day := func(text string) string {
		if at, err := time.Parse(time.RFC3339, text); err == nil {
			return at.Format("2 Jan 2006")
		}
		return "no date"
	}
	number := func(one string) string {
		count, _ := strconv.Atoi(event.After)
		return plural(count, one)
	}
	switch event.Type {
	case work.CaseCreated:
		return "Opened the case"
	case work.CaseFindingsAdded:
		return "Added " + number("finding")
	case work.CaseFindingRemoved:
		return "Removed a finding"
	case work.CaseAssetAdded:
		return "Added an object"
	case work.CaseAssetRemoved:
		return "Removed an object"
	case work.CaseNoteEdited:
		return "Edited a note"
	case work.CaseTaskAdded:
		return "Added the task " + event.After
	case work.CaseTaskChanged:
		return "Moved the task " + event.Before + " to " + strings.ToLower(valueLabel("case_status", event.After))
	case work.CasePlanAdded:
		return "Added the plan " + event.After
	case "status":
		status, rest, _ := strings.Cut(event.After, ": ")
		if status == store.CaseClosed {
			resolution, explanation, _ := strings.Cut(rest, ": ")
			return "Closed the case (" + strings.ToLower(valueLabel("resolution", resolution)) + "): " + explanation
		}
		return "Changed the status from " + valueLabel("case_status", event.Before) + " to " + valueLabel("case_status", status)
	case "due":
		return "Moved the due date from " + day(event.Before) + " to " + day(event.After)
	case "summary":
		return "Changed the summary"
	case "owner":
		return "Changed the owner from " + valueLabel("assignee", event.Before) + " to " + valueLabel("assignee", event.After)
	case "team":
		return "Changed the team from " + valueLabel("team", event.Before) + " to " + valueLabel("team", event.After)
	}
	return "Changed the " + event.Type + " from " + event.Before + " to " + event.After
}

type caseCard struct {
	store.Case
	Frame pageData
	// Moves are the other states that the card can go to.
	Moves  []string
	Return string
}

type caseColumn struct {
	Status string
	Cards  []caseCard
	// More is set if the column shows only the newest cards.
	More bool
}

type casesView struct {
	framed
	Views    []sortLink
	Displays []sortLink
	Board    bool
	Columns  []caseColumn
	Cases    []store.Case
	Total    int
	Older    string
	View     string
	Search   string
	Priority string
	CanWrite bool
	CanPlan  bool
}

// caseView is the filter behind each tab.
func (visit *visit) caseView(name string) (store.CaseFilter, bool) {
	filter := store.CaseFilter{Access: visit.caseAccess(auth.View)}
	active := []string{store.CaseOpen, store.CaseInProgress, store.CaseWaiting}
	switch name {
	case "":
		filter.Statuses = active
	case "mine":
		filter.Statuses, filter.Person = active, visit.who.Username
		return filter, visit.who.Username != ""
	case "ready":
		filter.Ready = true
	case "closed":
		filter.Statuses = []string{store.CaseClosed}
	default:
		return filter, false
	}
	return filter, true
}

func (visit *visit) handleCases() error {
	address := parseQuery("/cases", visit.r.URL.Query(), "view", "as", "q", "priority", "before")
	view := &casesView{View: address.Get("view"), Board: address.Get("as") == "board", Search: address.Get("q"), Priority: address.Get("priority"), CanWrite: visit.who.Can(auth.Triage), CanPlan: visit.who.Can(auth.Configure)}
	plain := address.clone()
	plain.values.Del("before")
	filter, known := visit.caseView(view.View)
	if !known {
		return store.ErrNotFound
	}
	for _, item := range []struct{ name, label string }{{"", "Active"}, {"mine", "Mine"}, {"ready", "Ready to close"}, {"closed", "Closed"}} {
		counted, known := visit.caseView(item.name)
		if !known {
			continue
		}
		counted.Search, counted.Priority = view.Search, view.Priority
		count, err := visit.database.CountCases(visit.ctx(), counted)
		if err != nil {
			return err
		}
		if item.name == view.View {
			view.Total = count
		}
		view.Views = append(view.Views, sortLink{Label: fmt.Sprintf("%s %d", item.label, count), URL: plain.With("view", item.name), Active: item.name == view.View})
	}
	view.Displays = []sortLink{{Label: "Table", URL: plain.With("as", ""), Active: !view.Board}, {Label: "Board", URL: plain.With("as", "board"), Active: view.Board}}
	filter.Search, filter.Priority = view.Search, view.Priority
	if view.Board {
		if err := visit.caseBoard(view, filter, plain.String()); err != nil {
			return err
		}
	} else {
		filter.Before, _ = strconv.ParseInt(address.Get("before"), 10, 64)
		filter.Limit = caseRows + 1
		var err error
		if view.Cases, err = visit.database.Cases(visit.ctx(), filter); err != nil {
			return err
		}
		if len(view.Cases) > caseRows {
			view.Cases = view.Cases[:caseRows]
			view.Older = address.With("before", strconv.FormatInt(view.Cases[caseRows-1].ID, 10))
		}
	}
	return visit.show(page{name: "cases", title: "Cases", description: "Findings that people solve together, with a plan, notes, and one owner."}, view)
}

func (visit *visit) caseBoard(view *casesView, filter store.CaseFilter, address string) error {
	frame, writable := pageData{}, map[int64]bool{}
	if view.CanWrite {
		frame.CSRFToken = visit.who.CSRF
	}
	for _, status := range store.CaseStatuses {
		selected := filter
		if len(filter.Statuses) > 0 && !slices.Contains(filter.Statuses, status) && (status != store.CaseClosed || view.View == "mine") {
			continue
		}
		if view.View == "closed" && status != store.CaseClosed || view.View == "ready" && status == store.CaseClosed {
			continue
		}
		selected.Statuses, selected.Limit = []string{status}, boardCards+1
		if status == store.CaseClosed {
			selected.Limit = boardClosed + 1
		}
		cases, err := visit.database.Cases(visit.ctx(), selected)
		if err != nil {
			return err
		}
		if view.CanWrite {
			selected.Access = visit.caseAccess(auth.Triage)
			own, err := visit.database.Cases(visit.ctx(), selected)
			if err != nil {
				return err
			}
			for _, item := range own {
				writable[item.ID] = true
			}
		}
		column := caseColumn{Status: status, More: len(cases) == selected.Limit}
		if column.More {
			cases = cases[:selected.Limit-1]
		}
		// The most important card is on top.
		slices.SortStableFunc(cases, func(left, right store.Case) int { return cmp.Compare(left.Priority, right.Priority) })
		for _, item := range cases {
			card := caseCard{Case: item, Frame: frame, Return: address}
			if writable[item.ID] {
				card.Moves = caseMoves(status)
			}
			column.Cards = append(column.Cards, card)
		}
		view.Columns = append(view.Columns, column)
	}
	return nil
}

func caseMoves(status string) []string {
	return slices.DeleteFunc(slices.Clone(store.CaseStatuses), func(item string) bool { return item == status })
}

type newCaseView struct {
	framed
	IDs      []string
	Examples []store.Finding
	More     int
	Case     store.Case
	People   []string
	Owners   []string
	Plans    []store.Plan
	Existing []store.Case
}

// priorityOf suggests a priority from the worst finding.
func priorityOf(severity string) string {
	return cmp.Or(map[string]string{"critical": "P1", "high": "P2", "low": "P4", "info": "P5"}[severity], "P3")
}

func (visit *visit) handleNewCase() error {
	values := visit.r.URL.Query()
	view := &newCaseView{Case: store.Case{Priority: "P3"}}
	var err error
	if len(values["id"]) > 0 || values.Get("q") != "" {
		selection := store.FindingQuery{Access: visit.who.Access(auth.Triage), Now: visit.now}
		if ids := values["id"]; len(ids) > 0 {
			selection.IDs = ids
		} else {
			if selection.Query, err = query.Parse(store.FindingSchema, values.Get("q")); err != nil {
				return err
			}
			selection.Cluster = visit.cluster.filter()
		}
		findings, next, err := visit.database.Findings(visit.ctx(), selection, store.Page{Sort: "severity", Limit: work.Largest})
		if err != nil {
			return err
		}
		if next != "" {
			return refuse(http.StatusBadRequest, "One change can cover at most %d findings. Narrow the filter.", work.Largest)
		}
		if len(findings) == 0 {
			return refuse(http.StatusNotFound, "There is no finding that you can add to a case.")
		}
		view.suggest(findings, values.Get("id"), visit.now)
	}
	if view.People, err = visit.people(); err != nil {
		return err
	}
	if view.Owners, err = visit.teams(); err != nil {
		return err
	}
	if view.Plans, err = visit.database.Plans(visit.ctx()); err != nil {
		return err
	}
	if len(view.IDs) > 0 {
		filter := store.CaseFilter{Access: visit.caseAccess(auth.Triage), Statuses: []string{store.CaseOpen, store.CaseInProgress, store.CaseWaiting}, Limit: boardCards}
		if view.Existing, err = visit.database.Cases(visit.ctx(), filter); err != nil {
			return err
		}
	}
	title := "Open a case"
	if len(view.IDs) > 0 {
		title += " with " + plural(len(view.IDs), "finding")
	}
	return visit.show(page{name: "new-case", menu: "cases", title: title, description: "A case joins findings with a plan, an owner, and a timeline."}, view)
}

// suggest fills the form from the findings. The first one that was asked for
// gives the title, which is the path itself for an attack path.
func (view *newCaseView) suggest(findings []store.Finding, first string, now time.Time) {
	item := findings[0]
	view.Case.Priority, view.Case.Team = priorityOf(item.WorkingSeverity), item.Team
	oneRule, main := true, item
	for _, finding := range findings {
		view.IDs = append(view.IDs, finding.ID)
		oneRule = oneRule && finding.Rule == item.Rule
		if finding.ID == first {
			main = finding
		}
		if finding.Team != view.Case.Team {
			view.Case.Team = ""
		}
		if finding.State != store.StateResolved && finding.DueAt.After(now) && (view.Case.Due.IsZero() || finding.DueAt.Before(view.Case.Due)) {
			view.Case.Due = finding.DueAt
		}
	}
	if len(findings) == 1 || oneRule || main.Source == store.SourcePath {
		view.Case.Title = main.Title
		if len(findings) == 1 && main.Object != "" {
			view.Case.Title += " in " + main.Object
		}
		if title := []rune(view.Case.Title); len(title) > 200 {
			view.Case.Title = string(title[:200])
		}
	}
	view.Examples = findings[:min(len(findings), changeSamples)]
	view.More = len(findings) - len(view.Examples)
}

// caseForm reads the fields of a case.
func (visit *visit) caseForm() (store.Case, int64, error) {
	item := store.Case{Title: visit.form("title"), Summary: visit.form("summary"), Priority: visit.form("priority"), Owner: visit.form("owner"), Team: visit.form("team"), Watchers: visit.r.PostForm["watchers"]}
	if visit.form("due") != "" {
		due, err := visit.date("due")
		if err != nil {
			return item, 0, err
		}
		item.Due = due
	}
	plan, err := strconv.ParseInt(cmp.Or(visit.form("plan"), "0"), 10, 64)
	if err != nil {
		return item, 0, refuse(http.StatusBadRequest, "There is no such plan.")
	}
	return item, plan, nil
}

// openCase is the only way for people to create a case.
func (visit *visit) openCase(item store.Case, findings []string, plan int64) (int64, error) {
	var id int64
	changes := store.Changes{"title": set(item.Title), "priority": set(item.Priority), "assignee": set(item.Owner), "teams": set(item.Team), "count": set(len(findings))}
	return id, visit.changeNamed("case", func() string { return strconv.FormatInt(id, 10) }, changes, func(tx *store.Tx) (err error) {
		id, err = work.OpenCase(tx, visit.caser(), item, findings, plan)
		return err
	})
}

func (visit *visit) handleOpenCase() error {
	item, plan, err := visit.caseForm()
	if err != nil {
		return err
	}
	id, err := visit.openCase(item, visit.r.PostForm["id"], plan)
	if err != nil {
		return err
	}
	return visit.redirect(caseLink(id), "case")
}

func (visit *visit) addToCase(id int64, findings []string) (added int, err error) {
	return added, visit.changeCaseRecord(id, store.Changes{"count": set(len(findings))}, func(tx *store.Tx, person work.Caser) error {
		added, err = work.AddToCase(tx, person, id, findings)
		return err
	})
}

func (visit *visit) handleAddToCase() error {
	id, err := strconv.ParseInt(visit.form("case"), 10, 64)
	if err != nil {
		return refuse(http.StatusBadRequest, "Choose a case.")
	}
	if _, err := visit.addToCase(id, visit.r.PostForm["id"]); err != nil {
		return err
	}
	return visit.redirect(caseLink(id), "case_added")
}

// changeCaseRecord writes to a case together with its audit record.
func (visit *visit) changeCaseRecord(id int64, changes store.Changes, write func(*store.Tx, work.Caser) error) error {
	return visit.change("case", strconv.FormatInt(id, 10), changes, func(tx *store.Tx) error { return write(tx, visit.caser()) })
}

type taskView struct {
	store.CaseTask
	Case int64
	Edit bool
	// Moves are the next states.
	Moves  []string
	Frame  pageData
	People []string
}

type taskGroup struct {
	Phase string
	Tasks []taskView
}

// caseStep is a note or an event in the timeline.
type caseStep struct {
	At    time.Time
	Actor string
	Text  string
	Note  *store.CaseNote
	Own   bool
}

type caseDetail struct {
	framed
	store.Case
	Groups   []taskGroup
	Steps    []caseStep
	Linked   []store.Finding
	Hidden   int
	Rest     int
	Assets   []store.CaseAsset
	People   []string
	Owners   []string
	Plans    []store.Plan
	Clusters []store.Cluster
	DueDay   string
	Moves    []string
	// Edit is set if the person can change the case, and Closing shows the form
	// that ends it.
	CanWrite, Edit, Closing bool
}

// Watches reports whether a person watches the case.
func (detail caseDetail) Watches(name string) bool {
	return slices.ContainsFunc(detail.Watchers, func(item string) bool { return strings.EqualFold(item, name) })
}

// choices are the options of a select, with one that means nothing.
type choices struct {
	Empty, Chosen string
	Items         []string
}

func (visit *visit) handleCase() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	item, err := visit.database.Case(visit.ctx(), visit.caseAccess(auth.View), id)
	if err != nil {
		return err
	}
	view := &caseDetail{Case: item, Moves: caseMoves(item.Status)}
	if visit.who.Can(auth.Triage) {
		if _, err := visit.database.Case(visit.ctx(), visit.caseAccess(auth.Triage), id); err == nil {
			view.CanWrite = true
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	view.Edit = view.CanWrite && item.Status != store.CaseClosed
	view.Closing = view.Edit && visit.r.URL.Query().Has("close")
	if !item.Due.IsZero() {
		view.DueDay = item.Due.In(visit.zone).Format(time.DateOnly)
	}
	if view.CanWrite {
		if view.People, err = visit.people(); err != nil {
			return err
		}
		if item.Owner != "" && !slices.Contains(view.People, item.Owner) {
			view.People = append(view.People, item.Owner)
		}
		if view.Owners, err = visit.teams(); err != nil {
			return err
		}
		if item.Team != "" && !slices.Contains(view.Owners, item.Team) {
			view.Owners = append(view.Owners, item.Team)
		}
		if view.Plans, err = visit.database.Plans(visit.ctx()); err != nil {
			return err
		}
		if view.Clusters, err = visit.database.Clusters(visit.ctx()); err != nil {
			return err
		}
	}
	for _, read := range []func(*caseDetail) error{visit.caseLinked, visit.caseTasks, visit.caseTimeline} {
		if err := read(view); err != nil {
			return err
		}
	}
	return visit.show(page{name: "case", menu: "cases", title: item.Number() + " " + item.Title}, view)
}

// caseLinked lists the findings and objects that the person can see. The others
// are only counted.
func (visit *visit) caseLinked(view *caseDetail) error {
	ids, err := visit.database.CaseFindings(visit.ctx(), view.ID)
	if err != nil {
		return err
	}
	if len(ids) > 0 {
		selection := store.FindingQuery{Access: visit.access(), IDs: ids, Now: visit.now}
		visible, err := visit.database.CountFindings(visit.ctx(), selection)
		if err != nil {
			return err
		}
		if view.Linked, _, err = visit.database.Findings(visit.ctx(), selection, store.Page{Sort: "severity", Limit: caseTableRows}); err != nil {
			return err
		}
		view.Hidden, view.Rest = len(ids)-visible, visible-len(view.Linked)
	}
	view.Assets, err = visit.database.CaseAssets(visit.ctx(), view.ID, visit.access())
	return err
}

func (visit *visit) caseTasks(view *caseDetail) error {
	tasks, err := visit.database.CaseTasks(visit.ctx(), view.ID)
	if err != nil {
		return err
	}
	frame := pageData{CSRFToken: visit.who.CSRF}
	for _, task := range tasks {
		row := taskView{CaseTask: task, Case: view.ID, Edit: view.Edit, Frame: frame, People: view.People}
		if task.Owner != "" && !slices.Contains(row.People, task.Owner) {
			row.People = append(slices.Clone(row.People), task.Owner)
		}
		index := slices.IndexFunc(view.Groups, func(group taskGroup) bool { return group.Phase == task.Phase })
		if index < 0 {
			index = len(view.Groups)
			view.Groups = append(view.Groups, taskGroup{Phase: task.Phase})
		}
		view.Groups[index].Tasks = append(view.Groups[index].Tasks, row)
	}
	return nil
}

// caseTimeline joins notes and events, the newest first.
func (visit *visit) caseTimeline(view *caseDetail) error {
	events, err := visit.database.CaseEvents(visit.ctx(), view.ID)
	if err != nil {
		return err
	}
	notes, err := visit.database.CaseNotes(visit.ctx(), view.ID)
	if err != nil {
		return err
	}
	for _, event := range events {
		if event.Type != work.CaseNoteAdded {
			view.Steps = append(view.Steps, caseStep{At: event.At, Actor: event.Actor, Text: caseEventText(event)})
		}
	}
	for index := range notes {
		note := &notes[index]
		written := note.At
		if len(note.Earlier) > 0 {
			written = note.Earlier[0].At
		}
		view.Steps = append(view.Steps, caseStep{At: written, Actor: note.Actor, Note: note, Own: view.CanWrite && strings.EqualFold(note.Actor, visit.who.Actor.Name)})
	}
	slices.SortStableFunc(view.Steps, func(left, right caseStep) int { return left.At.Compare(right.At) })
	slices.Reverse(view.Steps)
	return nil
}

// conflictRow is one field that somebody else changed in the meantime.
type conflictRow struct{ Label, Now, Mine string }

type conflictView struct {
	framed
	Rows   []conflictRow
	Fields []conflictRow // Label is the name of the field, and Mine its value.
	Action string
	Back   string
}

// showConflict answers a change of an older version with both texts, so that no
// work is lost.
func (visit *visit) showConflict(name string, version int, back string, rows []conflictRow) error {
	view := &conflictView{Action: visit.r.URL.Path, Back: back, Rows: slices.DeleteFunc(rows, func(row conflictRow) bool { return row.Now == row.Mine })}
	for field, values := range visit.r.PostForm {
		if field == "csrf_token" || field == "version" {
			continue
		}
		for _, value := range values {
			view.Fields = append(view.Fields, conflictRow{Label: field, Mine: value})
		}
	}
	slices.SortStableFunc(view.Fields, func(left, right conflictRow) int { return cmp.Compare(left.Label, right.Label) })
	view.Fields = append(view.Fields, conflictRow{Label: "version", Mine: strconv.Itoa(version)})
	data := visit.shell(page{name: "conflict", menu: "cases", title: "Someone else was faster", description: name + " changed after you opened it. Nothing of yours is saved yet."})
	view.setFrame(data)
	data.Content = view
	visit.write(http.StatusConflict, "index.html", data)
	return nil
}

// caseChange reads only the fields that the person changed in the form.
func (visit *visit) caseChange() (work.CaseChange, error) {
	form := visit.r.PostForm
	optional := func(name string) *string {
		if value := visit.form(name); form.Has(name) && !(form.Has("was_"+name) && value == visit.form("was_"+name)) {
			return &value
		}
		return nil
	}
	change := work.CaseChange{Title: optional("title"), Summary: optional("summary"), Priority: optional("priority"), Status: optional("status"), Resolution: optional("resolution"), Explanation: optional("explanation"), Owner: optional("owner"), Team: optional("team"), Confirm: visit.form("confirm") == "yes"}
	change.Version, _ = strconv.Atoi(visit.form("version"))
	if due := optional("due"); due != nil {
		change.Due = &time.Time{}
		if *due != "" {
			at, err := visit.date("due")
			if err != nil {
				return change, err
			}
			change.Due = &at
		}
	}
	if form.Has("set_watchers") {
		names := form["watchers"]
		change.Watchers = &names
	}
	return change, nil
}

// changeCase is the only way for people to change the fields of a case.
func (visit *visit) changeCase(id int64, change work.CaseChange) (store.Case, error) {
	changes := store.Changes{}
	for name, value := range map[string]*string{"title": change.Title, "priority": change.Priority, "status": change.Status, "resolution": change.Resolution, "assignee": change.Owner, "teams": change.Team} {
		if value != nil {
			changes[name] = set(*value)
		}
	}
	if change.Due != nil {
		changes["due_at"] = set(stampOf(*change.Due))
	}
	var item store.Case
	return item, visit.changeCaseRecord(id, changes, func(tx *store.Tx, person work.Caser) (err error) {
		item, err = work.ChangeCase(tx, person, id, change)
		return err
	})
}

func (visit *visit) handleChangeCase() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	change, err := visit.caseChange()
	if err != nil {
		return err
	}
	_, err = visit.changeCase(id, change)
	if errors.Is(err, store.ErrConflict) {
		return visit.caseConflict(id, change)
	}
	if err != nil {
		return err
	}
	message := "saved"
	if change.Status != nil {
		message = "moved"
	}
	back := caseLink(id)
	if _, err := visit.database.Case(visit.ctx(), visit.caseAccess(auth.View), id); errors.Is(err, store.ErrNotFound) {
		back = "/cases" // The new team or owner took it out of sight.
	}
	return visit.back(back, message, 0)
}

func (visit *visit) caseConflict(id int64, change work.CaseChange) error {
	now, err := visit.database.Case(visit.ctx(), visit.caseAccess(auth.Triage), id)
	if err != nil {
		return err
	}
	var rows []conflictRow
	for _, field := range []struct {
		label, kind, now string
		mine             *string
	}{{"Title", "", now.Title, change.Title}, {"Summary", "", now.Summary, change.Summary}, {"Priority", "", now.Priority, change.Priority}, {"Status", "case_status", now.Status, change.Status}, {"Owner", "assignee", now.Owner, change.Owner}, {"Team", "team", now.Team, change.Team}} {
		if field.mine != nil {
			rows = append(rows, conflictRow{field.label, valueLabel(field.kind, field.now), valueLabel(field.kind, *field.mine)})
		}
	}
	if change.Due != nil {
		day := func(at time.Time) string {
			if at.IsZero() {
				return "No date"
			}
			return at.In(visit.zone).Format("2 Jan 2006")
		}
		rows = append(rows, conflictRow{"Due date", day(now.Due), day(*change.Due)})
	}
	if change.Watchers != nil {
		rows = append(rows, conflictRow{"Watchers", strings.Join(now.Watchers, ", "), strings.Join(*change.Watchers, ", ")})
	}
	return visit.showConflict(now.Number(), now.Version, caseLink(id), rows)
}

func (visit *visit) writeNote(id, note int64, text string) error {
	return visit.changeCaseRecord(id, nil, func(tx *store.Tx, person work.Caser) error { return work.WriteNote(tx, person, id, note, text) })
}

func (visit *visit) handleCaseNote() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	note, err := strconv.ParseInt(cmp.Or(visit.form("note"), "0"), 10, 64)
	if err != nil {
		return store.ErrNotFound
	}
	if err := visit.writeNote(id, note, visit.form("text")); err != nil {
		return err
	}
	return visit.redirect(caseLink(id), "noted")
}

func (visit *visit) addTask(id int64, task store.CaseTask) (added int64, err error) {
	return added, visit.changeCaseRecord(id, store.Changes{"name": set(task.Title), "assignee": set(task.Owner)}, func(tx *store.Tx, person work.Caser) error {
		added, err = work.AddTask(tx, person, id, task)
		return err
	})
}

func (visit *visit) handleAddTask() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if _, err := visit.addTask(id, store.CaseTask{Phase: visit.form("phase"), Title: visit.form("title"), Owner: visit.form("owner"), NeedsNote: visit.form("needs_note") == "yes"}); err != nil {
		return err
	}
	return visit.redirect(caseLink(id), "saved")
}

func (visit *visit) changeTask(id int64, task store.CaseTask) error {
	return visit.changeCaseRecord(id, store.Changes{"status": set(task.Status), "assignee": set(task.Owner)}, func(tx *store.Tx, person work.Caser) error { return work.ChangeTask(tx, person, id, task) })
}

// caseTask returns one task of a case that the person can see.
func (visit *visit) caseTask(id, task int64) (store.CaseTask, error) {
	if _, err := visit.database.Case(visit.ctx(), visit.caseAccess(auth.View), id); err != nil {
		return store.CaseTask{}, err
	}
	tasks, err := visit.database.CaseTasks(visit.ctx(), id)
	if err != nil {
		return store.CaseTask{}, err
	}
	index := slices.IndexFunc(tasks, func(item store.CaseTask) bool { return item.ID == task })
	if index < 0 {
		return store.CaseTask{}, store.ErrNotFound
	}
	return tasks[index], nil
}

func (visit *visit) handleChangeTask() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	number, err := visit.pathID("task")
	if err != nil {
		return err
	}
	task := store.CaseTask{ID: number, Status: visit.form("status"), Owner: visit.form("owner"), Note: visit.form("note")}
	task.Version, _ = strconv.Atoi(visit.form("version"))
	err = visit.changeTask(id, task)
	if errors.Is(err, store.ErrConflict) {
		now, err := visit.caseTask(id, number)
		if err != nil {
			return err
		}
		return visit.showConflict("This task", now.Version, caseLink(id), []conflictRow{
			{"Status", valueLabel("case_status", now.Status), valueLabel("case_status", task.Status)}, {"Owner", valueLabel("assignee", now.Owner), valueLabel("assignee", task.Owner)}, {"Note", now.Note, task.Note},
		})
	}
	if err != nil {
		return err
	}
	return visit.redirect(caseLink(id), "saved")
}

func (visit *visit) handleAddPlan() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	plan, err := strconv.ParseInt(visit.form("plan"), 10, 64)
	if err != nil {
		return refuse(http.StatusBadRequest, "Choose a plan.")
	}
	if err := visit.changeCaseRecord(id, nil, func(tx *store.Tx, person work.Caser) error { return work.AddPlan(tx, person, id, plan) }); err != nil {
		return err
	}
	return visit.redirect(caseLink(id), "planned")
}

func (visit *visit) handleRemoveFinding() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.changeCaseRecord(id, store.Changes{"count": set(1)}, func(tx *store.Tx, person work.Caser) error {
		return work.RemoveFromCase(tx, person, id, visit.form("finding"))
	}); err != nil {
		return err
	}
	return visit.redirect(caseLink(id), "saved")
}

func (visit *visit) handleCaseAsset() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	object := visit.form("object")
	if err := visit.changeCaseRecord(id, store.Changes{"resource": set(object)}, func(tx *store.Tx, person work.Caser) error {
		return work.ChangeAsset(tx, person, id, visit.form("cluster"), object, visit.form("remove") != "yes")
	}); err != nil {
		return err
	}
	return visit.redirect(caseLink(id), "saved")
}

type plansView struct {
	framed
	Plans []store.Plan
}

func (visit *visit) handlePlans() error {
	plans, err := visit.database.Plans(visit.ctx())
	if err != nil {
		return err
	}
	return visit.show(page{name: "plans", menu: "cases", title: "Response plans", description: "Templates for the tasks of a case. A case gets its own copy, so a change here never changes a case."}, &plansView{Plans: plans})
}

type planView struct {
	framed
	store.Plan
}

func (visit *visit) handlePlan() error {
	view := &planView{}
	title := "New plan"
	if visit.r.PathValue("id") != "" {
		id, err := visit.pathID("id")
		if err != nil {
			return err
		}
		if view.Plan, err = visit.database.Plan(visit.ctx(), id); err != nil {
			return err
		}
		title = view.Name
	}
	for range emptyRows {
		view.Tasks = append(view.Tasks, store.PlanTask{})
	}
	return visit.show(page{name: "plan", menu: "cases", title: title, description: "The tasks appear in this order. An empty title removes a row."}, view)
}

func (visit *visit) handleSavePlan() error {
	form := visit.r.PostForm
	plan := store.Plan{Name: visit.form("name"), Description: visit.form("description"), UpdatedBy: visit.who.Actor.Name}
	plan.Version, _ = strconv.Atoi(visit.form("version"))
	phases, titles, notes := form["phase"], form["task"], form["needs_note"]
	if len(phases) != len(titles) || len(notes) != len(titles) {
		return refuse(http.StatusBadRequest, "Every task needs a phase, a title, and a choice about the note.")
	}
	for index, title := range titles {
		if title = strings.TrimSpace(title); title != "" {
			plan.Tasks = append(plan.Tasks, store.PlanTask{Phase: strings.TrimSpace(phases[index]), Title: title, NeedsNote: notes[index] == "yes"})
		}
	}
	if visit.r.PathValue("id") != "" {
		id, err := visit.pathID("id")
		if err != nil {
			return err
		}
		plan.ID = id
	}
	err := visit.changeNamed("plan", func() string { return strconv.FormatInt(plan.ID, 10) }, store.Changes{"name": set(plan.Name), "count": set(len(plan.Tasks))}, func(tx *store.Tx) (err error) {
		plan.ID, err = work.SavePlan(tx, plan)
		return err
	})
	if err != nil {
		return err
	}
	return visit.redirect("/plans", "saved")
}

func (visit *visit) handleDeletePlan() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	plan, err := visit.database.Plan(visit.ctx(), id)
	if err != nil {
		return err
	}
	if err := visit.change("plan", strconv.FormatInt(id, 10), store.Changes{"name": store.Change{Before: plan.Name}}, func(tx *store.Tx) error { return tx.DeletePlan(id) }); err != nil {
		return err
	}
	return visit.redirect("/plans", "deleted")
}
