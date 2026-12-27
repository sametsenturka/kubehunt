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
	// unchanged is the choice of a form that leaves a field as it is.
	unchanged     = "="
	changeSamples = 5
	exampleRows   = 5
)

// dueView is the target of a finding as a text with an icon, so that the color
// never carries the meaning alone.
type dueView struct {
	State, Icon, Text string
	At                time.Time
}

func newDue(item store.Finding, now time.Time) dueView {
	view := dueView{State: item.DueState, At: item.DueAt, Icon: "clock"}
	switch item.DueState {
	case store.DueLate:
		view.Icon, view.Text = "late", span(now.Sub(item.DueAt))+" past"
	case store.DueSoon, store.DueOnTime:
		view.Text = span(item.DueAt.Sub(now)) + " left"
	case store.DuePaused:
		view.Icon, view.Text = "pause", "Paused, "+span(item.DueLeft)+" left"
		if item.DueLeft < 0 {
			view.Text = "Paused, " + span(-item.DueLeft) + " past"
		}
	case store.DueWaiting:
		view.Text = "Waiting for a fix"
	default:
		view.Icon, view.Text = "", ""
	}
	return view
}

func span(value time.Duration) string {
	switch {
	case value >= 24*time.Hour:
		return plural(int(value/(24*time.Hour)), "day")
	case value >= time.Hour:
		return plural(int(value/time.Hour), "hour")
	}
	return "less than an hour"
}

func stampOf(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.UTC().Format(time.RFC3339)
}

// eventText describes one step in the history of a finding.
func eventText(event store.FindingEvent) string {
	from := func(field string) string {
		return " from " + valueLabel(field, event.Before) + " to " + valueLabel(field, event.After)
	}
	day := func(text string) string {
		if at, err := time.Parse(time.RFC3339, text); err == nil {
			return at.Format("2 Jan 2006")
		}
		return map[string]string{"": "no date", "policy": "the date of the policy"}[text]
	}
	switch event.Type {
	case store.EventOpened:
		return "Found"
	case store.EventResolved:
		return "Resolved"
	case store.EventRetired:
		return "Closed, because the rule was turned off"
	case store.EventReopened:
		return "Came back"
	case store.EventSeverityChanged:
		return "Severity changed from " + event.Before + " to " + event.After
	case work.EventStatus:
		return "Status changed" + from("status")
	case work.EventDisposition:
		return "Disposition changed" + from("disposition")
	case work.EventAssigned:
		if event.After == "" {
			return "No longer assigned to " + event.Before
		}
		return "Assigned to " + event.After
	case work.EventTeam:
		if event.After == "" {
			return "No longer assigned to the team " + event.Before
		}
		return "Assigned to the team " + event.After
	case work.EventDue:
		return "Due date moved from " + day(event.Before) + " to " + day(event.After)
	case work.EventMuted:
		reason, note, _ := strings.Cut(event.After, ": ")
		reason, until, _ := strings.Cut(reason, " until ")
		return "Muted until " + day(until) + " (" + strings.ToLower(valueLabel("mute_reason", reason)) + "): " + note
	case work.EventUnmuted:
		return "Unmuted"
	case work.EventMuteEnded:
		return "The mute ended, and the finding is back on the lists"
	case work.EventNote:
		return "Note added"
	case work.EventTagged:
		return "Tag " + event.After + " added"
	case work.EventUntagged:
		return "Tag " + event.Before + " removed"
	case work.EventSeverity:
		return "Working severity changed from " + event.Before + " to " + event.After
	case work.EventInbox:
		if event.After == "remove" {
			return "Taken out of the inbox"
		}
		return "Put into the inbox"
	case work.EventNotFixed:
		return "Still found after it was marked as done"
	case work.EventUndone:
		return "The last change was undone"
	}
	return capitalize(strings.ReplaceAll(event.Type, "_", " "))
}

type undoView struct {
	ID    int64
	Count int
}

// undo offers to take back the change that the person just made.
func (visit *visit) undo() *undoView {
	id, err := strconv.ParseInt(visit.r.URL.Query().Get("undo"), 10, 64)
	if err != nil {
		return nil
	}
	item, err := visit.database.TriageChange(visit.ctx(), id)
	if err != nil || item.UserID != visit.who.UserID || !item.UndoneAt.IsZero() || visit.now.Sub(item.At) > work.UndoTime {
		return nil
	}
	return &undoView{item.ID, item.Count}
}

func (visit *visit) person() work.Person {
	return work.Person{UserID: visit.who.UserID, Name: visit.who.Actor.Name, Access: visit.who.Access(auth.Triage)}
}

// people returns who can see all the findings, so that they can be assigned.
func (visit *visit) people(findings ...store.Finding) ([]string, error) {
	users, err := visit.database.Users(visit.ctx())
	if err != nil {
		return nil, err
	}
	groups, err := visit.database.GroupBindings(visit.ctx())
	if err != nil {
		return nil, err
	}
	directory := work.NewDirectory(users, groups)
	var names []string
	for _, user := range users {
		if !slices.ContainsFunc(findings, func(item store.Finding) bool { return !directory.See(user.Username, item) }) {
			names = append(names, user.Username)
		}
	}
	return names, nil
}

// teams joins the teams of KubeHunt with the owners from labels that the person
// can see.
func (visit *visit) teams() ([]string, error) {
	counts, err := visit.database.FindingFacet(visit.ctx(), store.FindingQuery{Access: visit.access(), Now: visit.now}, "team")
	if err != nil {
		return nil, err
	}
	var names []string
	if visit.access().All {
		teams, err := visit.database.Teams(visit.ctx())
		if err != nil {
			return nil, err
		}
		for _, team := range teams {
			names = append(names, team.Name)
		}
	}
	names = append(names, visit.who.Teams...)
	for _, count := range counts {
		if count.Value != "" {
			names = append(names, count.Value)
		}
	}
	slices.SortFunc(names, func(left, right string) int {
		return cmp.Or(cmp.Compare(strings.ToLower(left), strings.ToLower(right)), cmp.Compare(left, right))
	})
	return slices.CompactFunc(names, strings.EqualFold), nil
}

// triage adds what the panel needs for the work on a finding.
func (explorer explorer) triage(detail *findingDetail) (err error) {
	item := detail.Finding
	if detail.Decisions, err = explorer.database.FindingDecisions(explorer.ctx(), item.ID); err != nil {
		return err
	}
	if detail.Notes, err = explorer.database.Notes(explorer.ctx(), item.ID); err != nil {
		return err
	}
	detail.CanTriage = explorer.who.Can(auth.Triage) && explorer.who.Access(auth.Triage).Allows(item.Namespace, item.Team)
	if !detail.CanTriage {
		return nil
	}
	detail.CSRFToken = explorer.who.CSRF
	back := explorer.r.URL.Query()
	back.Del("done")
	back.Del("undo")
	detail.Return = pageQuery{path: explorer.r.URL.Path, values: back}.String()
	detail.Today, detail.Latest = explorer.now.AddDate(0, 0, 1).Format(time.DateOnly), explorer.now.AddDate(1, 0, 0).Format(time.DateOnly)
	if detail.People, err = explorer.people(item); err != nil {
		return err
	}
	if item.Assignee != "" && !slices.Contains(detail.People, item.Assignee) {
		detail.People = append(detail.People, item.Assignee)
	}
	if detail.Owners, err = explorer.teams(); err != nil {
		return err
	}
	if item.AssignedTeam != "" && !slices.Contains(detail.Owners, item.AssignedTeam) {
		detail.Owners = append(detail.Owners, item.AssignedTeam)
	}
	return nil
}

// DecidedBy returns the automation rule that decided a field, or an empty text.
func (detail findingDetail) DecidedBy(field string) string {
	if decision := detail.Decisions[field]; decision.Rule != 0 {
		return decision.Actor
	}
	return ""
}

func (detail findingDetail) Statuses() []string     { return store.Statuses }
func (detail findingDetail) Dispositions() []string { return store.Dispositions }
func (detail findingDetail) Reasons() []string      { return store.MuteReasons }

// date reads a day from a form. The end of the day counts.
func (visit *visit) date(name string) (time.Time, error) {
	day, err := time.ParseInLocation(time.DateOnly, visit.form(name), visit.zone)
	if err != nil {
		return day, refuse(http.StatusBadRequest, "Enter a date such as 2026-01-31.")
	}
	return day.AddDate(0, 0, 1).Add(-time.Second), nil
}

// changeForm reads what the person wants to change.
func (visit *visit) changeForm() (work.Change, error) {
	var change work.Change
	// A form sends the old value too. A field that did not change is no decision
	// of the person, so a rule can still set it.
	optional := func(name string) *string {
		if value := visit.form(name); visit.r.PostForm.Has(name) && value != unchanged && !(visit.r.PostForm.Has("was_"+name) && value == visit.form("was_"+name)) {
			return &value
		}
		return nil
	}
	change.Status, change.Disposition, change.Assignee, change.Team = optional("status"), optional("disposition"), optional("assignee"), optional("team")
	change.Unmute, change.Note = visit.form("unmute") == "yes", visit.form("note")
	change.Version, _ = strconv.Atoi(visit.form("version"))
	var err error
	if change.AddTags, err = words(visit.form("add_tags")); err != nil {
		return change, err
	}
	if change.RemoveTags, err = words(visit.form("remove_tags")); err != nil {
		return change, err
	}
	if visit.form("due_policy") == "yes" {
		change.Due = &time.Time{}
	} else if visit.form("due") != "" {
		due, err := visit.date("due")
		if err != nil {
			return change, err
		}
		change.Due = &due
	}
	if reason := visit.form("mute_reason"); reason != "" && reason != unchanged {
		change.Mute = &work.Mute{Reason: reason, Note: visit.form("mute_note")}
		if visit.form("mute_until") != "" {
			if change.Mute.Until, err = visit.date("mute_until"); err != nil {
				return change, err
			}
		}
	}
	return change, nil
}

// triageChanges lists the changed fields for the audit record. Notes stay out,
// because they can contain anything.
func triageChanges(change work.Change, count int) store.Changes {
	changes := store.Changes{"count": set(count)}
	for name, value := range map[string]*string{"status": change.Status, "disposition": change.Disposition, "assignee": change.Assignee, "teams": change.Team} {
		if value != nil {
			changes[name] = set(*value)
		}
	}
	if change.Due != nil {
		changes["due_at"] = set(cmp.Or(stampOf(*change.Due), "policy"))
	}
	if change.Mute != nil {
		changes["reason"], changes["until"], changes["muted"] = set(change.Mute.Reason), set(stampOf(change.Mute.Until)), set(true)
	}
	if change.Unmute {
		changes["muted"] = set(false)
	}
	if tags := append(slices.Clone(change.AddTags), change.RemoveTags...); len(tags) > 0 {
		changes["tags"] = store.Change{Before: change.RemoveTags, After: change.AddTags}
	}
	return changes
}

// applyChange is the only way for people to change findings.
func (visit *visit) applyChange(ids []string, change work.Change) (work.Result, error) {
	var result work.Result
	entity := func() string {
		if len(ids) == 1 {
			return ids[0]
		}
		return "change-" + strconv.FormatInt(result.ID, 10)
	}
	err := visit.changeNamed("finding", entity, triageChanges(change, len(ids)), func(tx *store.Tx) (err error) {
		result, err = work.Apply(tx, visit.person(), ids, change)
		return err
	})
	return result, err
}

func (visit *visit) handleTriage() error {
	change, err := visit.changeForm()
	if err != nil {
		return err
	}
	ids := visit.r.PostForm["id"]
	result, err := visit.applyChange(ids, change)
	if err != nil {
		return err
	}
	return visit.back("/findings", "changed", result.ID)
}

// back returns to the page that the form came from.
func (visit *visit) back(fallback, message string, undo int64) error {
	address := safePath(cmp.Or(visit.form("return"), fallback))
	parsed, err := url.Parse(address)
	if err != nil {
		return err
	}
	values := parsed.Query()
	values.Set("done", message)
	values.Del("undo")
	if undo != 0 {
		values.Set("undo", strconv.FormatInt(undo, 10))
	}
	return visit.redirect(parsed.Path+"?"+values.Encode(), "")
}

func (visit *visit) undoChange() (undone, skipped int, err error) {
	id, err := visit.pathID("id")
	if err != nil {
		return 0, 0, err
	}
	err = visit.change("finding", "change-"+visit.r.PathValue("id"), nil, func(tx *store.Tx) (err error) {
		undone, skipped, err = work.Undo(tx, visit.person(), id)
		return err
	})
	return undone, skipped, err
}

func (visit *visit) handleUndo() error {
	undone, skipped, err := visit.undoChange()
	if err != nil {
		return err
	}
	if undone == 0 {
		return refuse(http.StatusConflict, "Nothing was undone, because someone changed the findings again.")
	}
	if skipped > 0 {
		return visit.back("/findings", "undone_partly", 0)
	}
	return visit.back("/findings", "undone", 0)
}

// changeView is the page for one change of many findings.
type changeView struct {
	framed
	IDs      []string
	Counts   []store.Count
	Examples []store.Finding
	More     int
	Muted    int
	Resolved int
	Fields   findingDetail
	Back     string
}

func (visit *visit) handleChangePage() error {
	values := visit.r.URL.Query()
	selection := store.FindingQuery{Access: visit.who.Access(auth.Triage), Now: visit.now}
	view := &changeView{Back: "/findings"}
	if ids := values["id"]; len(ids) > 0 {
		selection.IDs = ids
	} else if values.Get("q") == "" {
		return visit.redirect("/findings", "")
	} else {
		parsed, err := query.Parse(store.FindingSchema, values.Get("q"))
		if err != nil {
			return err
		}
		selection.Query, selection.Cluster = parsed, visit.cluster.filter()
		view.Back = visit.link("/findings", "q", parsed.String())
	}
	findings, next, err := visit.database.Findings(visit.ctx(), selection, store.Page{Sort: "severity", Limit: work.Largest})
	if err != nil {
		return err
	}
	if next != "" {
		return refuse(http.StatusBadRequest, "One change can cover at most %d findings. Narrow the filter.", work.Largest)
	}
	if len(findings) == 0 {
		return refuse(http.StatusNotFound, "There is no finding that you can change.")
	}
	for _, item := range findings {
		view.IDs = append(view.IDs, item.ID)
		if item.Muted {
			view.Muted++
		}
		if item.State == store.StateResolved {
			view.Resolved++
		}
		index := slices.IndexFunc(view.Counts, func(count store.Count) bool { return count.Value == item.Severity })
		if index < 0 {
			view.Counts = append(view.Counts, store.Count{Value: item.Severity})
			index = len(view.Counts) - 1
		}
		view.Counts[index].Count++
	}
	view.Examples = findings[:min(len(findings), changeSamples)]
	view.More = len(findings) - len(view.Examples)
	view.Fields = findingDetail{Today: visit.now.AddDate(0, 0, 1).Format(time.DateOnly), Latest: visit.now.AddDate(1, 0, 0).Format(time.DateOnly)}
	if view.Fields.People, err = visit.people(findings...); err != nil {
		return err
	}
	if view.Fields.Owners, err = visit.teams(); err != nil {
		return err
	}
	return visit.show(page{name: "change", menu: "findings", title: "Change " + plural(len(findings), "finding"), description: "Fields that you leave alone keep their values. You can undo the change for ten minutes."}, view)
}

type inboxRow struct {
	*work.InboxItem
	URL, List, Change string
	Open              bool
	Position          int
}

type inboxView struct {
	framed
	Views []sortLink
	Rows  []inboxRow
	Total int
	Muted int
	MutedURL,
	Everything string
	View string
	Open *findingDetail
}

// mine selects the work of the signed-in person or of their teams.
func (visit *visit) mine(view string) (query.Query, bool) {
	switch view {
	case "me":
		return mustParse("assignee:" + query.Quote(visit.who.Actor.Name)), visit.who.UserID != 0
	case "team":
		if len(visit.who.Teams) == 0 {
			return query.Query{}, false
		}
		names := make([]string, len(visit.who.Teams))
		for index, name := range visit.who.Teams {
			names[index] = query.Quote(name)
		}
		list := strings.Join(names, " OR ")
		return mustParse("(team:(" + list + ") OR assigned_team:(" + list + "))"), true
	}
	return query.Query{}, true
}

func (visit *visit) handleInbox() error {
	address := parseQuery("/inbox", visit.r.URL.Query(), "view", "open", "cluster")
	explorer := explorer{visit: visit, address: address, query: openFindings}
	open := address.Get("open")
	if visit.r.Header.Get("X-Kubehunt-Part") == "detail" {
		if open == "" {
			visit.w.WriteHeader(http.StatusOK)
			return nil
		}
		detail, err := explorer.detail(open)
		if err != nil {
			return err
		}
		return visit.fragment("finding-detail", detail)
	}
	view := &inboxView{View: address.Get("view"), Everything: visit.link("/findings")}
	for _, item := range []struct{ name, label string }{{"", "Everyone"}, {"me", "My work"}, {"team", "My team"}} {
		if _, known := visit.mine(item.name); known {
			next := address.clone()
			next.values.Del("open")
			view.Views = append(view.Views, sortLink{Label: item.label, URL: next.With("view", item.name), Active: item.name == view.View})
		}
	}
	selected, known := visit.mine(view.View)
	if !known {
		return refuse(http.StatusNotFound, "You are in no team yet. An administrator can add you to one.")
	}
	selection := store.FindingQuery{Query: selected, Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}
	items, total, err := work.Inbox(visit.ctx(), visit.database, selection)
	if err != nil {
		return err
	}
	view.Total = total
	for index, item := range items {
		row := inboxRow{InboxItem: item, URL: address.With("open", item.ID), Open: item.ID == open, Position: index + 1}
		cause := openFindings.And(item.Cause)
		values := []string{"q", cause.String(), "cluster", item.ClusterID}
		row.List = "/findings?" + url.Values{values[0]: {values[1]}, values[2]: {values[3]}}.Encode()
		row.Change = "/findings/change?" + url.Values{"id": item.IDs[:min(len(item.IDs), 100)]}.Encode()
		view.Rows = append(view.Rows, row)
	}
	hidden := mustParse("-state:resolved muted:yes").And(selected)
	selection.Query = hidden
	if view.Muted, err = visit.database.CountFindings(visit.ctx(), selection); err != nil {
		return err
	}
	view.MutedURL = visit.link("/findings", "q", hidden.String())
	if open != "" {
		detail, err := explorer.detail(open)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		view.Open = detail
	}
	return visit.show(page{name: "inbox", title: "Inbox", description: fmt.Sprintf("What to work on first. Problems with one common fix are one item, and the list never has more than %d.", work.InboxSize)}, view)
}
