package web

import (
	"cmp"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/attack"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/detect"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	signalsPath = "/signals"
	// activityDays is the time that the page of a signal looks back.
	activityDays = 7
	activityRows = 12
	// mostRelated limits the assets of a signal in a search of findings.
	mostRelated   = 20
	longestSignal = 1000
	longestList   = 50
	longestName   = 253
	shownEvents   = 10
)

func parseSignals(text string) query.Query {
	parsed, err := query.Parse(store.SignalSchema, text)
	if err != nil {
		panic(err)
	}
	return parsed
}

// openSignals is what the list shows until the person chooses something else.
var openSignals = parseSignals("-status:" + store.SignalClosed)

type labelOf struct{ Name, Label string }

var signalStatuses = []labelOf{{store.SignalOpen, "Open"}, {store.SignalReview, "In review"}, {store.SignalClosed, "Closed"}}

var signalReasons = []labelOf{{"attack", "It was an attack"}, {"expected", "Expected work"}, {"test", "A test or an exercise"}, {"other", "Another reason"}}

func labelIn(items []labelOf, name string) string {
	for _, item := range items {
		if item.Name == name {
			return item.Label
		}
	}
	return name
}

func signalLabel(field, value string) string {
	switch field {
	case "status":
		return labelIn(signalStatuses, value)
	case "severity":
		return capitalize(value)
	case "rule":
		if rule := detect.FindRule(value); rule != nil {
			return rule.Title
		}
	case "address":
		return cmp.Or(value, "Not known")
	}
	return value
}

type signalRow struct {
	store.AuditSignal
	URL string
}

func (row signalRow) StatusText() string { return labelIn(signalStatuses, row.Status) }

func (row signalRow) ReasonText() string { return labelIn(signalReasons, row.Reason) }

// Who shortens the name of a service account.
func (row signalRow) Who() string { return who(row.Identity) }

func who(identity string) string {
	return strings.TrimPrefix(identity, "system:serviceaccount:")
}

// signalTabs are the pages of this part.
func (visit *visit) signalTabs(active string) []sortLink {
	tabs := []sortLink{}
	for _, item := range []struct{ path, label string }{{signalsPath, "Signals"}, {signalsPath + "/rules", "Detections"}, {signalsPath + "/logs", "Audit logs"}, {signalsPath + "/exceptions", "Exceptions"}} {
		tabs = append(tabs, sortLink{Label: item.label, URL: visit.link(item.path), Active: item.path == active})
	}
	return tabs
}

// logState says if an audit log can be trusted.
type logState struct {
	store.AuditLog
	Name string
	// State is "receiving", "silent", or "none".
	State string
	// Problem says why the file cannot be read, and File is its path.
	Problem, File string
	// Learning is the time until the rules for new values report, or 0.
	Learning time.Duration
	// Missing names the rules that cannot judge this log.
	Missing []string
	Chart   template.HTML
	Legend  []legendItem
	Total   int
}

func (state logState) StateText() string {
	return map[string]string{"receiving": "Receiving", "silent": "Silent", "none": "No data"}[state.State]
}

func (state logState) LearningText() string {
	if state.Learning < 24*time.Hour {
		return plural(max(1, int(state.Learning/time.Hour)), "hour")
	}
	return plural(int((state.Learning+24*time.Hour-1)/(24*time.Hour)), "day")
}

// logStates looks at the log of every selected cluster, also of those that send
// none.
func (visit *visit) logStates() ([]logState, error) {
	logs, err := visit.database.AuditLogs(visit.ctx(), "")
	if err != nil {
		return nil, err
	}
	var states []logState
	for _, item := range visit.cluster.options {
		if !visit.cluster.All && item.Key != visit.cluster.Key {
			continue
		}
		state := logState{Name: item.Name, State: "none", File: visit.detect.Files[item.Name], Problem: visit.detect.Problem(item.Name)}
		index := slices.IndexFunc(logs, func(log store.AuditLog) bool { return log.ClusterID == item.ID && item.ID != "" })
		if index < 0 {
			if item.target != nil {
				states = append(states, state)
			}
			continue
		}
		state.AuditLog, state.State = logs[index], "receiving"
		if state.Silent || visit.now.Sub(state.HeardAt) >= detect.Silence {
			state.State = "silent"
		}
		state.Learning = max(0, detect.Learned(state.AuditLog).Sub(visit.now))
		for _, rule := range detect.Rules {
			if !rule.Sees(state.Blind) {
				state.Missing = append(state.Missing, rule.ID)
			}
		}
		states = append(states, state)
	}
	return states, nil
}

type signalsView struct {
	framed
	queryBox
	Tabs   []sortLink
	Ranges []sortLink
	Logs   []logState
	// Troubled counts the clusters that nobody watches at the moment.
	Troubled   int
	Usual      bool
	Clear      string
	Everything string
	Hidden     []hiddenField
	Facets     []facetView
	Chart      template.HTML
	Table      dayTable
	Legend     []legendItem
	Severities,
	Kinds,
	Identities template.HTML
	Total    int
	Known    bool
	Columns  []sortLink
	Rows     []signalRow
	From, To int
	Previous,
	Next string
}

type signalList struct {
	*visit
	address pageQuery
	query   query.Query
	problem *query.Error
	span    analytics.Span
}

func (visit *visit) signalList() *signalList {
	raw := visit.r.URL.Query()
	result := &signalList{visit: visit, address: parseQuery(signalsPath, raw, "range", "sort", "dir", "page", "cluster"), query: openSignals}
	result.span = analytics.NewSpan(result.address.Get("range"), visit.now)
	if raw.Has("q") {
		result.address.values["q"] = []string{raw.Get("q")}
		parsed, err := query.Parse(store.SignalSchema, raw.Get("q"))
		if !errors.As(err, &result.problem) {
			result.query = parsed
		}
	}
	return result
}

func (list *signalList) selection() store.SignalQuery {
	return store.SignalQuery{Query: list.query, Cluster: list.cluster.filter(), Since: list.span.From, Now: list.now}
}

func (list *signalList) with(changed query.Query) string {
	return list.address.withQuery(changed.String())
}

func (visit *visit) handleSignals() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	list := visit.signalList()
	view := &signalsView{queryBox: newQueryBox(store.SignalSchema, list.address, list.query, list.problem), Tabs: visit.signalTabs(signalsPath), Usual: list.query.String() == openSignals.String(), Clear: list.with(openSignals), Everything: list.with(query.Query{})}
	view.Example = "severity:>=high identity:*web"
	for _, preset := range analytics.Presets {
		next := list.address.clone()
		next.values.Del("page")
		view.Ranges = append(view.Ranges, sortLink{Label: preset.Label, URL: next.With("range", preset.Name), Active: preset.Name == list.span.Name})
	}
	var err error
	if view.Logs, err = visit.logStates(); err != nil {
		return err
	}
	for _, item := range view.Logs {
		if item.State != "receiving" || item.Problem != "" {
			view.Troubled++
		}
		view.Known = view.Known || item.ID != 0
	}
	screen := page{name: "signals", title: "Signals", description: "Signs of an attack in the audit logs of the API servers. The scans show what could be used, and signals show what somebody does."}
	if list.problem != nil {
		return visit.show(screen, view)
	}
	if err := errors.Join(list.facets(view), list.charts(view), list.rows(view)); err != nil {
		return err
	}
	return visit.show(screen, view)
}

func (list *signalList) facets(view *signalsView) error {
	for _, field := range store.SignalSchema.Facets() {
		if field.Name == "cluster" && !list.cluster.All {
			continue
		}
		selection := list.selection()
		selection.Query = list.query.Without(field.Name)
		counts, err := list.database.SignalFacet(list.ctx(), selection, field.Name)
		if err != nil {
			return err
		}
		facet, active := facetView{Field: field.Name, Label: field.Label, Help: field.Help}, 0
		for _, item := range counts {
			label := signalLabel(field.Name, item.Value)
			if field.Name == "identity" {
				label = who(item.Value)
			}
			choice := facetChoice{
				Label: label, Value: item.Value, Count: item.Count, Active: list.query.Selected(field.Name, item.Value),
				URL: list.with(list.query.Toggle(field.Name, item.Value)), Only: list.with(list.query.Only(field.Name, item.Value)), Exclude: list.with(list.query.Without(field.Name).Exclude(field.Name, item.Value)),
			}
			if choice.Active {
				active++
			}
			if len(facet.Values) >= facetLimit && !choice.Active {
				facet.Hidden++
				continue
			}
			facet.Values = append(facet.Values, choice)
		}
		if len(counts) > 1 || active > 0 {
			view.Facets = append(view.Facets, facet)
		}
	}
	return nil
}

func (list *signalList) charts(view *signalsView) error {
	width := list.contentWidth()
	third := width - cardWidth
	if width >= narrowWidth {
		third = (width-2*gridGap)/3 - cardWidth
	}
	times, err := list.database.SignalTimes(list.ctx(), list.selection(), list.span.From)
	if err != nil {
		return err
	}
	if len(times) > 0 {
		drawing := chart.Time{Width: width - cardWidth, Height: 180, Summary: "New signals over time by severity", Display: "bars", Starts: starts(list.span), Hourly: list.span.Step == "hour", Whole: true, Partial: true}
		for _, severity := range store.SignalSchema.Field("severity").Values {
			var own []time.Time
			for _, item := range times {
				if item.Severity == severity {
					own = append(own, item.At)
				}
			}
			if len(own) > 0 {
				drawing.Lines = append(drawing.Lines, chart.Line{Name: capitalize(severity), Color: "color-" + severity, Points: bucketed(own, list.span)})
				view.Legend = append(view.Legend, legendItem{capitalize(severity), "color-" + severity})
			}
		}
		view.Chart = chart.Timeline(drawing)
		if !drawing.Hourly {
			view.Table = newDayTable(drawing)
		}
	}
	for _, item := range []struct {
		field, summary string
		target         *template.HTML
	}{{"severity", "Signals by severity", &view.Severities}, {"rule", "Signals by detection", &view.Kinds}, {"identity", "Signals by identity", &view.Identities}} {
		counts, err := list.database.SignalFacet(list.ctx(), list.selection(), item.field)
		if err != nil {
			return err
		}
		*item.target = list.donut(item.field, item.summary, third, counts)
	}
	return nil
}

func (list *signalList) donut(field, summary string, width int, counts []store.Count) template.HTML {
	const most = 6
	var parts []chart.Part
	rest := 0
	for _, item := range counts {
		if field != "severity" && len(parts) == most {
			rest += item.Count
			continue
		}
		part := chart.Part{Name: signalLabel(field, item.Value), Value: float64(item.Count), Color: "color-" + strconv.Itoa(len(parts)+1), Link: list.with(list.query.Only(field, item.Value))}
		switch field {
		case "severity":
			part.Color = "color-" + item.Value
		case "identity":
			part.Name = who(item.Value)
		}
		parts = append(parts, part)
	}
	if rest > 0 {
		parts = append(parts, chart.Part{Name: analytics.Other, Value: float64(rest), Color: "color-other"})
	}
	if len(parts) == 0 {
		return ""
	}
	return chart.Donut(width, catalogDonut, summary, "signals", parts)
}

func (list *signalList) rows(view *signalsView) error {
	var err error
	if view.Total, err = list.database.CountSignals(list.ctx(), list.selection()); err != nil {
		return err
	}
	page := store.Page{Sort: list.address.Get("sort"), Ascending: list.address.Get("dir") == "up", Limit: rowsPerPage}
	if field := store.SignalSchema.Field(page.Sort); field == nil || !field.Sort {
		page.Sort = "last_event"
	}
	number, _ := strconv.Atoi(list.address.Get("page"))
	number = min(max(number, 1), max(1, (view.Total+rowsPerPage-1)/rowsPerPage))
	page.Offset = (number - 1) * rowsPerPage
	items, err := list.database.Signals(list.ctx(), list.selection(), page, 0)
	if err != nil {
		return err
	}
	for _, item := range []struct{ name, label, class string }{{"severity", "Severity", ""}, {"", "Signal", ""}, {"identity", "Identity", ""}, {"", "Source address", ""}, {"cluster", "Cluster", ""}, {"events", "Events", "number"}, {"last_event", "Last event", ""}, {"", "Status", ""}} {
		if item.name == "cluster" && !list.cluster.All {
			continue
		}
		link := sortLink{Label: item.label, Class: item.class}
		if item.name != "" {
			next := list.address.clone()
			next.values.Del("page")
			next.values.Set("sort", item.name)
			next.values.Del("dir")
			link.Active = item.name == page.Sort
			if link.Active && !page.Ascending {
				next.values.Set("dir", "up")
			}
			link.URL, link.Rising = next.String(), link.Active && page.Ascending
		}
		view.Columns = append(view.Columns, link)
	}
	for _, item := range items {
		view.Rows = append(view.Rows, signalRow{item, list.signalURL(item.ID)})
	}
	if len(items) > 0 {
		view.From, view.To = page.Offset+1, page.Offset+len(items)
	}
	if number > 1 {
		view.Previous = list.address.With("page", strconv.Itoa(number-1))
	}
	if view.To < view.Total {
		view.Next = list.address.With("page", strconv.Itoa(number+1))
	}
	return nil
}

func (visit *visit) signalURL(id int64) string {
	return visit.link(signalsPath + "/" + strconv.FormatInt(id, 10))
}

func (visit *visit) handleSignalSuggest() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	field := store.SignalSchema.Field(visit.r.URL.Query().Get("field"))
	if field == nil {
		return store.ErrNotFound
	}
	values := field.Values
	if len(values) == 0 && field.Facet {
		counts, err := visit.database.SignalFacet(visit.ctx(), store.SignalQuery{Cluster: visit.cluster.filter(), Now: visit.now}, field.Name)
		if err != nil {
			return err
		}
		for _, item := range counts {
			values = append(values, item.Value)
		}
	}
	return visit.json(http.StatusOK, suggested(values))
}

type signalView struct {
	framed
	Row       signalRow
	Rule      *detect.Rule
	Technique attack.Technique
	// Asset is the page of the identity, and Granted what it was given.
	Asset   string
	Granted []neighbor
	Agents  []string
	Events  []store.AuditEvent
	// More is the number of events that are folded away.
	More   int
	Assets []namedLink
	// Activity is what the identity did in the last days.
	Activity  []store.Activity
	Requests  template.HTML
	Legend    []legendItem
	Findings  []store.Finding
	Paths     []store.Finding
	Count     int
	All       string
	Statuses  []labelOf
	Reasons   []labelOf
	Exception string
	Days      int
}

type namedLink struct{ Name, URL string }

func (visit *visit) handleSignal() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	item, err := visit.database.Signal(visit.ctx(), id)
	if err != nil {
		return err
	}
	view := &signalView{Row: signalRow{item, visit.signalURL(id)}, Rule: detect.FindRule(item.Rule), Statuses: signalStatuses, Reasons: signalReasons, Days: activityDays}
	if view.Rule != nil {
		view.Technique, _ = attack.Containers.Technique(view.Rule.Technique)
	}
	if visit.who.Can(auth.Configure) {
		view.Exception = signalsPath + "/exceptions?" + url.Values{"identity": {item.Identity}, "rule": {item.Rule}}.Encode() + "#exception"
	}
	if view.Events, err = visit.database.SignalEvents(visit.ctx(), id); err != nil {
		return err
	}
	view.More = max(0, len(view.Events)-shownEvents)
	for _, event := range view.Events {
		if event.Agent != "" && !slices.Contains(view.Agents, event.Agent) {
			view.Agents = append(view.Agents, event.Agent)
		}
	}
	if err := errors.Join(visit.signalIdentity(view), visit.signalActivity(view), visit.signalFindings(view)); err != nil {
		return err
	}
	return visit.show(page{name: "signal", menu: "signals", title: item.Title, description: item.Detail + "."}, view)
}

// signalIdentity finds the assets of the signal, and the roles of its identity.
func (visit *visit) signalIdentity(view *signalView) error {
	own := ""
	if account, found := strings.CutPrefix(view.Row.Identity, "system:serviceaccount:"); found {
		namespace, name, _ := strings.Cut(account, ":")
		own = store.ObjectName("ServiceAccount", namespace, name)
	}
	for _, object := range view.Row.Objects[:min(len(view.Row.Objects), mostRelated)] {
		id, err := visit.database.AssetByObject(visit.ctx(), view.Row.ClusterID, object, visit.access())
		if errors.Is(err, store.ErrNotFound) {
			view.Assets = append(view.Assets, namedLink{Name: object})
			continue
		} else if err != nil {
			return err
		}
		view.Assets = append(view.Assets, namedLink{object, "/catalog/" + strconv.FormatInt(id, 10) + "?" + url.Values{"cluster": {view.Row.ClusterID}}.Encode()})
		if object != own {
			continue
		}
		view.Asset = view.Assets[len(view.Assets)-1].URL
		related, err := visit.database.RelatedAssets(visit.ctx(), id, visit.access())
		if err != nil {
			return err
		}
		for _, item := range related {
			if item.Relation == store.RelationGranted {
				view.Granted = append(view.Granted, neighbor{item, item.Object, "/catalog/" + strconv.FormatInt(item.ID, 10) + "?" + url.Values{"cluster": {view.Row.ClusterID}}.Encode()})
			}
		}
	}
	return nil
}

func (visit *visit) signalActivity(view *signalView) error {
	from := view.Row.LastAt.In(visit.zone).AddDate(0, 0, 1-activityDays)
	span, err := analytics.CustomSpan(from.Format(time.DateOnly), view.Row.LastAt.In(visit.zone).Format(time.DateOnly), visit.now)
	if err != nil {
		return err
	}
	if view.Activity, err = visit.database.AuditActivity(visit.ctx(), view.Row.ClusterID, view.Row.Identity, span.From, activityRows); err != nil || len(view.Activity) == 0 {
		return err
	}
	hours, err := visit.database.AuditHours(visit.ctx(), view.Row.ClusterID, view.Row.Identity, span.From)
	if err != nil {
		return err
	}
	width := visit.contentWidth() - cardWidth
	if visit.contentWidth() >= narrowWidth {
		width = (visit.contentWidth()-gridGap)/2 - cardWidth
	}
	view.Requests, view.Legend = requestChart(width, 180, hours, span)
	return nil
}

type requestOutcome struct{ name, label, color string }

var requestOutcomes = []requestOutcome{{store.RequestAllowed, "Allowed", "color-1"}, {store.RequestDenied, "Refused", "color-high"}, {store.RequestFailed, "Failed", "color-other"}}

// requestChart draws the requests to an API server by their outcome.
func requestChart(width, height int, hours []store.HourCount, span analytics.Span) (template.HTML, []legendItem) {
	drawing := chart.Time{Width: width, Height: height, Summary: "Requests over time by outcome", Display: "bars", Starts: starts(span), Hourly: span.Step == "hour", Whole: true, Partial: true}
	var legend []legendItem
	for _, outcome := range requestOutcomes {
		points := make([]*float64, len(span.Buckets))
		for index := range points {
			points[index] = new(float64)
		}
		found := false
		for _, item := range hours {
			if item.Outcome != outcome.name {
				continue
			}
			for index, bucket := range span.Buckets {
				if !item.Hour.Before(bucket.From) && item.Hour.Before(bucket.To) {
					*points[index] += float64(item.Count)
					found = true
				}
			}
		}
		if found {
			drawing.Lines = append(drawing.Lines, chart.Line{Name: outcome.label, Color: outcome.color, Points: points})
			legend = append(legend, legendItem{outcome.label, outcome.color})
		}
	}
	if len(drawing.Lines) == 0 {
		return "", nil
	}
	return chart.Timeline(drawing), legend
}

// signalFindings selects the open findings of the same identity and workloads.
func (visit *visit) signalFindings(view *signalView) error {
	if len(view.Row.Objects) == 0 {
		return nil
	}
	selected := store.FindingQuery{Query: openFindings, Access: visit.access(), Cluster: view.Row.ClusterID, Now: visit.now}
	for _, object := range view.Row.Objects[:min(len(view.Row.Objects), mostRelated)] {
		selected.Query = selected.Query.Toggle("asset", object)
	}
	view.All = "/findings?" + url.Values{"q": {selected.Query.String()}, "cluster": {view.Row.ClusterID}}.Encode()
	var err error
	if view.Findings, _, err = visit.database.Findings(visit.ctx(), selected, store.Page{Sort: "severity", Limit: assetFindings}); err != nil {
		return err
	}
	if view.Count, err = visit.database.CountFindings(visit.ctx(), selected); err != nil {
		return err
	}
	selected.Query = selected.Query.Where("source", store.SourcePath)
	view.Paths, _, err = visit.database.Findings(visit.ctx(), selected, store.Page{Sort: "severity", Limit: assetFindings})
	return err
}

func (visit *visit) handleDecideSignal() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, _ := strconv.Atoi(visit.form("version"))
	if err := visit.decideSignal(id, version, visit.form("status"), visit.form("reason"), visit.form("note")); err != nil {
		return err
	}
	return visit.redirect(visit.signalURL(id), "changed")
}

// decideSignal is the only way to change the status of a signal.
func (visit *visit) decideSignal(id int64, version int, status, reason, note string) error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	if !slices.Contains(store.SignalStatuses, status) {
		return refuse(http.StatusBadRequest, "The status is one of: %s.", strings.Join(store.SignalStatuses, ", "))
	}
	if status != store.SignalClosed {
		reason = ""
	} else if !slices.Contains(store.SignalReasons, reason) {
		return refuse(http.StatusBadRequest, "Say why the signal is closed: %s.", strings.Join(store.SignalReasons, ", "))
	}
	note = strings.TrimSpace(note)
	if len(note) > longestSignal {
		return refuse(http.StatusBadRequest, "The note can have at most %d characters.", longestSignal)
	}
	before, err := visit.database.Signal(visit.ctx(), id)
	if err != nil {
		return err
	}
	if err := visit.change("signal", strconv.FormatInt(id, 10), store.Changes{"status": changed(before.Status, status), "reason": changed(before.Reason, reason), "rule": set(before.Rule)}, func(tx *store.Tx) error {
		if err := tx.DecideSignal(id, version, status, reason, note, visit.who.Actor.Name); err != nil {
			return err
		}
		return tx.RefreshSignaled(before.ClusterID)
	}); err != nil {
		return err
	}
	visit.detect.Found()
	return nil
}

// detectionRow is a detection with what it can say about the selected clusters.
type detectionRow struct {
	detect.Rule
	Name  string
	Page  string
	State string
	// Reasons say in which cluster the rule cannot judge, and why.
	Reasons []string
	Count   int
	LastAt  time.Time
	URL     string
}

func (row detectionRow) MethodText() string {
	return map[string]string{detect.MethodMatch: "Every time", detect.MethodThreshold: fmt.Sprintf("%d in %d minutes", row.Limit, int(row.Within/time.Minute)), detect.MethodNew: "New compared with the past"}[row.Method]
}

func (row detectionRow) StateText() string {
	return map[string]string{"watching": "Watching", "partly": "Partly assessed", "blind": "Not assessed"}[row.State]
}

func (visit *visit) detectionRows() ([]detectionRow, error) {
	logs, err := visit.logStates()
	if err != nil {
		return nil, err
	}
	last, counts, err := visit.database.LastSignals(visit.ctx(), visit.cluster.filter())
	if err != nil {
		return nil, err
	}
	rows := make([]detectionRow, len(detect.Rules))
	for index, rule := range detect.Rules {
		technique, _ := attack.Containers.Technique(rule.Technique)
		row := detectionRow{Rule: rule, Name: technique.Name, Page: technique.URL(), State: "watching", Count: counts[rule.ID], LastAt: last[rule.ID]}
		row.URL = visit.link(signalsPath, "q", parseSignals("").Where("rule", rule.ID).String(), "range", "1y")
		for _, log := range logs {
			switch {
			case log.State == "none":
				row.Reasons = append(row.Reasons, log.Name+": no audit log")
			case log.State == "silent":
				row.Reasons = append(row.Reasons, log.Name+": the audit log is silent")
			case slices.Contains(log.Missing, rule.ID):
				row.Reasons = append(row.Reasons, log.Name+": the audit policy leaves out the content that this rule needs")
			case rule.Method == detect.MethodNew && log.Learning > 0:
				row.Reasons = append(row.Reasons, log.Name+": still learning, "+log.LearningText()+" left")
			}
		}
		if len(row.Reasons) > 0 {
			row.State = "partly"
			if len(row.Reasons) == len(logs) {
				row.State = "blind"
			}
		}
		rows[index] = row
	}
	return rows, nil
}

type signalRulesView struct {
	framed
	Tabs []sortLink
	Rows []detectionRow
}

func (visit *visit) handleSignalRules() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	rows, err := visit.detectionRows()
	if err != nil {
		return err
	}
	return visit.show(page{name: "signal-rules", menu: "signals", title: "Detections", description: "What KubeHunt looks for in the audit logs, and where it cannot look."}, &signalRulesView{Tabs: visit.signalTabs(signalsPath + "/rules"), Rows: rows})
}

type signalLogsView struct {
	framed
	Tabs    []sortLink
	Logs    []logState
	Days    int
	Address string
	// Accounts is set if API keys exist, which the webhook needs.
	Accounts  bool
	PerMinute int
}

func (visit *visit) handleSignalLogs() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	view := &signalLogsView{Tabs: visit.signalTabs(signalsPath + "/logs"), Days: activityDays, Address: visit.watcher.Address, Accounts: visit.signIn != nil, PerMinute: detect.PerMinute}
	var err error
	if view.Logs, err = visit.logStates(); err != nil {
		return err
	}
	span := analytics.NewSpan("7d", visit.now)
	for index := range view.Logs {
		log := &view.Logs[index]
		if log.ID == 0 {
			continue
		}
		hours, err := visit.database.AuditHours(visit.ctx(), log.ClusterID, "", span.From)
		if err != nil {
			return err
		}
		log.Chart, log.Legend = requestChart(visit.contentWidth()-cardWidth, 180, hours, span)
	}
	return visit.show(page{name: "signal-logs", menu: "signals", title: "Audit logs", description: "What arrives from the API servers. KubeHunt keeps no copy of the log, and never the content of a request."}, view)
}

func (visit *visit) handleAuditPolicy() error {
	return visit.download("kubehunt-audit-policy.yaml", "application/yaml", detect.Policy)
}

// handleAuditWebhook returns the file that tells an API server where to send its
// audit log. The key is not in it.
func (visit *visit) handleAuditWebhook() error {
	// An API server sends the key only over HTTPS.
	address := cmp.Or(visit.watcher.Address, "https://kubehunt.example.com")
	name := visit.cluster.Name
	if visit.cluster.All || name == "" {
		name = "CLUSTER"
	}
	return visit.download("kubehunt-audit-webhook.yaml", "application/yaml", []byte(`# Give this file to the API server with --audit-webhook-config-file. Also set
# --audit-webhook-mode=batch, so that no request ever waits for KubeHunt, and
# --audit-webhook-batch-max-wait=5s, because the default of 30 seconds is slow.
# The address needs HTTPS. Over HTTP, an API server leaves out the key.
apiVersion: v1
kind: Config
clusters:
  - name: kubehunt
    cluster:
      server: `+strconv.Quote(address+ingestPrefix+"audit/"+url.PathEscape(name))+`
      # Only for a certificate of your own authority:
      # certificate-authority: /etc/kubernetes/kubehunt/ca.crt
users:
  - name: kubehunt
    user:
      # A file that holds an API key with the scope ingest and nothing else.
      tokenFile: /etc/kubernetes/kubehunt/token
contexts:
  - name: kubehunt
    context: {cluster: kubehunt, user: kubehunt}
current-context: kubehunt
`))
}

type exceptionsView struct {
	framed
	Tabs  []sortLink
	Items []store.SignalException
	Edit  store.SignalException
	Rules []detect.Rule
}

// Limits reports whether the edited exception is for a rule.
func (view *exceptionsView) Limits(rule string) bool { return slices.Contains(view.Edit.Rules, rule) }

func (visit *visit) handleSignalExceptions() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	items, err := visit.database.SignalExceptions(visit.ctx())
	if err != nil {
		return err
	}
	view := &exceptionsView{Tabs: visit.signalTabs(signalsPath + "/exceptions"), Items: items, Rules: detect.Rules, Edit: store.SignalException{Enabled: true}}
	values := visit.r.URL.Query()
	if identity := values.Get("identity"); identity != "" {
		view.Edit.Name, view.Edit.Identities = who(identity), []string{identity}
		if rule := detect.FindRule(values.Get("rule")); rule != nil {
			view.Edit.Rules = []string{rule.ID}
		}
	}
	if text := values.Get("edit"); text != "" {
		index := slices.IndexFunc(items, func(item store.SignalException) bool { return strconv.FormatInt(item.ID, 10) == text })
		if index < 0 {
			return store.ErrNotFound
		}
		view.Edit = items[index]
	}
	return visit.show(page{name: "signal-exceptions", menu: "signals", title: "Exceptions", description: "Identities whose work is normal for a detection. Everything here causes no signal, so keep the list short."}, view)
}

func (visit *visit) handleSaveException() error {
	item := store.SignalException{Name: visit.form("name"), Identities: strings.Fields(visit.form("identities")), Rules: visit.r.PostForm["rule"], Enabled: visit.form("enabled") == "yes"}
	item.ID, _ = strconv.ParseInt(visit.form("id"), 10, 64)
	item.Version, _ = strconv.Atoi(visit.form("version"))
	if _, err := visit.saveException(item); err != nil {
		return err
	}
	return visit.redirect(signalsPath+"/exceptions", "saved")
}

func (visit *visit) saveException(item store.SignalException) (int64, error) {
	if err := visit.needsEverything(); err != nil {
		return 0, err
	}
	item.Name, item.Author = strings.TrimSpace(item.Name), visit.who.Actor.Name
	if item.Name == "" || len(item.Name) > 100 {
		return 0, refuse(http.StatusBadRequest, "Give the exception a name with up to 100 characters.")
	}
	if len(item.Identities) == 0 || len(item.Identities) > longestList {
		return 0, refuse(http.StatusBadRequest, "Write 1 to %d identities, one on each line.", longestList)
	}
	for _, name := range item.Identities {
		if len(name) > longestName || strings.Trim(name, "*") == "" {
			return 0, refuse(http.StatusBadRequest, "%q cannot be an identity. A star stands for any text, but not for everybody.", name)
		}
	}
	for _, id := range item.Rules {
		if detect.FindRule(id) == nil {
			return 0, refuse(http.StatusBadRequest, "There is no detection %q.", id)
		}
	}
	id := item.ID
	return id, visit.changeNamed("signal_exception", func() string { return strconv.FormatInt(id, 10) }, store.Changes{"name": set(item.Name), "filter": set(item.Identities), "rule": set(item.Rules), "enabled": set(item.Enabled)}, func(tx *store.Tx) (err error) {
		id, err = tx.SaveSignalException(item)
		return err
	})
}

func (visit *visit) handleDeleteException() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, _ := strconv.Atoi(visit.form("version"))
	if err := visit.deleteException(id, version); err != nil {
		return err
	}
	return visit.redirect(signalsPath+"/exceptions", "deleted")
}

func (visit *visit) deleteException(id int64, version int) error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	items, err := visit.database.SignalExceptions(visit.ctx())
	if err != nil {
		return err
	}
	if slices.ContainsFunc(items, func(item store.SignalException) bool { return item.ID == id && item.Builtin }) {
		return refuse(http.StatusBadRequest, "This exception came with KubeHunt. Turn it off instead.")
	}
	return visit.change("signal_exception", strconv.FormatInt(id, 10), store.Changes{"version": set(version)}, func(tx *store.Tx) error { return tx.DeleteSignalException(id, version) })
}
