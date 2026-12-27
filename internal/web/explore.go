package web

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/dashboard"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/report/machine"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

const (
	facetLimit    = 10
	exportLimit   = 50000
	exportPage    = 1000
	relatedLimit  = 5
	exploreHeight = 420
)

// findingColumn is one column that a person can add to the list of findings.
type findingColumn struct {
	name, label string
	// field allows filters from the menu of a cell.
	field  string
	number bool
	text   func(store.Finding) string
	at     func(store.Finding) time.Time
}

var findingColumns = []findingColumn{
	{name: "severity", label: "Severity", field: "severity", text: func(item store.Finding) string { return item.Severity }},
	{name: "title", label: "Finding", field: "rule", text: func(item store.Finding) string { return item.Title }},
	{name: "object", label: "Object", field: "object", text: func(item store.Finding) string { return item.Object }},
	{name: "cluster", label: "Cluster", field: "cluster", text: func(item store.Finding) string { return item.Cluster }},
	{name: "namespace", label: "Namespace", field: "namespace", text: func(item store.Finding) string { return item.Namespace }},
	{name: "team", label: "Team", field: "team", text: func(item store.Finding) string { return item.Team }},
	{name: "category", label: "Category", field: "category", text: func(item store.Finding) string { return item.Category }},
	{name: "source", label: "Source", field: "source", text: func(item store.Finding) string { return item.Source }},
	{name: "image", label: "Image", field: "image", text: func(item store.Finding) string { return item.Image }},
	{name: "package", label: "Package", field: "package", text: func(item store.Finding) string { return item.Package }},
	{name: "risk", label: "Risk", number: true, text: func(item store.Finding) string { return strconv.Itoa(item.Risk) }},
	{name: "cvss", label: "CVSS", number: true, text: func(item store.Finding) string {
		if item.CVSS == 0 {
			return ""
		}
		return strconv.FormatFloat(item.CVSS, 'f', 1, 64)
	}},
	{name: "epss", label: "EPSS", number: true, text: func(item store.Finding) string {
		if item.EPSS == 0 {
			return ""
		}
		return strconv.FormatFloat(item.EPSS*100, 'f', 1, 64) + "%"
	}},
	{name: "status", label: "Status", field: "status", text: func(item store.Finding) string { return valueLabel("status", item.Status) }},
	{name: "assignee", label: "Assignee", field: "assignee", text: func(item store.Finding) string { return item.Assignee }},
	{name: "assigned_team", label: "Assigned team", field: "assigned_team", text: func(item store.Finding) string { return item.AssignedTeam }},
	{name: "due", label: "Due", field: "target", text: func(item store.Finding) string { return stampOf(item.DueAt) }},
	{name: "working_severity", label: "Working severity", field: "working_severity", text: func(item store.Finding) string { return item.WorkingSeverity }},
	{name: "tags", label: "Tags", text: func(item store.Finding) string { return strings.Join(item.Tags, ", ") }},
	{name: "state", label: "State", field: "state", text: func(item store.Finding) string { return stateLabel(item.State) }},
	{name: "first_seen", label: "First seen", at: func(item store.Finding) time.Time { return item.FirstSeen }},
	{name: "last_seen", label: "Last seen", at: func(item store.Finding) time.Time { return item.LastSeen }},
}

var defaultColumns = []string{"severity", "title", "object", "risk", "status", "due"}

func stateLabel(state string) string {
	switch state {
	case store.StateNotObserved:
		return "Not checked again"
	case store.StateResolved:
		return "Resolved"
	}
	return "Open"
}

type findingCell struct {
	Name, Text, Field, Value string
	Number                   bool
	At                       time.Time
}

type findingRow struct {
	store.Finding
	URL   string
	Open  bool
	Cells []findingCell
}

type facetChoice struct {
	Label, Value, URL, Only, Exclude string
	Count, Share                     int
	Active                           bool
}

type facetView struct {
	Field, Label, Help string
	Values             []facetChoice
	Hidden             int
}

type columnChoice struct {
	Label, URL string
	Active     bool
}

type fieldHelp struct {
	Name, Label, Help, Type string
	Values                  []string
}

type findingsView struct {
	framed
	Query     string
	Problem   *query.Error
	Before    string
	Wrong     string
	Rest      string
	Suggested string
	Fields    []fieldHelp
	Chips     []chip
	Clear     string
	Everything,
	OpenOnly string
	OnlyOpen bool

	Facets  []facetView
	Trend   *dashboard.View
	Shares  []bar
	Columns []sortLink
	Choices []columnChoice
	Rows    []findingRow
	Total   int
	// Muted counts the findings that the default filter hides.
	Muted    int
	MutedURL string
	Change   string
	From     int
	To       int
	Previous,
	Next string

	Displays []sortLink
	Display  string
	Hidden   []hiddenField
	By       string
	Measure  string
	Range    string
	Groups   []analyticsChoice
	Measures []analyticsChoice
	Ranges   []analyticsChoice
	Chart    *dashboard.View
	Widget   string
	Boards   []store.Dashboard

	Saved  []savedView
	Export string
	CSV    string
	Open   *findingDetail
	Close  string
}

type chip struct{ Text, URL string }

type analyticsChoice struct {
	Value, Label string
	Active       bool
}

type savedView struct {
	store.SavedView
	URL  string
	Mine bool
}

// findingDetail is the content of the side panel.
type findingDetail struct {
	store.Finding
	Posture       *domain.Finding
	Vulnerability *history.VulnerabilityDetails
	Code          *domain.CodeFinding
	Events        []store.FindingEvent
	Changes       []changeRow
	Object        string
	SameRule      string
	Close         string
	Link          string
	// Whole is set if the person can open the scan pages.
	Whole bool

	CSRFToken string
	Return    string
	CanTriage bool
	Decisions map[string]store.Decision
	Notes     []store.Note
	People    []string
	Owners    []string
	Today     string
	Latest    string
	// Cases are the ones that the person can see, and NewCase opens another one.
	Cases   []store.Case
	NewCase string
}

// CategoryTitle returns the full name of the OWASP category.
func (detail findingDetail) CategoryTitle() string { return categoryLabel(detail.Category) }

// explorer reads the filters of the findings list from the address.
type explorer struct {
	*visit
	address pageQuery
	query   query.Query
	problem *query.Error
}

func (visit *visit) explorer() explorer {
	raw := visit.r.URL.Query()
	result := explorer{visit: visit, address: parseQuery("/findings", raw, "as", "by", "measure", "range", "sort", "dir", "cols", "page", "open", "cluster"), query: openFindings}
	if raw.Has("q") {
		text := raw.Get("q")
		result.address.values["q"] = []string{text}
		parsed, err := query.Parse(store.FindingSchema, text)
		if !errors.As(err, &result.problem) {
			result.query = parsed
		}
	}
	return result
}

// with returns the address with another query, starting at the first page.
func (explorer explorer) with(changed query.Query) string {
	next := explorer.address.clone()
	next.values.Del("page")
	next.values.Del("open")
	next.values["q"] = []string{changed.String()}
	return next.String()
}

func (explorer explorer) selection() store.FindingQuery {
	return store.FindingQuery{Query: explorer.query, Access: explorer.access(), Cluster: explorer.cluster.filter(), Now: explorer.now}
}

func (visit *visit) handleFindings() error {
	explorer := visit.explorer()
	open := explorer.address.Get("open")
	if visit.r.Header.Get("X-Kubehunt-Part") == "detail" {
		if open == "" {
			// The person closed the panel.
			visit.w.WriteHeader(http.StatusOK)
			return nil
		}
		detail, err := explorer.detail(open)
		if err != nil {
			return err
		}
		return visit.fragment("finding-detail", detail)
	}
	view := &findingsView{Query: explorer.address.Get("q"), Problem: explorer.problem, Close: explorer.address.With("open", "")}
	if !explorer.address.values.Has("q") {
		view.Query = explorer.query.String()
	}
	for _, field := range store.FindingSchema.Fields {
		if !field.Hidden {
			view.Fields = append(view.Fields, fieldHelp{field.Name, field.Label, field.Help, field.Type.String(), field.Values})
		}
	}
	if err := explorer.savedViews(view); err != nil {
		return err
	}
	view.Everything = explorer.with(mustParse(""))
	view.OpenOnly = explorer.with(openFindings)
	if explorer.problem != nil {
		runes := view.Query
		start, end := min(explorer.problem.Start, len(runes)), min(max(explorer.problem.End, explorer.problem.Start), len(runes))
		view.Before, view.Wrong, view.Rest = runes[:start], runes[start:end], runes[end:]
		if explorer.problem.Suggestion != "" {
			next := explorer.address.clone()
			next.values["q"] = []string{view.Before + explorer.problem.Suggestion + view.Rest}
			view.Suggested = next.String()
		}
		return visit.show(findingsScreen, view)
	}
	for _, part := range explorer.query.Conditions() {
		next := explorer.address.clone()
		next.values.Del("page")
		next.values.Del("open")
		next.values["q"] = []string{part.Without}
		view.Chips = append(view.Chips, chip{part.Text, next.String()})
	}
	view.Clear = explorer.with(openFindings)
	view.OnlyOpen = explorer.query.String() == openFindings.String()
	if err := errors.Join(explorer.facets(view), explorer.display(view)); err != nil {
		return err
	}
	if open != "" {
		detail, err := explorer.detail(open)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		view.Open = detail
	}
	return visit.show(findingsScreen, view)
}

var findingsScreen = page{name: "findings", title: "Findings", description: "Problems in configuration, images, and code, from their first sighting to their fix."}

func (explorer explorer) facets(view *findingsView) error {
	var err error
	if view.Total, err = explorer.database.CountFindings(explorer.ctx(), explorer.selection()); err != nil {
		return err
	}
	if !explorer.query.Selected("muted", "yes") && !explorer.query.Selected("muted", "no") {
		hidden := explorer.selection()
		hidden.Query = explorer.query.Drop("muted").And(mustParse("muted:yes"))
		if view.Muted, err = explorer.database.CountFindings(explorer.ctx(), hidden); err != nil {
			return err
		}
		view.MutedURL = explorer.with(hidden.Query)
	}
	if explorer.who.Can(auth.Triage) && view.Total > 0 && view.Total <= work.Largest {
		view.Change = explorer.link("/findings/change", "q", explorer.query.String())
	}
	for _, field := range store.FindingSchema.Facets() {
		if field.Name == "cluster" && !explorer.cluster.All {
			continue
		}
		selection := explorer.selection()
		selection.Query = explorer.query.Without(field.Name)
		counts, err := explorer.database.FindingFacet(explorer.ctx(), selection, field.Name)
		if err != nil {
			return err
		}
		facet := facetView{Field: field.Name, Label: field.Label, Help: field.Help}
		largest, active := 0, 0
		for _, item := range counts {
			largest = max(largest, item.Count)
			if explorer.query.Selected(field.Name, item.Value) {
				active++
			}
		}
		if len(counts) < 2 && active == 0 && field.Name != "severity" {
			continue
		}
		for _, item := range counts {
			choice := facetChoice{
				Label: explorer.label(field.Name, item.Value), Value: item.Value, Count: item.Count, Share: item.Count * 100 / max(largest, 1), Active: explorer.query.Selected(field.Name, item.Value),
				URL: explorer.with(explorer.query.Toggle(field.Name, item.Value)), Only: explorer.with(explorer.query.Only(field.Name, item.Value)), Exclude: explorer.with(explorer.query.Without(field.Name).Exclude(field.Name, item.Value)),
			}
			if field.Name == "severity" {
				view.Shares = append(view.Shares, bar{Label: choice.Label, URL: choice.Only, Class: item.Value, Count: item.Count})
			}
			if len(facet.Values) >= facetLimit && !choice.Active {
				facet.Hidden++
				continue
			}
			facet.Values = append(facet.Values, choice)
		}
		view.Facets = append(view.Facets, facet)
	}
	return nil
}

// displays are the ways to look at the same findings.
var displays = []struct{ name, label string }{{"list", "List"}, {"table", "Table"}, {"time", "Time series"}, {"top", "Top list"}, {"donut", "Donut"}, {"treemap", "Treemap"}}

func (explorer explorer) display(view *findingsView) error {
	address := explorer.address.clone()
	address.values.Del("page")
	address.values.Del("open")
	view.Display = address.Get("as")
	if !slices.ContainsFunc(displays, func(item struct{ name, label string }) bool { return item.name == view.Display }) {
		view.Display = "list"
	}
	for _, item := range displays {
		name := item.name
		if name == "list" {
			name = ""
		}
		view.Displays = append(view.Displays, sortLink{Label: item.label, URL: address.With("as", name), Active: item.name == view.Display})
	}
	span := analytics.NewSpan(address.Get("range"), explorer.now)
	view.Range = span.Name
	for _, preset := range analytics.Presets {
		view.Ranges = append(view.Ranges, analyticsChoice{preset.Name, preset.Label, preset.Name == span.Name})
	}
	history := explorer.query.Drop("state")
	renderer, err := explorer.renderer(span, false, query.Query{})
	if err != nil {
		return err
	}
	width := explorer.listWidth()
	if view.Display == "list" {
		trend := renderer.Render(explorer.ctx(), dashboard.Widget{ID: "trend", Type: dashboard.TypeTime, Metrics: []string{"opened"}, Groups: []string{"severity"}, Query: history.String(), Display: "bars"}, width, 120)
		view.Trend = &trend
		return explorer.list(view)
	}
	for key, values := range address.values {
		if !slices.Contains([]string{"by", "measure", "range"}, key) {
			for _, value := range values {
				view.Hidden = append(view.Hidden, hiddenField{key, value})
			}
		}
	}
	view.By, view.Measure = address.Get("by"), address.Get("measure")
	if field := store.FindingSchema.Field(view.By); field == nil || !field.Groupable() {
		view.By = "rule"
		if view.Display == "time" || view.Display == "donut" {
			view.By = "severity"
		}
	}
	if metric := analytics.FindMetric(view.Measure); metric == nil || !metric.Filtered() {
		view.Measure = "open"
	}
	for _, field := range store.FindingSchema.Fields {
		if field.Groupable() {
			view.Groups = append(view.Groups, analyticsChoice{field.Name, field.Label, field.Name == view.By})
		}
	}
	for _, metric := range analytics.Metrics {
		if metric.Filtered() {
			view.Measures = append(view.Measures, analyticsChoice{metric.Name, metric.Label, metric.Name == view.Measure})
		}
	}
	widget := dashboard.Widget{ID: "chart", Metrics: []string{view.Measure}, Groups: []string{view.By}, Query: history.String(), Limit: 20}
	switch view.Display {
	case "table":
		widget.Type, widget.Metrics, widget.Limit = dashboard.TypeTable, []string{"open", "opened", "resolved", "risk", "objects", "age_median"}, 50
	case "time":
		widget.Type, widget.Display, widget.Limit = dashboard.TypeTime, "area", 8
	case "top":
		widget.Type = dashboard.TypeTop
	case "donut":
		widget.Type = dashboard.TypeDonut
	case "treemap":
		widget.Type = dashboard.TypeTreemap
	}
	shown := renderer.Render(explorer.ctx(), widget, width, exploreHeight)
	view.Chart = &shown
	kind := dashboard.FindKind(widget.Type)
	widget.ID, widget.Width, widget.Height = "", kind.Width, kind.Height
	widget.Title = analytics.FindMetric(view.Measure).Label + " by " + strings.ToLower(store.FindingSchema.Field(view.By).Label)
	if widget.Type == dashboard.TypeTable {
		widget.Title = "Findings by " + strings.ToLower(store.FindingSchema.Field(view.By).Label)
	}
	widget.Limit = min(widget.Limit, 20)
	data, err := json.Marshal(widget)
	if err != nil {
		return err
	}
	view.Widget = string(data)
	boards, err := explorer.database.Dashboards(explorer.ctx(), explorer.who.UserID)
	if err != nil {
		return err
	}
	view.Boards = keep(boards, func(item store.Dashboard) bool { return item.OwnerID == explorer.who.UserID })
	return nil
}

func (explorer explorer) columns() []findingColumn {
	names := strings.Split(explorer.address.Get("cols"), ",")
	if explorer.address.Get("cols") == "" {
		names = slices.Clone(defaultColumns)
		if explorer.cluster.All {
			names = slices.Insert(names, 3, "cluster")
		}
	}
	var columns []findingColumn
	for _, item := range findingColumns {
		if slices.Contains(names, item.name) || item.name == "title" {
			columns = append(columns, item)
		}
	}
	return columns
}

func (explorer explorer) list(view *findingsView) error {
	address := explorer.address
	columns := explorer.columns()
	page := store.Page{Sort: address.Get("sort"), Ascending: address.Get("dir") == "up", Limit: rowsPerPage}
	if field := store.FindingSchema.Field(page.Sort); field == nil || !field.Sort {
		page.Sort = "severity"
	}
	number, _ := strconv.Atoi(address.Get("page"))
	number = min(max(number, 1), max(1, (view.Total+rowsPerPage-1)/rowsPerPage))
	page.Offset = (number - 1) * rowsPerPage
	items, _, err := explorer.database.Findings(explorer.ctx(), explorer.selection(), page)
	if err != nil {
		return err
	}
	shown := make([]string, len(columns))
	for index, item := range columns {
		shown[index] = item.name
		link := sortLink{Label: item.label, Active: item.name == page.Sort}
		if item.number {
			link.Class = "number"
		}
		if field := store.FindingSchema.Field(item.name); field != nil && field.Sort {
			next := address.clone()
			next.values.Del("page")
			next.values.Set("sort", item.name)
			next.values.Del("dir")
			if link.Active && !page.Ascending {
				next.values.Set("dir", "up")
			}
			link.URL, link.Rising = next.String(), link.Active && page.Ascending
		}
		view.Columns = append(view.Columns, link)
	}
	for _, item := range findingColumns {
		if item.name == "title" {
			continue
		}
		names := slices.Clone(shown)
		if index := slices.Index(names, item.name); index >= 0 {
			names = slices.Delete(names, index, index+1)
		} else {
			names = append(names, item.name)
		}
		view.Choices = append(view.Choices, columnChoice{item.label, address.With("cols", strings.Join(names, ",")), slices.Contains(shown, item.name)})
	}
	open := address.Get("open")
	for _, item := range items {
		row := findingRow{Finding: item, URL: address.With("open", item.ID), Open: item.ID == open}
		for _, column := range columns {
			cell := findingCell{Name: column.name, Field: column.field, Number: column.number}
			if column.at != nil {
				cell.At = column.at(item)
			} else {
				cell.Text = column.text(item)
				cell.Value = cell.Text
			}
			switch column.name {
			case "title":
				cell.Value = item.Rule
			case "state":
				cell.Value = item.State
			case "status":
				cell.Value = item.Status
			case "due":
				cell.Value = item.DueState
			}
			if cell.Value == "" && column.field != "" {
				cell.Value = query.None
			}
			row.Cells = append(row.Cells, cell)
		}
		view.Rows = append(view.Rows, row)
	}
	if len(items) > 0 {
		view.From, view.To = page.Offset+1, page.Offset+len(items)
	}
	closed := address.clone()
	closed.values.Del("open")
	if number > 1 {
		view.Previous = closed.With("page", strconv.Itoa(number-1))
	}
	if view.To < view.Total {
		view.Next = closed.With("page", strconv.Itoa(number+1))
	}
	export := address.clone()
	for _, name := range []string{"open", "page", "as", "by", "measure", "range"} {
		export.values.Del(name)
	}
	export.path = "/findings.json"
	view.Export = export.String()
	export.path = "/findings.csv"
	view.CSV = export.String()
	return nil
}

// detail loads everything about one finding that the person can see.
func (explorer explorer) detail(id string) (*findingDetail, error) {
	item, err := explorer.database.Finding(explorer.ctx(), id, explorer.access())
	if err != nil {
		return nil, err
	}
	detail := &findingDetail{Finding: item, Whole: explorer.access().All, Close: explorer.address.With("open", ""), Link: "/findings?" + url.Values{"open": {item.ID}, "cluster": {item.ClusterID}}.Encode()}
	if err := detail.decode(explorer.access()); err != nil {
		return nil, err
	}
	if detail.Events, err = explorer.database.FindingEvents(explorer.ctx(), id); err != nil {
		return nil, err
	}
	slices.Reverse(detail.Events)
	if item.Object != "" {
		changes, err := explorer.database.ResourceChanges(explorer.ctx(), store.ChangeFilter{Access: explorer.access(), Cluster: item.ClusterID, Object: item.Object, Limit: relatedLimit})
		if err != nil {
			return nil, err
		}
		detail.Changes = explorer.changeRows(changes)
		detail.Object = explorer.with(openFindings.Where("object", item.Object))
	}
	if detail.Cases, err = explorer.database.Cases(explorer.ctx(), store.CaseFilter{Access: explorer.caseAccess(auth.View), Finding: id, Limit: relatedLimit}); err != nil {
		return nil, err
	}
	detail.NewCase = caseURL(id)
	if item.Source == store.SourcePath && detail.Posture != nil {
		detail.NewCase = caseURL(history.PathIDs(item.ClusterID, *detail.Posture)...)
	}
	if err := explorer.triage(detail); err != nil {
		return nil, err
	}
	detail.SameRule = explorer.with(openFindings.Where("rule", item.Rule))
	return detail, nil
}

func (detail *findingDetail) decode(access store.Access) error {
	if len(detail.Payload) == 0 {
		return nil
	}
	switch detail.Source {
	case store.SourceVulnerability:
		detail.Vulnerability = &history.VulnerabilityDetails{}
		if err := json.Unmarshal(detail.Payload, detail.Vulnerability); err != nil {
			return err
		}
		detail.Vulnerability.Workloads = keep(detail.Vulnerability.Workloads, func(item domain.ResourceReference) bool { return access.All || access.Allows(item.Namespace, "") })
	case store.SourceCode:
		detail.Code = &domain.CodeFinding{}
		return json.Unmarshal(detail.Payload, detail.Code)
	default:
		detail.Posture = &domain.Finding{}
		if err := json.Unmarshal(detail.Payload, detail.Posture); err != nil {
			return err
		}
		if !access.All {
			hidden := func(resource domain.ResourceReference) bool {
				return resource.Namespace != "" && store.ObjectName(resource.Kind, resource.Namespace, resource.Name) != detail.Finding.Object && !access.Allows(resource.Namespace, "")
			}
			detail.Posture.AffectedResources = keep(detail.Posture.AffectedResources, func(item domain.ResourceReference) bool { return !hidden(item) })
			detail.Posture.SupportingFindings = keep(detail.Posture.SupportingFindings, func(item domain.SupportingFinding) bool { return !hidden(item.Resource) })
			for _, step := range detail.Posture.AttackPath {
				if step.From.Resource != nil && hidden(*step.From.Resource) || step.To.Resource != nil && hidden(*step.To.Resource) {
					detail.Posture.AttackPath = nil
					break
				}
			}
		}
	}
	return nil
}

// each reads all matching findings page by page.
func (explorer explorer) each(visitor func(store.Finding) error) error {
	page := store.Page{Sort: explorer.address.Get("sort"), Ascending: explorer.address.Get("dir") == "up", Limit: exportPage}
	for count := 0; ; {
		items, next, err := explorer.database.Findings(explorer.ctx(), explorer.selection(), page)
		if err != nil {
			return err
		}
		for _, item := range items {
			if count++; count > exportLimit {
				return refuse(http.StatusRequestEntityTooLarge, "The list has more than %s findings. Narrow the filter, or read the list through the API.", chart.Exact(exportLimit))
			}
			if err := visitor(item); err != nil {
				return err
			}
		}
		if next == "" {
			return nil
		}
		page.After = next
	}
}

func (visit *visit) exported(format string) error {
	return visit.database.Audit(visit.ctx(), store.Event{Actor: visit.who.Actor, Action: "finding.export", EntityType: "finding", EntityID: "list", Outcome: store.OutcomeSuccess, Changes: store.Changes{"format": set(format), "query": set(visit.explorer().query.String())}})
}

// handleFindingsJSON writes the complete scanner results of the listed findings.
func (visit *visit) handleFindingsJSON() error {
	explorer := visit.explorer()
	if explorer.problem != nil {
		return explorer.problem
	}
	result, err := visit.result()
	if err != nil {
		return err
	}
	if result == nil && !visit.cluster.All {
		return refuse(http.StatusConflict, "no completed scan")
	}
	export := domain.ScanResult{}
	if result != nil {
		export.State = domain.ClusterState{Cluster: result.State.Cluster, Gaps: result.State.Gaps}
	}
	if err := explorer.each(func(item store.Finding) error {
		complete, err := visit.database.Finding(visit.ctx(), item.ID, visit.access())
		if err != nil {
			return err
		}
		detail := findingDetail{Finding: complete}
		if err := detail.decode(visit.access()); err != nil {
			return err
		}
		if detail.Posture != nil {
			export.Findings = append(export.Findings, *detail.Posture)
		}
		return nil
	}); err != nil {
		return err
	}
	var output bytes.Buffer
	if err := (machine.JSON{}).Render(&output, export); err != nil {
		return err
	}
	if err := visit.exported("json"); err != nil {
		return err
	}
	return visit.download("kubehunt-findings.json", "application/json", output.Bytes())
}

func (visit *visit) handleFindingsCSV() error {
	explorer := visit.explorer()
	if explorer.problem != nil {
		return explorer.problem
	}
	var output bytes.Buffer
	writer := csv.NewWriter(&output)
	header := []string{"id", "rule"}
	for _, column := range findingColumns {
		header = append(header, column.name)
	}
	_ = writer.Write(header)
	if err := explorer.each(func(item store.Finding) error {
		row := []string{item.ID, dashboard.Plain(item.Rule)}
		for _, column := range findingColumns {
			if column.at != nil {
				row = append(row, column.at(item).UTC().Format(time.RFC3339))
			} else {
				row = append(row, dashboard.Plain(column.text(item)))
			}
		}
		return writer.Write(row)
	}); err != nil {
		return err
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return err
	}
	if err := visit.exported("csv"); err != nil {
		return err
	}
	return visit.download("kubehunt-findings.csv", "text/csv; charset=utf-8", output.Bytes())
}

// handleSuggest completes the value of a field for the search box.
func (visit *visit) handleSuggest() error {
	field := store.FindingSchema.Field(visit.r.URL.Query().Get("field"))
	if field == nil {
		return store.ErrNotFound
	}
	values := field.Values
	if len(values) == 0 && field.Facet {
		counts, err := visit.database.FindingFacet(visit.ctx(), store.FindingQuery{Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}, field.Name)
		if err != nil {
			return err
		}
		for _, item := range counts {
			values = append(values, item.Value)
		}
	}
	if values == nil {
		values = []string{}
	}
	return visit.json(http.StatusOK, values)
}

func (explorer explorer) savedViews(view *findingsView) error {
	saved, err := explorer.database.SavedViews(explorer.ctx(), "findings", explorer.who.UserID)
	for _, item := range saved {
		view.Saved = append(view.Saved, savedView{item, "/findings?" + item.Parameters, item.OwnerID == explorer.who.UserID})
	}
	return err
}

func (visit *visit) handleSaveView() error {
	name := visit.form("name")
	if name == "" || len(name) > 80 {
		return refuse(http.StatusBadRequest, "Give the view a name with up to 80 characters.")
	}
	_, raw, _ := strings.Cut(visit.form("address"), "?")
	values, err := url.ParseQuery(raw)
	if err != nil {
		return refuse(http.StatusBadRequest, "invalid address")
	}
	address := parseQuery("/findings", values, "as", "by", "measure", "range", "sort", "dir", "cols")
	if values.Has("q") {
		if _, err := query.Parse(store.FindingSchema, values.Get("q")); err != nil {
			return err
		}
		address.values["q"] = []string{values.Get("q")}
	}
	shared := visit.form("shared") == "yes"
	if shared && !visit.who.Can(auth.Triage) {
		return refuse(http.StatusForbidden, "Your role can save views for yourself, but not share them.")
	}
	id := int64(0)
	if err := visit.changeNamed("view", func() string { return strconv.FormatInt(id, 10) }, store.Changes{"name": set(name), "query": set(values.Get("q"))}, func(tx *store.Tx) (err error) {
		id, err = tx.CreateSavedView(store.SavedView{Page: "findings", Name: name, Parameters: address.values.Encode(), OwnerID: visit.who.UserID, Shared: shared})
		return err
	}); err != nil {
		return err
	}
	return visit.redirect(address.String(), "saved")
}

func (visit *visit) handleDeleteView() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.change("view", visit.r.PathValue("id"), nil, func(tx *store.Tx) error { return tx.DeleteSavedView(id, visit.who.UserID) }); err != nil {
		return err
	}
	return visit.redirect("/findings", "deleted")
}
