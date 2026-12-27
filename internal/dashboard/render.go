package dashboard

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"html/template"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// States of a widget. Every state looks different, so an empty chart is never
// mistaken for good news.
const (
	Shown       = ""
	Empty       = "empty"
	NoScan      = "no_scan"
	NotAssessed = "not_assessed"
	Failed      = "error"
)

// Cell is one value of a table.
type Cell struct {
	Text   string
	Link   string
	Number bool
	// Severity adds the mark of a severity.
	Severity string
	// Heat is a step from 1 to 9 for the background, or 0.
	Heat int
}

// Table is the data of a widget. Every chart has one, for screen readers, for
// people who prefer numbers, and for the CSV export.
type Table struct {
	Columns []string
	Rows    [][]Cell
}

// Key is one entry of a legend.
type Key struct {
	Name  string
	Color string
	Index int
}

// Bar is one row of a top list.
type Bar struct {
	Name, Text, Link, Color string
	Share                   float64
}

// Number is the content of a single value.
type Number struct {
	Text, Exact, Unit string
	Link              string
	// Delta is the signed change, and Trend says whether it is good or bad.
	Delta, Trend string
	// Direction is "up", "down", or "same".
	Direction string
	Compared  string
	Spark     template.HTML
}

// View is a widget that is ready to show.
type View struct {
	Widget
	State   string
	Message string
	// Help is the definition of the metrics.
	Help   string
	Notice string
	Chart  template.HTML
	Legend []Key
	Number *Number
	Bars   []Bar
	Table  Table
	// Visible is set when the table is the widget itself.
	Visible  bool
	Findings []store.Finding
	// More is the address of the whole list if the table holds only its start.
	More     string
	Unusual  []analytics.Unusual
	Recent   []store.ResourceChange
	Estimate *analytics.Goal
	Gaps     []Gap
}

// Gap is something that the last scan of a cluster could not check.
type Gap struct {
	Cluster, Area, Reason string
	Link                  string
}

// Renderer calculates the widgets of one page.
type Renderer struct {
	Engine  *analytics.Engine
	Span    analytics.Span
	Compare bool
	// Findings returns the address of the list behind a number.
	Findings func(query string) string
	// Scans is the address of the scan history.
	Scans string
	// Label returns the display name of a value, such as an OWASP category.
	Label func(field, value string) string
	// Gaps lists what the last scans could not check.
	Gaps func(ctx context.Context) ([]Gap, error)
	// Assessed reports whether the last scans included a source of findings.
	Assessed func(ctx context.Context, source string) (bool, error)
}

// Render calculates one widget for a size in pixels. A problem in one widget
// never affects the others.
func (renderer *Renderer) Render(ctx context.Context, widget Widget, width, height int) View {
	view := View{Widget: widget}
	kind := FindKind(widget.Type)
	if kind == nil {
		view.State, view.Message = Failed, "This version of KubeHunt does not know the widget type."
		return view
	}
	if widget.Type == TypeNote || widget.Type == TypeSection {
		return view
	}
	if err := renderer.render(ctx, &view, max(width, 120), max(height, 60)); err != nil {
		view = View{Widget: widget, State: Failed, Message: "The widget could not be calculated."}
		if errors.Is(err, context.DeadlineExceeded) {
			view.Message = "The query took too long. Choose a shorter time range or a narrower filter."
		}
	}
	return view
}

func (renderer *Renderer) render(ctx context.Context, view *View, width, height int) error {
	first, err := renderer.Engine.FirstScan(ctx)
	if err != nil {
		return err
	}
	selection, err := query.Parse(store.FindingSchema, view.Query)
	if err != nil {
		view.State, view.Message = Failed, err.Error()
		return nil
	}
	help := make([]string, 0, len(view.Metrics))
	filtered := false
	for _, name := range view.Metrics {
		metric := analytics.FindMetric(name)
		help = append(help, metric.Label+": "+metric.Help)
		filtered = filtered || metric.Filtered()
	}
	view.Help = strings.Join(help, "\n")
	if len(view.Metrics) > 0 && !filtered && !renderer.Engine.Filter.Empty() || view.Type == TypeCoverage && !renderer.Engine.Filter.Empty() {
		view.Notice = "The filter does not apply here"
	}
	if first.IsZero() {
		view.State, view.Message = NoScan, "No scan has finished yet."
		return nil
	}
	for _, source := range []string{store.SourceVulnerability, store.SourceCode} {
		if !selection.Selected("source", source) {
			continue
		}
		assessed, err := renderer.Assessed(ctx, source)
		if err != nil {
			return err
		}
		if !assessed {
			view.State = NotAssessed
			view.Message = map[string]string{
				store.SourceVulnerability: "The last scans did not check images. Start KubeHunt with --images to find vulnerabilities.",
				store.SourceCode:          "The last scans did not check source code. Start KubeHunt with --code to include it.",
			}[source]
			return nil
		}
	}
	request := analytics.Request{Query: selection, Groups: view.Groups, Span: renderer.Span, Limit: view.Limit, Compare: renderer.Compare}
	if len(view.Metrics) > 0 {
		request.Metric = analytics.FindMetric(view.Metrics[0])
		if !request.Metric.Filtered() && request.Metric.Name != "changes" && !renderer.Engine.Access.All {
			view.State, view.Message = NotAssessed, "This number covers whole clusters, and you can see a part of them."
			return nil
		}
	}
	switch view.Type {
	case TypeValue:
		return renderer.value(ctx, view, request)
	case TypeGauge:
		return renderer.gauge(ctx, view, request, width, height)
	case TypeTime:
		return renderer.timeline(ctx, view, request, width, height)
	case TypeTop, TypeTreemap, TypeDonut:
		return renderer.breakdown(ctx, view, request, width, height)
	case TypeTable:
		return renderer.table(ctx, view, request)
	case TypeHeatmap:
		return renderer.heatmap(ctx, view, request)
	case TypeSankey:
		return renderer.sankey(ctx, view, request, width, height)
	case TypeScatter:
		return renderer.scatter(ctx, view, request, width, height)
	case TypeDistribution:
		return renderer.distribution(ctx, view, selection)
	case TypeFindings:
		return renderer.findings(ctx, view, selection)
	case TypeForecast:
		return renderer.forecast(ctx, view, selection, width, height)
	case TypeUnusual:
		watched, err := renderer.Engine.Watch(ctx)
		if err != nil {
			return err
		}
		view.Unusual = watched.Unusual[:min(len(watched.Unusual), 5)]
		if watched.Missing > 0 {
			view.State, view.Message = NotAssessed, fmt.Sprintf("KubeHunt needs %s with a scan before it can say what is unusual.", more(watched.Missing))
		} else if len(view.Unusual) == 0 {
			view.State, view.Message = Empty, "Nothing unusual in the past 7 days."
		}
	case TypeChanges:
		view.Recent, err = renderer.Engine.Store.ResourceChanges(ctx, store.ChangeFilter{Access: renderer.Engine.Access, Cluster: renderer.Engine.Cluster, Since: renderer.Span.From, Until: renderer.Span.To.Add(time.Millisecond), Limit: 8})
		if len(view.Recent) == 0 {
			view.State, view.Message = Empty, "No security-relevant setting changed in this period."
		}
		return err
	case TypeCoverage:
		view.Gaps, err = renderer.Gaps(ctx)
		if len(view.Gaps) == 0 {
			view.State, view.Message = Empty, "The last scans could check everything that you asked for."
		}
		return err
	}
	return nil
}

func more(days int) string {
	if days == 1 {
		return "1 more day"
	}
	return strconv.Itoa(days) + " more days"
}

// format writes a value with its unit.
func format(metric *analytics.Metric, value analytics.Value, compact bool) string {
	if !value.Known {
		return "Not known"
	}
	text := chart.Exact(value.Number)
	if compact {
		text = chart.Compact(value.Number)
	}
	return text + suffix(metric)
}

func suffix(metric *analytics.Metric) string {
	switch metric.Unit {
	case analytics.UnitDays:
		return " d"
	case analytics.UnitPercent:
		return "%"
	case analytics.UnitSeconds:
		return " s"
	}
	return ""
}

func (renderer *Renderer) name(field, value string) string {
	if renderer.Label != nil {
		value = renderer.Label(field, value)
	}
	if value == "" {
		return "None"
	}
	return value
}

func (renderer *Renderer) link(metric *analytics.Metric, list string) string {
	if metric.Filtered() {
		if list == "" {
			return ""
		}
		return renderer.Findings(list)
	}
	if metric.Name == "changes" {
		return ""
	}
	return renderer.Scans
}

// color keeps the color of a value with a natural order, wherever it appears.
func (renderer *Renderer) color(field, value string, position int) string {
	if known := store.FindingSchema.Field(field); known != nil && len(known.Values) > 0 {
		position = max(slices.Index(known.Values, value), 0)
	}
	return chart.Color(value, position)
}

func (renderer *Renderer) value(ctx context.Context, view *View, request analytics.Request) error {
	metric := request.Metric
	row, err := renderer.Engine.Total(ctx, request)
	if err != nil {
		return err
	}
	number := &Number{Text: format(metric, row.Value, true), Exact: format(metric, row.Value, false), Link: renderer.link(metric, row.List)}
	view.Number = number
	view.Table = Table{Columns: []string{metric.Label, "Period before"}, Rows: [][]Cell{{{Text: number.Exact, Link: number.Link, Number: true}, {Text: format(metric, row.Before, false), Number: true}}}}
	if !row.Value.Known {
		view.State, view.Message = Empty, "Nothing to measure in this period."
		view.Number = nil
		return nil
	}
	if request.Compare {
		number.Compared = "No data to compare"
		if row.Before.Known {
			number.Compared = "from " + format(metric, row.Before, true)
			change := row.Value.Number - row.Before.Number
			number.Direction, number.Trend = "same", "neutral"
			if text := chart.Exact(math.Abs(change)); text != "0" {
				number.Direction, number.Trend = "up", "bad"
				number.Delta = "+" + text + suffix(metric)
				if change < 0 {
					number.Direction, number.Delta = "down", "−"+text+suffix(metric)
				}
				if metric.Falling == (change < 0) {
					number.Trend = "good"
				}
				if metric.Name == "scans" || metric.Name == "changes" {
					number.Trend = "neutral"
				}
			} else {
				number.Delta = "No change"
			}
		}
	}
	timeline, err := renderer.Engine.Timeline(ctx, request)
	if err != nil {
		return err
	}
	if len(timeline) == 1 {
		number.Spark = chart.Spark(points(timeline[0].Points), 120, 32)
	}
	return nil
}

func points(values []analytics.Value) []*float64 {
	result := make([]*float64, len(values))
	for index := range values {
		if values[index].Known {
			result[index] = &values[index].Number
		}
	}
	return result
}

func (renderer *Renderer) gauge(ctx context.Context, view *View, request analytics.Request, width, height int) error {
	row, err := renderer.Engine.Total(ctx, request)
	if err != nil {
		return err
	}
	text := format(request.Metric, row.Value, false)
	if !row.Value.Known {
		view.State, view.Message = Empty, "Nothing to measure in this period."
		return nil
	}
	state, summary := "plain", request.Metric.Label+": "+text
	var goal *float64
	view.Table = Table{Columns: []string{request.Metric.Label}, Rows: [][]Cell{{{Text: text, Link: renderer.link(request.Metric, row.List), Number: true}}}}
	if view.Goal != nil {
		share := *view.Goal / 100
		goal = &share
		summary += fmt.Sprintf(", goal %s%%", chart.Exact(*view.Goal))
		state = "bad"
		if row.Value.Number >= *view.Goal {
			state = "good"
		} else if row.Value.Number >= *view.Goal*0.8 {
			state = "warning"
		}
		view.Notice = fmt.Sprintf("Goal %s%%", chart.Exact(*view.Goal))
		view.Table.Columns = append(view.Table.Columns, "Goal")
		view.Table.Rows[0] = append(view.Table.Rows[0], Cell{Text: chart.Exact(*view.Goal) + "%", Number: true})
	}
	view.Chart = chart.Gauge(width, height, summary, text, row.Value.Number/100, goal, state)
	return nil
}

// timeColumn names the steps of a time axis.
func (renderer *Renderer) timeColumn(bucket analytics.Bucket) string {
	switch renderer.Span.Step {
	case "hour":
		return bucket.From.Format("2 Jan 15:04")
	case "week":
		return "Week of " + bucket.From.Format("2 Jan 2006")
	}
	return bucket.From.Format("2 Jan 2006")
}

func (renderer *Renderer) timeline(ctx context.Context, view *View, request analytics.Request, width, height int) error {
	metric, span := request.Metric, request.Span
	if len(request.Groups) > 0 && (request.Limit == 0 || request.Limit > 8) {
		request.Limit = 8
	}
	timeline, err := renderer.Engine.Timeline(ctx, request)
	if err != nil {
		return err
	}
	if len(timeline) == 0 {
		view.State, view.Message = Empty, "No finding matches in this period."
		return nil
	}
	drawing := chart.Time{Width: width, Height: height, Display: view.Display, Hourly: span.Step == "hour", Partial: true, Suffix: suffix(metric), Whole: metric.Unit == analytics.UnitCount || metric.Unit == analytics.UnitPoints}
	if metric.Unit == analytics.UnitPercent {
		drawing.Maximum = 100
	}
	if !span.Buckets[len(span.Buckets)-1].Partial {
		drawing.Partial = false
	}
	view.Table.Columns = []string{"Time"}
	for _, bucket := range span.Buckets {
		drawing.Starts = append(drawing.Starts, bucket.From)
		view.Table.Rows = append(view.Table.Rows, []Cell{{Text: renderer.timeColumn(bucket)}})
	}
	if metric.Stock() {
		if drawing.Measured, err = renderer.Engine.Scanned(ctx, span); err != nil {
			return err
		}
	}
	known := false
	for index, line := range timeline {
		name, color := line.Name, "color-1"
		if len(request.Groups) > 0 {
			name = renderer.name(request.Groups[0], line.Name)
			color = renderer.color(request.Groups[0], line.Name, index)
		}
		links := make([]string, len(line.Points))
		view.Table.Columns = append(view.Table.Columns, name)
		for step, point := range line.Points {
			known = known || point.Known
			if len(line.Lists) > step && line.Lists[step] != "" || !metric.Filtered() {
				list := ""
				if len(line.Lists) > step {
					list = line.Lists[step]
				}
				links[step] = renderer.link(metric, list)
			}
			cell := Cell{Text: format(metric, point, false), Number: true}
			if point.Known {
				cell.Link = links[step]
			}
			view.Table.Rows[step] = append(view.Table.Rows[step], cell)
		}
		drawing.Lines = append(drawing.Lines, chart.Line{Name: name, Color: color, Points: points(line.Points)})
		drawing.Links = append(drawing.Links, links)
		if len(timeline) > 1 {
			view.Legend = append(view.Legend, Key{name, color, index})
		}
	}
	if !known {
		view.State, view.Message = Empty, "Nothing was measured in this period."
		return nil
	}
	if view.Usual && len(timeline) == 1 {
		expected, err := renderer.Engine.ExpectedRange(ctx, metric.Name, span, timeline[0].Points)
		if err != nil {
			return err
		}
		if expected != nil {
			view.Table.Columns = append(view.Table.Columns, "Usual range")
		}
		for step, usual := range expected {
			text := "Not enough history"
			drawing.Bands, drawing.Marked = append(drawing.Bands, nil), append(drawing.Marked, false)
			if usual.Missing == 0 {
				drawing.Bands[step] = &chart.Band{Low: usual.Low, High: usual.High}
				drawing.Marked[step] = timeline[0].Points[step].Known && usual.Unusual(timeline[0].Points[step].Number)
				text = chart.Exact(math.Ceil(usual.Low)) + " to " + chart.Exact(math.Floor(usual.High))
			}
			view.Table.Rows[step] = append(view.Table.Rows[step], Cell{Text: text, Number: true})
		}
	}
	if view.Changes {
		times, err := renderer.Engine.Changes(ctx, span.From, span.To)
		if err != nil {
			return err
		}
		drawing.Changes = make([]int, len(span.Buckets))
		for step, bucket := range span.Buckets {
			for _, at := range times {
				if !at.Before(bucket.From) && (at.Before(bucket.To) || step == len(span.Buckets)-1) {
					drawing.Changes[step]++
				}
			}
			view.Table.Rows[step] = append(view.Table.Rows[step], Cell{Text: strconv.Itoa(drawing.Changes[step]), Number: true})
		}
		view.Table.Columns = append(view.Table.Columns, "Cluster changes")
	}
	drawing.Summary = metric.Label + " from " + renderer.timeColumn(span.Buckets[0]) + " to " + renderer.timeColumn(span.Buckets[len(span.Buckets)-1]) + ". Use the arrow keys to read the values."
	view.Chart = chart.Timeline(drawing)
	return nil
}

func (renderer *Renderer) breakdown(ctx context.Context, view *View, request analytics.Request, width, height int) error {
	if request.Limit == 0 {
		request.Limit = 10
	}
	ordered := len(store.FindingSchema.Field(request.Groups[0]).Values) > 0
	if view.Type == TypeDonut {
		if !request.Metric.Additive() {
			view.State, view.Message = Empty, "The parts of this measure do not add up to a whole. Choose a count or the total risk, or another display."
			return nil
		}
		// More parts are too thin to compare. Four colors and "Other" also stay
		// apart for people with a color vision deficiency.
		most := 5
		if ordered {
			most = 6
		}
		request.Limit = min(request.Limit, most)
	}
	rows, err := renderer.Engine.Breakdown(ctx, request)
	if err != nil {
		return err
	}
	rows = slices.DeleteFunc(rows, func(row analytics.Row) bool { return !row.Value.Known || row.Value.Number == 0 })
	if len(rows) == 0 {
		view.State, view.Message = Empty, "No finding matches in this period."
		return nil
	}
	metric, group := request.Metric, request.Groups[0]
	view.Table.Columns = []string{store.FindingSchema.Field(group).Label, metric.Label}
	largest := 0.0
	for _, row := range rows {
		largest = math.Max(largest, row.Value.Number)
	}
	parts := make([]chart.Part, len(rows))
	for index, row := range rows {
		name, link := renderer.name(group, row.Keys[0]), renderer.link(metric, row.List)
		color := "color-1"
		if ordered && view.Type == TypeTop || view.Type == TypeDonut {
			color = renderer.color(group, row.Keys[0], index)
		}
		if row.Keys[0] == analytics.Other {
			color = "color-other"
		}
		view.Table.Rows = append(view.Table.Rows, []Cell{{Text: name}, {Text: format(metric, row.Value, false), Link: link, Number: true}})
		view.Bars = append(view.Bars, Bar{Name: name, Text: format(metric, row.Value, true), Link: link, Color: color, Share: math.Round(row.Value.Number*1000/largest) / 10})
		parts[index] = chart.Part{Name: name, Value: row.Value.Number, Link: link, Color: color}
		if view.Type == TypeTreemap {
			parts[index].Color = "heat-" + strconv.Itoa(heat(row.Value.Number, largest))
		}
	}
	if view.Type == TypeDonut {
		view.Bars = nil
		view.Chart = chart.Donut(width, height, metric.Label+" by "+strings.ToLower(view.Table.Columns[0]), map[bool]string{true: "risk points", false: "findings"}[metric.Unit == analytics.UnitPoints], parts)
	}
	if view.Type == TypeTreemap {
		view.Bars = nil
		// "Other" can be larger than the last groups.
		slices.SortStableFunc(parts, func(left, right chart.Part) int { return cmp.Compare(right.Value, left.Value) })
		view.Chart = chart.Treemap(width, height, metric.Label+" by "+strings.ToLower(view.Table.Columns[0]), parts)
	}
	return nil
}

// heat puts a value on a scale from 1 to 9. The square root keeps small values
// apart when one group is much larger than the rest.
func heat(value, largest float64) int {
	if value <= 0 || largest <= 0 {
		return 0
	}
	return max(1, int(math.Ceil(math.Sqrt(value/largest)*9)))
}

func (renderer *Renderer) table(ctx context.Context, view *View, request analytics.Request) error {
	limit := request.Limit
	if limit == 0 {
		limit = 10
	}
	request.Limit, request.Compare = 0, false
	for _, name := range request.Groups {
		view.Table.Columns = append(view.Table.Columns, store.FindingSchema.Field(name).Label)
	}
	var order []analytics.Row
	values := make([]map[string]analytics.Row, len(view.Metrics))
	for index, name := range view.Metrics {
		request.Metric = analytics.FindMetric(name)
		view.Table.Columns = append(view.Table.Columns, request.Metric.Label)
		rows, err := renderer.Engine.Breakdown(ctx, request)
		if err != nil {
			return err
		}
		if index == 0 {
			order = rows
		}
		values[index] = make(map[string]analytics.Row, len(rows))
		for _, row := range rows {
			values[index][strings.Join(row.Keys, "\x00")] = row
		}
	}
	if len(order) == 0 {
		view.State, view.Message = Empty, "No finding matches in this period."
		return nil
	}
	if len(order) > limit {
		view.Notice = fmt.Sprintf("Top %d of %s", limit, chart.Exact(float64(len(order))))
		order = order[:limit]
	}
	for _, row := range order {
		var cells []Cell
		for position, name := range request.Groups {
			cell := Cell{Text: renderer.name(name, row.Keys[position])}
			if name == "severity" {
				cell.Severity = row.Keys[position]
			}
			cells = append(cells, cell)
		}
		for index, name := range view.Metrics {
			metric := analytics.FindMetric(name)
			value, exists := values[index][strings.Join(row.Keys, "\x00")]
			cell := Cell{Text: format(metric, value.Value, false), Link: renderer.link(metric, value.List), Number: true}
			if !exists {
				cell.Text = "0"
				if metric.Unit == analytics.UnitDays {
					cell.Text = "–"
				}
			}
			cells = append(cells, cell)
		}
		view.Table.Rows = append(view.Table.Rows, cells)
	}
	view.Visible = true
	return nil
}

func (renderer *Renderer) heatmap(ctx context.Context, view *View, request analytics.Request) error {
	metric := request.Metric
	limit := request.Limit
	if limit == 0 {
		limit = 10
	}
	field := store.FindingSchema.Field(request.Groups[0])
	view.Table.Columns, view.Visible = []string{field.Label}, true
	largest := 0.0
	cells := map[[2]string]analytics.Row{}
	var rows, columns []string
	if len(request.Groups) == 1 {
		request.Limit = limit
		timeline, err := renderer.Engine.Timeline(ctx, request)
		if err != nil {
			return err
		}
		for _, line := range timeline {
			rows = append(rows, line.Name)
			for step, point := range line.Points {
				cells[[2]string{line.Name, strconv.Itoa(step)}] = analytics.Row{Value: point, List: line.Lists[step]}
				largest = math.Max(largest, point.Number)
			}
		}
		for step, bucket := range request.Span.Buckets {
			columns = append(columns, strconv.Itoa(step))
			view.Table.Columns = append(view.Table.Columns, bucket.From.Format("2 Jan"))
		}
	} else {
		totals := func(name string, keep int) ([]string, error) {
			single := request
			single.Groups, single.Compare, single.Limit = []string{name}, false, 0
			found, err := renderer.Engine.Breakdown(ctx, single)
			names := make([]string, 0, len(found))
			for _, row := range found[:min(len(found), keep)] {
				names = append(names, row.Keys[0])
			}
			return names, err
		}
		var err error
		if rows, err = totals(request.Groups[0], limit); err != nil {
			return err
		}
		if columns, err = totals(request.Groups[1], 12); err != nil {
			return err
		}
		if len(store.FindingSchema.Field(request.Groups[1]).Values) == 0 {
			slices.Sort(columns)
		}
		request.Limit, request.Compare = 0, false
		found, err := renderer.Engine.Breakdown(ctx, request)
		if err != nil {
			return err
		}
		for _, row := range found {
			if slices.Contains(rows, row.Keys[0]) && slices.Contains(columns, row.Keys[1]) {
				cells[[2]string{row.Keys[0], row.Keys[1]}] = row
				largest = math.Max(largest, row.Value.Number)
			}
		}
		for _, name := range columns {
			view.Table.Columns = append(view.Table.Columns, renderer.name(request.Groups[1], name))
		}
	}
	if largest == 0 {
		view.State, view.Message, view.Visible = Empty, "No finding matches in this period.", false
		return nil
	}
	for _, row := range rows {
		line := []Cell{{Text: renderer.name(request.Groups[0], row)}}
		for _, column := range columns {
			value := cells[[2]string{row, column}]
			cell := Cell{Text: chart.Compact(value.Value.Number), Number: true, Heat: heat(value.Value.Number, largest)}
			if value.Value.Number > 0 {
				cell.Link = renderer.link(metric, value.List)
			}
			line = append(line, cell)
		}
		view.Table.Rows = append(view.Table.Rows, line)
	}
	return nil
}

func (renderer *Renderer) sankey(ctx context.Context, view *View, request analytics.Request, width, height int) error {
	const keep = 7
	fields := request.Groups
	titles := make([]string, len(fields))
	request.Limit, request.Compare = 0, false
	largest := make([]map[string]bool, len(fields))
	for index, name := range fields {
		titles[index] = store.FindingSchema.Field(name).Label
		single := request
		single.Groups = []string{name}
		rows, err := renderer.Engine.Breakdown(ctx, single)
		if err != nil {
			return err
		}
		largest[index] = map[string]bool{}
		for position, row := range rows {
			if position < keep || len(rows) == keep+1 {
				largest[index][row.Keys[0]] = true
			}
		}
	}
	view.Table.Columns = []string{"From", "To", request.Metric.Label}
	var flows []chart.Flow
	name := func(column int, value string) string {
		if !largest[column][value] {
			return analytics.Other
		}
		return renderer.name(fields[column], value)
	}
	original := map[string]string{}
	for column := range len(fields) - 1 {
		pair := request
		pair.Groups = fields[column : column+2]
		rows, err := renderer.Engine.Breakdown(ctx, pair)
		if err != nil {
			return err
		}
		positions := map[[2]string]int{}
		for _, row := range rows {
			if row.Value.Number == 0 {
				continue
			}
			from, to := name(column, row.Keys[0]), name(column+1, row.Keys[1])
			original[strconv.Itoa(column)+from], original[strconv.Itoa(column+1)+to] = row.Keys[0], row.Keys[1]
			if position, known := positions[[2]string{from, to}]; known {
				flows[position].Value += row.Value.Number
				flows[position].Link = ""
				continue
			}
			positions[[2]string{from, to}] = len(flows)
			flows = append(flows, chart.Flow{Column: column, From: from, To: to, Value: row.Value.Number, Link: renderer.link(request.Metric, row.List)})
		}
	}
	if len(flows) == 0 {
		view.State, view.Message = Empty, "No finding matches in this period."
		return nil
	}
	for _, flow := range flows {
		view.Table.Rows = append(view.Table.Rows, []Cell{{Text: flow.From}, {Text: flow.To}, {Text: chart.Exact(flow.Value), Link: flow.Link, Number: true}})
	}
	view.Chart = chart.Sankey(width, height, request.Metric.Label+" from "+strings.ToLower(strings.Join(titles, " to ")), titles, flows, func(column int, shown string, position int) string {
		if shown == analytics.Other {
			return "color-other"
		}
		return renderer.color(fields[column], original[strconv.Itoa(column)+shown], position)
	})
	return nil
}

func (renderer *Renderer) scatter(ctx context.Context, view *View, request analytics.Request, width, height int) error {
	limit := request.Limit
	if limit == 0 {
		limit = 50
	}
	request.Limit, request.Compare = 0, false
	horizontal, vertical := analytics.FindMetric(view.Metrics[0]), analytics.FindMetric(view.Metrics[1])
	request.Metric = horizontal
	first, err := renderer.Engine.Breakdown(ctx, request)
	if err != nil {
		return err
	}
	request.Metric = vertical
	second, err := renderer.Engine.Breakdown(ctx, request)
	if err != nil {
		return err
	}
	other := map[string]analytics.Value{}
	for _, row := range second {
		other[row.Keys[0]] = row.Value
	}
	view.Table.Columns = []string{store.FindingSchema.Field(request.Groups[0]).Label, horizontal.Label, vertical.Label}
	var dots []chart.Dot
	for _, row := range first {
		value := other[row.Keys[0]]
		if !row.Value.Known || !value.Known || len(dots) == limit {
			continue
		}
		dot := chart.Dot{Name: renderer.name(request.Groups[0], row.Keys[0]), X: row.Value.Number, Y: value.Number, Link: renderer.link(horizontal, row.List)}
		dots = append(dots, dot)
		view.Table.Rows = append(view.Table.Rows, []Cell{{Text: dot.Name}, {Text: format(horizontal, row.Value, false), Link: dot.Link, Number: true}, {Text: format(vertical, value, false), Number: true}})
	}
	if len(dots) == 0 {
		view.State, view.Message = Empty, "No finding matches in this period."
		return nil
	}
	view.Chart = chart.Scatter(width, height, vertical.Label+" against "+strings.ToLower(horizontal.Label), horizontal.Label, vertical.Label, dots)
	return nil
}

// bin is one step of a distribution. The query selects exactly its findings.
type bin struct{ label, query string }

func steps(field string, limits []string, labels []string) []bin {
	bins := make([]bin, len(labels))
	for index, label := range labels {
		condition := ""
		if index > 0 {
			condition = field + ":>=" + limits[index-1]
		}
		if index < len(limits) {
			condition = strings.TrimSpace(condition + " " + field + ":<" + limits[index])
		}
		bins[index] = bin{label, condition}
	}
	return bins
}

// distributions lists the fields with fixed steps.
var distributions = map[string][]bin{
	"age": {
		{"Under 1 day", "first_seen:>-1d"}, {"1 to 7 days", "first_seen:<=-1d first_seen:>-7d"}, {"7 to 30 days", "first_seen:<=-7d first_seen:>-30d"},
		{"30 to 90 days", "first_seen:<=-30d first_seen:>-90d"}, {"90 days to a year", "first_seen:<=-90d first_seen:>-365d"}, {"Over a year", "first_seen:<=-365d"},
	},
	"risk": steps("risk", []string{"20", "40", "60", "80"}, []string{"0 to 19", "20 to 39", "40 to 59", "60 to 79", "80 to 100"}),
	"cvss": steps("cvss", []string{"0.1", "4", "7", "9"}, []string{"Not scored", "0.1 to 3.9", "4.0 to 6.9", "7.0 to 8.9", "9.0 to 10"}),
	"epss": steps("epss", []string{"0.001", "0.01", "0.1", "0.5"}, []string{"Under 0.1%", "0.1% to 1%", "1% to 10%", "10% to 50%", "Over 50%"}),
}

// DistributionFields lists the fields of a distribution widget.
var DistributionFields = []string{"age", "risk", "cvss", "epss"}

func (renderer *Renderer) distribution(ctx context.Context, view *View, selection query.Query) error {
	view.Notice = "Open findings now"
	open, err := query.Parse(store.FindingSchema, "-state:resolved")
	if err != nil {
		return err
	}
	base := open.And(selection).And(renderer.Engine.Filter)
	counts := make([]int, 0, 6)
	largest, total := 0, 0
	bins := distributions[view.Groups[0]]
	view.Table.Columns = []string{strings.ToUpper(view.Groups[0][:1]) + view.Groups[0][1:], "Open findings"}
	lists := make([]string, len(bins))
	for index, bin := range bins {
		condition, err := query.Parse(store.FindingSchema, bin.query)
		if err != nil {
			return err
		}
		narrowed := base.And(condition)
		count, err := renderer.Engine.Store.CountFindings(ctx, store.FindingQuery{Query: narrowed, Access: renderer.Engine.Access, Cluster: renderer.Engine.Cluster, Now: renderer.Engine.Now})
		if err != nil {
			return err
		}
		counts, lists[index] = append(counts, count), renderer.Findings(narrowed.String())
		largest, total = max(largest, count), total+count
	}
	if total == 0 {
		view.State, view.Message = Empty, "No open finding matches."
		return nil
	}
	for index, bin := range bins {
		text := chart.Exact(float64(counts[index]))
		view.Bars = append(view.Bars, Bar{Name: bin.label, Text: text, Link: lists[index], Color: "color-1", Share: math.Round(float64(counts[index])*1000/float64(largest)) / 10})
		view.Table.Rows = append(view.Table.Rows, []Cell{{Text: bin.label}, {Text: text, Link: lists[index], Number: true}})
	}
	return nil
}

func (renderer *Renderer) findings(ctx context.Context, view *View, selection query.Query) error {
	open, err := query.Parse(store.FindingSchema, "-state:resolved")
	if err != nil {
		return err
	}
	limit := view.Limit
	if limit == 0 {
		limit = 10
	}
	request := store.FindingQuery{Query: open.And(selection).And(renderer.Engine.Filter), Access: renderer.Engine.Access, Cluster: renderer.Engine.Cluster, Now: renderer.Engine.Now}
	found, next, err := renderer.Engine.Store.Findings(ctx, request, store.Page{Limit: limit})
	if err != nil {
		return err
	}
	if len(found) == 0 {
		view.State, view.Message = Empty, "No open finding matches."
		return nil
	}
	if next != "" {
		view.More = renderer.Findings(request.Query.String())
	}
	view.Findings, view.Visible = found, true
	view.Table.Columns = []string{"Severity", "Finding", "Object", "Risk", "First seen"}
	for _, item := range found {
		view.Table.Rows = append(view.Table.Rows, []Cell{{Text: item.Severity, Severity: item.Severity}, {Text: item.Title}, {Text: item.Object}, {Text: strconv.Itoa(item.Risk), Number: true}, {Text: item.FirstSeen.In(renderer.Engine.Now.Location()).Format(time.DateTime)}})
	}
	return nil
}

func (renderer *Renderer) forecast(ctx context.Context, view *View, selection query.Query, width, height int) error {
	goal, err := renderer.Engine.Forecast(ctx, selection.And(renderer.Engine.Filter))
	if err != nil {
		return err
	}
	view.Estimate = &goal
	request := analytics.Request{Metric: analytics.FindMetric("open"), Query: selection, Span: renderer.Span}
	view.Display = "line"
	if err := renderer.timeline(ctx, view, request, width, height); err != nil || view.State != Shown {
		return err
	}
	switch {
	case goal.Known && goal.Current == 0:
		view.Message = "No finding is open."
	case !goal.Forecast.Ready():
		view.Message = "Not enough history for a forecast. " + missing(goal)
	case !goal.Arrival.Falling:
		view.Message = "At the current pace, the number does not reach zero."
	case goal.Arrival.Beyond:
		view.Message = fmt.Sprintf("At the current pace, it takes longer than the %d days that the history allows to estimate.", goal.Forecast.Horizon)
	default:
		view.Message = "At the current pace, zero is reached around " + goal.Date(goal.Arrival.Middle).Format("2 January 2006") + "."
		view.Notice = "Between " + goal.Date(goal.Arrival.Early).Format("2 Jan") + " and " + goal.Date(goal.Arrival.Late).Format("2 Jan 2006")
	}
	return nil
}

func missing(goal analytics.Goal) string {
	if goal.Forecast.MissingDays > goal.Forecast.MissingMeasured {
		return "KubeHunt needs " + more(goal.Forecast.MissingDays) + "."
	}
	return "KubeHunt needs scans on " + more(goal.Forecast.MissingMeasured) + "."
}

// CSV returns the data of a widget. Cells that a spreadsheet would run as a
// formula get a leading apostrophe.
func (view View) CSV() [][]string {
	rows := [][]string{view.Table.Columns}
	for _, row := range view.Table.Rows {
		line := make([]string, len(row))
		for index, cell := range row {
			line[index] = Plain(cell.Text)
		}
		rows = append(rows, line)
	}
	return rows
}

// Plain keeps a spreadsheet from running a text as a formula.
func Plain(text string) string {
	if text != "" && strings.ContainsRune("=+-@\t\r", rune(text[0])) {
		if _, err := strconv.ParseFloat(text, 64); err != nil {
			return "'" + text
		}
	}
	return text
}
