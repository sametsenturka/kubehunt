package analytics

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/trend"
)

const (
	watchedDays  = 7
	watchedNames = 20
	topRules     = 3
	historyDays  = 60
	forecastDays = 90
)

// Unusual is a day with more findings than the days before suggest.
type Unusual struct {
	// Series names the measurement in the database, and Label for a person.
	Series      string
	Label       string
	Day         time.Time
	Value       float64
	Expected    trend.Expectation
	Rules       []Row
	List        string
	CoverageNew bool // The scan checked something else than the day before.
}

// daySeries is one value for each day. Days without a scan repeat the value
// before and are not measured.
type daySeries struct {
	values   []float64
	measured []bool
	// reset marks the days on which a new level started for a known reason.
	reset []bool
}

// history returns the measurements before a day, moved to its level.
func (series daySeries) history(day int) (values []float64, measured int) {
	values = slices.Clone(series.values[:day])
	for index := 1; index < day; index++ {
		if !series.reset[index] {
			continue
		}
		step := series.values[index] - series.values[index-1]
		for earlier := range index {
			values[earlier] += step
		}
	}
	start := 0
	for start < day && !series.measured[start] {
		start++
	}
	for _, known := range series.measured[start:day] {
		if known {
			measured++
		}
	}
	return values[start:], measured
}

// expect returns the usual range of a day.
func (series daySeries) expect(day int) trend.Expectation {
	values, measured := series.history(day)
	if missing := trend.MinimumDays - measured; missing > 0 {
		return trend.Expectation{Missing: missing}
	}
	return trend.Expect(values)
}

// coverageChanges marks the steps in which a scan checked something else: a new version, other
// rules, another scope, or other modules.
func (engine *Engine) coverageChanges(ctx context.Context, span Span) ([]bool, error) {
	scans, err := engine.history(ctx, span.From.AddDate(0, 0, -30))
	if err != nil {
		return nil, err
	}
	changed := make([]bool, len(span.Buckets))
	last := map[string]store.Scan{}
	for _, scan := range scans {
		if scan.Status != store.ScanSucceeded {
			continue
		}
		before, seen := last[scan.ClusterID]
		last[scan.ClusterID] = scan
		same := seen && before.Version == scan.Version && before.Rules == scan.Rules && slices.Equal(before.Scope, scan.Scope) && slices.Equal(before.Modules, scan.Modules)
		if index := span.index(scan.EndedAt); !same && index >= 0 {
			changed[index] = true
		}
	}
	return changed, nil
}

// ExpectedRange returns the usual range for every step of a daily series, for a
// band on a chart. It is nil if the steps are not days.
func (engine *Engine) ExpectedRange(ctx context.Context, name string, span Span, points []Value) ([]trend.Expectation, error) {
	if span.Step != daily {
		return nil, nil
	}
	scanned, err := engine.Scanned(ctx, span)
	if err != nil {
		return nil, err
	}
	series, err := engine.daySeries(ctx, name, span, points, scanned)
	if err != nil {
		return nil, err
	}
	expected := make([]trend.Expectation, len(points))
	for day := range points {
		expected[day] = series.expect(day)
	}
	return expected, nil
}

func (engine *Engine) daySeries(ctx context.Context, name string, span Span, points []Value, scanned []bool) (daySeries, error) {
	reset, err := engine.coverageChanges(ctx, span)
	if err != nil {
		return daySeries{}, err
	}
	if engine.marks == nil {
		if engine.marks, err = engine.Store.ExpectedDays(ctx); err != nil {
			return daySeries{}, err
		}
	}
	series := daySeries{values: make([]float64, len(points)), measured: make([]bool, len(points)), reset: slices.Clone(reset)}
	for index, point := range points {
		series.values[index], series.measured[index] = point.Number, point.Known && scanned[index]
		if engine.marks[[2]string{name, span.Buckets[index].From.Format(time.DateOnly)}] {
			series.reset[index] = true
		}
	}
	return series, nil
}

// Watched is the result of looking at every measurement.
type Watched struct {
	Unusual []Unusual
	// Missing is the number of days until there is enough history.
	Missing int
}

// Watch looks for unusual increases in the last days. It never changes a
// finding or a severity.
func (engine *Engine) Watch(ctx context.Context) (Watched, error) {
	span := newSpan(midnight(engine.Now).AddDate(0, 0, 1-historyDays), engine.Now, engine.Now)
	scanned, err := engine.Scanned(ctx, span)
	if err != nil {
		return Watched{}, err
	}
	coverage, err := engine.coverageChanges(ctx, span)
	if err != nil {
		return Watched{}, err
	}
	result := Watched{}
	for _, item := range []struct{ metric, group string }{{"open", ""}, {"open", "severity"}, {"open", "source"}, {"opened", ""}, {"opened", "namespace"}} {
		metric := FindMetric(item.metric)
		request := Request{Metric: metric, Span: span}
		if item.group != "" {
			request.Groups = []string{item.group}
		}
		timeline, err := engine.Timeline(ctx, request)
		if err != nil {
			return result, err
		}
		for position, line := range timeline[:min(len(timeline), watchedNames)] {
			name, label := item.metric, metric.Label
			if item.group != "" {
				name += ":" + item.group + ":" + line.Name
				label += ", " + strings.ToLower(store.FindingSchema.Field(item.group).Label) + " " + orNone(line.Name)
			}
			series, err := engine.daySeries(ctx, name, span, line.Points, scanned)
			if err != nil {
				return result, err
			}
			if item.group == "" && position == 0 && item.metric == "open" {
				result.Missing = series.expect(len(series.values) - 1).Missing
			}
			for day := len(series.values) - 1; day >= max(0, len(series.values)-watchedDays); day-- {
				expected := series.expect(day)
				if !series.measured[day] || series.reset[day] && !coverage[day] || !expected.Unusual(series.values[day]) || series.values[day] <= expected.High {
					continue
				}
				unusual := Unusual{Series: name, Label: label, Day: span.Buckets[day].From, Value: series.values[day], Expected: expected, List: line.Lists[day], CoverageNew: coverage[day]}
				selection := everything
				if item.group != "" {
					selection = selection.Where(item.group, line.Name)
				}
				if unusual.Rules, err = engine.newRules(ctx, selection, span.Buckets[day]); err != nil {
					return result, err
				}
				result.Unusual = append(result.Unusual, unusual)
				break
			}
		}
	}
	slices.SortStableFunc(result.Unusual, func(left, right Unusual) int {
		if order := right.Day.Compare(left.Day); order != 0 {
			return order
		}
		return int((right.Value - right.Expected.High) - (left.Value - left.Expected.High))
	})
	return result, nil
}

func orNone(name string) string {
	if name == "" {
		return "none"
	}
	return name
}

func (engine *Engine) newRules(ctx context.Context, selection query.Query, day Bucket) ([]Row, error) {
	rows, err := engine.Breakdown(ctx, Request{Metric: FindMetric("opened"), Query: selection, Groups: []string{"rule"}, Span: Span{From: day.From, To: day.To, Step: daily, Buckets: []Bucket{day}}})
	return rows[:min(len(rows), topRules)], err
}

// Goal estimates when the open findings of a query reach zero.
type Goal struct {
	Forecast trend.Forecast
	Arrival  trend.Arrival
	Current  float64
	Known    bool
	// Day is the last measured day. The arrival counts from it.
	Day time.Time
}

// Date returns the day of an arrival.
func (goal Goal) Date(days int) time.Time { return goal.Day.AddDate(0, 0, days) }

// Forecast looks at the last 90 days and stops at the last coverage change,
// because the values before it measure something else.
func (engine *Engine) Forecast(ctx context.Context, selection query.Query) (Goal, error) {
	span := newSpan(midnight(engine.Now).AddDate(0, 0, 1-forecastDays), engine.Now, engine.Now)
	timeline, err := engine.Timeline(ctx, Request{Metric: FindMetric("open"), Query: selection, Span: span})
	if err != nil || len(timeline) == 0 {
		return Goal{}, err
	}
	scanned, err := engine.Scanned(ctx, span)
	if err != nil {
		return Goal{}, err
	}
	coverage, err := engine.coverageChanges(ctx, span)
	if err != nil {
		return Goal{}, err
	}
	goal := Goal{}
	var points []trend.Point
	for day, value := range timeline[0].Points {
		if !value.Known || !scanned[day] {
			continue
		}
		if coverage[day] {
			points = nil
		}
		points = append(points, trend.Point{Day: day, Value: value.Number})
		goal.Current, goal.Known, goal.Day = value.Number, true, span.Buckets[day].From
	}
	goal.Forecast = trend.Project(points)
	goal.Arrival = goal.Forecast.Reach(0)
	return goal, nil
}
