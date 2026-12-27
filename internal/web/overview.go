package web

import (
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/dashboard"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	attentionLimit = 5
	attentionDays  = 7
)

// headline is one of the numbers at the top of the overview.
type headline struct {
	Label, Value, Note, URL, Help string
	// Delta is the signed change, and Trend says whether it is good or bad.
	Delta, Trend, Direction string
	Class                   string
}

// attention is one thing that a person should look at first.
type attention struct {
	Level, Title, Text, URL string
	At                      time.Time
	// Series and Day are set for an unusual value, which a person can accept.
	Series, Day string
}

type clusterRow struct {
	Name, URL           string
	Scan                *store.Scan
	Health              health
	Scanning            bool
	Critical, High      int
	Exploited, Open     int
	Spark               template.HTML
	CriticalURL, AllURL string
	HighURL             string
	ExploitedURL        string
	Error               string
}

type overviewScreen struct {
	framed
	Since     string
	Headlines []headline
	Trend     boardWidget
	Goal      boardWidget
	Donuts    []boardWidget
	Attention []attention
	Missing   int
	Clusters  []clusterRow
	Cluster   *overviewView
}

func (visit *visit) count(text query.Query) (int, error) {
	return visit.database.CountFindings(visit.ctx(), store.FindingQuery{Query: text, Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now})
}

func delta(before, after int, falling bool) (text, trend, direction string) {
	switch {
	case after == before:
		return "No change", "neutral", "same"
	case after > before:
		text, trend, direction = "+"+chart.Exact(float64(after-before)), "good", "up"
	default:
		text, trend, direction = "−"+chart.Exact(float64(before-after)), "bad", "down"
	}
	if falling {
		trend = map[string]string{"good": "bad", "bad": "good"}[trend]
	}
	return text, trend, direction
}

// headlines compares the open findings with the scan before. Across clusters it
// compares with a week ago, because every cluster has its own scan times.
func (visit *visit) headlines(view *overviewScreen) error {
	var before time.Time
	var latest, previous *store.Scan
	if visit.cluster.All {
		first, err := visit.database.FirstScan(visit.ctx(), "")
		if err != nil {
			return err
		}
		if week := visit.now.AddDate(0, 0, -7); !first.IsZero() && first.Before(week) {
			before, view.Since = week, "since 7 days ago"
		}
	} else if visit.cluster.ID != "" {
		scans, err := visit.database.Scans(visit.ctx(), store.ScanFilter{Clusters: []string{visit.cluster.ID}, Statuses: []string{store.ScanSucceeded}, Limit: 2})
		if err != nil {
			return err
		}
		if len(scans) > 0 {
			latest = &scans[0]
		}
		if len(scans) > 1 {
			previous, before, view.Since = &scans[1], scans[1].EndedAt, "since the scan before"
		}
	}
	if latest != nil && visit.access().All {
		item := headline{Label: "Posture score", Value: "Not known", URL: visit.link("/coverage"), Help: analytics.FindMetric("score").Help}
		if latest.Score != nil {
			item.Value = strconv.Itoa(*latest.Score) + "%"
			if previous != nil && previous.Score != nil {
				item.Delta, item.Trend, item.Direction = delta(*previous.Score, *latest.Score, false)
			}
		}
		view.Headlines = append(view.Headlines, item)
	}
	// Zero would claim that somebody looked.
	missing := map[string]string{}
	last, err := visit.lastScans()
	if err != nil {
		return err
	}
	if len(last) == 0 {
		missing = map[string]string{"Critical": "No scan yet", "High": "No scan yet", "Known exploited": "No scan yet", "All open findings": "No scan yet"}
	} else if !slices.ContainsFunc(last, func(scan store.Scan) bool { return slices.Contains(scan.Modules, "images") }) {
		missing["Known exploited"] = "Images were not scanned"
	}
	for _, item := range []struct{ label, filter, help, class string }{
		{"Critical", "severity:critical", "Open findings with critical severity.", "critical"},
		{"High", "severity:high", "Open findings with high severity.", "high"},
		{"Known exploited", "exploited:yes", "Open vulnerabilities that CISA lists as exploited in real attacks.", ""},
		{"All open findings", "", "Findings that the last successful scan still saw or could not check again.", ""},
	} {
		selected := openFindings.And(mustParse(item.filter))
		now, err := visit.count(selected)
		if err != nil {
			return err
		}
		entry := headline{Label: item.label, Value: chart.Compact(float64(now)), URL: visit.link("/findings", "q", selected.String()), Help: item.help, Class: item.class}
		if reason := missing[item.label]; reason != "" && now == 0 {
			entry.Value, entry.Note = "–", reason
		} else if !before.IsZero() {
			earlier, err := visit.count(mustParse("-muted:yes").And(mustParse(item.filter)).At("open_at", before))
			if err != nil {
				return err
			}
			entry.Delta, entry.Trend, entry.Direction = delta(earlier, now, true)
		}
		view.Headlines = append(view.Headlines, entry)
	}
	return nil
}

// overviewCharts are the charts of the overview.
var overviewCharts = dashboard.Definition{Title: "Overview", Range: "30d", Widgets: []dashboard.Widget{
	{ID: "trend", Type: dashboard.TypeTime, Title: "Open findings by severity", Width: 8, Height: 5, Metrics: []string{"open"}, Groups: []string{"severity"}, Query: "-muted:yes", Display: "area", Changes: true},
	{ID: "goal", Type: dashboard.TypeForecast, Title: "When could critical findings reach zero?", Width: 6, Height: 5, Query: "-muted:yes severity:critical"},
	{ID: "severities", Type: dashboard.TypeDonut, Title: "Open findings by severity", Width: 4, Height: 4, Metrics: []string{"open"}, Groups: []string{"severity"}, Query: "-muted:yes"},
	{ID: "sources", Type: dashboard.TypeDonut, Title: "Open findings by source", Width: 4, Height: 4, Metrics: []string{"open"}, Groups: []string{"source"}, Query: "-muted:yes"},
	{ID: "namespaces", Type: dashboard.TypeDonut, Title: "Risk by namespace", Width: 4, Height: 4, Metrics: []string{"risk"}, Groups: []string{"namespace"}, Query: "-muted:yes"},
}}

func (visit *visit) handleOverviewWidget() error { return visit.sendWidget(overviewCharts, "/") }

func (visit *visit) handleOverview() error {
	view := &overviewScreen{}
	if err := visit.headlines(view); err != nil {
		return err
	}
	renderer, err := visit.renderer(analytics.NewSpan(overviewCharts.Range, visit.now), false, query.Query{})
	if err != nil {
		return err
	}
	frame := boardFrame{address: pageQuery{path: "/"}, span: renderer.Span}
	content := visit.contentWidth()
	view.Trend = visit.boardWidget(renderer, overviewCharts.Widgets[0], frame, content)
	view.Goal = visit.boardWidget(renderer, overviewCharts.Widgets[1], frame, content)
	for _, widget := range overviewCharts.Widgets[2:] {
		view.Donuts = append(view.Donuts, visit.boardWidget(renderer, widget, frame, content))
	}
	watched, err := renderer.Engine.Watch(visit.ctx())
	if err != nil {
		return err
	}
	view.Missing = watched.Missing
	if view.Attention, err = visit.attention(watched); err != nil {
		return err
	}
	if visit.cluster.All {
		if view.Clusters, err = visit.compareClusters(renderer.Span); err != nil {
			return err
		}
		return visit.show(page{name: "overview", title: "Security posture", description: "All clusters together. Choose a cluster at the top to see what to fix first in it."}, view)
	}
	result, err := visit.result()
	if err != nil {
		return err
	}
	if result != nil {
		view.Cluster = overviewPage(result)
	}
	return visit.show(page{name: "overview", title: "Security posture", description: "What changed, and what to fix first."}, view)
}

// attention joins problems of KubeHunt itself with unusual numbers. It never
// claims a cause.
func (visit *visit) attention(watched analytics.Watched) ([]attention, error) {
	var items []attention
	if visit.access().All {
		events, err := visit.database.SystemEvents(visit.ctx(), 0, 50)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, event := range events {
			key := event.Type + event.Subject
			if seen[key] || visit.now.Sub(event.At) > attentionDays*24*time.Hour || !visit.current(event) {
				continue
			}
			seen[key] = true
			items = append(items, attention{Level: event.Level, Title: map[string]string{"scan.failing": "Scans of " + event.Subject + " fail", "vulnerabilities.stale": "The vulnerability data is old"}[event.Type], Text: event.Message, At: event.At, URL: "/scans"})
			if items[len(items)-1].Title == "" {
				items[len(items)-1].Title = capitalize(event.Subject)
			}
		}
	}
	for _, item := range watched.Unusual {
		text := fmt.Sprintf("%s on %s. The usual range is %s to %s.", chart.Exact(item.Value), item.Day.Format("2 January"), chart.Exact(item.Expected.Low), chart.Exact(item.Expected.High))
		if item.CoverageNew {
			text += " A scan checked more than the day before, so this can be a change of coverage."
		}
		if len(item.Rules) > 0 {
			text += " Most new findings come from " + item.Rules[0].Keys[0] + "."
		}
		items = append(items, attention{Level: "notice", Title: "Unusual: " + item.Label, Text: text, At: item.Day, URL: visit.link("/findings", "q", item.List), Series: item.Series, Day: item.Day.Format(time.DateOnly)})
	}
	return items[:min(len(items), attentionLimit)], nil
}

// current drops a report about failing scans once a scan has worked again.
func (visit *visit) current(event store.SystemEvent) bool {
	if event.Type != "scan.failing" {
		return true
	}
	scans, err := visit.database.Scans(visit.ctx(), store.ScanFilter{Targets: []string{event.Subject}, Statuses: []string{store.ScanSucceeded}, Limit: 1})
	return err != nil || len(scans) == 0 || scans[0].EndedAt.Before(event.At)
}

func (visit *visit) compareClusters(span analytics.Span) ([]clusterRow, error) {
	schedules, err := visit.database.Schedules(visit.ctx())
	if err != nil {
		return nil, err
	}
	var rows []clusterRow
	for _, item := range visit.cluster.options {
		row := clusterRow{Name: item.Name, URL: "/?cluster=" + item.Key}
		if item.target != nil {
			state := item.target.snapshot()
			row.Scanning, row.Error = state.Scanning, state.LastError
			row.Health = visit.console.health(item.Key, state.CompletedAt, schedules)
		}
		if item.ID != "" {
			single := *visit
			single.cluster = selection{option: item, options: visit.cluster.options}
			scans, err := single.lastScans()
			if err != nil {
				return nil, err
			}
			if len(scans) > 0 {
				row.Scan = &scans[0]
			}
			for _, number := range []struct {
				filter string
				count  *int
				link   *string
			}{{"severity:critical", &row.Critical, &row.CriticalURL}, {"severity:high", &row.High, &row.HighURL}, {"exploited:yes", &row.Exploited, &row.ExploitedURL}, {"", &row.Open, &row.AllURL}} {
				selected := openFindings.And(mustParse(number.filter))
				if *number.count, err = single.count(selected); err != nil {
					return nil, err
				}
				*number.link = single.link("/findings", "q", selected.String())
			}
			engine := analytics.Engine{Store: visit.database, Access: visit.access(), Cluster: item.ID, Now: visit.now}
			timeline, err := engine.Timeline(visit.ctx(), analytics.Request{Metric: analytics.FindMetric("open"), Span: span})
			if err != nil {
				return nil, err
			}
			if len(timeline) == 1 {
				points := make([]*float64, len(timeline[0].Points))
				for index := range timeline[0].Points {
					if timeline[0].Points[index].Known {
						points[index] = &timeline[0].Points[index].Number
					}
				}
				row.Spark = chart.Spark(points, 120, 28)
			}
			if !visit.access().All && row.Scan != nil {
				row.Scan.Score = nil
			}
		}
		rows = append(rows, row)
	}
	slices.SortStableFunc(rows, func(left, right clusterRow) int {
		return (right.Critical-left.Critical)*1000000 + (right.High - left.High)
	})
	return rows, nil
}

func (visit *visit) handleMarkExpected() error {
	series, day := visit.form("series"), visit.form("day")
	if _, err := time.Parse(time.DateOnly, day); err != nil || series == "" || len(series) > 300 {
		return refuse(http.StatusBadRequest, "invalid day")
	}
	if err := visit.change("measurement", series, store.Changes{"until": set(day)}, func(tx *store.Tx) error {
		return tx.MarkExpected(series, day, visit.who.Actor.Name)
	}); err != nil {
		return err
	}
	return visit.redirect(safePath(visit.form("return")), "expected")
}

// needsEverything refuses pages whose data cannot be limited to a namespace.
func (visit *visit) needsEverything() error {
	if !visit.access().All {
		return refuse(http.StatusForbidden, "This page shows whole clusters, and your role covers only a part of them.")
	}
	return nil
}
