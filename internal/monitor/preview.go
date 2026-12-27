package monitor

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// PreviewDays is the time that a preview looks back.
const PreviewDays = 30

// Preview says what a monitor sees now, and what it would have sent.
type Preview struct {
	State   string   `json:"state"`
	Value   *float64 `json:"value"`
	Summary string   `json:"summary"`
	// Messages counts the notifications of the last 30 days for each channel.
	Messages int `json:"messages"`
	// Note says how exact the count is.
	Note string `json:"note"`
	// Days and Values are the measurement at the end of each day.
	Days   []time.Time          `json:"-"`
	Values []*float64           `json:"-"`
	List   string               `json:"query,omitempty"`
	Total  int                  `json:"total"`
	Sample []store.Finding      `json:"-"`
	States []store.MonitorState `json:"-"`
}

const (
	byDay  = "The count uses one value for each day, so changes within a day are missing."
	exact  = "The count uses the times of the scans."
	byScan = "The count uses the results of the scans. Late scans cannot be counted afterwards."
)

// Preview checks a monitor that is not stored yet.
func (watcher *Watcher) Preview(ctx context.Context, item store.Monitor) (Preview, error) {
	if err := Check(&item); err != nil {
		return Preview{}, err
	}
	settings, err := ParseSettings(item.Config)
	if err != nil {
		return Preview{}, err
	}
	condition, err := query.Parse(Schema(item.Kind), item.Query)
	if err != nil {
		return Preview{}, err
	}
	round, err := watcher.round(ctx)
	if err != nil {
		return Preview{}, err
	}
	since := round.now.AddDate(0, 0, -PreviewDays)
	event, err := watcher.Store.LastFindingEvent(ctx)
	if err != nil {
		return Preview{}, err
	}
	if item.Kind == Signal {
		event = 0
	}
	if item.Progress, err = json.Marshal(progress{Event: event, At: round.now}); err != nil {
		return Preview{}, err
	}
	item.State, item.Told = "", ""
	now, err := round.read(ctx, item, settings)
	if err != nil {
		return Preview{}, err
	}
	result := Preview{State: now.state, Value: now.value, Summary: now.summary, List: now.list, Total: now.total, Note: exact}
	if now.findings != nil {
		if result.Sample, _, err = watcher.Store.Findings(ctx, *now.findings, store.Page{Sort: "severity", Limit: 5}); err != nil {
			return result, err
		}
	}
	switch item.Kind {
	case New:
		arrivals, err := watcher.Store.Arrivals(ctx, round.selection(settings.Cluster, unmuted.And(condition)), 0, since)
		if err != nil {
			return result, err
		}
		result.Messages = len(arrivals)
		result.Note = "The count is the number of scans with a new finding that matches. Recoveries come on top."
		return result, nil
	case Threshold, Change:
		result.Note = byDay
		if err := round.replayLevels(ctx, item, settings, condition, &result); err != nil {
			return result, err
		}
	case Anomaly:
		result.Note = byDay
		err = round.replayUnusual(ctx, settings, condition, &result)
	case Target:
		facts, err := watcher.Store.TargetFacts(ctx, round.selection(settings.Cluster, unmuted.And(condition)), since)
		if err != nil {
			return result, err
		}
		result.Messages = passed(facts, since, round.now)
		result.Note = "The count joins the due dates that passed within one hour. Recoveries come on top."
		return result, nil
	case Signal:
		selection := store.SignalQuery{Query: condition, Cluster: settings.Cluster, Now: round.now}
		times, err := watcher.Store.SignalTimes(ctx, selection, since)
		result.Messages = len(times)
		result.Note = "The count is the number of signals that match. Signals of the same minute come in one message, and recoveries come on top."
		return result, err
	case Scan:
		result.Note = byScan
		err = round.replayScans(ctx, settings, since, &result)
	}
	result.Messages = messages(settings, result.States, round.now)
	return result, err
}

// messages counts what a series of states would have sent.
func messages(settings Settings, states []store.MonitorState, now time.Time) int {
	count, told := 0, store.MonitorNormal
	for index, item := range states {
		if item.State == store.MonitorNoData && settings.SilentNoData {
			continue
		}
		if item.State != told {
			count++
		}
		told = item.State
		if settings.RepeatHours > 0 && told != store.MonitorNormal {
			until := now
			if index+1 < len(states) {
				until = states[index+1].At
			}
			count += int((until.Sub(item.At) - time.Second) / (time.Duration(settings.RepeatHours) * time.Hour))
		}
	}
	return count
}

// follow adds a state if it differs from the one before.
func (preview *Preview) follow(at time.Time, state string, value *float64) {
	if count := len(preview.States); count == 0 || preview.States[count-1].State != state {
		preview.States = append(preview.States, store.MonitorState{At: at, State: state, Value: value})
	}
}

func (round *round) replayLevels(ctx context.Context, item store.Monitor, settings Settings, condition query.Query, preview *Preview) error {
	metric := analytics.FindMetric(settings.Metric)
	engine := round.engine(settings.Cluster, unmuted.And(condition))
	// A change needs the values before the first day as well.
	span, err := analytics.CustomSpan(round.now.AddDate(0, 0, -PreviewDays-settings.Days*2).Format(time.DateOnly), round.now.Format(time.DateOnly), round.now)
	if err != nil {
		return err
	}
	series, err := engine.Timeline(ctx, analytics.Request{Metric: metric, Span: span})
	if err != nil || len(series) == 0 {
		return err
	}
	points := series[0].Points
	first := max(0, len(points)-PreviewDays)
	state := ""
	for index := first; index < len(points); index++ {
		value := points[index]
		if item.Kind == Change {
			value = shift(metric, settings, points, index)
		}
		day := span.Buckets[index].From
		preview.Days = append(preview.Days, day)
		if !value.Known {
			// Days before the first scan are no missing data.
			preview.Values = append(preview.Values, nil)
			continue
		}
		state = settings.judge(state, value.Number)
		preview.Values = append(preview.Values, &value.Number)
		preview.follow(day, state, &value.Number)
	}
	return nil
}

// shift compares the end of a day, or the days up to it, with the period before.
func shift(metric *analytics.Metric, settings Settings, points []analytics.Value, index int) analytics.Value {
	sum := func(last int) analytics.Value {
		if metric.Stock() {
			if last < 0 {
				return analytics.Value{}
			}
			return points[last]
		}
		total := analytics.Value{Known: last-settings.Days+1 >= 0}
		for day := max(0, last-settings.Days+1); day <= last; day++ {
			total.Known = total.Known && points[day].Known
			total.Number += points[day].Number
		}
		return total
	}
	now, before := sum(index), sum(index-settings.Days)
	if !now.Known || !before.Known {
		return analytics.Value{}
	}
	return analytics.Value{Number: settings.moved(before.Number, now.Number), Known: true}
}

func (round *round) replayUnusual(ctx context.Context, settings Settings, condition query.Query, preview *Preview) error {
	past := *round
	var known progress
	for day := PreviewDays - 1; day >= 0; day-- {
		past.now = round.now.AddDate(0, 0, -day)
		engine := &analytics.Engine{Store: round.Store, Access: store.Everything, Cluster: settings.Cluster, Now: past.now, Filter: unmuted.And(condition)}
		watched, err := engine.Watch(ctx)
		if err != nil {
			return err
		}
		result := past.describe(settings, watched, known)
		known = result.progress
		preview.Days, preview.Values = append(preview.Days, past.now), append(preview.Values, result.value)
		if result.state == store.MonitorNoData && len(preview.States) == 0 {
			continue
		}
		preview.follow(past.now, result.state, result.value)
	}
	return nil
}

// passed counts the messages for due dates that passed while a finding was open.
func passed(facts []store.TargetFact, since, now time.Time) int {
	var times []time.Time
	for _, fact := range facts {
		if fact.Due.After(since) && !fact.Due.After(now) && (fact.Closed.IsZero() || fact.Closed.After(fact.Due)) {
			times = append(times, fact.Due)
		}
	}
	slices.SortFunc(times, time.Time.Compare)
	count := 0
	var last time.Time
	for _, at := range times {
		if count == 0 || at.Sub(last) >= dueWait {
			count, last = count+1, at
		}
	}
	return count
}

func (round *round) replayScans(ctx context.Context, settings Settings, since time.Time, preview *Preview) error {
	scans, err := round.Store.Scans(ctx, store.ScanFilter{Since: since, Limit: 100000})
	if err != nil {
		return err
	}
	slices.Reverse(scans)
	targets := round.Targets()
	failing, complete := map[string]bool{}, map[string][]store.Scan{}
	lost := map[string]bool{}
	for _, scan := range scans {
		if !slices.Contains(targets, scan.Target) || settings.Cluster != "" && scan.Target != settings.Cluster || scan.Status != store.ScanSucceeded && scan.Status != store.ScanFailed {
			continue
		}
		failing[scan.Target] = scan.Status == store.ScanFailed && slices.Contains(settings.Checks, CheckFailed)
		if scan.Status == store.ScanSucceeded {
			last := append([]store.Scan{scan}, complete[scan.Target]...)
			complete[scan.Target] = last[:min(len(last), comparedScans)]
			lost[scan.Target] = slices.Contains(settings.Checks, CheckCoverage) && reduced(complete[scan.Target]) != ""
		}
		state := store.MonitorNormal
		for _, target := range targets {
			if failing[target] {
				state = store.MonitorAlarm
			} else if lost[target] && state == store.MonitorNormal {
				state = store.MonitorWarning
			}
		}
		preview.follow(scan.EndedAt, state, nil)
	}
	return nil
}
