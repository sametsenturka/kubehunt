package monitor

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/schedule"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	tick = time.Minute
	// measured is the time between two checks of a measurement without a scan.
	measured = 5 * time.Minute
	// dueWait joins the due dates that pass shortly after each other.
	dueWait = time.Hour
	// Reduced coverage is judged against this many scans.
	comparedScans = 10
	mostKeys      = 100
)

// Watcher checks the monitors.
type Watcher struct {
	Store *store.Store
	// Targets returns the names of the configured clusters.
	Targets func() []string
	// Address is where people open KubeHunt, or empty if nobody said so.
	Address string
	Zone    *time.Location
	// Queued is called after a message entered the queue.
	Queued func()

	checking sync.Mutex
	wake     chan struct{}
}

// NewWatcher returns a watcher of an installation without clusters.
func NewWatcher(database *store.Store) *Watcher {
	return &Watcher{Store: database, Zone: time.UTC, Targets: func() []string { return nil }, wake: make(chan struct{}, 1)}
}

// Scanned tells the loop that a scan ended.
func (watcher *Watcher) Scanned() {
	select {
	case watcher.wake <- struct{}{}:
	default:
	}
}

// Loop checks the monitors every minute and after every scan.
func (watcher *Watcher) Loop(ctx context.Context) {
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	scanned := true
	for {
		if err := watcher.Check(ctx, scanned); err != nil && ctx.Err() == nil {
			slog.Error("cannot check the monitors", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			scanned = false
		case <-watcher.wake:
			scanned = true
		}
	}
}

func (watcher *Watcher) now() time.Time { return watcher.Store.Now().In(watcher.Zone) }

// Check looks at every monitor whose time has come. After a scan, that is every
// monitor.
func (watcher *Watcher) Check(ctx context.Context, scanned bool) error {
	watcher.checking.Lock()
	defer watcher.checking.Unlock()
	monitors, err := watcher.Store.Monitors(ctx)
	if err != nil {
		return err
	}
	round, err := watcher.round(ctx)
	if err != nil {
		return err
	}
	var problems []error
	for _, item := range monitors {
		wait := tick / 2
		if item.Kind == Threshold || item.Kind == Change || item.Kind == Anomaly {
			wait = measured
		}
		if !item.Enabled || !scanned && !item.CheckedAt.IsZero() && round.now.Sub(item.CheckedAt) < wait {
			continue
		}
		if err := round.check(ctx, item); err != nil {
			problems = append(problems, fmt.Errorf("monitor %d: %w", item.ID, err))
		}
	}
	return errors.Join(problems...)
}

// CheckOne looks at one monitor now, after a person changed it.
func (watcher *Watcher) CheckOne(ctx context.Context, id int64) error {
	watcher.checking.Lock()
	defer watcher.checking.Unlock()
	item, err := watcher.Store.Monitor(ctx, id)
	if err != nil || !item.Enabled {
		return err
	}
	round, err := watcher.round(ctx)
	if err != nil {
		return err
	}
	return round.check(ctx, item)
}

// round is one look at everything, with one time.
type round struct {
	*Watcher
	now      time.Time
	quiet    quiet
	clusters map[string]string
	engines  map[[2]string]*analytics.Engine
	// newest is the end of the last complete scan of each cluster.
	newest map[string]time.Time
}

func (watcher *Watcher) round(ctx context.Context) (*round, error) {
	result := &round{Watcher: watcher, now: watcher.now(), clusters: map[string]string{}, engines: map[[2]string]*analytics.Engine{}, newest: map[string]time.Time{}}
	downtimes, err := watcher.Store.Downtimes(ctx)
	if err != nil {
		return nil, err
	}
	result.quiet = silence(downtimes, result.now)
	clusters, err := watcher.Store.Clusters(ctx)
	if err != nil {
		return nil, err
	}
	for _, cluster := range clusters {
		result.clusters[cluster.ID] = cluster.Name
		scans, err := watcher.Store.Scans(ctx, store.ScanFilter{Clusters: []string{cluster.ID}, Statuses: []string{store.ScanSucceeded}, Limit: 1})
		if err != nil {
			return nil, err
		}
		if len(scans) > 0 {
			result.newest[cluster.ID] = scans[0].EndedAt
		}
	}
	return result, nil
}

// engine is shared by the monitors with the same condition.
func (round *round) engine(cluster string, filter query.Query) *analytics.Engine {
	key := [2]string{cluster, filter.String()}
	if round.engines[key] == nil {
		round.engines[key] = &analytics.Engine{Store: round.Store, Access: store.Everything, Cluster: cluster, Now: round.now, Filter: filter}
	}
	return round.engines[key]
}

// missing says why there is nothing to measure, or nothing.
func (round *round) missing(settings Settings) string {
	var last time.Time
	for id, at := range round.newest {
		if (settings.Cluster == "" || settings.Cluster == id) && at.After(last) {
			last = at
		}
	}
	switch {
	case last.IsZero():
		return "No scan was complete yet."
	case round.now.Sub(last) > time.Duration(settings.MaxAge)*24*time.Hour:
		return "The last complete scan is from " + last.In(round.Zone).Format("2 Jan 2006") + "."
	}
	return ""
}

// reading is what a monitor sees at one moment.
type reading struct {
	state   string
	value   *float64
	summary string
	// news is set if there is something that no message named, although the
	// state is the same as before.
	news bool
	// findings selects what is behind the state, and total counts it.
	findings *store.FindingQuery
	total    int
	list     string
	// url and named replace the list and the examples for what is no finding.
	url   string
	named []notify.Finding
	// clusters are the IDs of the clusters that the state is about, if there are
	// no findings behind it.
	clusters []string
	progress progress
	extra    []notify.Message
}

func (round *round) selection(cluster string, selected query.Query) store.FindingQuery {
	return store.FindingQuery{Query: selected, Access: store.Everything, Cluster: cluster, Now: round.now}
}

func (round *round) read(ctx context.Context, item store.Monitor, settings Settings) (reading, error) {
	var before progress
	if err := json.Unmarshal(item.Progress, &before); err != nil {
		return reading{}, err
	}
	condition, err := query.Parse(Schema(item.Kind), item.Query)
	if err != nil {
		return reading{}, err
	}
	var result reading
	switch item.Kind {
	case New:
		result, err = round.arrivals(ctx, item, settings, condition, before)
	case Threshold, Change:
		result, err = round.level(ctx, item, settings, condition, before)
	case Anomaly:
		result, err = round.unusual(ctx, settings, condition, before)
	case Target:
		result, err = round.due(ctx, item, settings, condition, before)
	case Scan:
		return round.health(ctx, settings, before)
	case Signal:
		return round.attacks(ctx, settings, condition, before)
	default:
		return reading{}, fmt.Errorf("unknown kind %q", item.Kind)
	}
	// What is already known to be wrong stays wrong. Everything else needs a
	// fresh scan before it can be called normal.
	if reason := round.missing(settings); err == nil && reason != "" && (result.state == store.MonitorNormal || item.Kind == Threshold || item.Kind == Change) {
		result.state, result.summary, result.value, result.findings, result.news = store.MonitorNoData, reason, nil, nil, false
	}
	return result, err
}

func number(value int) *float64 {
	result := float64(value)
	return &result
}

func plural(count int, word string) string {
	if count == 1 {
		return "1 " + word
	}
	return chart.Exact(float64(count)) + " " + word + "s"
}

func (round *round) arrivals(ctx context.Context, item store.Monitor, settings Settings, condition query.Query, known progress) (reading, error) {
	// The place is read first. A scan that ends in between is then seen twice
	// instead of never, and the list of scans removes the second time.
	place, err := round.Store.LastFindingEvent(ctx)
	if err != nil {
		return reading{}, err
	}
	selection := round.selection(settings.Cluster, open.And(condition))
	found, err := round.Store.Arrivals(ctx, selection, known.Event, time.Time{})
	if err != nil {
		return reading{}, err
	}
	result := reading{state: store.MonitorNormal, progress: known}
	result.progress.Event = place
	for _, scan := range found {
		if slices.Contains(known.Scans, scan.Scan) {
			continue
		}
		if scan.First {
			text := fmt.Sprintf("The first scan of %s found %s that this monitor watches. From now on, it tells you only what is new.", scan.Name, plural(scan.Count, "finding"))
			result.extra = append(result.extra, notify.Message{Kind: notify.KindSummary, Summary: text, Total: scan.Count, List: round.findingsURL(condition.Where("cluster", scan.Name))})
			continue
		}
		result.progress.Scans = append(result.progress.Scans, scan.Scan)
		result.progress.Fresh = append(result.progress.Fresh, scan.Scan)
	}
	count := func(scans []int64) (int, error) {
		if len(scans) == 0 {
			return 0, nil
		}
		return round.Store.CountFindings(ctx, selection.ArrivedIn(scans))
	}
	// A scan leaves the list when nothing that it found is open any more.
	remaining := []int64{}
	for _, scan := range result.progress.Scans {
		number, err := count([]int64{scan})
		if err != nil {
			return result, err
		}
		if number > 0 {
			remaining = append(remaining, scan)
		}
	}
	result.progress.Scans = remaining
	result.progress.Fresh = slices.DeleteFunc(slices.Clone(result.progress.Fresh), func(scan int64) bool { return !slices.Contains(remaining, scan) })
	total, err := count(remaining)
	if err != nil {
		return result, err
	}
	result.value, result.total, result.summary = number(total), total, "Everything that this monitor reported is resolved."
	if total == 0 {
		if item.Told == "" || item.Told == store.MonitorNormal {
			result.summary = "No new finding matches."
		}
		return result, nil
	}
	result.state, result.news = store.MonitorAlarm, len(result.progress.Fresh) > 0
	shown := remaining
	result.summary = plural(total, "finding") + " that came with a scan " + are(total) + " still open."
	if result.news {
		shown = result.progress.Fresh
		if total, err = count(shown); err != nil {
			return result, err
		}
		result.total = total
		result.summary = plural(total, "new finding") + " " + match(total) + " this monitor."
	}
	selected := selection.ArrivedIn(shown)
	result.findings, result.list = &selected, selection.Query.String()
	return result, nil
}

func are(count int) string {
	if count == 1 {
		return "is"
	}
	return "are"
}

func match(count int) string {
	if count == 1 {
		return "matches"
	}
	return "match"
}

// amount writes a value of a metric.
func amount(metric *analytics.Metric, value float64) string {
	text := chart.Exact(value)
	switch metric.Unit {
	case analytics.UnitPercent:
		return text + "%"
	case analytics.UnitDays:
		return text + " days"
	}
	return text
}

// signed writes a change with at most one decimal.
func signed(value float64) string {
	value = math.Round(value*10) / 10
	text := strconv.FormatFloat(value, 'f', -1, 64)
	if value > 0 {
		return "+" + text
	}
	return text
}

func (round *round) span(settings Settings) analytics.Span {
	name := map[int]string{7: "7d", 30: "30d"}[settings.Days]
	return analytics.NewSpan(cmp.Or(name, "24h"), round.now)
}

// moved is the difference between two values, as a number or in percent of the
// value before. A share of nothing is measured against one.
func (settings Settings) moved(before, now float64) float64 {
	if settings.Percent {
		return 100 * (now - before) / max(before, 1)
	}
	return now - before
}

func (round *round) level(ctx context.Context, item store.Monitor, settings Settings, condition query.Query, known progress) (reading, error) {
	metric := analytics.FindMetric(settings.Metric)
	if metric == nil {
		return reading{}, fmt.Errorf("unknown metric %q", settings.Metric)
	}
	row, err := round.engine(settings.Cluster, unmuted.And(condition)).Total(ctx, analytics.Request{Metric: metric, Span: round.span(settings), Compare: item.Kind == Change})
	if err != nil {
		return reading{}, err
	}
	result := reading{state: store.MonitorNoData, progress: known, summary: "There is nothing to measure yet."}
	if settings.Cluster != "" {
		result.clusters = []string{settings.Cluster}
	}
	if !row.Value.Known {
		return result, nil
	}
	value := row.Value.Number
	result.summary = metric.Label + ": " + amount(metric, value)
	if item.Kind == Change {
		if !row.Before.Known {
			result.summary = "The history does not cover the period before yet."
			return result, nil
		}
		value = settings.moved(row.Before.Number, value)
		unit := ""
		if settings.Percent {
			unit = "%"
		}
		result.summary += fmt.Sprintf(", before %s. The change is %s%s.", amount(metric, row.Before.Number), signed(value), unit)
	} else {
		result.summary += "."
	}
	result.value, result.state = &value, settings.judge(item.State, value)
	limit, side := settings.Alarm, "at or above"
	if result.state == store.MonitorWarning {
		limit = cmp.Or(settings.Warning, settings.Alarm)
	}
	if settings.Below {
		side = "at or below"
	}
	if result.state != store.MonitorNormal {
		result.summary += fmt.Sprintf(" The %s starts %s %s.", result.state, side, chart.Exact(*limit))
	}
	if metric.Filtered() && row.List != "" {
		selected := round.selection(settings.Cluster, mustParse(row.List))
		result.findings, result.list = &selected, row.List
		if result.total, err = round.Store.CountFindings(ctx, selected); err != nil {
			return result, err
		}
	}
	return result, nil
}

func (round *round) unusual(ctx context.Context, settings Settings, condition query.Query, known progress) (reading, error) {
	watched, err := round.engine(settings.Cluster, unmuted.And(condition)).Watch(ctx)
	if err != nil {
		return reading{}, err
	}
	return round.describe(settings, watched, known), nil
}

// describe looks only at today and yesterday. An older day is no news.
func (round *round) describe(settings Settings, watched analytics.Watched, known progress) reading {
	year, month, day := round.now.Date()
	since := time.Date(year, month, day-1, 0, 0, 0, 0, round.now.Location())
	result := reading{state: store.MonitorNormal, progress: known, summary: "Every measurement is in its usual range."}
	if settings.Cluster != "" {
		result.clusters = []string{settings.Cluster}
	}
	var names, texts []string
	for _, item := range watched.Unusual {
		if item.Day.Before(since) {
			continue
		}
		name := item.Series + " " + item.Day.Format(time.DateOnly)
		names = append(names, name)
		texts = append(texts, fmt.Sprintf("%s: %s on %s, usually %s to %s", item.Label, chart.Exact(item.Value), item.Day.Format("2 Jan"), chart.Exact(item.Expected.Low), chart.Exact(item.Expected.High)))
		result.list = cmp.Or(result.list, item.List)
		result.news = result.news || !slices.Contains(known.Seen, name)
	}
	result.value, result.progress.Seen = number(len(names)), names
	if len(names) > 0 {
		result.state, result.summary = store.MonitorAlarm, strings.Join(texts[:min(len(texts), 5)], "; ")+"."
		return result
	}
	if watched.Missing > 0 {
		result.state, result.value = store.MonitorNoData, nil
		result.summary = "The usual range needs " + plural(watched.Missing, "more day") + " with a scan."
	}
	return result
}

func (round *round) due(ctx context.Context, item store.Monitor, settings Settings, condition query.Query, known progress) (reading, error) {
	result := reading{state: store.MonitorNormal, progress: known, summary: "No finding is past its due date."}
	for _, level := range []struct{ filter, state, text string }{{"target:late", store.MonitorAlarm, "past the due date"}, {"target:soon", store.MonitorWarning, "due soon"}} {
		if level.state == store.MonitorWarning && !settings.Soon {
			break
		}
		selected := round.selection(settings.Cluster, open.And(mustParse(level.filter)).And(condition))
		count, err := round.Store.CountFindings(ctx, selected)
		if err != nil {
			return result, err
		}
		if result.value == nil {
			result.value = number(count)
		}
		if count == 0 {
			continue
		}
		result.state, result.summary, result.total = level.state, plural(count, "finding")+" "+are(count)+" "+level.text+".", count
		result.findings, result.list = &selected, selected.Query.String()
		if level.state == store.MonitorAlarm {
			break
		}
	}
	if result.state != store.MonitorAlarm || known.At.IsZero() {
		result.progress.At = round.now
		return result, nil
	}
	if item.Told == store.MonitorAlarm && round.now.Sub(item.ToldAt) < dueWait {
		return result, nil
	}
	fresh := round.selection(settings.Cluster, result.findings.Query.And(mustParse(fmt.Sprintf(`due:>="%s" due:<"%s"`, known.At.UTC().Format(time.RFC3339Nano), round.now.UTC().Format(time.RFC3339Nano)))))
	count, err := round.Store.CountFindings(ctx, fresh)
	if err != nil {
		return result, err
	}
	result.progress.At, result.news = round.now, count > 0
	if result.news && item.Told == store.MonitorAlarm {
		result.summary = plural(count, "more finding") + " passed the due date. " + result.summary
	}
	return result, nil
}

// health looks at the scans of the configured clusters.
func (round *round) health(ctx context.Context, settings Settings, known progress) (reading, error) {
	result := reading{state: store.MonitorNormal, progress: known, summary: "Every scan ran as planned."}
	schedules, err := round.Store.Schedules(ctx)
	if err != nil {
		return result, err
	}
	targets := round.Targets()
	if settings.Cluster != "" {
		targets = slices.DeleteFunc(slices.Clone(targets), func(name string) bool { return name != settings.Cluster })
	}
	var names, texts []string
	scanned, serious := false, false
	for _, target := range targets {
		scans, err := round.Store.Scans(ctx, store.ScanFilter{Targets: []string{target}, Limit: 2 * comparedScans})
		if err != nil {
			return result, err
		}
		complete := slices.DeleteFunc(slices.Clone(scans), func(scan store.Scan) bool { return scan.Status != store.ScanSucceeded })
		ended := slices.DeleteFunc(slices.Clone(scans), func(scan store.Scan) bool {
			return scan.Status != store.ScanSucceeded && scan.Status != store.ScanFailed
		})
		problem := func(check, text string) {
			if !slices.Contains(settings.Checks, check) {
				return
			}
			names, texts = append(names, check+" "+target), append(texts, text)
			serious = serious || check != CheckCoverage
			if len(complete) > 0 && !slices.Contains(result.clusters, complete[0].ClusterID) {
				result.clusters = append(result.clusters, complete[0].ClusterID)
			}
		}
		if len(ended) > 0 {
			scanned = true
			if ended[0].Status == store.ScanFailed {
				problem(CheckFailed, "the last scan of "+target+" failed")
			}
		}
		if len(complete) == 0 {
			continue
		}
		if schedule.Late(schedules, target, complete[0].EndedAt, round.now) {
			problem(CheckLate, target+" had no complete scan since "+complete[0].EndedAt.In(round.Zone).Format("2 Jan 15:04"))
		}
		if text := reduced(complete[:min(len(complete), comparedScans)]); text != "" {
			problem(CheckCoverage, "the last scan of "+target+" "+text)
		}
	}
	if !scanned {
		result.state, result.summary = store.MonitorNoData, "No scan ended yet."
		return result, nil
	}
	result.value, result.progress.Seen = number(len(names)), names
	if len(names) == 0 {
		return result, nil
	}
	result.state = store.MonitorWarning
	if serious {
		result.state = store.MonitorAlarm
	}
	text := strings.Join(texts, "; ")
	result.summary = strings.ToUpper(text[:1]) + text[1:] + "."
	result.news = slices.ContainsFunc(names, func(name string) bool { return !slices.Contains(known.Seen, name) })
	return result, nil
}

// reduced compares the last scan with the best of those before it.
func reduced(scans []store.Scan) string {
	last := scans[0]
	fewest := last.Gaps
	missing := []string{}
	for _, scan := range scans[1:] {
		fewest = min(fewest, scan.Gaps)
		for _, name := range scan.Modules {
			if !slices.Contains(last.Modules, name) && !slices.Contains(missing, name) {
				missing = append(missing, name)
			}
		}
		if len(last.Scope) > 0 && len(scan.Scope) == 0 {
			return "covered only some namespaces"
		}
	}
	switch {
	case last.Gaps > fewest:
		return fmt.Sprintf("could not read %s, before it was %d", plural(last.Gaps, "kind of object"), fewest)
	case len(missing) > 0:
		return "left out " + strings.Join(missing, " and ")
	}
	return ""
}

// silenced reports whether the whole monitor is muted or in a downtime.
func (round *round) silenced(item store.Monitor) bool {
	return !item.MutedAt.IsZero() || round.quiet.all || round.quiet.monitors[strconv.FormatInt(item.ID, 10)]
}

// held reports whether a downtime covers everything that the reading is about.
// If it covers a part, the reading keeps only the rest.
func (round *round) held(ctx context.Context, item store.Monitor, result *reading) (bool, error) {
	if round.silenced(item) {
		return true, nil
	}
	if !round.quiet.partial() || result.state == store.MonitorNormal || result.state == store.MonitorNoData {
		return false, nil
	}
	if result.findings == nil {
		return len(result.clusters) > 0 && !slices.ContainsFunc(result.clusters, func(id string) bool { return !round.quiet.clusters[id] }), nil
	}
	rest := *result.findings
	rest.Query = round.quiet.loud(rest.Query, round.clusters)
	count, err := round.Store.CountFindings(ctx, rest)
	if err != nil {
		return false, err
	}
	if count == 0 {
		return result.total > 0, nil
	}
	result.findings, result.total = &rest, count
	return false, nil
}

func (round *round) check(ctx context.Context, item store.Monitor) error {
	settings, err := ParseSettings(item.Config)
	if err != nil {
		return err
	}
	result, err := round.read(ctx, item, settings)
	if err != nil {
		return err
	}
	held, err := round.held(ctx, item, &result)
	if err != nil {
		return err
	}
	messages := result.extra
	if round.silenced(item) {
		messages = nil
	}
	changed := item.State != result.state
	if changed {
		item.State, item.StateSince = result.state, round.now
	}
	item.Value, item.Summary = result.value, result.summary
	kept := result.progress
	kept.Pending = kept.Pending || result.news
	if message := decide(&item, settings, &kept, held, round.now); message != nil {
		message.Value, message.Summary = item.Value, item.Summary
		if message.Kind != notify.KindRecovered {
			message.Total, message.List = result.total, cmp.Or(result.url, round.findingsURL(parsed(result.list)))
			message.Findings = result.named
			if result.findings != nil && result.total > 0 {
				if message.Findings, err = round.examples(ctx, *result.findings); err != nil {
					return err
				}
			}
			message.Note = item.Message
		}
		messages = append(messages, *message)
	}
	if item.Progress, err = json.Marshal(kept); err != nil {
		return err
	}
	queued := false
	err = round.Store.Write(ctx, func(tx *store.Tx) error {
		if err := tx.SaveCheck(item, changed); err != nil {
			return err
		}
		for _, message := range messages {
			round.complete(&message, item)
			if err := Queue(tx, item.ID, item.Channels, message); err != nil {
				return err
			}
			queued = true
		}
		return nil
	})
	if errors.Is(err, store.ErrConflict) {
		return nil // Someone changed the monitor. The next round sees it.
	}
	if queued && err == nil && round.Queued != nil {
		round.Queued()
	}
	return err
}

func parsed(text string) query.Query {
	if text == "" {
		return query.Query{}
	}
	return mustParse(text)
}

// decide compares what the channels know with the state, and returns the
// message that is due. While messages are held back, the channels keep what they
// know, so the difference is still there when the downtime ends.
func decide(item *store.Monitor, settings Settings, kept *progress, held bool, now time.Time) *notify.Message {
	if held {
		return nil
	}
	fresh := func() {
		kept.Keys = append(kept.Keys[max(0, len(kept.Keys)-mostKeys+1):], item.Key+"-"+strings.ToLower(rand.Text()[:12]))
	}
	tell := func(kind string) *notify.Message {
		item.Told, item.ToldAt = item.State, now
		message := &notify.Message{Kind: kind, Problems: slices.Clone(kept.Keys)}
		kept.Pending, kept.Fresh = false, nil
		if kind == notify.KindRecovered {
			kept.Keys = nil
		}
		return message
	}
	switch item.State {
	case store.MonitorNormal:
		if item.Told != "" && item.Told != store.MonitorNormal {
			return tell(notify.KindRecovered)
		}
		item.Told, kept.Pending, kept.Fresh = store.MonitorNormal, false, nil
		return nil
	case store.MonitorNoData:
		if settings.SilentNoData {
			return nil
		}
	}
	repeat := settings.RepeatHours > 0 && now.Sub(item.ToldAt) >= time.Duration(settings.RepeatHours)*time.Hour
	switch {
	case item.Told != item.State:
		if len(kept.Keys) == 0 {
			fresh()
		}
	case kept.Pending && item.State != store.MonitorNoData:
		fresh()
	case repeat:
		message := tell(item.State)
		message.Repeat = true
		return message
	default:
		return nil
	}
	return tell(item.State)
}

func (round *round) examples(ctx context.Context, selection store.FindingQuery) ([]notify.Finding, error) {
	items, _, err := round.Store.Findings(ctx, selection, store.Page{Sort: "severity", Limit: notify.Listed})
	if err != nil {
		return nil, err
	}
	findings := make([]notify.Finding, len(items))
	for index, item := range items {
		findings[index] = notify.Finding{Title: item.Title, Severity: item.WorkingSeverity, Cluster: item.Cluster, Object: item.Object, Team: item.Team}
		if round.Address != "" {
			findings[index].URL = round.Address + "/findings?" + url.Values{"cluster": {"all"}, "open": {item.ID}}.Encode()
		}
	}
	return findings, nil
}

func (watcher *Watcher) findingsURL(selected query.Query) string {
	if watcher.Address == "" || selected.Empty() {
		return ""
	}
	return watcher.Address + "/findings?" + url.Values{"cluster": {"all"}, "q": {selected.String()}}.Encode()
}

// complete fills what every message has.
func (watcher *Watcher) complete(message *notify.Message, item store.Monitor) {
	message.ID, message.Monitor, message.At = strings.ToLower(rand.Text()), item.Name, watcher.Store.Now().UTC()
	if message.Findings == nil {
		message.Findings = []notify.Finding{}
	}
	if message.Problems == nil {
		message.Problems = []string{}
	}
	if watcher.Address != "" && item.ID != 0 {
		message.URL = watcher.Address + "/monitors/" + strconv.FormatInt(item.ID, 10)
	}
}

// Queue stores a message for every channel.
func Queue(tx *store.Tx, monitor int64, channels []int64, message notify.Message) error {
	data, err := json.Marshal(message)
	if err != nil {
		return err
	}
	for _, channel := range channels {
		if err := tx.QueueNotification(store.Notification{Event: message.ID, MonitorID: monitor, ChannelID: channel, Kind: message.Kind, Message: data}); err != nil {
			return err
		}
	}
	return nil
}
