package web

import (
	"cmp"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/monitor"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	stripDays           = 30
	monitorMessages     = 50
	undeliverableShown  = 20
	defaultDowntimeTime = 2 * time.Hour
)

type monitorKind struct{ Name, Label, Help string }

var monitorKinds = []monitorKind{
	{monitor.New, "New findings", "Tells you when a scan opens or reopens a finding that matches. What the first scan of a cluster finds is not new."},
	{monitor.Threshold, "Threshold", "Compares a number, such as the open critical findings or the posture score, with a limit."},
	{monitor.Change, "Change", "Compares a number with the period before, for example 50% more open findings than a week ago."},
	{monitor.Anomaly, "Unusual day", "Learns the usual range of the last 60 days, and tells you about a day with more findings than that."},
	{monitor.Target, "Due dates", "Tells you when findings pass their due date, and on request also when they are due soon."},
	{monitor.Scan, "Scan health", "Tells you when scans fail, come late, or cover less than before."},
	{monitor.Signal, "Signs of an attack", "Tells you within a minute when the audit log of a cluster shows a sign of an attack, and when a log goes silent."},
}

func findMonitorKind(name string) *monitorKind {
	index := slices.IndexFunc(monitorKinds, func(kind monitorKind) bool { return kind.Name == name })
	if index < 0 {
		return nil
	}
	return &monitorKinds[index]
}

var stateLabels = map[string]string{store.MonitorNormal: "Normal", store.MonitorWarning: "Warning", store.MonitorAlarm: "Alarm", store.MonitorNoData: "No data", "": "Not checked yet"}

// monitorState is a state with its icon.
type monitorState struct{ Name, Label string }

func stateOf(name string) monitorState { return monitorState{name, stateLabels[name]} }

// messageStates use the look of the states of a monitor.
var messageStates = map[string]monitorState{store.NotificationQueued: {store.MonitorNoData, "Waiting"}, store.NotificationSent: {store.MonitorNormal, "Sent"}, store.NotificationUndeliverable: {store.MonitorAlarm, "Undeliverable"}}

// strip draws the states of a monitor over the last days. The table on the page
// of the monitor has the same data as text.
func strip(states []store.MonitorState, zone *time.Location, now time.Time) template.HTML {
	from := now.AddDate(0, 0, -stripDays)
	var output strings.Builder
	output.WriteString(`<svg class="state-strip" width="100%" height="16" role="img" aria-label="States of the last 30 days">`)
	place := func(at time.Time) float64 {
		return 100 * min(max(at.Sub(from).Seconds()/now.Sub(from).Seconds(), 0), 1)
	}
	fmt.Fprint(&output, `<rect class="strip-none" width="100%" height="16" rx="3"></rect>`)
	for index, item := range states {
		until := now
		if index+1 < len(states) {
			until = states[index+1].At
		}
		start, end := place(item.At), place(until)
		if end <= start {
			continue
		}
		title := stateLabels[item.State] + " from " + item.At.In(zone).Format("2 Jan 15:04") + " to " + until.In(zone).Format("2 Jan 15:04")
		fmt.Fprintf(&output, `<rect class="strip-%s" x="%.3f%%" width="%.3f%%" height="16"><title>%s</title></rect>`, html.EscapeString(cmp.Or(item.State, "none")), start, max(end-start, 0.4), html.EscapeString(title))
	}
	output.WriteString("</svg>")
	return template.HTML(output.String())
}

type monitorRow struct {
	store.Monitor
	Kind     string
	Now      monitorState
	Strip    template.HTML
	Channels []string
	Quiet    string
}

type monitorsView struct {
	framed
	States    []sortLink
	Rows      []monitorRow
	Any       bool
	CanChange bool
	Problems  int
	// Address is false if messages cannot link here.
	Address  bool
	Channels bool
}

// quietReason says why a monitor sends nothing, or nothing.
func quietReason(item store.Monitor, downtimes []store.Downtime, now time.Time) string {
	if !item.Enabled {
		return "Off"
	}
	if !item.MutedAt.IsZero() {
		return "Muted"
	}
	for _, downtime := range downtimes {
		if (downtime.Scope == monitor.ScopeAll || downtime.Scope == monitor.ScopeMonitor && downtime.Target == strconv.FormatInt(item.ID, 10)) && monitor.Active(downtime, now) {
			return "In a downtime"
		}
	}
	return ""
}

func (visit *visit) handleMonitors() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	monitors, err := visit.database.Monitors(visit.ctx())
	if err != nil {
		return err
	}
	states, err := visit.database.MonitorStates(visit.ctx(), 0, visit.now.AddDate(0, 0, -90))
	if err != nil {
		return err
	}
	downtimes, err := visit.database.Downtimes(visit.ctx())
	if err != nil {
		return err
	}
	channels, err := visit.database.Channels(visit.ctx())
	if err != nil {
		return err
	}
	history := map[int64][]store.MonitorState{}
	for _, state := range states {
		history[state.MonitorID] = append(history[state.MonitorID], state)
	}
	wanted := visit.r.URL.Query().Get("state")
	view := &monitorsView{Any: len(monitors) > 0, CanChange: visit.who.Can(auth.Configure), Problems: monitor.Judge(monitors, states, visit.now).Count(), Address: visit.watcher.Address != "", Channels: len(channels) > 0}
	counts := map[string]int{}
	for _, item := range monitors {
		counts[item.State]++
		if wanted != "" && item.State != wanted {
			continue
		}
		row := monitorRow{Monitor: item, Kind: findMonitorKind(item.Kind).Label, Now: stateOf(item.State), Strip: strip(history[item.ID], visit.zone, visit.now), Quiet: quietReason(item, downtimes, visit.now)}
		for _, channel := range channels {
			if slices.Contains(item.Channels, channel.ID) {
				row.Channels = append(row.Channels, channel.Name)
			}
		}
		view.Rows = append(view.Rows, row)
	}
	view.States = []sortLink{{Label: "All", URL: "/monitors", Active: wanted == ""}}
	for _, name := range []string{store.MonitorAlarm, store.MonitorWarning, store.MonitorNoData, store.MonitorNormal} {
		view.States = append(view.States, sortLink{Label: fmt.Sprintf("%s (%d)", stateLabels[name], counts[name]), URL: "/monitors?state=" + name, Active: wanted == name})
	}
	return visit.show(page{name: "monitors", title: "Monitors", description: "Checks that run after every scan and tell people when something changes."}, view)
}

type monitorView struct {
	framed
	Item      store.Monitor
	Now       monitorState
	Kind      monitorKind
	Settings  []labeled
	Quiet     string
	Strip     template.HTML
	States    []monitorStep
	Messages  []messageRow
	Channels  []store.Channel
	CanChange bool
	Findings  string
}

type labeled struct{ Label, Value string }

type monitorStep struct {
	store.MonitorState
	Now   monitorState
	Lasts time.Duration
}

type messageRow struct {
	store.Notification
	Title, Summary string
}

func messageRows(items []store.Notification) []messageRow {
	rows := make([]messageRow, len(items))
	for index, item := range items {
		var message notify.Message
		_ = json.Unmarshal(item.Message, &message) // KubeHunt wrote it. A broken one shows an empty text.
		rows[index] = messageRow{item, message.Title(), message.Summary}
	}
	return rows
}

func number(value *float64) string {
	if value == nil {
		return ""
	}
	return strconv.FormatFloat(*value, 'f', -1, 64)
}

// monitorFacts lists the settings of a monitor for a person.
func (visit *visit) monitorFacts(item store.Monitor, settings monitor.Settings) []labeled {
	var facts []labeled
	add := func(label, value string) {
		if value != "" {
			facts = append(facts, labeled{label, value})
		}
	}
	add("Condition", item.Query)
	cluster := settings.Cluster
	for _, option := range visit.cluster.options {
		if option.ID != "" && option.ID == cluster {
			cluster = option.Name
		}
	}
	add("Cluster", cmp.Or(cluster, "All clusters"))
	add("Measurement", settings.Name())
	if settings.Days > 0 {
		add("Compared with", plural(settings.Days, "day")+" before")
	}
	unit, side := "", "or more"
	if settings.Percent {
		unit = "%"
	}
	if settings.Below {
		side = "or less"
	}
	limit := func(label string, value, end *float64) {
		if value == nil {
			return
		}
		text := number(value) + unit + " " + side
		if end != nil {
			text += ", until " + number(end) + unit
		}
		add(label, text)
	}
	limit("Alarm at", settings.Alarm, settings.Recover)
	limit("Warning at", settings.Warning, settings.WarningRecover)
	if item.Kind == monitor.Target {
		add("Warning when due soon", map[bool]string{true: "Yes", false: "No"}[settings.Soon])
	}
	add("Looks at", strings.Join(settings.Checks, ", "))
	if settings.RepeatHours > 0 {
		add("Reminder", "Every "+plural(settings.RepeatHours, "hour"))
	} else {
		add("Reminder", "None")
	}
	switch item.Kind {
	case monitor.Scan:
	case monitor.Signal:
		add("No data after", "15 minutes without the audit log")
	default:
		add("No data after", plural(settings.MaxAge, "day")+" without a complete scan")
	}
	add("Note in every message", item.Message)
	return facts
}

func (visit *visit) handleMonitor() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	item, err := visit.database.Monitor(visit.ctx(), id)
	if err != nil {
		return err
	}
	settings, err := monitor.ParseSettings(item.Config)
	if err != nil {
		return err
	}
	view := &monitorView{Item: item, Now: stateOf(item.State), Kind: *findMonitorKind(item.Kind), Settings: visit.monitorFacts(item, settings), CanChange: visit.who.Can(auth.Configure)}
	downtimes, err := visit.database.Downtimes(visit.ctx())
	if err != nil {
		return err
	}
	view.Quiet = quietReason(item, downtimes, visit.now)
	states, err := visit.database.MonitorStates(visit.ctx(), id, visit.now.AddDate(0, 0, -stripDays))
	if err != nil {
		return err
	}
	view.Strip = strip(states, visit.zone, visit.now)
	for index, state := range states {
		until := visit.now
		if index+1 < len(states) {
			until = states[index+1].At
		}
		view.States = append(view.States, monitorStep{state, stateOf(state.State), until.Sub(state.At)})
	}
	slices.Reverse(view.States)
	messages, err := visit.database.Notifications(visit.ctx(), store.NotificationFilter{Monitor: id, Limit: monitorMessages})
	if err != nil {
		return err
	}
	view.Messages = messageRows(messages)
	channels, err := visit.database.Channels(visit.ctx())
	if err != nil {
		return err
	}
	view.Channels = slices.DeleteFunc(channels, func(channel store.Channel) bool { return !slices.Contains(item.Channels, channel.ID) })
	if item.Kind == monitor.Signal {
		view.Findings = "/signals"
		if item.Query != "" {
			view.Findings += "?" + url.Values{"q": {item.Query}}.Encode()
		}
	} else if item.Kind != monitor.Scan {
		if condition, err := query.Parse(store.FindingSchema, item.Query); err == nil {
			view.Findings = "/findings?" + url.Values{"q": {openFindings.And(condition).String()}}.Encode()
		}
	}
	return visit.show(page{name: "monitor", menu: "monitors", title: item.Name, description: view.Kind.Help}, view)
}

type monitorForm struct {
	framed
	Item     store.Monitor
	Kind     monitorKind
	Settings monitor.Settings
	Metrics  []analytics.Metric
	Clusters []option
	People   []string
	Channels []store.Channel
	Checks   []labeled
	Preview  *monitor.Preview
	State    monitorState
	Chart    template.HTML
	Findings string
	Problem  string
}

// Uses reports whether the monitor sends to a channel.
func (view *monitorForm) Uses(channel int64) bool {
	return slices.Contains(view.Item.Channels, channel)
}

func (view *monitorForm) Looks(check string) bool {
	return slices.Contains(view.Settings.Checks, check)
}

func (view *monitorForm) Number(value *float64) string { return number(value) }

func (visit *visit) handleMonitorForm() error {
	if visit.r.PathValue("id") == "" {
		kind := findMonitorKind(visit.r.URL.Query().Get("kind"))
		if kind == nil {
			return visit.show(page{name: "monitor-kinds", menu: "monitors", title: "New monitor", description: "Choose what the monitor looks at."}, struct{ Kinds []monitorKind }{monitorKinds})
		}
		item := store.Monitor{Kind: kind.Name, Enabled: true, Query: visit.r.URL.Query().Get("q"), Owner: visit.who.Username}
		channels, err := visit.database.Channels(visit.ctx())
		if err != nil {
			return err
		}
		if len(channels) == 1 {
			item.Channels = []int64{channels[0].ID}
		}
		settings := monitor.Settings{Metric: "open", MaxAge: 7, Days: 7, Percent: true, Checks: monitor.Checks}
		return visit.showMonitorForm(&monitorForm{Item: item, Settings: settings})
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	item, err := visit.database.Monitor(visit.ctx(), id)
	if err != nil {
		return err
	}
	settings, err := monitor.ParseSettings(item.Config)
	if err != nil {
		return err
	}
	return visit.showMonitorForm(&monitorForm{Item: item, Settings: settings})
}

func (visit *visit) showMonitorForm(view *monitorForm) error {
	view.Kind = *findMonitorKind(view.Item.Kind)
	names := monitor.Levels
	if view.Item.Kind == monitor.Change {
		names = monitor.Moves
	}
	for _, name := range names {
		view.Metrics = append(view.Metrics, *analytics.FindMetric(name))
	}
	if view.Item.Kind == monitor.Scan {
		for _, target := range visit.targets {
			view.Clusters = append(view.Clusters, option{ID: target.name, Name: target.name})
		}
	} else {
		view.Clusters = slices.DeleteFunc(slices.Clone(visit.cluster.options), func(item option) bool { return item.ID == "" })
	}
	view.Checks = []labeled{{monitor.CheckFailed, "A scan failed"}, {monitor.CheckLate, "A scheduled scan is late"}, {monitor.CheckCoverage, "A scan covered less than the ones before"}}
	var err error
	if view.People, err = visit.people(); err != nil {
		return err
	}
	if view.Channels, err = visit.database.Channels(visit.ctx()); err != nil {
		return err
	}
	if view.Preview != nil {
		view.State = stateOf(view.Preview.State)
		view.Chart = visit.previewChart(view.Preview, view.Settings)
		if view.Preview.List != "" {
			view.Findings = "/findings?" + url.Values{"q": {view.Preview.List}}.Encode()
		}
	}
	title := "New monitor: " + strings.ToLower(view.Kind.Label)
	if view.Item.ID != 0 {
		title = "Edit " + view.Item.Name
	}
	return visit.show(page{name: "monitor-form", menu: "monitors", title: title, description: view.Kind.Help}, view)
}

func (visit *visit) previewChart(preview *monitor.Preview, settings monitor.Settings) template.HTML {
	known := slices.ContainsFunc(preview.Values, func(value *float64) bool { return value != nil })
	if !known {
		return ""
	}
	drawing := chart.Time{Width: 720, Height: 180, Summary: "The value on each of the last 30 days, and the limits", Display: "line", Starts: preview.Days, Lines: []chart.Line{{Name: "Value", Color: "color-1", Points: preview.Values}}}
	if settings.Percent {
		drawing.Suffix = "%"
	}
	line := func(name, color string, value *float64) {
		if value == nil {
			return
		}
		points := make([]*float64, len(preview.Days))
		for index := range points {
			points[index] = value
		}
		drawing.Lines = append(drawing.Lines, chart.Line{Name: name, Color: color, Points: points})
	}
	line("Alarm", "color-critical", settings.Alarm)
	line("Warning", "color-medium", settings.Warning)
	return chart.Timeline(drawing)
}

// monitorInput reads the form. The kind of an existing monitor cannot change.
func (visit *visit) monitorInput() (store.Monitor, monitor.Settings, error) {
	item := store.Monitor{Kind: visit.form("kind"), Name: visit.form("name"), Query: visit.form("q"), Message: visit.form("message"), Owner: visit.form("owner"), Enabled: visit.form("enabled") != "no"}
	var settings monitor.Settings
	id := cmp.Or(visit.r.PathValue("id"), visit.form("monitor"))
	if id != "" {
		number, err := strconv.ParseInt(id, 10, 64)
		if err != nil {
			return item, settings, store.ErrNotFound
		}
		existing, err := visit.database.Monitor(visit.ctx(), number)
		if err != nil {
			return item, settings, err
		}
		item.ID, item.Kind = existing.ID, existing.Kind
		item.Version, _ = strconv.Atoi(visit.form("version"))
	}
	if findMonitorKind(item.Kind) == nil {
		return item, settings, refuse(http.StatusBadRequest, "Choose what the monitor looks at.")
	}
	var wrong error
	limit := func(name string) *float64 {
		text := strings.TrimSuffix(strings.TrimSpace(visit.form(name)), "%")
		if text == "" {
			return nil
		}
		value, err := strconv.ParseFloat(strings.ReplaceAll(text, ",", "."), 64)
		if err != nil {
			wrong = refuse(http.StatusBadRequest, "%q is not a number.", text)
			return nil
		}
		return &value
	}
	settings = monitor.Settings{Cluster: visit.form("cluster_id"), Metric: visit.form("metric"), Below: visit.form("side") == "below", Alarm: limit("alarm"), Warning: limit("warning"), Recover: limit("alarm_recovery"), WarningRecover: limit("warning_recovery"), Percent: visit.form("unit") == "percent", Soon: visit.form("soon") == "yes", SilentNoData: visit.form("no_data") != "yes"}
	settings.Days, _ = strconv.Atoi(visit.form("days"))
	settings.RepeatHours, _ = strconv.Atoi(visit.form("repeat"))
	settings.MaxAge, _ = strconv.Atoi(visit.form("max_age"))
	settings.Checks = visit.r.PostForm["check"]
	for _, text := range visit.r.PostForm["channel"] {
		channel, err := strconv.ParseInt(text, 10, 64)
		if err != nil {
			return item, settings, refuse(http.StatusBadRequest, "Choose a channel from the list.")
		}
		item.Channels = append(item.Channels, channel)
	}
	data, err := json.Marshal(settings)
	if err != nil {
		return item, settings, err
	}
	item.Config = data
	return item, settings, wrong
}

func (visit *visit) handlePreviewMonitor() error {
	item, settings, err := visit.monitorInput()
	view := &monitorForm{Item: item, Settings: settings}
	if err == nil {
		var preview monitor.Preview
		if preview, err = visit.watcher.Preview(visit.ctx(), item); err == nil {
			view.Preview = &preview
		}
	}
	if err != nil {
		status, message, _ := explain(err)
		if status >= 500 || findMonitorKind(item.Kind) == nil {
			return err
		}
		view.Problem = message
	}
	return visit.showMonitorForm(view)
}

// saveMonitor is the only way to store a monitor. It is checked at once, so the
// page shows a state.
func (visit *visit) saveMonitor(item store.Monitor) (int64, error) {
	id := item.ID
	changes := store.Changes{"name": set(item.Name), "kind": set(item.Kind), "query": set(item.Query), "enabled": set(item.Enabled), "action": set(string(item.Config)), "recipients": set(item.Channels), "assignee": set(item.Owner), "version": set(item.Version + 1)}
	if err := visit.changeNamed("monitor", func() string { return strconv.FormatInt(id, 10) }, changes, func(tx *store.Tx) (err error) {
		id, err = monitor.Save(tx, item, visit.who.Actor.Name)
		return err
	}); err != nil {
		return 0, err
	}
	return id, visit.watcher.CheckOne(visit.ctx(), id)
}

func monitorURL(id int64) string { return "/monitors/" + strconv.FormatInt(id, 10) }

func (visit *visit) handleSaveMonitor() error {
	item, _, err := visit.monitorInput()
	if err != nil {
		return err
	}
	id, err := visit.saveMonitor(item)
	if err != nil {
		return err
	}
	return visit.redirect(monitorURL(id), "saved")
}

func (visit *visit) handleEnableMonitor() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	item, err := visit.database.Monitor(visit.ctx(), id)
	if err != nil {
		return err
	}
	item.Enabled = visit.form("enabled") == "yes"
	if _, err := visit.saveMonitor(item); err != nil {
		return err
	}
	return visit.redirect(monitorURL(id), "saved")
}

func (visit *visit) muteMonitor(id int64, muted bool) error {
	return visit.change("monitor", strconv.FormatInt(id, 10), store.Changes{"muted": set(muted)}, func(tx *store.Tx) error {
		if muted {
			return tx.MuteMonitor(id, tx.Now, visit.who.Actor.Name)
		}
		return tx.MuteMonitor(id, time.Time{}, "")
	})
}

func (visit *visit) handleMuteMonitor() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.muteMonitor(id, visit.form("muted") == "yes"); err != nil {
		return err
	}
	return visit.redirect(monitorURL(id), "saved")
}

func (visit *visit) testMonitor(id int64) error {
	item, err := visit.database.Monitor(visit.ctx(), id)
	if err != nil {
		return err
	}
	if len(item.Channels) == 0 {
		return refuse(http.StatusConflict, "This monitor has no channel, so there is nobody to send a test to.")
	}
	if err := visit.record("monitor", strconv.FormatInt(id, 10), store.Changes{"name": set(item.Name)}); err != nil {
		return err
	}
	return visit.watcher.Test(visit.ctx(), item, item.Channels)
}

func (visit *visit) handleTestMonitor() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.testMonitor(id); err != nil {
		return err
	}
	return visit.redirect(monitorURL(id), "tested")
}

// deleteMonitor expects a version, or 0 for any.
func (visit *visit) deleteMonitor(id int64, version int) error {
	item, err := visit.database.Monitor(visit.ctx(), id)
	if err != nil {
		return err
	}
	if version != 0 && version != item.Version {
		return store.ErrConflict
	}
	return visit.change("monitor", strconv.FormatInt(id, 10), store.Changes{"name": store.Change{Before: item.Name}, "query": store.Change{Before: item.Query}}, func(tx *store.Tx) error { return tx.DeleteMonitor(id) })
}

func (visit *visit) handleDeleteMonitor() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.deleteMonitor(id, 0); err != nil {
		return err
	}
	return visit.redirect("/monitors", "deleted")
}

func (visit *visit) handleRetryNotification() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.change("notification", strconv.FormatInt(id, 10), store.Changes{"status": changed(store.NotificationUndeliverable, store.NotificationQueued)}, func(tx *store.Tx) error { return tx.RetryNotification(id) }); err != nil {
		return err
	}
	visit.queue.Wake()
	return visit.back("/monitors", "queued", 0)
}

type qualityView struct {
	framed
	Groups []qualityGroup
	Any    bool
}

type qualityGroup struct {
	Title, Help string
	Items       []store.Monitor
}

func (visit *visit) handleMonitorQuality() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	monitors, err := visit.database.Monitors(visit.ctx())
	if err != nil {
		return err
	}
	states, err := visit.database.MonitorStates(visit.ctx(), 0, visit.now.AddDate(0, 0, -90))
	if err != nil {
		return err
	}
	quality := monitor.Judge(monitors, states, visit.now)
	view := &qualityView{Any: quality.Count() > 0, Groups: []qualityGroup{
		{"Without a channel", "Nobody learns about an alarm.", quality.NoChannel},
		{"Muted for more than 60 days", "Unmute the monitor, or delete it.", quality.LongMuted},
		{"In alarm for more than 90 days", "Nobody acts on it. Change the limit, or fix the cause.", quality.AlwaysAlarming},
		{"Without an alarm in 90 days", "Check that the condition still matches something.", quality.NeverFired},
	}}
	return visit.show(page{name: "monitor-quality", menu: "monitors", title: "Monitor quality", description: "Monitors that probably help nobody."}, view)
}

type downtimeRow struct {
	store.Downtime
	Active     bool
	Next, Last time.Time
	Over       bool
	What       string
}

type downtimesView struct {
	framed
	Rows      []downtimeRow
	Monitors  []store.Monitor
	Clusters  []option
	Teams     []string
	Zone      string
	Starts    string
	Ends      string
	CanChange bool
	// Chosen is the monitor whose page led here.
	Chosen string
}

const localMinute = "2006-01-02T15:04"

func (visit *visit) handleDowntimes() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	items, err := visit.database.Downtimes(visit.ctx())
	if err != nil {
		return err
	}
	view := &downtimesView{Zone: visit.zone.String(), CanChange: visit.who.Can(auth.Configure), Chosen: visit.r.URL.Query().Get("monitor"), Starts: visit.now.Format(localMinute), Ends: visit.now.Add(defaultDowntimeTime).Format(localMinute)}
	if view.Monitors, err = visit.database.Monitors(visit.ctx()); err != nil {
		return err
	}
	if view.Teams, err = visit.teams(); err != nil {
		return err
	}
	view.Clusters = slices.DeleteFunc(slices.Clone(visit.cluster.options), func(item option) bool { return item.ID == "" })
	for _, item := range items {
		row := downtimeRow{Downtime: item, What: item.Target}
		start, end, found := monitor.Occurrence(item, visit.now)
		row.Next, row.Last, row.Over, row.Active = start, end, !found, found && !start.After(visit.now)
		switch item.Scope {
		case monitor.ScopeAll:
			row.What = "Every monitor"
		case monitor.ScopeMonitor:
			row.What = "A deleted monitor"
			for _, monitor := range view.Monitors {
				if strconv.FormatInt(monitor.ID, 10) == item.Target {
					row.What = "Monitor " + monitor.Name
				}
			}
		case monitor.ScopeCluster:
			for _, cluster := range view.Clusters {
				if cluster.ID == item.Target {
					row.What = "Cluster " + cluster.Name
				}
			}
		default:
			row.What = capitalize(item.Scope) + " " + item.Target
		}
		view.Rows = append(view.Rows, row)
	}
	slices.SortStableFunc(view.Rows, func(left, right downtimeRow) int {
		rank := func(row downtimeRow) int {
			switch {
			case row.Active:
				return 0
			case row.Over:
				return 2
			}
			return 1
		}
		return cmp.Or(rank(left)-rank(right), left.Next.Compare(right.Next))
	})
	return visit.show(page{name: "downtimes", menu: "monitors", title: "Downtimes", description: "Times in which planned work must not wake anyone. Monitors go on checking, and what is still wrong at the end is told then."}, view)
}

func (visit *visit) saveDowntime(item store.Downtime) (int64, error) {
	if err := monitor.CheckDowntime(&item, visit.now); err != nil {
		return 0, err
	}
	item.CreatedBy = visit.who.Actor.Name
	var id int64
	return id, visit.changeNamed("downtime", func() string { return strconv.FormatInt(id, 10) }, store.Changes{"name": set(item.Name), "scope": set(item.Scope), "target": set(item.Target), "until": set(stampOf(item.Ends)), "interval": set(item.Repeat)}, func(tx *store.Tx) (err error) {
		id, err = tx.CreateDowntime(item)
		return err
	})
}

func (visit *visit) handleSaveDowntime() error {
	zone, err := time.LoadLocation(cmp.Or(visit.form("timezone"), visit.zone.String()))
	if err != nil {
		return refuse(http.StatusBadRequest, "The time zone is not known.")
	}
	scope, target, _ := strings.Cut(visit.form("scope"), ":")
	item := store.Downtime{Name: visit.form("name"), Scope: scope, Target: cmp.Or(target, visit.form("target")), Repeat: visit.form("repeat"), Timezone: zone.String()}
	for name, place := range map[string]*time.Time{"starts": &item.Starts, "ends": &item.Ends} {
		if *place, err = time.ParseInLocation(localMinute, visit.form(name), zone); err != nil {
			return refuse(http.StatusBadRequest, "Write the start and the end as a date with a time.")
		}
	}
	if visit.form("until") != "" {
		if item.Until, err = visit.date("until"); err != nil {
			return err
		}
	}
	if _, err := visit.saveDowntime(item); err != nil {
		return err
	}
	return visit.redirect("/downtimes", "saved")
}

func (visit *visit) deleteDowntime(id int64) error {
	return visit.change("downtime", strconv.FormatInt(id, 10), nil, func(tx *store.Tx) error { return tx.DeleteDowntime(id) })
}

func (visit *visit) handleDeleteDowntime() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.deleteDowntime(id); err != nil {
		return err
	}
	return visit.redirect("/downtimes", "deleted")
}
