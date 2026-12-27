package monitor

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// world is an installation with one channel and a clock that the test moves.
type world struct {
	*testing.T
	*Watcher
	now     time.Time
	channel int64
}

func newWorld(t *testing.T) *world {
	t.Helper()
	database, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	world := &world{T: t, Watcher: NewWatcher(database), now: time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)}
	database.Now = func() time.Time { return world.now }
	world.Targets = func() []string { return []string{"prod"} }
	world.Address = "https://kubehunt.example.com"
	world.write(func(tx *store.Tx) (err error) {
		world.channel, err = tx.CreateChannel(store.Channel{Name: "hook", Kind: notify.Webhook, Config: json.RawMessage(`{}`), Enabled: true})
		return err
	})
	return world
}

func (world *world) write(change func(*store.Tx) error) {
	world.Helper()
	if err := world.Store.Write(world.Context(), change); err != nil {
		world.Fatal(err)
	}
}

// problem is a finding as namespace/name.
func problem(where string, severity domain.Severity) domain.Finding {
	namespace, name, _ := strings.Cut(where, "/")
	return domain.Finding{RuleID: "KSCAN-K01-001", Title: "Problem in " + name, Severity: severity, Evidence: []domain.Evidence{{Message: "secret evidence"}}, Resource: domain.ResourceReference{Kind: "Deployment", Namespace: namespace, Name: name}}
}

func (world *world) start(target string) (id int64) {
	world.Helper()
	world.write(func(tx *store.Tx) (err error) {
		id, err = tx.StartScan(store.Scan{Target: target, Trigger: "test"})
		return err
	})
	return id
}

// scan records a complete scan one hour later, and checks the monitors.
func (world *world) scan(cluster string, findings ...domain.Finding) {
	world.Helper()
	world.now = world.now.Add(time.Hour)
	id := world.start(cluster)
	result := domain.ScanResult{State: domain.ClusterState{Cluster: domain.ClusterMetadata{Name: cluster, Context: cluster}}, Findings: findings, Coverage: []domain.CategoryCoverage{{Rules: []domain.RuleCoverage{{RuleID: "KSCAN-K01-001", Severity: domain.SeverityHigh, Status: domain.CoverageEvaluated}}}}}
	if _, err := history.Record(world.Context(), world.Store, id, result); err != nil {
		world.Fatal(err)
	}
	world.now = world.now.Add(time.Second)
	world.check()
}

func (world *world) check() {
	world.Helper()
	if err := world.Check(world.Context(), true); err != nil {
		world.Fatal(err)
	}
}

func (world *world) add(kind, query string, settings Settings) int64 {
	world.Helper()
	data, err := json.Marshal(settings)
	if err != nil {
		world.Fatal(err)
	}
	return world.save(store.Monitor{Name: "Watch " + kind, Kind: kind, Query: query, Config: data, Enabled: true, Channels: []int64{world.channel}})
}

func (world *world) save(item store.Monitor) (id int64) {
	world.Helper()
	world.write(func(tx *store.Tx) (err error) {
		id, err = Save(tx, item, "test")
		return err
	})
	return id
}

func (world *world) state(id int64) string {
	world.Helper()
	item, err := world.Store.Monitor(world.Context(), id)
	if err != nil {
		world.Fatal(err)
	}
	return item.State
}

// sent returns the messages of a monitor, oldest first.
func (world *world) sent(id int64) []notify.Message {
	world.Helper()
	items, err := world.Store.Notifications(world.Context(), store.NotificationFilter{Monitor: id})
	if err != nil {
		world.Fatal(err)
	}
	slices.Reverse(items)
	messages := make([]notify.Message, len(items))
	for index, item := range items {
		if err := json.Unmarshal(item.Message, &messages[index]); err != nil {
			world.Fatal(err)
		}
	}
	return messages
}

func (world *world) kinds(id int64) string {
	world.Helper()
	var kinds []string
	for _, message := range world.sent(id) {
		if message.Repeat {
			message.Kind = "still " + message.Kind
		}
		kinds = append(kinds, message.Kind)
	}
	return strings.Join(kinds, ", ")
}

func (world *world) expect(id int64, state, kinds string) {
	world.Helper()
	if got := world.state(id); got != state {
		world.Fatalf("state %q, want %q", got, state)
	}
	if got := world.kinds(id); got != kinds {
		world.Fatalf("messages %q, want %q", got, kinds)
	}
}

func several(count int) []domain.Finding {
	var findings []domain.Finding
	for index := range count {
		findings = append(findings, problem(fmt.Sprintf("shop/app-%02d", index), domain.SeverityHigh))
	}
	return findings
}

func value(number float64) *float64 { return &number }

func TestThresholdDoesNotFlap(t *testing.T) {
	world := newWorld(t)
	id := world.add(Threshold, "severity:high", Settings{Metric: "open", Alarm: value(5), Recover: value(3)})
	world.check()
	world.expect(id, store.MonitorNoData, "no_data") // Nothing was measured, which is not normal.
	world.scan("prod", several(4)...)
	world.expect(id, store.MonitorNormal, "no_data, recovered")
	for _, count := range []int{5, 4, 5, 4, 5, 4} {
		world.scan("prod", several(count)...)
	}
	world.expect(id, store.MonitorAlarm, "no_data, recovered, alarm")
	world.scan("prod", several(3)...)
	world.expect(id, store.MonitorNormal, "no_data, recovered, alarm, recovered")
	messages := world.sent(id)
	alarm, recovered := messages[2], messages[3]
	if len(alarm.Findings) != 5 || alarm.Total != 5 || !strings.Contains(alarm.Summary, "Open findings: 5") || alarm.URL == "" || !slices.Equal(alarm.Problems, recovered.Problems) || len(alarm.Problems) != 1 {
		t.Fatalf("%+v\n%+v", alarm, recovered)
	}
	if states, err := world.Store.MonitorStates(t.Context(), id, time.Time{}); err != nil || len(states) != 4 {
		t.Fatal(states, err)
	}
}

func TestThresholdLevels(t *testing.T) {
	settings := Settings{Alarm: value(10), Warning: value(5), Recover: value(8), WarningRecover: value(3)}
	state := ""
	for _, step := range []struct {
		value float64
		want  string
	}{{4, "normal"}, {5, "warning"}, {4, "warning"}, {10, "alarm"}, {9, "alarm"}, {8, "warning"}, {3, "normal"}, {4, "normal"}, {12, "alarm"}, {0, "normal"}} {
		if state = settings.judge(state, step.value); state != step.want {
			t.Fatalf("%v gives %s, want %s", step.value, state, step.want)
		}
	}
	below := Settings{Below: true, Alarm: value(70), Recover: value(75)}
	if below.judge("", 70) != "alarm" || below.judge("alarm", 74) != "alarm" || below.judge("alarm", 75) != "normal" || below.judge("normal", 74) != "normal" {
		t.Error("a score alarms at or below its limit")
	}
	for _, wrong := range []Settings{{}, {Alarm: value(5), Warning: value(6)}, {Alarm: value(5), Recover: value(5)}, {Alarm: value(5), WarningRecover: value(1)}, {Below: true, Alarm: value(5), Recover: value(4)}} {
		if wrong.checkLevels() == nil {
			t.Errorf("%+v was accepted", wrong)
		}
	}
}

func TestNewFindings(t *testing.T) {
	world := newWorld(t)
	id := world.add(New, "severity:critical", Settings{})
	known := problem("shop/old", domain.SeverityCritical)
	world.scan("prod", known)
	world.expect(id, store.MonitorNormal, "summary") // The first scan is no news.
	if text := world.sent(id)[0].Summary; !strings.Contains(text, "first scan of prod found 1 finding") {
		t.Fatal(text)
	}
	var fresh []domain.Finding
	for index := range 12 {
		fresh = append(fresh, problem(fmt.Sprintf("shop/new-%02d", index), domain.SeverityCritical))
	}
	fresh = append(fresh, known, problem("shop/low", domain.SeverityLow))
	world.scan("prod", fresh...)
	world.scan("prod", fresh...)
	world.expect(id, store.MonitorAlarm, "summary, alarm") // One message for the scan, and none without news.
	alarm := world.sent(id)[1]
	if alarm.Total != 12 || len(alarm.Findings) != notify.Listed || !strings.Contains(alarm.Summary, "12 new findings") {
		t.Fatalf("%+v", alarm)
	}
	if data, _ := json.Marshal(alarm); strings.Contains(string(data), "secret evidence") {
		t.Fatal("a message contains evidence")
	}
	world.scan("prod", append(fresh, problem("shop/again", domain.SeverityCritical))...)
	world.expect(id, store.MonitorAlarm, "summary, alarm, alarm")
	world.scan("prod", known)
	world.expect(id, store.MonitorNormal, "summary, alarm, alarm, recovered")
	messages := world.sent(id)
	if len(messages[2].Problems) != 2 || messages[2].Problems[1] == messages[1].Problems[0] || len(messages[3].Problems) != 2 {
		t.Fatalf("every scan is its own problem: %+v", messages)
	}
	// A finding that comes back is new again.
	world.scan("prod", known, problem("shop/again", domain.SeverityCritical))
	world.scan("other", problem("shop/web", domain.SeverityCritical))
	world.expect(id, store.MonitorAlarm, "summary, alarm, alarm, recovered, alarm, summary")
}

func TestRemindersAndMutes(t *testing.T) {
	world := newWorld(t)
	id := world.add(Threshold, "", Settings{Metric: "open", Alarm: value(1), RepeatHours: 4})
	world.scan("prod", several(1)...)
	for range 8 {
		world.now = world.now.Add(time.Hour)
		world.check()
	}
	world.expect(id, store.MonitorAlarm, "alarm, still alarm, still alarm")
	world.write(func(tx *store.Tx) error { return tx.MuteMonitor(id, tx.Now, "test") })
	world.scan("prod")
	world.scan("prod", several(1)...)
	world.expect(id, store.MonitorAlarm, "alarm, still alarm, still alarm")
}

func (world *world) downtime(scope, target string, length time.Duration) {
	world.Helper()
	item := store.Downtime{Name: "Work", Scope: scope, Target: target, Starts: world.now, Ends: world.now.Add(length), Timezone: "UTC"}
	if err := CheckDowntime(&item, world.now); err != nil {
		world.Fatal(err)
	}
	world.write(func(tx *store.Tx) error {
		_, err := tx.CreateDowntime(item)
		return err
	})
}

func TestDowntime(t *testing.T) {
	world := newWorld(t)
	world.scan("prod")
	id := world.add(New, "", Settings{})
	other := world.add(Threshold, "namespace:billing", Settings{Metric: "open", Alarm: value(1)})
	world.downtime(ScopeNamespace, "shop", 150*time.Minute)
	world.scan("prod", problem("shop/web", domain.SeverityHigh))
	world.expect(id, store.MonitorAlarm, "") // The state is kept, and nobody is told.
	world.scan("prod", problem("shop/web", domain.SeverityHigh), problem("billing/api", domain.SeverityHigh))
	world.expect(id, store.MonitorAlarm, "alarm")
	world.expect(other, store.MonitorAlarm, "alarm")
	if message := world.sent(id)[0]; message.Total != 1 || message.Findings[0].Object != "Deployment/billing/api" {
		t.Fatalf("%+v", message)
	}
	world.now = world.now.Add(time.Hour)
	world.check()
	third := world.add(Threshold, "", Settings{Metric: "open", Alarm: value(1)})
	fourth := world.add(Threshold, "", Settings{Metric: "open", Alarm: value(5)})
	world.downtime(ScopeMonitor, fmt.Sprint(third), time.Hour)
	world.check()
	world.expect(third, store.MonitorAlarm, "")
	world.expect(fourth, store.MonitorNormal, "")
	world.now = world.now.Add(61 * time.Minute)
	world.check()
	world.expect(third, store.MonitorAlarm, "alarm") // It still goes on, so it is told now.
}

func TestDowntimeRepeats(t *testing.T) {
	zone, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	// The clocks change on 29 March 2026. The downtime stays at 02:00.
	item := store.Downtime{Name: "Backup", Scope: ScopeAll, Starts: time.Date(2026, 3, 27, 22, 0, 0, 0, zone), Ends: time.Date(2026, 3, 27, 23, 0, 0, 0, zone), Repeat: "daily", Timezone: "Europe/Berlin", Until: time.Date(2026, 4, 2, 0, 0, 0, 0, zone)}
	if err := CheckDowntime(&item, item.Starts); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		at   time.Time
		want bool
	}{{time.Date(2026, 3, 30, 22, 30, 0, 0, zone), true}, {time.Date(2026, 3, 30, 21, 59, 0, 0, zone), false}, {time.Date(2026, 3, 30, 23, 0, 0, 0, zone), false}, {time.Date(2026, 4, 1, 22, 1, 0, 0, zone), true}, {time.Date(2026, 4, 2, 22, 1, 0, 0, zone), false}, {time.Date(2026, 3, 26, 22, 1, 0, 0, zone), false}} {
		if Active(item, step.at) != step.want {
			t.Errorf("%s: want %v", step.at, step.want)
		}
	}
	for _, wrong := range []store.Downtime{{}, {Name: "a", Scope: "x"}, {Name: "a", Scope: ScopeTeam, Timezone: "UTC"}, {Name: "a", Scope: ScopeAll, Timezone: "Mars", Starts: world0, Ends: world0.Add(time.Hour)}, {Name: "a", Scope: ScopeAll, Timezone: "UTC", Starts: world0, Ends: world0.Add(25 * time.Hour), Repeat: "daily"}, {Name: "a", Scope: ScopeAll, Timezone: "UTC", Starts: world0.Add(-2 * time.Hour), Ends: world0.Add(-time.Hour)}} {
		if CheckDowntime(&wrong, world0) == nil {
			t.Errorf("%+v was accepted", wrong)
		}
	}
}

var world0 = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func TestScanHealth(t *testing.T) {
	world := newWorld(t)
	id := world.add(Scan, "", Settings{Checks: []string{CheckFailed, CheckLate, CheckCoverage}})
	world.check()
	world.expect(id, store.MonitorNoData, "no_data")
	world.scan("prod")
	fail := func() {
		scan := world.start("prod")
		world.write(func(tx *store.Tx) error { return tx.EndScan(scan, store.ScanFailed, "no route") })
		world.check()
	}
	fail()
	fail()
	world.expect(id, store.MonitorAlarm, "no_data, recovered, alarm")
	world.scan("prod")
	world.write(func(tx *store.Tx) error {
		_, err := tx.CreateSchedule(store.Schedule{Target: "prod", Expression: "1h", Timezone: "UTC", Enabled: true, NextRun: world.now.Add(time.Hour)})
		return err
	})
	world.now = world.now.Add(150 * time.Minute)
	world.check()
	world.expect(id, store.MonitorAlarm, "no_data, recovered, alarm, recovered, alarm")
	if text := world.sent(id)[4].Summary; !strings.HasPrefix(text, "Prod had no complete scan since") {
		t.Fatal(text)
	}
	if got := reduced([]store.Scan{{Gaps: 2}, {Gaps: 1, Modules: []string{"images"}}}); !strings.Contains(got, "could not read 2 kind") {
		t.Error(got)
	}
	if got := reduced([]store.Scan{{}, {Modules: []string{"images"}}}); got != "left out images" {
		t.Error(got)
	}
	if got := reduced([]store.Scan{{Gaps: 1}, {Gaps: 1}}); got != "" {
		t.Error(got)
	}
}

func TestDueDates(t *testing.T) {
	world := newWorld(t)
	id := world.add(Target, "", Settings{Soon: true, MaxAge: 90})
	world.scan("prod", problem("shop/web", domain.SeverityHigh), problem("shop/api", domain.SeverityMedium))
	world.expect(id, store.MonitorNormal, "")
	last := ""
	for range 40 {
		world.now = world.now.Add(24 * time.Hour)
		world.scan("prod", problem("shop/web", domain.SeverityHigh), problem("shop/api", domain.SeverityMedium))
		last = world.kinds(id)
	}
	if !strings.HasPrefix(last, "warning, alarm") || strings.Count(last, "alarm") != 1 {
		t.Fatal(last)
	}
	for range 80 {
		world.now = world.now.Add(24 * time.Hour)
		world.scan("prod", problem("shop/web", domain.SeverityHigh), problem("shop/api", domain.SeverityMedium))
	}
	if last = world.kinds(id); strings.Count(last, "alarm") != 2 { // The second one passed its date as well.
		t.Fatal(last)
	}
}

func TestChangeAndPreview(t *testing.T) {
	world := newWorld(t)
	world.scan("prod", several(10)...)
	for day := range 20 {
		count := 10
		if day%10 == 9 {
			count = 20
		}
		world.now = world.now.Add(23 * time.Hour)
		world.scan("prod", several(count)...)
	}
	id := world.add(Change, "", Settings{Metric: "open", Days: 1, Percent: true, Alarm: value(50)})
	world.check()
	world.expect(id, store.MonitorAlarm, "alarm")
	item, err := world.Store.Monitor(t.Context(), id)
	if err != nil || *item.Value != 100 {
		t.Fatal(*item.Value, err)
	}
	preview, err := world.Preview(t.Context(), item)
	if err != nil || preview.State != store.MonitorAlarm || preview.Messages != 3 || len(preview.Days) != PreviewDays {
		t.Fatalf("%+v, %v", preview, err)
	}
	for _, step := range []struct {
		kind     string
		settings Settings
		want     int
	}{
		{Threshold, Settings{Metric: "open", Alarm: value(15)}, 3}, {Threshold, Settings{Metric: "open", Alarm: value(5), RepeatHours: 24}, 0},
		{New, Settings{}, 3}, {Scan, Settings{Checks: []string{CheckFailed}}, 0}, {Anomaly, Settings{}, 0}, {Target, Settings{}, 0}, {Threshold, Settings{Metric: "score", Below: true, Alarm: value(1)}, 0},
	} {
		data, _ := json.Marshal(step.settings)
		preview, err := world.Preview(t.Context(), store.Monitor{Name: "a", Kind: step.kind, Config: data})
		if err != nil {
			t.Fatal(step.kind, err)
		}
		if step.want > 0 && preview.Messages != step.want {
			t.Errorf("%s: %d messages, want %d", step.kind, preview.Messages, step.want)
		}
		if step.settings.RepeatHours > 0 && preview.Messages < 18 {
			t.Errorf("reminders are missing: %d", preview.Messages)
		}
	}
	if monitors, err := world.Store.Monitors(t.Context()); err != nil || len(monitors) != 1 {
		t.Fatal("a preview stores nothing")
	}
}

func TestSaveAndQuality(t *testing.T) {
	world := newWorld(t)
	for _, wrong := range []store.Monitor{{}, {Name: "a", Kind: "x"}, {Name: "a", Kind: New, Query: "severity:("}, {Name: "a", Kind: Threshold, Config: json.RawMessage(`{"metric":"open"}`)}, {Name: "a", Kind: Threshold, Query: "team:a", Config: json.RawMessage(`{"metric":"score","alarm":1}`)}, {Name: "a", Kind: Scan, Config: json.RawMessage(`{"checks":["x"]}`)}, {Name: "a", Kind: New, Config: json.RawMessage(`{"typo":1}`)}, {Name: "a", Kind: New, Channels: []int64{99}}} {
		if wrong.Config == nil {
			wrong.Config = json.RawMessage(`{}`)
		}
		if err := world.Store.Write(t.Context(), func(tx *store.Tx) error { _, err := Save(tx, wrong, "test"); return err }); err == nil {
			t.Errorf("%+v was accepted", wrong)
		}
	}
	world.scan("prod", several(1)...)
	alarming := world.add(Threshold, "", Settings{Metric: "open", Alarm: value(1), MaxAge: 90})
	silent := world.save(store.Monitor{Name: "Silent", Kind: New, Config: json.RawMessage(`{"max_scan_age_days":90}`), Enabled: true})
	world.check()
	world.write(func(tx *store.Tx) error { return tx.MuteMonitor(silent, tx.Now, "test") })
	world.now = world.now.AddDate(0, 0, 89)
	quality := func() Quality {
		monitors, err := world.Store.Monitors(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		states, err := world.Store.MonitorStates(t.Context(), 0, world.now.AddDate(0, 0, -90))
		if err != nil {
			t.Fatal(err)
		}
		return Judge(monitors, states, world.now)
	}
	if got := quality(); got.Count() != 2 || got.NoChannel[0].ID != silent || got.LongMuted[0].ID != silent {
		t.Fatalf("%+v", got)
	}
	world.now = world.now.AddDate(0, 0, 2)
	if got := quality(); got.Count() != 4 || got.AlwaysAlarming[0].ID != alarming || got.NeverFired[0].ID != silent {
		t.Fatalf("%+v", got)
	}
	// Turning a monitor off and on starts from a clean state.
	item, _ := world.Store.Monitor(t.Context(), alarming)
	item.Enabled = false
	world.save(item)
	item, _ = world.Store.Monitor(t.Context(), alarming)
	item.Enabled = true
	world.save(item)
	if world.state(alarming) != "" {
		t.Fatal("the old state must be gone")
	}
	if err := world.Store.Write(t.Context(), func(tx *store.Tx) error { _, err := Save(tx, item, "test"); return err }); err != store.ErrConflict {
		t.Fatal(err)
	}
}
