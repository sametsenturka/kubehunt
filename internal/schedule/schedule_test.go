package schedule

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/store"
)

func TestParseRejectsWhatCannotRun(t *testing.T) {
	for text, valid := range map[string]bool{
		"15m": true, "24h": true, "5m": true, "0 2 * * *": true, "*/5 * * * *": true, "30 1,13 * * mon-fri": true, "0 0 29 2 *": true, "0 0 * * 7": true, "10-40/10 * 1 jan *": true,
		"1m": false, "": false, "soon": false, "* * * * *": false, "*/2 * * * *": false, "0,3 1 * * *": false, "60 * * * *": false, "0 24 * * *": false, "0 0 31 2 *": false,
		"0 0 * *": false, "0 0 5-2 * *": false, "0 0 */0 * *": false, "0 0 * * mon-sun-tue": false,
	} {
		if _, err := Parse(text, "Europe/Istanbul"); (err == nil) != valid {
			t.Errorf("Parse(%q) error = %v, want valid = %v", text, err, valid)
		}
	}
	if _, err := Parse("1h", "Mars/Olympus"); err == nil {
		t.Error("an unknown time zone was accepted")
	}
}

func TestDailyScanRunsOnceWhenTheClockChanges(t *testing.T) {
	for name, test := range map[string]struct {
		expression string
		from       string
		want       []string
	}{
		"skipped hour":  {"30 2 * * *", "2026-03-27T12:00:00Z", []string{"2026-03-28T01:30:00Z", "2026-03-29T01:30:00Z", "2026-03-30T00:30:00Z"}},
		"repeated hour": {"30 2 * * *", "2026-10-24T12:00:00Z", []string{"2026-10-25T00:30:00Z", "2026-10-26T01:30:00Z"}},
		"every hour":    {"0 * * * *", "2026-10-24T23:30:00Z", []string{"2026-10-25T00:00:00Z", "2026-10-25T01:00:00Z", "2026-10-25T02:00:00Z"}},
		"weekday":       {"0 9 * * 1", "2026-03-28T00:00:00Z", []string{"2026-03-30T07:00:00Z", "2026-04-06T07:00:00Z"}},
	} {
		expression, err := Parse(test.expression, "Europe/Berlin")
		if err != nil {
			t.Fatal(err)
		}
		at, _ := time.Parse(time.RFC3339, test.from)
		for _, want := range test.want {
			at = expression.Next(at)
			if got := at.UTC().Format(time.RFC3339); got != want {
				t.Errorf("%s: next = %s, want %s", name, got, want)
			}
		}
	}
}

func TestRetryDoublesUpToOneHour(t *testing.T) {
	for index, want := range []time.Duration{5, 10, 20, 40, 60, 60} {
		if got := Retry(5*time.Minute, index); got != want*time.Minute {
			t.Errorf("Retry(5m, %d) = %s, want %s", index, got, want*time.Minute)
		}
	}
	if got := Retry(24*time.Hour, 1); got != time.Hour {
		t.Errorf("a daily scan is retried after %s, want 1h", got)
	}
}

type fixture struct {
	*Scheduler
	now time.Time
}

func newFixture(t *testing.T, run Runner, expressions ...string) *fixture {
	t.Helper()
	database, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	test := &fixture{Scheduler: New(database, run), now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	test.Now = func() time.Time { return test.now }
	database.Now = test.Now
	test.Jitter = func(time.Duration) time.Duration { return 0 }
	if err := database.Write(t.Context(), func(tx *store.Tx) error {
		var wanted []store.Schedule
		for index, expression := range expressions {
			wanted = append(wanted, store.Schedule{Target: string(rune('a' + index)), Expression: expression, Timezone: "UTC", NextRun: test.now})
		}
		return tx.ReplaceManagedSchedules(wanted)
	}); err != nil {
		t.Fatal(err)
	}
	return test
}

func (test *fixture) tick(t *testing.T) []store.Schedule {
	t.Helper()
	if err := test.Tick(t.Context()); err != nil {
		t.Fatal(err)
	}
	test.running.Wait()
	schedules, err := test.Store.Schedules(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return schedules
}

func TestOverlappingScanIsSkippedAndRecorded(t *testing.T) {
	busy := false
	test := newFixture(t, func(context.Context, store.Schedule) (int64, error) {
		if busy {
			return 0, ErrBusy
		}
		return 7, nil
	}, "10m")
	if schedules := test.tick(t); len(schedules[0].Runs) != 1 || schedules[0].Runs[0].Result != store.RunRan || schedules[0].Runs[0].ScanID != 7 {
		t.Fatalf("first run = %+v", schedules[0].Runs)
	}
	busy = true
	test.now = test.now.Add(10 * time.Minute)
	schedules := test.tick(t)
	if len(schedules[0].Runs) != 2 || schedules[0].Runs[0].Result != store.RunSkipped {
		t.Fatalf("second run = %+v", schedules[0].Runs)
	}
	if want := test.now.Add(10 * time.Minute); !schedules[0].NextRun.Equal(want) {
		t.Errorf("next run = %s, want %s", schedules[0].NextRun, want)
	}
	if again := test.tick(t); len(again[0].Runs) != 2 {
		t.Error("a skipped scan was queued")
	}
}

func TestOneBrokenClusterDoesNotStopTheOthers(t *testing.T) {
	test := newFixture(t, func(_ context.Context, item store.Schedule) (int64, error) {
		if item.Target == "a" {
			return 0, errors.New("connection refused")
		}
		return 1, nil
	}, "10m", "10m")
	for _, wait := range []time.Duration{20, 40, 60, 60} {
		schedules := test.tick(t)
		if schedules[0].Runs[0].Result != store.RunFailed || schedules[1].Runs[0].Result != store.RunRan {
			t.Fatalf("runs = %+v, %+v", schedules[0].Runs[0], schedules[1].Runs[0])
		}
		if got := schedules[0].NextRun.Sub(test.now); got != wait*time.Minute {
			t.Errorf("wait after failure %d = %s, want %s", schedules[0].Failures, got, wait*time.Minute)
		}
		if got := schedules[1].NextRun.Sub(test.now); got != 10*time.Minute {
			t.Errorf("the healthy cluster waits %s", got)
		}
		test.now = schedules[0].NextRun
	}
	events, err := test.Store.SystemEvents(t.Context(), 0, 0)
	if err != nil || len(events) != 1 || events[0].Subject != "a" || events[0].Type != "scan.failing" {
		t.Errorf("system events = %+v, %v", events, err)
	}
}

func TestJitterStaysWithinTenPercent(t *testing.T) {
	var limit time.Duration
	scheduler := &Scheduler{Jitter: func(value time.Duration) time.Duration { limit = value; return value }}
	expression, _ := Parse("20m", "UTC")
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := scheduler.Plan(expression, start); limit != 2*time.Minute || !got.Equal(start.Add(22*time.Minute)) {
		t.Errorf("limit = %s, start = %s", limit, got)
	}
}
