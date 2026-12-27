package schedule

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	tickInterval  = 5 * time.Second
	longestJitter = 5 * time.Minute
	longestRetry  = time.Hour
	alertAfter    = 3
)

// ErrBusy means that the target already runs a scan.
var ErrBusy = errors.New("another scan of this cluster is running")

// Runner scans a target and waits for the result.
type Runner func(context.Context, store.Schedule) (scan int64, err error)

// Scheduler starts the scans that are due.
type Scheduler struct {
	Store *store.Store
	Run   Runner
	Now   func() time.Time
	// Jitter picks a random delay up to the limit, so that many clusters do not
	// start at the same moment.
	Jitter func(limit time.Duration) time.Duration

	running sync.WaitGroup
}

func New(database *store.Store, run Runner) *Scheduler {
	return &Scheduler{Store: database, Run: run, Now: time.Now, Jitter: func(limit time.Duration) time.Duration {
		if limit <= 0 {
			return 0
		}
		return rand.N(limit)
	}}
}

// Plan returns the next start after a time, with a random delay of at most ten
// percent of the period.
func (scheduler *Scheduler) Plan(expression Expression, after time.Time) time.Time {
	next := expression.Next(after)
	if next.IsZero() {
		return after.AddDate(1, 0, 0)
	}
	return next.Add(scheduler.Jitter(min(expression.Period(after)/10, longestJitter)))
}

// Retry is the wait after a number of failures in a row. Each failure doubles
// it, up to one hour.
func Retry(period time.Duration, failures int) time.Duration {
	wait := period
	for range failures {
		if wait >= longestRetry {
			break
		}
		wait *= 2
	}
	return min(wait, longestRetry)
}

// Late reports whether the last complete scan of a target is older than two
// periods of its most frequent schedule. A target without a schedule or without
// a scan is not late.
func Late(schedules []store.Schedule, target string, last, now time.Time) bool {
	shortest := time.Duration(0)
	for _, item := range schedules {
		if item.Target != target || !item.Enabled {
			continue
		}
		if expression, err := Parse(item.Expression, item.Timezone); err == nil {
			if period := expression.Period(now); shortest == 0 || period < shortest {
				shortest = period
			}
		}
	}
	return shortest > 0 && !last.IsZero() && now.Sub(last) > 2*shortest
}

// Loop starts due scans until the context ends, and then waits for the scans
// that it started.
func (scheduler *Scheduler) Loop(ctx context.Context) {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	defer scheduler.running.Wait()
	for {
		if err := scheduler.Tick(ctx); err != nil && ctx.Err() == nil {
			slog.Error("cannot start scheduled scans", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Tick starts every scan that is due. The next run is planned before the scan
// starts, so a slow scan never builds a queue.
func (scheduler *Scheduler) Tick(ctx context.Context) error {
	schedules, err := scheduler.Store.Schedules(ctx)
	if err != nil {
		return err
	}
	now := scheduler.Now()
	for _, item := range schedules {
		if !item.Enabled || item.NextRun.After(now) {
			continue
		}
		expression, err := Parse(item.Expression, item.Timezone)
		if err != nil {
			return fmt.Errorf("schedule %d: %w", item.ID, err)
		}
		if err := scheduler.Store.Write(ctx, func(tx *store.Tx) error {
			return tx.PlanSchedule(item.ID, scheduler.Plan(expression, now), item.Failures)
		}); err != nil {
			return err
		}
		scheduler.running.Go(func() { scheduler.run(ctx, item, expression, now) })
	}
	return nil
}

func (scheduler *Scheduler) run(ctx context.Context, item store.Schedule, expression Expression, started time.Time) {
	scan, err := scheduler.Run(ctx, item)
	run := store.ScheduleRun{PlannedAt: item.NextRun, StartedAt: started, ScanID: scan, Result: store.RunRan}
	failures := 0
	switch {
	case errors.Is(err, ErrBusy):
		run.Result, run.Detail, failures = store.RunSkipped, err.Error(), item.Failures
	case err != nil:
		run.Result, run.Detail, failures = store.RunFailed, err.Error(), item.Failures+1
	}
	// Shutdown cancels the scan, and its record must still be written.
	err = scheduler.Store.Write(context.WithoutCancel(ctx), func(tx *store.Tx) error {
		if err := tx.AddScheduleRun(item.ID, run); err != nil {
			return err
		}
		if run.Result == store.RunSkipped || ctx.Err() != nil {
			return nil
		}
		next := scheduler.Plan(expression, started)
		if failures > 0 {
			next = scheduler.Now().Add(Retry(expression.Period(started), failures))
		}
		if failures == alertAfter {
			if err := tx.AddSystemEvent(store.SystemEvent{Type: "scan.failing", Level: "error", Subject: item.Target, Message: fmt.Sprintf("The last %d scheduled scans of %s failed. %s", failures, item.Target, run.Detail)}); err != nil {
				return err
			}
		}
		return tx.PlanSchedule(item.ID, next, failures)
	})
	if err != nil {
		slog.Error("cannot record a scheduled scan", "error", err)
	}
}
