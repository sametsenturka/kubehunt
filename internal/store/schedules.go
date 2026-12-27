package store

import (
	"context"
	"database/sql"
	"time"
)

const (
	RunRan     = "ran"
	RunSkipped = "skipped"
	RunFailed  = "failed"
)

// Schedule repeats a scan of one target.
type Schedule struct {
	ID         int64
	Target     string
	Expression string
	Timezone   string
	Namespaces []string
	Images     bool
	Code       bool
	Enabled    bool
	// Managed schedules come from the command line or the settings file.
	Managed  bool
	NextRun  time.Time
	Failures int
	Version  int
	Runs     []ScheduleRun
}

// ScheduleRun is what happened at one planned time.
type ScheduleRun struct {
	PlannedAt time.Time
	StartedAt time.Time
	Result    string
	ScanID    int64
	Detail    string
}

const recentRuns = 10

// Schedules returns every schedule with its latest runs, newest first.
func (store *Store) Schedules(ctx context.Context) ([]Schedule, error) {
	var schedules []Schedule
	positions := map[int64]int{}
	if err := store.query(ctx, func(rows *sql.Rows) error {
		var item Schedule
		if err := rows.Scan(&item.ID, &item.Target, &item.Expression, &item.Timezone, document{&item.Namespaces}, &item.Images, &item.Code, &item.Enabled, &item.Managed, instant{&item.NextRun}, &item.Failures, &item.Version); err != nil {
			return err
		}
		positions[item.ID] = len(schedules)
		schedules = append(schedules, item)
		return nil
	}, `SELECT id, target, expression, timezone, namespaces, images, code, enabled, managed, next_run, failures, version FROM schedules ORDER BY target, id`); err != nil {
		return nil, err
	}
	err := store.query(ctx, func(rows *sql.Rows) error {
		var id int64
		var run ScheduleRun
		if err := rows.Scan(&id, instant{&run.PlannedAt}, instant{&run.StartedAt}, &run.Result, &run.ScanID, &run.Detail); err != nil {
			return err
		}
		if index, found := positions[id]; found {
			schedules[index].Runs = append(schedules[index].Runs, run)
		}
		return nil
	}, `SELECT schedule_id, planned_at, started_at, result, COALESCE(scan_id, 0), detail FROM (SELECT *, ROW_NUMBER() OVER (PARTITION BY schedule_id ORDER BY id DESC) AS position FROM schedule_runs) WHERE position <= ? ORDER BY id DESC`, recentRuns)
	return schedules, err
}

func (tx *Tx) CreateSchedule(item Schedule) (int64, error) {
	return tx.insert(`INSERT INTO schedules (target, expression, timezone, namespaces, images, code, enabled, managed, next_run) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, item.Target, item.Expression, item.Timezone, list(item.Namespaces), item.Images, item.Code, item.Enabled, item.Managed, millis(item.NextRun))
}

// ReplaceManagedSchedules stores the schedules of the current settings. One
// that did not change keeps its history and its next run.
func (tx *Tx) ReplaceManagedSchedules(wanted []Schedule) error {
	kept := map[int64]bool{}
	for _, item := range wanted {
		var id int64
		err := tx.one(`SELECT id FROM schedules WHERE managed = 1 AND target = ? AND expression = ? AND timezone = ? AND namespaces = ? AND images = ? AND code = ?`, []any{item.Target, item.Expression, item.Timezone, list(item.Namespaces), item.Images, item.Code}, &id)
		if err == ErrNotFound {
			item.Managed, item.Enabled = true, true
			id, err = tx.CreateSchedule(item)
		}
		if err != nil {
			return err
		}
		kept[id] = true
	}
	var stale []int64
	if err := tx.query(func(rows *sql.Rows) error {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if !kept[id] {
			stale = append(stale, id)
		}
		return nil
	}, `SELECT id FROM schedules WHERE managed = 1`); err != nil {
		return err
	}
	for _, id := range stale {
		if err := tx.exec(`DELETE FROM schedules WHERE id = ?`, id); err != nil {
			return err
		}
	}
	return nil
}

// EnableSchedule pauses or resumes a schedule.
func (tx *Tx) EnableSchedule(id int64, enabled bool, next time.Time) error {
	changed, err := tx.changed(`UPDATE schedules SET enabled = ?, next_run = ?, failures = 0, version = version + 1 WHERE id = ?`, enabled, millis(next), id)
	if err == nil && changed == 0 {
		return ErrNotFound
	}
	return err
}

func (tx *Tx) DeleteSchedule(id int64) error {
	changed, err := tx.changed(`DELETE FROM schedules WHERE id = ? AND managed = 0`, id)
	if err == nil && changed == 0 {
		return ErrNotFound
	}
	return err
}

// PlanSchedule sets the next run and the number of failures in a row.
func (tx *Tx) PlanSchedule(id int64, next time.Time, failures int) error {
	return tx.exec(`UPDATE schedules SET next_run = ?, failures = ? WHERE id = ?`, millis(next), failures, id)
}

func (tx *Tx) AddScheduleRun(schedule int64, run ScheduleRun) error {
	var scan any
	if run.ScanID != 0 {
		scan = run.ScanID
	}
	return tx.exec(`INSERT INTO schedule_runs (schedule_id, planned_at, started_at, result, scan_id, detail) SELECT ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM schedules WHERE id = ?)`, schedule, millis(run.PlannedAt), millis(run.StartedAt), run.Result, scan, run.Detail, schedule)
}

// SystemEvent is something that KubeHunt reports about itself.
type SystemEvent struct {
	ID      int64     `json:"id"`
	At      time.Time `json:"at"`
	Type    string    `json:"type"`
	Level   string    `json:"level"`
	Subject string    `json:"subject"`
	Message string    `json:"message"`
}

func (tx *Tx) AddSystemEvent(event SystemEvent) error {
	return tx.exec(`INSERT INTO system_events (at, type, level, subject, message) VALUES (?, ?, ?, ?, ?)`, millis(tx.Now), event.Type, event.Level, event.Subject, event.Message)
}

// SystemEvents returns the newest events first.
func (store *Store) SystemEvents(ctx context.Context, after int64, count int) ([]SystemEvent, error) {
	var events []SystemEvent
	err := store.query(ctx, func(rows *sql.Rows) error {
		var event SystemEvent
		if err := rows.Scan(&event.ID, instant{&event.At}, &event.Type, &event.Level, &event.Subject, &event.Message); err != nil {
			return err
		}
		events = append(events, event)
		return nil
	}, `SELECT id, at, type, level, subject, message FROM system_events WHERE id > ? ORDER BY id DESC LIMIT ?`, after, limit(count))
	return events, err
}
