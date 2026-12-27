package store

import (
	"context"
	"fmt"
	"time"
)

const (
	retentionSetting   = "retention"
	minimumAuditDays   = 90
	ephemeralSnapshots = 20

	dashboardVersionDays = 90
	// goneAssetDays is how long the catalog at least shows what is gone.
	goneAssetDays = 90
	// auditEventDays is how long the counts of the audit log stay, and what a rule
	// for new values remembers.
	auditEventDays = 30
	// AuditEventAge is the age up to which an event counts. KubeHunt remembers the
	// IDs just as long, so an event that arrives again never counts twice.
	AuditEventAge = 24 * time.Hour
)

// Retention is how long each kind of record is kept, in days.
type Retention struct {
	Snapshots    int `json:"snapshots"`
	Measurements int `json:"measurements"`
	Audit        int `json:"audit"`
}

// DefaultRetention keeps complete scans for 90 days, trends for 15 months, and
// audit records for a year.
var DefaultRetention = Retention{Snapshots: 90, Measurements: 456, Audit: 365}

// Validate rejects values that would remove records that must be kept.
func (retention Retention) Validate() error {
	if retention.Audit < minimumAuditDays {
		return fmt.Errorf("audit records must be kept for at least %d days", minimumAuditDays)
	}
	if retention.Snapshots < 1 || retention.Measurements < 1 {
		return fmt.Errorf("every retention period must be at least one day")
	}
	if max(retention.Snapshots, retention.Measurements, retention.Audit) > 3650 {
		return fmt.Errorf("a retention period can be at most 3650 days")
	}
	return nil
}

func (store *Store) Retention(ctx context.Context) (Retention, error) {
	retention := DefaultRetention
	err := store.Setting(ctx, retentionSetting, &retention)
	return retention, err
}

func (tx *Tx) SetRetention(retention Retention) error {
	if err := retention.Validate(); err != nil {
		return err
	}
	return tx.SetSetting(retentionSetting, retention)
}

// Expire removes old records. Open findings, the trends inside their own period,
// and the latest complete scan of each cluster always stay.
func (store *Store) Expire(ctx context.Context) error {
	return store.Write(ctx, func(tx *Tx) error {
		retention := DefaultRetention
		if err := tx.Setting(retentionSetting, &retention); err != nil {
			return err
		}
		ago := func(days int) int64 { return millis(tx.Now.AddDate(0, 0, -days)) }
		const latest = ` AND scan_id NOT IN (SELECT MAX(id) FROM scans WHERE status = 'succeeded' GROUP BY cluster_id)`
		steps := []struct {
			statement string
			arguments []any
		}{
			{`DELETE FROM scan_snapshots WHERE scan_id IN (SELECT id FROM scans WHERE started_at < ?)` + latest, []any{ago(retention.Snapshots)}},
			{`DELETE FROM scans WHERE started_at < ? AND id NOT IN (SELECT scan_id FROM scan_snapshots)`, []any{ago(retention.Measurements)}},
			{`DELETE FROM findings WHERE state = 'resolved' AND resolved_at < ?`, []any{ago(retention.Measurements)}},
			{`DELETE FROM resource_changes WHERE at < ?`, []any{ago(retention.Measurements)}},
			{`DELETE FROM resources WHERE gone_at < ?`, []any{ago(retention.Snapshots)}},
			{`DELETE FROM entities WHERE gone_at < ? AND mark = '' AND owner = ''`, []any{ago(max(retention.Snapshots, goneAssetDays))}},
			{`DELETE FROM ownership_tables WHERE status = 'draft' AND created_at < ?`, []any{millis(tx.Now.Add(-24 * time.Hour))}},
			// The newest score stays, because later days without a row repeat it.
			{`DELETE FROM entity_scores WHERE day < ? AND day < (SELECT MAX(n.day) FROM entity_scores n WHERE n.entity_id = entity_scores.entity_id)`, []any{ago(retention.Measurements)}},
			{`DELETE FROM dashboard_versions WHERE at < ? AND version <> (SELECT version FROM dashboards WHERE id = dashboard_id)`, []any{ago(dashboardVersionDays)}},
			{`DELETE FROM schedule_runs WHERE started_at < ?`, []any{ago(retention.Snapshots)}},
			{`DELETE FROM system_events WHERE at < ?`, []any{ago(retention.Snapshots)}},
			{`DELETE FROM audit_seen WHERE at < ?`, []any{millis(tx.Now.Add(-AuditEventAge))}},
			{`DELETE FROM audit_hours WHERE hour < ?`, []any{ago(auditEventDays)}},
			{`DELETE FROM audit_values WHERE last_at < ?`, []any{ago(auditEventDays)}},
			{`DELETE FROM audit_windows WHERE last_at < ?`, []any{millis(tx.Now.Add(-AuditEventAge))}},
			{`DELETE FROM signals WHERE last_at < ?`, []any{ago(retention.Measurements)}},
			{`DELETE FROM investigations WHERE created_at < ?`, []any{ago(retention.Snapshots)}},
			{`DELETE FROM notifications WHERE status <> 'queued' AND created_at < ?`, []any{ago(retention.Snapshots)}},
			{`DELETE FROM monitor_states WHERE at < ? AND id NOT IN (SELECT MAX(id) FROM monitor_states GROUP BY monitor_id)`, []any{ago(retention.Snapshots)}},
			{`DELETE FROM downtimes WHERE COALESCE(until, ends_at) < ? AND (repeat = '' OR until IS NOT NULL)`, []any{ago(retention.Snapshots)}},
			{`DELETE FROM triage_changes WHERE at < ?`, []any{millis(tx.Now.Add(-24 * time.Hour))}},
			{`DELETE FROM idempotency_keys WHERE created_at < ?`, []any{millis(tx.Now.Add(-idempotencyLifetime))}},
			{`DELETE FROM sessions WHERE created_at < ?`, []any{millis(tx.Now.Add(-24 * time.Hour))}},
		}
		if store.Ephemeral {
			steps = append(steps, struct {
				statement string
				arguments []any
			}{`DELETE FROM scan_snapshots WHERE scan_id NOT IN (SELECT scan_id FROM scan_snapshots ORDER BY scan_id DESC LIMIT ?)` + latest, []any{ephemeralSnapshots}})
		}
		for _, step := range steps {
			if err := tx.exec(step.statement, step.arguments...); err != nil {
				return fmt.Errorf("remove old records: %w", err)
			}
		}
		if _, err := tx.expireAudit(tx.Now.AddDate(0, 0, -retention.Audit)); err != nil {
			return fmt.Errorf("remove old audit records: %w", err)
		}
		return nil
	})
}
