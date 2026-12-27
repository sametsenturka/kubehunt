package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

// Check is what one scan says about one rule.
type Check struct {
	Rule     string                `json:"rule"`
	Severity domain.Severity       `json:"severity"`
	Status   domain.CoverageStatus `json:"status"`
	Reason   string                `json:"reason,omitempty"`
	// Checked is the number of objects that the rule applies to.
	Checked int `json:"checked"`
	// Failed is the number of objects with an open finding, and Excepted the
	// ones among them where every finding is muted.
	Failed   int `json:"failed"`
	Excepted int `json:"excepted"`
}

// Failures counts the objects that fail one rule.
type Failures struct{ Failed, Excepted int }

const failureQuery = `SELECT rule, COUNT(*), SUM(muted) FROM (SELECT rule, object, MIN(muted) AS muted FROM findings WHERE cluster_id = ? AND source = 'posture' AND state = 'open' GROUP BY rule, object) GROUP BY rule`

func scanFailures(failures map[string]Failures) func(*sql.Rows) error {
	return func(rows *sql.Rows) error {
		var rule string
		var item Failures
		err := rows.Scan(&rule, &item.Failed, &item.Excepted)
		failures[rule] = item
		return err
	}
}

// Failures returns the objects that fail each rule now.
func (store *Store) Failures(ctx context.Context, cluster string) (map[string]Failures, error) {
	failures := map[string]Failures{}
	err := store.query(ctx, scanFailures(failures), failureQuery, cluster)
	return failures, err
}

// SaveChecks records the results of the rules of a scan. The findings of the
// scan must be there already.
func (tx *Tx) SaveChecks(scan int64, cluster string, coverage []domain.CategoryCoverage) error {
	failures := map[string]Failures{}
	if err := tx.query(scanFailures(failures), failureQuery, cluster); err != nil {
		return err
	}
	for _, category := range coverage {
		for _, rule := range category.Rules {
			item := failures[rule.RuleID]
			if err := tx.exec(`INSERT INTO scan_checks (scan_id, rule, severity, status, reason, checked, failed, excepted) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`,
				scan, rule.RuleID, rule.Severity, rule.Status, rule.Reason, rule.Checked, item.Failed, item.Excepted); err != nil {
				return err
			}
		}
	}
	return nil
}

// Checks returns the results of one scan by rule.
func (store *Store) Checks(ctx context.Context, scan int64) (map[string]Check, error) {
	checks := map[string]Check{}
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item Check
		err := rows.Scan(&item.Rule, &item.Severity, &item.Status, &item.Reason, &item.Checked, &item.Failed, &item.Excepted)
		checks[item.Rule] = item
		return err
	}, `SELECT rule, severity, status, reason, checked, failed, excepted FROM scan_checks WHERE scan_id = ?`, scan)
	return checks, err
}

// PastScan is an earlier scan with its results.
type PastScan struct {
	ID     int64
	Ended  time.Time
	Checks map[string]Check
}

// CheckHistory returns the last scan of each day since a time, the oldest
// first. The offset moves the end of a day from UTC to a time zone.
func (store *Store) CheckHistory(ctx context.Context, cluster string, since time.Time, offset time.Duration) ([]PastScan, error) {
	var scans []PastScan
	err := store.query(ctx, func(rows *sql.Rows) error {
		var id int64
		var ended time.Time
		var item Check
		if err := rows.Scan(&id, instant{&ended}, &item.Rule, &item.Severity, &item.Status, &item.Checked, &item.Failed, &item.Excepted); err != nil {
			return err
		}
		if len(scans) == 0 || scans[len(scans)-1].ID != id {
			scans = append(scans, PastScan{ID: id, Ended: ended, Checks: map[string]Check{}})
		}
		scans[len(scans)-1].Checks[item.Rule] = item
		return nil
	}, `SELECT s.id, s.ended_at, c.rule, c.severity, c.status, c.checked, c.failed, c.excepted FROM scans s JOIN scan_checks c ON c.scan_id = s.id
		WHERE s.id IN (SELECT MAX(id) FROM scans WHERE cluster_id = ? AND status = ? AND ended_at >= ? GROUP BY (ended_at + ?) / 86400000) ORDER BY s.id`,
		cluster, ScanSucceeded, millis(since), offset.Milliseconds())
	return scans, err
}

// Framework is a framework that an administrator added.
type Framework struct {
	ID         string          `json:"id"`
	Definition json.RawMessage `json:"definition"`
	Author     string          `json:"author"`
	Version    int             `json:"version"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

// Frameworks returns the added frameworks, or the one with the ID.
func (store *Store) Frameworks(ctx context.Context, id string) ([]Framework, error) {
	var frameworks []Framework
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item Framework
		var definition []byte
		err := rows.Scan(&item.ID, &definition, &item.Author, &item.Version, instant{&item.CreatedAt}, instant{&item.UpdatedAt})
		item.Definition = definition
		frameworks = append(frameworks, item)
		return err
	}, `SELECT id, definition, author, version, created_at, updated_at FROM frameworks WHERE ? IN ('', id) ORDER BY id`, id)
	return frameworks, err
}

// SaveFramework adds a framework, or replaces the expected version of it. It
// returns ErrConflict if there is another version. Zero expects none.
func (tx *Tx) SaveFramework(item Framework) error {
	if item.Version == 0 {
		return expect(tx.changed(`INSERT INTO frameworks (id, definition, author, created_at, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, item.ID, []byte(item.Definition), item.Author, millis(tx.Now), millis(tx.Now)))
	}
	return expect(tx.changed(`UPDATE frameworks SET definition = ?, author = ?, version = version + 1, updated_at = ? WHERE id = ? AND version = ?`, []byte(item.Definition), item.Author, millis(tx.Now), item.ID, item.Version))
}

func (tx *Tx) DeleteFramework(id string, version int) error {
	return expect(tx.changed(`DELETE FROM frameworks WHERE id = ? AND (? = 0 OR version = ?)`, id, version, version))
}
