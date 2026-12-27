package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

// The states of a rule that the organization wrote. A draft never runs. A
// monitoring rule runs, but nothing counts what it finds.
const (
	RuleDraft      = "draft"
	RuleMonitoring = "monitoring"
	RuleOn         = "on"
	RuleOff        = "off"
)

// CustomRule is a rule with its newest version.
type CustomRule struct {
	ID    string `json:"id"`
	State string `json:"state"`
	// Latest is the newest version, and Active the one that scans run. Active is
	// zero for a rule that never ran.
	Latest int `json:"latest_version"`
	Active int `json:"active_version,omitempty"`
	// Revision changes with every change of the rule or of its state.
	Revision   int       `json:"revision"`
	Definition string    `json:"definition"`
	Digest     string    `json:"digest"`
	Author     string    `json:"author"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	// Running is the definition of the active version.
	Running string `json:"-"`
}

// Runs reports whether scans use the rule.
func (rule CustomRule) Runs() bool { return rule.State == RuleOn || rule.State == RuleMonitoring }

// Unpublished reports whether scans run an older version than the newest one.
func (rule CustomRule) Unpublished() bool { return rule.Runs() && rule.Active != rule.Latest }

// CustomRules returns the rules of the organization, or the one with the ID.
func (store *Store) CustomRules(ctx context.Context, id string) ([]CustomRule, error) {
	var rules []CustomRule
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item CustomRule
		err := rows.Scan(&item.ID, &item.State, &item.Latest, &item.Active, &item.Revision, instant{&item.CreatedAt}, instant{&item.UpdatedAt}, &item.Definition, &item.Digest, &item.Author, &item.Running)
		rules = append(rules, item)
		return err
	}, `SELECT r.id, r.state, r.latest, COALESCE(r.active, 0), r.revision, r.created_at, r.updated_at, l.definition, l.digest, l.actor, COALESCE(a.definition, '')
		FROM custom_rules r JOIN custom_rule_versions l ON l.rule_id = r.id AND l.number = r.latest LEFT JOIN custom_rule_versions a ON a.rule_id = r.id AND a.number = r.active
		WHERE ? IN ('', r.id) ORDER BY r.id`, id)
	return rules, err
}

// CustomRule returns one rule.
func (store *Store) CustomRule(ctx context.Context, id string) (CustomRule, error) {
	if id == "" {
		return CustomRule{}, ErrNotFound
	}
	rules, err := store.CustomRules(ctx, id)
	if err == nil && len(rules) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return CustomRule{}, err
	}
	return rules[0], nil
}

// RuleVersion is a saved text of a rule.
type RuleVersion struct {
	Number     int       `json:"version"`
	Digest     string    `json:"digest"`
	Definition string    `json:"definition"`
	Note       string    `json:"note,omitempty"`
	Author     string    `json:"author"`
	CreatedAt  time.Time `json:"created_at"`
}

// RuleVersions returns the versions of a rule, the newest first.
func (store *Store) RuleVersions(ctx context.Context, id string) ([]RuleVersion, error) {
	var versions []RuleVersion
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item RuleVersion
		err := rows.Scan(&item.Number, &item.Digest, &item.Definition, &item.Note, &item.Author, instant{&item.CreatedAt})
		versions = append(versions, item)
		return err
	}, `SELECT number, digest, definition, note, actor, created_at FROM custom_rule_versions WHERE rule_id = ? ORDER BY number DESC`, id)
	return versions, err
}

// AddRule stores a new rule as a draft. It returns ErrConflict if the ID is
// taken.
func (tx *Tx) AddRule(id string, version RuleVersion) error {
	if err := expect(tx.changed(`INSERT INTO custom_rules (id, latest, created_at, updated_at) VALUES (?, 1, ?, ?) ON CONFLICT DO NOTHING`, id, millis(tx.Now), millis(tx.Now))); err != nil {
		return err
	}
	return tx.addRuleVersion(id, 1, version)
}

func (tx *Tx) addRuleVersion(id string, number int, version RuleVersion) error {
	return tx.exec(`INSERT INTO custom_rule_versions (rule_id, number, digest, definition, note, actor, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, id, number, version.Digest, version.Definition, version.Note, version.Author, millis(tx.Now))
}

// ChangeRule adds a version to a rule. It returns ErrConflict if the rule has
// another revision.
func (tx *Tx) ChangeRule(id string, revision int, version RuleVersion) error {
	if err := expect(tx.changed(`UPDATE custom_rules SET latest = latest + 1, revision = revision + 1, updated_at = ? WHERE id = ? AND revision = ?`, millis(tx.Now), id, revision)); err != nil {
		return err
	}
	var latest int
	if err := tx.one(`SELECT latest FROM custom_rules WHERE id = ?`, []any{id}, &latest); err != nil {
		return err
	}
	return tx.addRuleVersion(id, latest, version)
}

// SetRuleState changes what scans do with a rule. A rule that runs gets its
// newest version.
func (tx *Tx) SetRuleState(id, state string, revision int) error {
	active := "active"
	if state == RuleOn || state == RuleMonitoring {
		active = "latest"
	}
	return expect(tx.changed(`UPDATE custom_rules SET state = ?, active = `+active+`, revision = revision + 1, updated_at = ? WHERE id = ? AND revision = ?`, state, millis(tx.Now), id, revision))
}

// DeleteRule removes a rule with its versions.
func (tx *Tx) DeleteRule(id string, revision int) error {
	return expect(tx.changed(`DELETE FROM custom_rules WHERE id = ? AND revision = ?`, id, revision))
}

// RulesOn returns the version of every rule that is on.
func (tx *Tx) RulesOn() (map[string]int, error) { return tx.rulesIn(RuleOn) }

// RulesMonitored returns the version of every rule that is only watched.
func (tx *Tx) RulesMonitored() (map[string]int, error) { return tx.rulesIn(RuleMonitoring) }

func (tx *Tx) rulesIn(state string) (map[string]int, error) {
	versions := map[string]int{}
	err := tx.query(func(rows *sql.Rows) error {
		var id string
		var version int
		err := rows.Scan(&id, &version)
		versions[id] = version
		return err
	}, `SELECT id, active FROM custom_rules WHERE state = ?`, state)
	return versions, err
}

// RetireRule closes the findings of a rule that no longer counts, and returns
// how many there were. The problem can still be there, so the timeline says why.
func (tx *Tx) RetireRule(id, actor string) (int, error) {
	var findings []string
	if err := tx.query(func(rows *sql.Rows) error {
		var finding string
		err := rows.Scan(&finding)
		findings = append(findings, finding)
		return err
	}, `SELECT id FROM findings WHERE rule = ? AND state <> ?`, id, StateResolved); err != nil {
		return 0, err
	}
	for _, finding := range findings {
		if err := tx.SetFindingState(finding, StateResolved, tx.Now); err != nil {
			return 0, err
		}
		if err := tx.ClosePeriod(finding); err != nil {
			return 0, err
		}
		if err := tx.AddFindingEvent(FindingEvent{FindingID: finding, Type: EventRetired, Actor: actor}); err != nil {
			return 0, err
		}
	}
	return len(findings), nil
}

// RuleResult is what the last scan of a cluster says about a rule.
type RuleResult struct {
	Rule      string `json:"-"`
	ClusterID string `json:"cluster_id"`
	Cluster   string `json:"cluster"`
	Scan      int64  `json:"scan_id"`
	Version   int    `json:"version"`
	// Monitored results count nowhere.
	Monitored  bool                     `json:"monitored"`
	Status     string                   `json:"status"`
	Reason     string                   `json:"reason,omitempty"`
	Checked    int                      `json:"checked"`
	Failed     int                      `json:"failed"`
	Unassessed int                      `json:"not_assessed"`
	Examples   []domain.MonitoredObject `json:"examples,omitempty"`
	At         time.Time                `json:"at"`
}

// SaveRuleResults replaces the results of a cluster.
func (tx *Tx) SaveRuleResults(scan int64, cluster string, results []RuleResult) error {
	for _, item := range results {
		if err := tx.exec(`INSERT INTO custom_rule_results (rule_id, cluster_id, scan_id, version, monitored, status, reason, checked, failed, not_assessed, examples, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT DO UPDATE SET scan_id = excluded.scan_id, version = excluded.version, monitored = excluded.monitored, status = excluded.status, reason = excluded.reason, checked = excluded.checked, failed = excluded.failed, not_assessed = excluded.not_assessed, examples = excluded.examples, at = excluded.at`,
			item.Rule, cluster, scan, item.Version, item.Monitored, item.Status, item.Reason, item.Checked, item.Failed, item.Unassessed, encode(item.Examples), millis(tx.Now)); err != nil {
			return err
		}
	}
	return nil
}

// RuleResults returns the last results of every rule, or of the one with the ID.
func (store *Store) RuleResults(ctx context.Context, id string) ([]RuleResult, error) {
	var results []RuleResult
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item RuleResult
		err := rows.Scan(&item.Rule, &item.ClusterID, &item.Cluster, &item.Scan, &item.Version, &item.Monitored, &item.Status, &item.Reason, &item.Checked, &item.Failed, &item.Unassessed, document{&item.Examples}, instant{&item.At})
		results = append(results, item)
		return err
	}, `SELECT r.rule_id, r.cluster_id, c.name, r.scan_id, r.version, r.monitored, r.status, r.reason, r.checked, r.failed, r.not_assessed, r.examples, r.at FROM custom_rule_results r JOIN clusters c ON c.id = r.cluster_id WHERE ? IN ('', r.rule_id) ORDER BY r.rule_id, c.name`, id)
	return results, err
}
