package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// AutomationRule changes the triage of the findings that its query matches.
type AutomationRule struct {
	ID       int64           `json:"id"`
	Kind     string          `json:"kind"`
	Position int             `json:"position"`
	Name     string          `json:"name"`
	Query    string          `json:"query"`
	Action   json.RawMessage `json:"action"`
	Enabled  bool            `json:"enabled"`
	Version  int             `json:"version"`
	// Problem is set when the rule cannot run. It is then skipped.
	Problem   string    `json:"problem,omitempty"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// Affected counts the findings that the last run decided.
	Affected  int       `json:"affected"`
	MatchedAt time.Time `json:"matched_at,omitzero"`
}

const automationColumns = `SELECT id, kind, position, name, query, action, enabled, version, problem, created_by, created_at, updated_at, affected, matched_at FROM automation_rules`

func scanAutomation(rules *[]AutomationRule) func(*sql.Rows) error {
	return func(rows *sql.Rows) error {
		var item AutomationRule
		var action string
		err := rows.Scan(&item.ID, &item.Kind, &item.Position, &item.Name, &item.Query, &action, &item.Enabled, &item.Version, &item.Problem, &item.CreatedBy, instant{&item.CreatedAt}, instant{&item.UpdatedAt}, &item.Affected, instant{&item.MatchedAt})
		item.Action = json.RawMessage(action)
		*rules = append(*rules, item)
		return err
	}
}

func oneRule(rules []AutomationRule, err error) (AutomationRule, error) {
	if err != nil {
		return AutomationRule{}, err
	}
	if len(rules) == 0 {
		return AutomationRule{}, ErrNotFound
	}
	return rules[0], nil
}

func (store *Store) AutomationRules(ctx context.Context) ([]AutomationRule, error) {
	rules := []AutomationRule{}
	return rules, store.query(ctx, scanAutomation(&rules), automationColumns+` ORDER BY kind, position, id`)
}

func (store *Store) AutomationRule(ctx context.Context, id int64) (AutomationRule, error) {
	var rules []AutomationRule
	err := store.query(ctx, scanAutomation(&rules), automationColumns+` WHERE id = ?`, id)
	return oneRule(rules, err)
}

func (tx *Tx) AutomationRules() ([]AutomationRule, error) {
	var rules []AutomationRule
	return rules, tx.query(scanAutomation(&rules), automationColumns+` ORDER BY kind, position, id`)
}

func (tx *Tx) AutomationRule(id int64) (AutomationRule, error) {
	var rules []AutomationRule
	err := tx.query(scanAutomation(&rules), automationColumns+` WHERE id = ?`, id)
	return oneRule(rules, err)
}

func (tx *Tx) saveAutomationVersion(item AutomationRule, actor string) error {
	return tx.exec(`INSERT INTO automation_versions (rule_id, version, name, query, action, enabled, actor, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, item.ID, item.Version, item.Name, item.Query, string(item.Action), item.Enabled, actor, millis(tx.Now))
}

// CreateAutomationRule adds a rule after the others of its kind.
func (tx *Tx) CreateAutomationRule(item AutomationRule, actor string) (int64, error) {
	var err error
	item.ID, err = tx.insert(`INSERT INTO automation_rules (kind, position, name, query, action, enabled, created_by, created_at, updated_at) VALUES (?, (SELECT COALESCE(MAX(position), 0) + 1 FROM automation_rules WHERE kind = ?), ?, ?, ?, ?, ?, ?, ?)`,
		item.Kind, item.Kind, item.Name, item.Query, string(item.Action), item.Enabled, actor, millis(tx.Now), millis(tx.Now))
	if err != nil {
		return 0, err
	}
	item.Version = 1
	return item.ID, tx.saveAutomationVersion(item, actor)
}

// UpdateAutomationRule stores a new version. It fails with ErrConflict if
// somebody else changed the rule.
func (tx *Tx) UpdateAutomationRule(item AutomationRule, actor string) error {
	count, err := tx.changed(`UPDATE automation_rules SET name = ?, query = ?, action = ?, enabled = ?, problem = '', updated_at = ?, version = version + 1 WHERE id = ? AND version = ?`, item.Name, item.Query, string(item.Action), item.Enabled, millis(tx.Now), item.ID, item.Version)
	if err != nil {
		return err
	}
	if count == 0 {
		return ErrConflict
	}
	item.Version++
	return tx.saveAutomationVersion(item, actor)
}

func (tx *Tx) DeleteAutomationRule(id int64) error {
	count, err := tx.changed(`DELETE FROM automation_rules WHERE id = ?`, id)
	if err == nil && count == 0 {
		return ErrNotFound
	}
	return err
}

// OrderAutomationRules sets the positions of the rules of one kind.
func (tx *Tx) OrderAutomationRules(kind string, ids []int64) error {
	for index, id := range ids {
		count, err := tx.changed(`UPDATE automation_rules SET position = ? WHERE id = ? AND kind = ?`, index+1, id, kind)
		if err != nil {
			return err
		}
		if count == 0 {
			return ErrNotFound
		}
	}
	return nil
}

// CountRule stores how many findings a run gave to the rule.
func (tx *Tx) CountRule(id int64, affected int, matched bool) error {
	if matched {
		return tx.exec(`UPDATE automation_rules SET affected = ?, matched_at = ? WHERE id = ?`, affected, millis(tx.Now), id)
	}
	return tx.exec(`UPDATE automation_rules SET affected = ? WHERE id = ?`, affected, id)
}

// FailRule marks a rule that cannot run.
func (tx *Tx) FailRule(id int64, problem string) error {
	return tx.exec(`UPDATE automation_rules SET problem = ? WHERE id = ?`, problem, id)
}

// RuleAffected counts the findings that carry a decision or tag of each rule.
func (tx *Tx) RuleAffected() (map[int64]int, error) {
	counts := map[int64]int{}
	return counts, tx.query(func(rows *sql.Rows) error {
		var id int64
		var count int
		err := rows.Scan(&id, &count)
		counts[id] = count
		return err
	}, `SELECT rule_id, COUNT(*) FROM (SELECT d.rule_id, d.finding_id FROM finding_decisions d WHERE d.rule_id IS NOT NULL UNION SELECT t.rule_id, t.finding_id FROM finding_tags t WHERE t.rule_id IS NOT NULL) JOIN findings f ON f.id = finding_id AND f.state <> 'resolved' GROUP BY rule_id`)
}

// AutomationVersion is an earlier form of a rule.
type AutomationVersion struct {
	Version int
	Name    string
	Query   string
	Action  json.RawMessage
	Enabled bool
	Actor   string
	At      time.Time
}

func (store *Store) AutomationVersions(ctx context.Context, id int64) ([]AutomationVersion, error) {
	var versions []AutomationVersion
	return versions, store.query(ctx, func(rows *sql.Rows) error {
		var item AutomationVersion
		var action string
		err := rows.Scan(&item.Version, &item.Name, &item.Query, &action, &item.Enabled, &item.Actor, instant{&item.At})
		item.Action = json.RawMessage(action)
		versions = append(versions, item)
		return err
	}, `SELECT version, name, query, action, enabled, actor, at FROM automation_versions WHERE rule_id = ? ORDER BY version DESC`, id)
}

// RuleFindings returns some of the open findings that a rule decided, the most
// severe first.
func (tx *Tx) RuleFindings(id int64, count int) ([]string, error) {
	return tx.MatchFindingsWhere(`f.state <> 'resolved' AND (f.id IN (SELECT finding_id FROM finding_decisions WHERE rule_id = ?) OR f.id IN (SELECT finding_id FROM finding_tags WHERE rule_id = ?)) ORDER BY f.severity_rank DESC, f.risk DESC, f.id LIMIT ?`, id, id, count)
}
