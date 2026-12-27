package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// Triage states. A person moves a finding between them. Only a scan can resolve
// a finding.
const (
	StatusNew           = "new"
	StatusInvestigating = "investigating"
	StatusFixing        = "fixing"
	StatusWaiting       = "waiting"
	StatusDone          = "done"
)

// Statuses are in the order of the work.
var Statuses = []string{StatusNew, StatusInvestigating, StatusFixing, StatusWaiting, StatusDone}

// DispositionUndetermined is the value before anyone investigated.
const DispositionUndetermined = "undetermined"

// Dispositions are the possible results of an investigation.
var Dispositions = []string{DispositionUndetermined, "real_problem", "accepted", "false_alarm_rule", "false_alarm_data"}

// ReasonAcceptedRisk needs an end date.
const ReasonAcceptedRisk = "accepted_risk"

// MuteReasons are the reasons to take a finding off the lists.
var MuteReasons = []string{"false_alarm", ReasonAcceptedRisk, "pending_fix", "no_fix", "duplicate", "other"}

// States of the remediation target.
const (
	DueNone    = "none"
	DueWaiting = "waiting"
	DuePaused  = "paused"
	DueOnTime  = "on_time"
	DueSoon    = "soon"
	DueLate    = "late"
)

// DueStates start with the most urgent one.
var DueStates = []string{DueLate, DueSoon, DueOnTime, DuePaused, DueWaiting, DueNone}

// Fields that a person or a rule can decide.
const (
	FieldStatus      = "status"
	FieldDisposition = "disposition"
	FieldAssignee    = "assignee"
	FieldTeam        = "assigned_team"
	FieldDue         = "due"
	FieldMute        = "mute"
	FieldSeverity    = "working_severity"
	FieldInbox       = "inbox"
)

// Triage is what people and rules decided about a finding.
type Triage struct {
	Status       string `json:"status"`
	Disposition  string `json:"disposition"`
	Assignee     string `json:"assignee"`
	AssignedTeam string `json:"assigned_team"`
	// WorkingSeverity orders the work. It equals the severity unless a rule
	// changed it.
	WorkingSeverity string    `json:"working_severity"`
	Tags            []string  `json:"tags"`
	NotFixed        bool      `json:"not_fixed"`
	Muted           bool      `json:"muted"`
	MuteReason      string    `json:"mute_reason,omitempty"`
	MuteNote        string    `json:"mute_note,omitempty"`
	MutedAt         time.Time `json:"muted_at,omitzero"`
	MuteUntil       time.Time `json:"mute_until,omitzero"`
	DueAt           time.Time `json:"due_at,omitzero"`
	DueState        string    `json:"due_state"`

	// Inbox is 1 if a rule adds the finding to the inbox, and -1 if it removes it.
	Inbox   int           `json:"-"`
	FixAt   time.Time     `json:"-"`
	SoonAt  time.Time     `json:"-"`
	DueLeft time.Duration `json:"-"`
	Paused  time.Duration `json:"-"`
}

const (
	workingSeverity = `COALESCE(NULLIF(f.working_severity, ''), f.severity)`
	workingRank     = `(CASE f.working_severity WHEN '' THEN f.severity_rank WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END)`
	tagSeparator    = "\x1f"
	triageColumns   = `f.status, f.disposition, f.assignee, f.assigned_team, f.working_severity, f.not_fixed, f.muted, f.mute_reason, f.mute_note, f.muted_at, f.mute_until, f.due_at, f.due_state, f.inbox, f.fix_at, f.soon_at, f.due_left, f.paused, COALESCE((SELECT group_concat(t.tag, char(31)) FROM finding_tags t WHERE t.finding_id = f.id), '')`
)

// span scans a duration in milliseconds.
type span struct{ target *time.Duration }

func (value span) Scan(source any) error {
	number, _ := source.(int64)
	*value.target = time.Duration(number) * time.Millisecond
	return nil
}

func (triage *Triage) fields(tags *string) []any {
	return []any{&triage.Status, &triage.Disposition, &triage.Assignee, &triage.AssignedTeam, &triage.WorkingSeverity, &triage.NotFixed, &triage.Muted, &triage.MuteReason, &triage.MuteNote, instant{&triage.MutedAt}, instant{&triage.MuteUntil}, instant{&triage.DueAt}, &triage.DueState, &triage.Inbox, instant{&triage.FixAt}, instant{&triage.SoonAt}, span{&triage.DueLeft}, span{&triage.Paused}, tags}
}

func splitTags(text string) []string {
	if text == "" {
		return []string{}
	}
	tags := strings.Split(text, tagSeparator)
	slices.Sort(tags)
	return tags
}

// WorkFinding is a finding with the start of its current open period.
type WorkFinding struct {
	Finding
	OpenedAt time.Time
}

// WorkFindings returns every matching finding, without its details.
func (tx *Tx) WorkFindings(selection FindingQuery) ([]*WorkFinding, error) {
	conditions := selection.conditions()
	where, arguments := conditions.where()
	var findings []*WorkFinding
	err := tx.query(func(rows *sql.Rows) (err error) {
		var item WorkFinding
		item.Finding, err = scanFinding(rows, instant{&item.OpenedAt})
		findings = append(findings, &item)
		return err
	}, `SELECT `+findingColumns+`, COALESCE((SELECT MAX(p.opened_at) FROM finding_periods p WHERE p.finding_id = f.id), f.first_seen)`+findingTables+where+` ORDER BY f.id`, arguments...)
	return findings, err
}

// MatchFindings returns the IDs of the matching findings.
func (tx *Tx) MatchFindings(selection FindingQuery) ([]string, error) {
	conditions := selection.conditions()
	where, arguments := conditions.where()
	var ids []string
	err := tx.query(func(rows *sql.Rows) error {
		var id string
		err := rows.Scan(&id)
		ids = append(ids, id)
		return err
	}, `SELECT f.id`+findingTables+where, arguments...)
	return ids, err
}

// SaveTriage stores the decisions of a finding and raises its version.
func (tx *Tx) SaveTriage(item Finding) error {
	severity := item.WorkingSeverity
	if severity == item.Severity {
		severity = ""
	}
	if err := tx.exec(`UPDATE findings SET status = ?, disposition = ?, assignee = ?, assigned_team = ?, working_severity = ?, not_fixed = ?, muted = ?, mute_reason = ?, mute_note = ?, muted_at = ?, mute_until = ?, due_at = ?, due_state = ?, inbox = ?, soon_at = ?, due_left = ?, paused = ?, version = version + 1 WHERE id = ?`,
		item.Status, item.Disposition, item.Assignee, item.AssignedTeam, severity, item.NotFixed, item.Muted, item.MuteReason, item.MuteNote, nullMillis(item.MutedAt), nullMillis(item.MuteUntil), nullMillis(item.DueAt), item.DueState, item.Inbox, nullMillis(item.SoonAt), item.DueLeft.Milliseconds(), item.Paused.Milliseconds(), item.ID); err != nil {
		return err
	}
	return tx.exec(`UPDATE finding_periods SET due_at = ? WHERE finding_id = ? AND closed_at IS NULL`, nullMillis(item.DueAt), item.ID)
}

// Decision says who set a field.
type Decision struct {
	Field   string    `json:"field"`
	Rule    int64     `json:"rule,omitempty"`
	Version int       `json:"rule_version,omitempty"`
	Actor   string    `json:"actor"`
	At      time.Time `json:"at"`
	Value   string    `json:"value"`
}

// Decisions maps the ID of a finding to its decisions by field.
type Decisions map[string]map[string]Decision

func collectDecisions(decisions Decisions) func(*sql.Rows) error {
	return func(rows *sql.Rows) error {
		var id string
		var item Decision
		if err := rows.Scan(&id, &item.Field, &item.Rule, &item.Version, &item.Actor, instant{&item.At}, &item.Value); err != nil {
			return err
		}
		if decisions[id] == nil {
			decisions[id] = map[string]Decision{}
		}
		decisions[id][item.Field] = item
		return nil
	}
}

const decisionColumns = `d.finding_id, d.field, COALESCE(d.rule_id, 0), d.rule_version, d.actor, d.at, d.value FROM finding_decisions d`

// Decisions returns the decisions about the matching findings.
func (tx *Tx) Decisions(selection FindingQuery) (Decisions, error) {
	conditions := selection.conditions()
	where, arguments := conditions.where()
	decisions := Decisions{}
	return decisions, tx.query(collectDecisions(decisions), `SELECT `+decisionColumns+` WHERE d.finding_id IN (SELECT f.id`+findingTables+where+`)`, arguments...)
}

// FindingDecisions returns who decided the fields of one finding.
func (store *Store) FindingDecisions(ctx context.Context, id string) (map[string]Decision, error) {
	decisions := Decisions{}
	err := store.query(ctx, collectDecisions(decisions), `SELECT `+decisionColumns+` WHERE d.finding_id = ?`, id)
	return decisions[id], err
}

// Decide records who set a field.
func (tx *Tx) Decide(finding string, item Decision) error {
	var rule any
	if item.Rule != 0 {
		rule = item.Rule
	}
	return tx.exec(`INSERT OR REPLACE INTO finding_decisions (finding_id, field, rule_id, rule_version, actor, at, value) VALUES (?, ?, ?, ?, ?, ?, ?)`, finding, item.Field, rule, item.Version, item.Actor, millis(item.At), item.Value)
}

// Forget removes a decision, so that rules can decide the field again.
func (tx *Tx) Forget(finding, field string) error {
	return tx.exec(`DELETE FROM finding_decisions WHERE finding_id = ? AND field = ?`, finding, field)
}

// AddTag reports whether the tag is new. rule is 0 for a person.
func (tx *Tx) AddTag(finding, tag, actor string, rule int64) (bool, error) {
	var source any
	if rule != 0 {
		source = rule
	}
	added, err := tx.changed(`INSERT INTO finding_tags (finding_id, tag, actor, rule_id) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`, finding, tag, actor, source)
	return added > 0, err
}

// RemoveTag reports whether the finding had the tag.
func (tx *Tx) RemoveTag(finding, tag string) (bool, error) {
	removed, err := tx.changed(`DELETE FROM finding_tags WHERE finding_id = ? AND tag = ?`, finding, tag)
	return removed > 0, err
}

// Tags returns the tags in use, the most frequent one first.
func (store *Store) Tags(ctx context.Context, access Access) ([]Count, error) {
	conditions := FindingQuery{Access: access}.conditions()
	where, arguments := conditions.where()
	return store.counts(ctx, `SELECT t.tag, COUNT(*) AS total FROM finding_tags t JOIN findings f ON f.id = t.finding_id`+where+` GROUP BY 1 ORDER BY total DESC, 1 LIMIT 200`, arguments...)
}

// Note is a comment of a person.
type Note struct {
	ID    int64     `json:"id"`
	Actor string    `json:"actor"`
	At    time.Time `json:"at"`
	Text  string    `json:"text"`
}

func (tx *Tx) AddNote(finding, actor, text string) error {
	return tx.exec(`INSERT INTO finding_notes (finding_id, actor, at, text) VALUES (?, ?, ?, ?)`, finding, actor, millis(tx.Now), text)
}

func (store *Store) Notes(ctx context.Context, finding string) ([]Note, error) {
	notes := []Note{}
	err := store.query(ctx, func(rows *sql.Rows) error {
		var note Note
		err := rows.Scan(&note.ID, &note.Actor, instant{&note.At}, &note.Text)
		notes = append(notes, note)
		return err
	}, `SELECT id, actor, at, text FROM finding_notes WHERE finding_id = ? ORDER BY id`, finding)
	return notes, err
}

// Before is what a change replaced in one finding.
type Before struct {
	ID string
	// Version is the one that the change created. Another version means that
	// somebody changed the finding again.
	Version   int
	Triage    Triage
	Inbox     int
	SoonAt    time.Time
	DueLeft   time.Duration
	Paused    time.Duration
	Decisions []Decision
}

// TriageChange is a change that can be undone for a while.
type TriageChange struct {
	ID       int64
	At       time.Time
	UserID   int64
	Actor    string
	Count    int
	UndoneAt time.Time
	Before   []Before
}

func (tx *Tx) AddTriageChange(item TriageChange) (int64, error) {
	data, err := json.Marshal(item.Before)
	if err != nil {
		return 0, err
	}
	return tx.insert(`INSERT INTO triage_changes (at, user_id, actor, count, before) VALUES (?, ?, ?, ?, ?)`, millis(tx.Now), item.UserID, item.Actor, len(item.Before), data)
}

const triageChangeColumns = `SELECT id, at, user_id, actor, count, undone_at, before FROM triage_changes WHERE id = ?`

func (item *TriageChange) fields() []any {
	return []any{&item.ID, instant{&item.At}, &item.UserID, &item.Actor, &item.Count, instant{&item.UndoneAt}, document{&item.Before}}
}

func (store *Store) TriageChange(ctx context.Context, id int64) (TriageChange, error) {
	var item TriageChange
	return item, store.one(ctx, triageChangeColumns, []any{id}, item.fields()...)
}

func (tx *Tx) TriageChange(id int64) (TriageChange, error) {
	var item TriageChange
	return item, tx.one(triageChangeColumns, []any{id}, item.fields()...)
}

func (tx *Tx) EndTriageChange(id int64) error {
	return tx.exec(`UPDATE triage_changes SET undone_at = ? WHERE id = ?`, millis(tx.Now), id)
}

// ExpiredMutes returns the findings whose mute has ended.
func (tx *Tx) ExpiredMutes() ([]string, error) {
	return tx.MatchFindingsWhere("f.muted = 1 AND f.mute_until <= ?", millis(tx.Now))
}

// MatchFindingsWhere is for conditions of this program.
func (tx *Tx) MatchFindingsWhere(condition string, arguments ...any) ([]string, error) {
	var ids []string
	err := tx.query(func(rows *sql.Rows) error {
		var id string
		err := rows.Scan(&id)
		ids = append(ids, id)
		return err
	}, `SELECT f.id FROM findings f WHERE `+condition, arguments...)
	return ids, err
}

// AdvanceTargets moves the states of the targets with the time. It returns how
// many findings changed.
func (tx *Tx) AdvanceTargets() (int64, error) {
	late, err := tx.changed(`UPDATE findings SET due_state = 'late' WHERE due_state IN ('on_time', 'soon') AND due_at < ?`, millis(tx.Now))
	if err != nil {
		return 0, err
	}
	soon, err := tx.changed(`UPDATE findings SET due_state = 'soon' WHERE due_state = 'on_time' AND soon_at <= ?`, millis(tx.Now))
	return late + soon, err
}

// unassign removes a person who no longer exists from every finding
// and case.
func (tx *Tx) unassign(username string) error {
	if err := tx.exec(`DELETE FROM finding_decisions WHERE field = 'assignee' AND finding_id IN (SELECT id FROM findings WHERE assignee = ?)`, username); err != nil {
		return err
	}
	for _, statement := range []string{
		`UPDATE findings SET assignee = '', version = version + 1 WHERE assignee = ?`,
		`UPDATE cases SET owner = '', version = version + 1 WHERE owner = ?`,
		`UPDATE case_tasks SET owner = '', version = version + 1 WHERE owner = ?`,
		`DELETE FROM case_watchers WHERE username = ?`,
	} {
		if err := tx.exec(statement, username); err != nil {
			return err
		}
	}
	return nil
}

// StillFound returns the findings that someone marked as done before the scan
// started, and that the scan found again.
func (tx *Tx) StillFound(cluster string, scan int64) ([]string, error) {
	return tx.MatchFindingsWhere(`f.cluster_id = ? AND f.state = 'open' AND f.status = 'done' AND f.last_seen = ? AND COALESCE((SELECT d.at FROM finding_decisions d WHERE d.finding_id = f.id AND d.field = 'status'), 0) < (SELECT started_at FROM scans WHERE id = ?)`, cluster, millis(tx.Now), scan)
}
