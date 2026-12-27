package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// States of a case and of its tasks.
const (
	CaseOpen       = "open"
	CaseInProgress = "in_progress"
	CaseWaiting    = "waiting"
	CaseClosed     = "closed"

	TaskOpen       = "open"
	TaskInProgress = "in_progress"
	TaskDone       = "done"
)

var (
	CaseStatuses    = []string{CaseOpen, CaseInProgress, CaseWaiting, CaseClosed}
	CasePriorities  = []string{"P1", "P2", "P3", "P4", "P5"}
	CaseResolutions = []string{"fixed", "accepted", "false_alarm", "duplicate", "other"}
	TaskStatuses    = []string{TaskOpen, TaskInProgress, TaskDone}
)

// Case is a group of findings that people solve together.
type Case struct {
	ID          int64     `json:"id"`
	Title       string    `json:"title"`
	Summary     string    `json:"summary"`
	Priority    string    `json:"priority"`
	Status      string    `json:"status"`
	Resolution  string    `json:"resolution"`
	Explanation string    `json:"explanation"`
	Owner       string    `json:"owner"`
	Team        string    `json:"team"`
	Due         time.Time `json:"due_at,omitzero"`
	Version     int       `json:"version"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	ClosedAt    time.Time `json:"closed_at,omitzero"`
	Watchers    []string  `json:"watchers"`
	// Findings counts all linked findings, and Open those that no scan resolved.
	Findings  int `json:"findings"`
	Open      int `json:"open_findings"`
	Tasks     int `json:"tasks"`
	TasksDone int `json:"tasks_done"`
}

// Number is how people name the case.
func (item Case) Number() string { return fmt.Sprintf("KH-%d", item.ID) }

// Ready reports whether scans resolved everything, so that someone can close
// the case. KubeHunt never closes it.
func (item Case) Ready() bool {
	return item.Status != CaseClosed && item.Findings > 0 && item.Open == 0
}

// Late reports whether an open case is past its due date.
func (item Case) Late(now time.Time) bool {
	return item.Status != CaseClosed && !item.Due.IsZero() && now.After(item.Due)
}

// CaseAccess says which cases a person can see: all of them, those of the teams,
// and those that the person created, owns, or watches.
type CaseAccess struct {
	All      bool
	Username string
	Teams    []string
}

// AllCases is the access of KubeHunt itself.
var AllCases = CaseAccess{All: true}

func (conditions *conditions) cases(access CaseAccess) {
	if access.All {
		return
	}
	alternatives, arguments := []string{"0"}, []any{}
	if access.Username != "" {
		alternatives = append(alternatives, "c.owner = ?", "c.created_by = ?", "EXISTS (SELECT 1 FROM case_watchers w WHERE w.case_id = c.id AND w.username = ?)")
		arguments = append(arguments, access.Username, access.Username, access.Username)
	}
	for _, team := range access.Teams {
		alternatives = append(alternatives, "c.team = ?")
		arguments = append(arguments, team)
	}
	conditions.add("("+strings.Join(alternatives, " OR ")+")", arguments...)
}

const openCaseFindings = `(SELECT COUNT(*) FROM case_findings l JOIN findings f ON f.id = l.finding_id WHERE l.case_id = c.id AND f.state <> 'resolved')`

const caseColumns = `SELECT c.id, c.title, c.summary, c.priority, c.status, c.resolution, c.explanation, c.owner, c.team, c.due_at, c.version, c.created_by, c.created_at, c.updated_at, c.closed_at,
 COALESCE((SELECT group_concat(w.username, char(31)) FROM case_watchers w WHERE w.case_id = c.id), ''),
 (SELECT COUNT(*) FROM case_findings l WHERE l.case_id = c.id), ` + openCaseFindings + `,
 (SELECT COUNT(*) FROM case_tasks t WHERE t.case_id = c.id), (SELECT COUNT(*) FROM case_tasks t WHERE t.case_id = c.id AND t.status = 'done') FROM cases c`

func cases(query reader, conditions conditions, end string, arguments ...any) ([]Case, error) {
	where, values := conditions.where()
	var items []Case
	return items, query(func(rows *sql.Rows) error {
		var item Case
		var watchers string
		err := rows.Scan(&item.ID, &item.Title, &item.Summary, &item.Priority, &item.Status, &item.Resolution, &item.Explanation, &item.Owner, &item.Team, instant{&item.Due}, &item.Version, &item.CreatedBy, instant{&item.CreatedAt}, instant{&item.UpdatedAt}, instant{&item.ClosedAt}, &watchers, &item.Findings, &item.Open, &item.Tasks, &item.TasksDone)
		item.Watchers = []string{}
		if watchers != "" {
			item.Watchers = strings.Split(watchers, tagSeparator)
		}
		items = append(items, item)
		return err
	}, caseColumns+where+end, append(values, arguments...)...)
}

func oneCase(query reader, access CaseAccess, id int64) (Case, error) {
	var conditions conditions
	conditions.add("c.id = ?", id)
	conditions.cases(access)
	items, err := cases(query, conditions, "")
	if err == nil && len(items) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return Case{}, err
	}
	return items[0], nil
}

func (store *Store) Case(ctx context.Context, access CaseAccess, id int64) (Case, error) {
	return oneCase(store.reader(ctx), access, id)
}

func (tx *Tx) Case(access CaseAccess, id int64) (Case, error) { return oneCase(tx.query, access, id) }

// CaseFilter selects cases. Empty fields select everything.
type CaseFilter struct {
	Access   CaseAccess
	Statuses []string
	Priority string
	Team     string
	// Person selects what the person owns.
	Person string
	Search string
	Ready  bool
	// Finding selects the cases with this finding.
	Finding string
	// Entity selects the cases with a finding on this entity.
	Entity int64
	// Before continues a list after the case with this number.
	Before int64
	Limit  int
}

func (filter CaseFilter) conditions() conditions {
	var conditions conditions
	conditions.cases(filter.Access)
	conditions.in("c.status", filter.Statuses)
	for _, item := range []struct{ column, value string }{{"c.priority", filter.Priority}, {"c.team", filter.Team}, {"c.owner", filter.Person}} {
		if item.value != "" {
			conditions.add(item.column+" = ?", item.value)
		}
	}
	if filter.Search != "" {
		conditions.add("(instr(lower(c.title), lower(?)) > 0 OR 'KH-' || c.id = upper(?))", filter.Search, filter.Search)
	}
	if filter.Ready {
		conditions.add("c.status <> 'closed' AND EXISTS (SELECT 1 FROM case_findings l WHERE l.case_id = c.id) AND " + openCaseFindings + " = 0")
	}
	if filter.Finding != "" {
		conditions.add("EXISTS (SELECT 1 FROM case_findings l WHERE l.case_id = c.id AND l.finding_id = ?)", filter.Finding)
	}
	if filter.Entity != 0 {
		conditions.add("EXISTS (SELECT 1 FROM case_findings l JOIN entity_findings e ON e.finding_id = l.finding_id WHERE l.case_id = c.id AND e.entity_id = ?)", filter.Entity)
	}
	return conditions
}

// Cases returns the newest cases first.
func (store *Store) Cases(ctx context.Context, filter CaseFilter) ([]Case, error) {
	conditions := filter.conditions()
	if filter.Before > 0 {
		conditions.add("c.id < ?", filter.Before)
	}
	return cases(store.reader(ctx), conditions, " ORDER BY c.id DESC LIMIT ?", max(1, filter.Limit))
}

func (store *Store) CountCases(ctx context.Context, filter CaseFilter) (int, error) {
	conditions := filter.conditions()
	where, arguments := conditions.where()
	var count int
	return count, store.one(ctx, `SELECT COUNT(*) FROM cases c`+where, arguments, &count)
}

func (tx *Tx) CreateCase(item Case) (int64, error) {
	return tx.insert(`INSERT INTO cases (title, summary, priority, status, owner, team, due_at, created_by, created_at, updated_at) VALUES (?, ?, ?, 'open', ?, ?, ?, ?, ?, ?)`,
		item.Title, item.Summary, item.Priority, item.Owner, item.Team, nullMillis(item.Due), item.CreatedBy, millis(tx.Now), millis(tx.Now))
}

// UpdateCase stores the fields that people edit, if nobody was faster.
func (tx *Tx) UpdateCase(item Case) error {
	count, err := tx.changed(`UPDATE cases SET title = ?, summary = ?, priority = ?, status = ?, resolution = ?, explanation = ?, owner = ?, team = ?, due_at = ?, closed_at = ?, updated_at = ?, version = version + 1 WHERE id = ? AND version = ?`,
		item.Title, item.Summary, item.Priority, item.Status, item.Resolution, item.Explanation, item.Owner, item.Team, nullMillis(item.Due), nullMillis(item.ClosedAt), millis(tx.Now), item.ID, item.Version)
	if err == nil && count == 0 {
		return ErrConflict
	}
	return err
}

func (tx *Tx) SetWatchers(id int64, names []string) error {
	if err := tx.exec(`DELETE FROM case_watchers WHERE case_id = ?`, id); err != nil {
		return err
	}
	for _, name := range names {
		if err := tx.exec(`INSERT OR IGNORE INTO case_watchers (case_id, username) VALUES (?, ?)`, id, name); err != nil {
			return err
		}
	}
	return nil
}

// LinkFinding reports whether the finding was not in the case before.
func (tx *Tx) LinkFinding(id int64, finding string) (bool, error) {
	count, err := tx.changed(`INSERT OR IGNORE INTO case_findings (case_id, finding_id) VALUES (?, ?)`, id, finding)
	return count > 0, err
}

func (tx *Tx) UnlinkFinding(id int64, finding string) (bool, error) {
	count, err := tx.changed(`DELETE FROM case_findings WHERE case_id = ? AND finding_id = ?`, id, finding)
	return count > 0, err
}

// CaseFindings returns the IDs of the linked findings.
func (store *Store) CaseFindings(ctx context.Context, id int64) ([]string, error) {
	var ids []string
	return ids, store.query(ctx, func(rows *sql.Rows) error {
		var finding string
		err := rows.Scan(&finding)
		ids = append(ids, finding)
		return err
	}, `SELECT finding_id FROM case_findings WHERE case_id = ? ORDER BY finding_id`, id)
}

// CaseAsset is an object that belongs to a case without a finding.
type CaseAsset struct {
	ClusterID string `json:"cluster_id"`
	Cluster   string `json:"cluster"`
	Object    string `json:"object"`
	Namespace string `json:"namespace"`
	Team      string `json:"team"`
}

// CaseAssets returns the linked objects that the person can see.
func (store *Store) CaseAssets(ctx context.Context, id int64, access Access) ([]CaseAsset, error) {
	var conditions conditions
	conditions.add("a.case_id = ?", id)
	conditions.access(access, "r.namespace", "r.team")
	where, arguments := conditions.where()
	assets := []CaseAsset{}
	return assets, store.query(ctx, func(rows *sql.Rows) error {
		var item CaseAsset
		err := rows.Scan(&item.ClusterID, &item.Cluster, &item.Object, &item.Namespace, &item.Team)
		assets = append(assets, item)
		return err
	}, `SELECT a.cluster_id, k.name, a.object, r.namespace, r.team FROM case_assets a JOIN clusters k ON k.id = a.cluster_id JOIN resources r ON r.cluster_id = a.cluster_id AND r.object = a.object`+where+` ORDER BY k.name, a.object`, arguments...)
}

// LinkAsset adds an object that the person can see, or returns ErrNotFound.
func (tx *Tx) LinkAsset(id int64, cluster, object string, access Access) (bool, error) {
	var conditions conditions
	conditions.add("r.cluster_id = ? AND r.object = ?", cluster, object)
	conditions.access(access, "r.namespace", "r.team")
	where, arguments := conditions.where()
	var found int
	if err := tx.one(`SELECT COUNT(*) FROM resources r`+where, arguments, &found); err != nil {
		return false, err
	}
	if found == 0 {
		return false, ErrNotFound
	}
	count, err := tx.changed(`INSERT OR IGNORE INTO case_assets (case_id, cluster_id, object) VALUES (?, ?, ?)`, id, cluster, object)
	return count > 0, err
}

func (tx *Tx) UnlinkAsset(id int64, cluster, object string) (bool, error) {
	count, err := tx.changed(`DELETE FROM case_assets WHERE case_id = ? AND cluster_id = ? AND object = ?`, id, cluster, object)
	return count > 0, err
}

// CaseEvent is one row of the timeline.
type CaseEvent struct {
	ID     int64     `json:"id"`
	At     time.Time `json:"at"`
	Actor  string    `json:"actor"`
	Type   string    `json:"type"`
	Before string    `json:"before,omitempty"`
	After  string    `json:"after,omitempty"`
}

func (tx *Tx) AddCaseEvent(id int64, event CaseEvent) error {
	return tx.exec(`INSERT INTO case_events (case_id, at, actor, type, before, after) VALUES (?, ?, ?, ?, ?, ?)`, id, millis(tx.Now), event.Actor, event.Type, event.Before, event.After)
}

// CaseEvents returns the oldest event first.
func (store *Store) CaseEvents(ctx context.Context, id int64) ([]CaseEvent, error) {
	events := []CaseEvent{}
	return events, store.query(ctx, func(rows *sql.Rows) error {
		var item CaseEvent
		err := rows.Scan(&item.ID, instant{&item.At}, &item.Actor, &item.Type, &item.Before, &item.After)
		events = append(events, item)
		return err
	}, `SELECT id, at, actor, type, before, after FROM case_events WHERE case_id = ? ORDER BY id`, id)
}

// CaseNote is one text of a note. Earlier holds the texts before the last edit.
type CaseNote struct {
	ID      int64      `json:"id"`
	Version int        `json:"version"`
	Actor   string     `json:"actor"`
	At      time.Time  `json:"at"`
	Text    string     `json:"text"`
	Earlier []CaseNote `json:"earlier,omitempty"`
}

func caseNotes(query reader, id int64) ([]CaseNote, error) {
	notes := []CaseNote{}
	return notes, query(func(rows *sql.Rows) error {
		var item CaseNote
		if err := rows.Scan(&item.ID, &item.Version, &item.Actor, instant{&item.At}, &item.Text); err != nil {
			return err
		}
		if last := len(notes) - 1; last >= 0 && notes[last].ID == item.ID {
			earlier := notes[last]
			item.Earlier, earlier.Earlier = append(earlier.Earlier, earlier), nil
			item.Earlier[len(item.Earlier)-1].Earlier = nil
			notes[last] = item
			return nil
		}
		notes = append(notes, item)
		return nil
	}, `SELECT note, version, actor, at, text FROM case_notes WHERE case_id = ? ORDER BY note, version`, id)
}

func (store *Store) CaseNotes(ctx context.Context, id int64) ([]CaseNote, error) {
	return caseNotes(store.reader(ctx), id)
}

func (tx *Tx) CaseNotes(id int64) ([]CaseNote, error) { return caseNotes(tx.query, id) }

// SaveCaseNote adds a note, or a new text of an existing one.
func (tx *Tx) SaveCaseNote(id, note int64, actor, text string) error {
	if note == 0 {
		return tx.exec(`INSERT INTO case_notes (case_id, note, version, actor, at, text) SELECT ?, COALESCE(MAX(note), 0) + 1, 1, ?, ?, ? FROM case_notes WHERE case_id = ?`, id, actor, millis(tx.Now), text, id)
	}
	return tx.exec(`INSERT INTO case_notes (case_id, note, version, actor, at, text) SELECT ?, ?, MAX(version) + 1, ?, ?, ? FROM case_notes WHERE case_id = ? AND note = ?`, id, note, actor, millis(tx.Now), text, id, note)
}

// CaseTask is one step of the plan of a case.
type CaseTask struct {
	ID        int64     `json:"id"`
	Phase     string    `json:"phase"`
	Title     string    `json:"title"`
	NeedsNote bool      `json:"needs_note"`
	Status    string    `json:"status"`
	Owner     string    `json:"owner"`
	Note      string    `json:"note"`
	Version   int       `json:"version"`
	DoneBy    string    `json:"done_by,omitempty"`
	DoneAt    time.Time `json:"done_at,omitzero"`
}

func caseTasks(query reader, id int64) ([]CaseTask, error) {
	tasks := []CaseTask{}
	return tasks, query(func(rows *sql.Rows) error {
		var item CaseTask
		err := rows.Scan(&item.ID, &item.Phase, &item.Title, &item.NeedsNote, &item.Status, &item.Owner, &item.Note, &item.Version, &item.DoneBy, instant{&item.DoneAt})
		tasks = append(tasks, item)
		return err
	}, `SELECT id, phase, title, needs_note, status, owner, note, version, done_by, done_at FROM case_tasks WHERE case_id = ? ORDER BY id`, id)
}

func (store *Store) CaseTasks(ctx context.Context, id int64) ([]CaseTask, error) {
	return caseTasks(store.reader(ctx), id)
}

func (tx *Tx) CaseTasks(id int64) ([]CaseTask, error) { return caseTasks(tx.query, id) }

func (tx *Tx) AddCaseTask(id int64, task CaseTask) (int64, error) {
	return tx.insert(`INSERT INTO case_tasks (case_id, phase, title, needs_note, owner) VALUES (?, ?, ?, ?, ?)`, id, task.Phase, task.Title, task.NeedsNote, task.Owner)
}

func (tx *Tx) UpdateCaseTask(task CaseTask) error {
	count, err := tx.changed(`UPDATE case_tasks SET status = ?, owner = ?, note = ?, done_by = ?, done_at = ?, version = version + 1 WHERE id = ? AND version = ?`, task.Status, task.Owner, task.Note, task.DoneBy, nullMillis(task.DoneAt), task.ID, task.Version)
	if err == nil && count == 0 {
		return ErrConflict
	}
	return err
}

// Plan is a template for the tasks of a case.
type Plan struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Tasks       []PlanTask `json:"tasks"`
	Version     int        `json:"version"`
	UpdatedBy   string     `json:"updated_by"`
}

// PlanTask is one step of a plan.
type PlanTask struct {
	Phase     string `json:"phase"`
	Title     string `json:"title"`
	NeedsNote bool   `json:"needs_note,omitempty"`
}

const planColumns = `SELECT id, name, description, tasks, version, updated_by FROM plans`

func (plan *Plan) fields() []any {
	return []any{&plan.ID, &plan.Name, &plan.Description, document{&plan.Tasks}, &plan.Version, &plan.UpdatedBy}
}

func plans(query reader) ([]Plan, error) {
	plans := []Plan{}
	return plans, query(func(rows *sql.Rows) error {
		var item Plan
		err := rows.Scan(item.fields()...)
		plans = append(plans, item)
		return err
	}, planColumns+` ORDER BY name`)
}

func (store *Store) Plans(ctx context.Context) ([]Plan, error) { return plans(store.reader(ctx)) }

func (tx *Tx) Plans() ([]Plan, error) { return plans(tx.query) }

func (store *Store) Plan(ctx context.Context, id int64) (Plan, error) {
	var item Plan
	return item, store.one(ctx, planColumns+` WHERE id = ?`, []any{id}, item.fields()...)
}

func (tx *Tx) Plan(id int64) (Plan, error) {
	var item Plan
	return item, tx.one(planColumns+` WHERE id = ?`, []any{id}, item.fields()...)
}

func (tx *Tx) SavePlan(plan Plan) (int64, error) {
	if plan.ID == 0 {
		return tx.insert(`INSERT INTO plans (name, description, tasks, updated_by, updated_at) VALUES (?, ?, ?, ?, ?)`, plan.Name, plan.Description, encode(plan.Tasks), plan.UpdatedBy, millis(tx.Now))
	}
	count, err := tx.changed(`UPDATE plans SET name = ?, description = ?, tasks = ?, updated_by = ?, updated_at = ?, version = version + 1 WHERE id = ? AND version = ?`, plan.Name, plan.Description, encode(plan.Tasks), plan.UpdatedBy, millis(tx.Now), plan.ID, plan.Version)
	if err == nil && count == 0 {
		return 0, ErrConflict
	}
	return plan.ID, err
}

func (tx *Tx) DeletePlan(id int64) error {
	count, err := tx.changed(`DELETE FROM plans WHERE id = ?`, id)
	if err == nil && count == 0 {
		return ErrNotFound
	}
	return err
}
