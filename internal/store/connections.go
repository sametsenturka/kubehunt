package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// Connection sends changes of findings to another system, or opens tickets there.
type Connection struct {
	ID     int64           `json:"id"`
	Name   string          `json:"name"`
	Kind   string          `json:"kind"`
	Config json.RawMessage `json:"config"`
	// Query limits the findings. Empty means every finding.
	Query   string `json:"query"`
	Enabled bool   `json:"enabled"`
	Version int    `json:"version"`
	// Position is the last event that is done.
	Position int64 `json:"-"`
	// SignalPosition is the last change of a signal that is done.
	SignalPosition int64 `json:"-"`
	Snapshot       `json:"-"`

	Attempts int       `json:"attempts"`
	NextAt   time.Time `json:"next_attempt_at,omitzero"`
	Problem  string    `json:"problem,omitempty"`
	// Stopped is set after the last attempt. A person has to start it again.
	Stopped     bool      `json:"stopped"`
	DeliveredAt time.Time `json:"last_delivered_at,omitzero"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Snapshot is how far the complete list of a scan was sent.
type Snapshot struct {
	Done, Now int64
	// After is the last finding of the scan Now that arrived.
	After string
}

const connectionColumns = `SELECT id, name, kind, config, query, enabled, version, position, signal_position, scan_done, scan_now, scan_position, attempts, NULLIF(next_at, 0), problem, stopped, delivered_at, created_by, created_at, updated_at FROM connections`

func scanConnection(items *[]Connection) func(*sql.Rows) error {
	return func(rows *sql.Rows) error {
		var item Connection
		var config string
		err := rows.Scan(&item.ID, &item.Name, &item.Kind, &config, &item.Query, &item.Enabled, &item.Version, &item.Position, &item.SignalPosition, &item.Done, &item.Now, &item.After, &item.Attempts, instant{&item.NextAt}, &item.Problem, &item.Stopped, instant{&item.DeliveredAt}, &item.CreatedBy, instant{&item.CreatedAt}, instant{&item.UpdatedAt})
		item.Config = json.RawMessage(config)
		*items = append(*items, item)
		return err
	}
}

func (store *Store) Connections(ctx context.Context) ([]Connection, error) {
	items := []Connection{}
	return items, store.query(ctx, scanConnection(&items), connectionColumns+` ORDER BY name`)
}

func (tx *Tx) Connections() ([]Connection, error) {
	var items []Connection
	return items, tx.query(scanConnection(&items), connectionColumns+` ORDER BY name`)
}

func (store *Store) Connection(ctx context.Context, id int64) (Connection, error) {
	var items []Connection
	err := store.query(ctx, scanConnection(&items), connectionColumns+` WHERE id = ?`, id)
	return only(items, err)
}

func (tx *Tx) Connection(id int64) (Connection, error) {
	var items []Connection
	err := tx.query(scanConnection(&items), connectionColumns+` WHERE id = ?`, id)
	return only(items, err)
}

func (tx *Tx) CreateConnection(item Connection) (int64, error) {
	return tx.insert(`INSERT INTO connections (name, kind, config, query, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		item.Name, item.Kind, string(item.Config), item.Query, item.CreatedBy, millis(tx.Now), millis(tx.Now))
}

// UpdateConnection stores the settings. The next attempt starts at once.
func (tx *Tx) UpdateConnection(item Connection) error {
	return expect(tx.changed(`UPDATE connections SET name = ?, config = ?, query = ?, attempts = 0, next_at = 0, problem = '', stopped = 0, updated_at = ?, version = version + 1 WHERE id = ? AND version = ?`,
		item.Name, string(item.Config), item.Query, millis(tx.Now), item.ID, item.Version))
}

// TurnConnection starts or stops a connection. One that starts gets only what
// happens from now on.
func (tx *Tx) TurnConnection(id int64, on bool, version int) error {
	if !on {
		return expect(tx.changed(`UPDATE connections SET enabled = 0, updated_at = ?, version = version + 1 WHERE id = ? AND version = ? AND enabled`, millis(tx.Now), id, version))
	}
	return expect(tx.changed(`UPDATE connections SET enabled = 1, position = (SELECT COALESCE(MAX(id), 0) FROM finding_events), signal_position = (SELECT COALESCE(MAX(id), 0) FROM signal_changes), scan_done = (SELECT COALESCE(MAX(id), 0) FROM scans WHERE status = 'succeeded'), scan_now = 0, scan_position = '', attempts = 0, next_at = 0, problem = '', stopped = 0, updated_at = ?, version = version + 1 WHERE id = ? AND version = ? AND NOT enabled`, millis(tx.Now), id, version))
}

// RetryConnection starts a connection again that has a problem, with all of its
// tickets.
func (tx *Tx) RetryConnection(id int64) error {
	if err := tx.exec(`UPDATE tickets SET attempts = 0, next_at = 0, problem = '', stopped = 0 WHERE connection_id = ?`, id); err != nil {
		return err
	}
	return tx.found(`UPDATE connections SET attempts = 0, next_at = 0, problem = '', stopped = 0 WHERE id = ?`, id)
}

func (tx *Tx) DeleteConnection(id int64) error {
	return tx.found(`DELETE FROM connections WHERE id = ?`, id)
}

// found turns a change of no row into ErrNotFound.
func (tx *Tx) found(statement string, arguments ...any) error {
	count, err := tx.changed(statement, arguments...)
	if err == nil && count == 0 {
		return ErrNotFound
	}
	return err
}

// MoveConnection stores that a target has the events and findings up to a
// position. It returns ErrConflict if the connection was turned off, deleted, or
// moved meanwhile.
func (tx *Tx) MoveConnection(before Connection, position int64, snapshot Snapshot, sent int) error {
	if err := expect(tx.changed(`UPDATE connections SET position = ?, scan_done = ?, scan_now = ?, scan_position = ? WHERE id = ? AND enabled AND position = ? AND scan_done = ? AND scan_now = ? AND scan_position = ?`,
		position, snapshot.Done, snapshot.Now, snapshot.After, before.ID, before.Position, before.Done, before.Snapshot.Now, before.After)); err != nil || sent == 0 {
		return err
	}
	return tx.Delivered(before.ID, sent)
}

// Delivered stores that a target accepted something.
func (tx *Tx) Delivered(connection int64, count int) error {
	if err := tx.exec(`UPDATE connections SET attempts = 0, next_at = 0, problem = '', stopped = 0, delivered_at = ? WHERE id = ?`, millis(tx.Now), connection); err != nil {
		return err
	}
	return tx.countDelivery(connection, count, 0)
}

func (tx *Tx) countDelivery(connection int64, sent, failed int) error {
	return tx.exec(`INSERT INTO connection_days (connection_id, day, sent, failed) VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET sent = sent + excluded.sent, failed = failed + excluded.failed`, connection, millis(tx.Now)/day.Milliseconds(), sent, failed)
}

// MoveSignals stores that a target has the changes of signals up to a position,
// under the same conditions as MoveConnection.
func (tx *Tx) MoveSignals(before Connection, position int64, sent int) error {
	if err := expect(tx.changed(`UPDATE connections SET signal_position = ? WHERE id = ? AND enabled AND signal_position = ?`, position, before.ID, before.SignalPosition)); err != nil || sent == 0 {
		return err
	}
	return tx.Delivered(before.ID, sent)
}

// ConnectionFailed stores a failed attempt. A zero next time stops the
// connection until a person starts it again.
func (tx *Tx) ConnectionFailed(id int64, problem string, next time.Time) error {
	at := int64(0)
	if !next.IsZero() {
		at = millis(next)
	}
	if err := tx.exec(`UPDATE connections SET attempts = attempts + 1, next_at = ?, problem = ?, stopped = ? WHERE id = ?`, at, problem, next.IsZero(), id); err != nil {
		return err
	}
	return tx.countDelivery(id, 0, 1)
}

const day = 24 * time.Hour

// ConnectionDay counts what happened on one day in UTC.
type ConnectionDay struct {
	Day    time.Time `json:"day"`
	Sent   int       `json:"sent"`
	Failed int       `json:"failed_attempts"`
}

// ConnectionDays returns the days since a time that had an attempt. An ID of 0
// adds up all connections.
func (store *Store) ConnectionDays(ctx context.Context, id int64, since time.Time) ([]ConnectionDay, error) {
	days := []ConnectionDay{}
	return days, store.query(ctx, func(rows *sql.Rows) error {
		var item ConnectionDay
		var number int64
		err := rows.Scan(&number, &item.Sent, &item.Failed)
		item.Day = time.UnixMilli(number * day.Milliseconds()).UTC()
		days = append(days, item)
		return err
	}, `SELECT day, SUM(sent), SUM(failed) FROM connection_days WHERE ? IN (0, connection_id) AND day >= ? GROUP BY day ORDER BY day`, id, millis(since)/day.Milliseconds())
}

// Changed is an event with the finding as it is now.
type Changed struct {
	FindingEvent
	Finding Finding
	// Baseline is set for what the first scan of a cluster found.
	Baseline bool
}

// The kinds of event that no other system gets: the inbox belongs to KubeHunt,
// and a note is a talk between its users.
const withoutPrivate = `e.type NOT IN ('inbox', 'note')`

// ChangedFindings returns the events after a position for the findings of a
// selection, oldest first, and the position after them.
func (store *Store) ChangedFindings(ctx context.Context, selection FindingQuery, after int64, count int) ([]Changed, int64, error) {
	last, err := store.LastFindingEvent(ctx)
	if err != nil || last <= after {
		return nil, after, err
	}
	conditions := selection.conditions()
	conditions.add("e.id > ? AND e.id <= ? AND "+withoutPrivate, after, last)
	where, arguments := conditions.where()
	var items []Changed
	err = store.query(ctx, func(rows *sql.Rows) (err error) {
		var item Changed
		var payload []byte
		item.Finding, err = scanFinding(rows, &payload, &item.ID, &item.ScanID, &item.Type, instant{&item.At}, &item.Actor, &item.Before, &item.After, &item.Baseline)
		item.Finding.Payload, item.FindingID = payload, item.Finding.ID
		items = append(items, item)
		return err
	}, `SELECT `+findingColumns+`, f.payload, e.id, COALESCE(e.scan_id, 0), e.type, e.at, e.actor, e.before, e.after, EXISTS (SELECT 1 FROM finding_periods p WHERE p.finding_id = f.id AND p.opened_at = e.at AND p.baseline)`+findingTables+` JOIN finding_events e ON e.finding_id = f.id`+where+` ORDER BY e.id LIMIT ?`, append(arguments, count)...)
	if err == nil && len(items) == count {
		last = items[count-1].ID
	}
	return items, last, err
}

// Backlog counts the events that wait after a position.
func (store *Store) Backlog(ctx context.Context, selection FindingQuery, after int64) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conditions := selection.conditions()
	conditions.add("e.id > ? AND "+withoutPrivate, after)
	where, arguments := conditions.where()
	var count int
	return count, store.one(ctx, `SELECT COUNT(*)`+findingTables+` JOIN finding_events e ON e.finding_id = f.id`+where, arguments, &count)
}

// NextSnapshot returns the oldest scan after another one that is still the
// newest of its cluster, or a zero ID.
func (store *Store) NextSnapshot(ctx context.Context, after int64) (int64, error) {
	var id int64
	err := store.one(ctx, `SELECT COALESCE(MIN(id), 0) FROM (SELECT MAX(id) AS id FROM scans WHERE status = 'succeeded' GROUP BY cluster_id) WHERE id > ?`, []any{after}, &id)
	return id, err
}

// SnapshotFindings returns the open findings of a selection after another one,
// ordered by ID, with their details.
func (store *Store) SnapshotFindings(ctx context.Context, selection FindingQuery, after string, count int) ([]Finding, error) {
	conditions := selection.conditions()
	conditions.add("f.id > ? AND f.state != 'resolved'", after)
	where, arguments := conditions.where()
	var items []Finding
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var payload []byte
		item, err := scanFinding(rows, &payload)
		item.Payload = payload
		items = append(items, item)
		return err
	}, `SELECT `+findingColumns+`, f.payload`+findingTables+where+` ORDER BY f.id LIMIT ?`, append(arguments, count)...)
}
