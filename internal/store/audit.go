package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	OutcomeSuccess = "success"
	OutcomeFailure = "failure"
	OutcomeDenied  = "denied"

	auditSeal = "audit.seal"
)

// Actor is who caused a change.
type Actor struct {
	Type      string // user, api_key, local, or system
	ID        string
	Name      string
	Address   string
	RequestID string
}

// System is the actor of changes that KubeHunt makes by itself.
var System = Actor{Type: "system", ID: "kubehunt", Name: "KubeHunt"}

// Change is the old and new value of one field.
type Change struct {
	Before any `json:"before,omitempty"`
	After  any `json:"after,omitempty"`
}

// Changes maps a field to its change. Fields that are not in auditFields are
// dropped, so a new field cannot leak a value by accident.
type Changes map[string]Change

// auditFields lists the only fields that an audit record can contain. Secrets,
// passwords, tokens, and finding evidence must never be added here.
var auditFields = []string{
	"action", "assignee", "clusters", "color", "comment", "condition", "contexts", "count", "days", "description", "destination", "disabled", "disposition", "due_at", "enabled",
	"endpoint", "expires_at", "expression", "filter", "format", "goal", "groups", "images", "interval", "kind", "model", "mode", "muted", "name", "namespaces", "order",
	"priority", "query", "reason", "recipients", "resource", "retention_audit_days", "retention_measurement_days", "retention_snapshot_days", "provider", "region",
	"resolution", "role", "rule", "scope", "scopes", "severity", "status", "tags", "target", "teams", "timezone", "title", "trigger", "type", "until", "username", "version",
}

// Event is one audit record.
type Event struct {
	Seq        int64
	At         time.Time
	Actor      Actor
	Action     string
	EntityType string
	EntityID   string
	Outcome    string
	Changes    Changes
	Previous   string
	Hash       string
}

// EntityKind is the first part of the action name.
func (event Event) EntityKind() string {
	kind, _, _ := strings.Cut(event.Action, ".")
	return kind
}

// digest hashes every stored field in a fixed order. JSON arrays keep the
// boundaries between fields, so two different records cannot hash alike.
func (event Event) digest(changes string) string {
	data := encode([]any{event.Seq, millis(event.At), event.Actor.Type, event.Actor.ID, event.Actor.Name, event.Action, event.EntityType, event.EntityID, event.Outcome, event.Actor.Address, event.Actor.RequestID, changes, event.Previous})
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

type seal struct {
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// Audit adds a record to the current transaction. If it fails, the change that
// it describes is rolled back too.
func (tx *Tx) Audit(event Event) error {
	if kind, verb, found := strings.Cut(event.Action, "."); !found || kind == "" || verb == "" {
		return fmt.Errorf("audit action %q is not of the form entity.verb", event.Action)
	}
	if event.Outcome == "" {
		event.Outcome = OutcomeSuccess
	}
	last := seal{}
	if err := tx.one(`SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1`, nil, &last.Seq, &last.Hash); err == ErrNotFound {
		if err := tx.Setting(auditSeal, &last); err != nil {
			return fmt.Errorf("write audit record: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("write audit record: %w", err)
	}
	event.Seq, event.At, event.Previous = last.Seq+1, tx.Now, last.Hash
	allowed := Changes{}
	for field, change := range event.Changes {
		if slices.Contains(auditFields, field) {
			allowed[field] = change
		}
	}
	changes := encode(allowed)
	event.Hash = event.digest(changes)
	actor := event.Actor
	if err := tx.exec(`INSERT INTO audit_events (seq, at, actor_type, actor_id, actor, action, entity_type, entity_id, outcome, address, request_id, changes, previous, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		event.Seq, millis(event.At), actor.Type, actor.ID, actor.Name, event.Action, event.EntityType, event.EntityID, event.Outcome, actor.Address, actor.RequestID, changes, event.Previous, event.Hash); err != nil {
		return fmt.Errorf("write audit record: %w", err)
	}
	return nil
}

// Audit writes one record that has no other change, such as a denied request.
func (store *Store) Audit(ctx context.Context, event Event) error {
	return store.Write(ctx, func(tx *Tx) error { return tx.Audit(event) })
}

// AuditFilter selects audit records. Empty fields match everything.
type AuditFilter struct {
	Actors, Actions, Entities, Outcomes []string
	EntityType, EntityID                string
	Search                              string
	From, To                            time.Time
	// Before returns records with a smaller sequence number.
	Before int64
	Limit  int
}

func (filter AuditFilter) where() (string, []any) {
	var conditions conditions
	conditions.in("actor", filter.Actors)
	conditions.in("action", filter.Actions)
	conditions.in("entity_type", filter.Entities)
	conditions.in("outcome", filter.Outcomes)
	if filter.EntityType != "" {
		conditions.add("entity_type = ? AND entity_id = ?", filter.EntityType, filter.EntityID)
	}
	if filter.Search != "" {
		pattern := likePattern(filter.Search)
		conditions.add(`(actor LIKE ? ESCAPE '\' OR action LIKE ? ESCAPE '\' OR entity_id LIKE ? ESCAPE '\' OR address LIKE ? ESCAPE '\')`, pattern, pattern, pattern, pattern)
	}
	if !filter.From.IsZero() {
		conditions.add("at >= ?", millis(filter.From))
	}
	if !filter.To.IsZero() {
		conditions.add("at < ?", millis(filter.To))
	}
	if filter.Before > 0 {
		conditions.add("seq < ?", filter.Before)
	}
	return conditions.where()
}

const auditColumns = `seq, at, actor_type, actor_id, actor, action, entity_type, entity_id, outcome, address, request_id, changes, previous, hash`

func scanEvent(rows *sql.Rows) (Event, string, error) {
	var event Event
	var changes string
	err := rows.Scan(&event.Seq, instant{&event.At}, &event.Actor.Type, &event.Actor.ID, &event.Actor.Name, &event.Action, &event.EntityType, &event.EntityID, &event.Outcome, &event.Actor.Address, &event.Actor.RequestID, &changes, &event.Previous, &event.Hash)
	return event, changes, err
}

// AuditEvents returns the newest records first.
func (store *Store) AuditEvents(ctx context.Context, filter AuditFilter) ([]Event, error) {
	where, arguments := filter.where()
	var events []Event
	err := store.query(ctx, func(rows *sql.Rows) error {
		event, changes, err := scanEvent(rows)
		if err != nil {
			return err
		}
		events = append(events, event)
		return json.Unmarshal([]byte(changes), &events[len(events)-1].Changes)
	}, `SELECT `+auditColumns+` FROM audit_events`+where+` ORDER BY seq DESC LIMIT ?`, append(arguments, limit(filter.Limit))...)
	return events, err
}

// AuditFacets counts records by actor, action, entity type, and outcome.
func (store *Store) AuditFacets(ctx context.Context, filter AuditFilter) (map[string][]Count, error) {
	result := map[string][]Count{}
	for _, column := range []string{"actor", "action", "entity_type", "outcome"} {
		// A facet keeps the values that its own filter excludes.
		own := filter
		own.Before = 0
		switch column {
		case "actor":
			own.Actors = nil
		case "action":
			own.Actions = nil
		case "entity_type":
			own.Entities = nil
		case "outcome":
			own.Outcomes = nil
		}
		where, arguments := own.where()
		counts, err := store.counts(ctx, `SELECT `+column+`, COUNT(*) FROM audit_events`+where+` GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 50`, arguments...)
		if err != nil {
			return nil, err
		}
		result[column] = counts
	}
	return result, nil
}

// AuditTimes returns the time of each matching record, for a chart.
func (store *Store) AuditTimes(ctx context.Context, filter AuditFilter) ([]time.Time, error) {
	where, arguments := filter.where()
	var times []time.Time
	err := store.query(ctx, func(rows *sql.Rows) error {
		var at time.Time
		if err := rows.Scan(instant{&at}); err != nil {
			return err
		}
		times = append(times, at)
		return nil
	}, `SELECT at FROM audit_events`+where+` ORDER BY seq`, arguments...)
	return times, err
}

// ChainReport is the result of an integrity check of the audit records.
type ChainReport struct {
	Checked int64
	// Broken is the first sequence number that does not fit, or zero.
	Broken int64
	Reason string
}

// VerifyAudit recomputes the hash chain from the oldest kept record.
func (store *Store) VerifyAudit(ctx context.Context) (ChainReport, error) {
	var previous seal
	if err := store.Setting(ctx, auditSeal, &previous); err != nil {
		return ChainReport{}, fmt.Errorf("verify audit records: %w", err)
	}
	var report ChainReport
	err := store.query(ctx, func(rows *sql.Rows) error {
		event, changes, err := scanEvent(rows)
		if err != nil || report.Broken != 0 {
			return err
		}
		switch {
		case event.Seq != previous.Seq+1:
			report.Broken, report.Reason = previous.Seq+1, "the record is missing"
		case event.Previous != previous.Hash:
			report.Broken, report.Reason = event.Seq, "the record does not follow the one before it"
		case event.Hash != event.digest(changes):
			report.Broken, report.Reason = event.Seq, "the content of the record changed"
		default:
			report.Checked++
			previous = seal{event.Seq, event.Hash}
		}
		return nil
	}, `SELECT `+auditColumns+` FROM audit_events ORDER BY seq`)
	if err != nil {
		return report, fmt.Errorf("verify audit records: %w", err)
	}
	return report, nil
}

// expireAudit removes old records. The seal keeps the hash of the last removed
// record, so the rest of the chain can still be verified.
func (tx *Tx) expireAudit(before time.Time) (int64, error) {
	var last seal
	err := tx.one(`SELECT seq, hash FROM audit_events WHERE at < ? ORDER BY seq DESC LIMIT 1`, []any{millis(before)}, &last.Seq, &last.Hash)
	if err == ErrNotFound {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if err := tx.SetSetting(auditSeal, last); err != nil {
		return 0, err
	}
	return tx.changed(`DELETE FROM audit_events WHERE seq <= ?`, last.Seq)
}
