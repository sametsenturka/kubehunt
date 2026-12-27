package store

import (
	"context"
	"database/sql"
	"time"
)

// Goal is a wanted share of findings that are fixed on time.
type Goal struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Query     string    `json:"query"`
	Goal      float64   `json:"goal"`
	Days      int       `json:"days"`
	Version   int       `json:"version"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

const goalColumns = `SELECT id, name, query, goal, days, version, created_by, created_at FROM goals`

func (item *Goal) fields() []any {
	return []any{&item.ID, &item.Name, &item.Query, &item.Goal, &item.Days, &item.Version, &item.CreatedBy, instant{&item.CreatedAt}}
}

func (store *Store) Goals(ctx context.Context) ([]Goal, error) {
	goals := []Goal{}
	return goals, store.query(ctx, func(rows *sql.Rows) error {
		var item Goal
		err := rows.Scan(item.fields()...)
		goals = append(goals, item)
		return err
	}, goalColumns+` ORDER BY name, id`)
}

func (store *Store) Goal(ctx context.Context, id int64) (Goal, error) {
	var item Goal
	return item, store.one(ctx, goalColumns+` WHERE id = ?`, []any{id}, item.fields()...)
}

func (tx *Tx) CreateGoal(item Goal) (int64, error) {
	return tx.insert(`INSERT INTO goals (name, query, goal, days, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)`, item.Name, item.Query, item.Goal, item.Days, item.CreatedBy, millis(tx.Now))
}

func (tx *Tx) UpdateGoal(item Goal) error {
	count, err := tx.changed(`UPDATE goals SET name = ?, query = ?, goal = ?, days = ?, version = version + 1 WHERE id = ? AND version = ?`, item.Name, item.Query, item.Goal, item.Days, item.ID, item.Version)
	if err == nil && count == 0 {
		return ErrConflict
	}
	return err
}

func (tx *Tx) DeleteGoal(id int64) error {
	count, err := tx.changed(`DELETE FROM goals WHERE id = ?`, id)
	if err == nil && count == 0 {
		return ErrNotFound
	}
	return err
}

// TargetFact is one open period with the due date that applied to it.
type TargetFact struct {
	ID       string
	Severity string
	Team     string
	Opened   time.Time
	Closed   time.Time
	Due      time.Time
}

// TargetFacts returns the periods with a due date that were open at start or
// later.
func (store *Store) TargetFacts(ctx context.Context, selection FindingQuery, start time.Time) ([]TargetFact, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conditions := selection.conditions()
	conditions.add("d.due_at IS NOT NULL AND (d.closed_at IS NULL OR d.closed_at > ?)", millis(start))
	where, arguments := conditions.where()
	var facts []TargetFact
	return facts, store.query(ctx, func(rows *sql.Rows) error {
		var item TargetFact
		err := rows.Scan(&item.ID, &item.Severity, &item.Team, instant{&item.Opened}, instant{&item.Closed}, instant{&item.Due})
		facts = append(facts, item)
		return err
	}, `SELECT f.id, f.severity, f.team, d.opened_at, d.closed_at, d.due_at`+findingTables+` JOIN finding_periods d ON d.finding_id = f.id`+where, arguments...)
}
