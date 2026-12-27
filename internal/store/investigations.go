package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// States of an investigation.
const (
	InvestigationRunning = "running"
	InvestigationDone    = "done"
	InvestigationFailed  = "failed"
	InvestigationStopped = "stopped"
)

// Investigation is a question of a person to a language model.
type Investigation struct {
	ID        int64
	UserID    int64
	ClusterID string
	Cluster   string
	// Subject is the reference of a finding or an asset, and Title its name.
	Subject, Title  string
	Question        string
	Endpoint, Model string
	Status, Problem string
	Steps, Answer   json.RawMessage
	Tokens          int
	CreatedAt       time.Time
	EndedAt         time.Time
}

// Running reports whether the model still works on it.
func (item Investigation) Running() bool { return item.Status == InvestigationRunning }

const investigationColumns = `i.id, i.user_id, i.cluster_id, c.name, i.subject, i.title, i.question, i.endpoint, i.model, i.status, i.problem, i.steps, i.answer, i.tokens, i.created_at, i.ended_at FROM investigations i JOIN clusters c ON c.id = i.cluster_id`

func (item *Investigation) targets() []any {
	return []any{&item.ID, &item.UserID, &item.ClusterID, &item.Cluster, &item.Subject, &item.Title, &item.Question, &item.Endpoint, &item.Model, &item.Status, &item.Problem, document{&item.Steps}, document{&item.Answer}, &item.Tokens, instant{&item.CreatedAt}, instant{&item.EndedAt}}
}

func (tx *Tx) StartInvestigation(item Investigation) (int64, error) {
	return tx.insert(`INSERT INTO investigations (user_id, cluster_id, subject, title, question, endpoint, model, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.UserID, item.ClusterID, item.Subject, item.Title, item.Question, item.Endpoint, item.Model, InvestigationRunning, millis(tx.Now))
}

// SaveInvestigationSteps shows the person what the model does.
func (store *Store) SaveInvestigationSteps(ctx context.Context, id int64, steps any) error {
	return store.Write(ctx, func(tx *Tx) error {
		return tx.exec(`UPDATE investigations SET steps = ? WHERE id = ? AND status = ?`, encode(steps), id, InvestigationRunning)
	})
}

// EndInvestigation keeps the first end, so a late answer cannot replace a stop.
func (tx *Tx) EndInvestigation(id int64, status, problem string, answer any, tokens int) error {
	return tx.exec(`UPDATE investigations SET status = ?, problem = ?, answer = ?, tokens = ?, ended_at = ? WHERE id = ? AND status = ?`, status, problem, encode(answer), tokens, millis(tx.Now), id, InvestigationRunning)
}

// InterruptInvestigations closes what a stopped process left behind.
func (store *Store) InterruptInvestigations(ctx context.Context) error {
	return store.Write(ctx, func(tx *Tx) error {
		return tx.exec(`UPDATE investigations SET status = ?, problem = 'KubeHunt stopped before the model was done.', ended_at = ? WHERE status = ?`, InvestigationFailed, millis(tx.Now), InvestigationRunning)
	})
}

// Investigation returns one of a person. Nobody sees the ones of other people.
func (store *Store) Investigation(ctx context.Context, user, id int64) (Investigation, error) {
	var item Investigation
	err := store.one(ctx, `SELECT `+investigationColumns+` WHERE i.user_id = ? AND i.id = ?`, []any{user, id}, item.targets()...)
	return item, err
}

// Investigations returns the newest ones of a person, about one subject if it is
// not empty.
func (store *Store) Investigations(ctx context.Context, user int64, subject string, count int) ([]Investigation, error) {
	var items []Investigation
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item Investigation
		err := rows.Scan(item.targets()...)
		items = append(items, item)
		return err
	}, `SELECT `+investigationColumns+` WHERE i.user_id = ? AND (? = '' OR i.subject = ?) ORDER BY i.id DESC LIMIT ?`, user, subject, subject, count)
	return items, err
}

func (tx *Tx) DeleteInvestigation(user, id int64) error {
	changed, err := tx.changed(`DELETE FROM investigations WHERE user_id = ? AND id = ? AND status <> ?`, user, id, InvestigationRunning)
	if err == nil && changed == 0 {
		return ErrNotFound
	}
	return err
}

const assistantSetting = "assistant"

// Assistant is the language model that the organization allows. The secret is
// only a reference, never the key itself.
type Assistant struct {
	URL    string `json:"url"`
	Model  string `json:"model"`
	Secret string `json:"secret,omitempty"`
}

// Assistant returns the zero value until an administrator chose a model.
func (store *Store) Assistant(ctx context.Context) (Assistant, error) {
	var item Assistant
	return item, store.Setting(ctx, assistantSetting, &item)
}

func (tx *Tx) SetAssistant(item Assistant) error { return tx.SetSetting(assistantSetting, item) }
