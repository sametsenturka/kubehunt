package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"errors"
	"io"
	"time"
)

const (
	ownerLabelsSetting = "ownership.labels"

	// keptTables is how many replaced ownership tables stay.
	keptTables = 10
)

// Declared is what the labels of an object, or a row of an ownership table, say
// about it.
type Declared struct{ Team, Environment, Criticality string }

// States of an ownership table.
const (
	TableDraft    = "draft"
	TableActive   = "active"
	TableReplaced = "replaced"
)

// OwnershipTable is an uploaded list of owners.
type OwnershipTable struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	Rows      int       `json:"rows"`
	Actor     string    `json:"uploaded_by"`
	CreatedAt time.Time `json:"uploaded_at"`
	AppliedAt time.Time `json:"applied_at,omitzero"`
	// Content is the CSV file.
	Content []byte `json:"-"`
}

// Ownership is everything outside the cluster that decides about owners.
type Ownership struct {
	Cluster string
	// Labels are the names that can hold a team. Nil means the usual ones.
	Labels []string
	// Manual holds the decisions of people by object.
	Manual map[string]string
	// Table is the ID of the active table, or zero.
	Table int64
}

type single func(statement string, arguments []any, targets ...any) error

func ownership(query reader, one single, cluster string) (Ownership, error) {
	result := Ownership{Manual: map[string]string{}}
	ignore := func(err error) error {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	return result, errors.Join(
		ignore(one(`SELECT name FROM clusters WHERE id = ?`, []any{cluster}, &result.Cluster)),
		ignore(one(`SELECT value FROM settings WHERE key = ?`, []any{ownerLabelsSetting}, document{&result.Labels})),
		ignore(one(`SELECT id FROM ownership_tables WHERE status = 'active'`, nil, &result.Table)),
		query(func(rows *sql.Rows) error {
			var object, team string
			if err := rows.Scan(&object, &team); err != nil {
				return err
			}
			result.Manual[object] = team
			return nil
		}, `SELECT object, owner FROM entities WHERE cluster_id = ? AND owner <> ''`, cluster),
	)
}

// Ownership returns what decides about the owners in a cluster.
func (store *Store) Ownership(ctx context.Context, cluster string) (Ownership, error) {
	return ownership(store.reader(ctx), func(statement string, arguments []any, targets ...any) error {
		return store.one(ctx, statement, arguments, targets...)
	}, cluster)
}

func (tx *Tx) Ownership(cluster string) (Ownership, error) {
	return ownership(tx.query, tx.one, cluster)
}

// OwnerLabels returns the configured label names, or nil for the usual ones.
func (store *Store) OwnerLabels(ctx context.Context) ([]string, error) {
	var labels []string
	err := store.Setting(ctx, ownerLabelsSetting, &labels)
	return labels, err
}

func (tx *Tx) SetOwnerLabels(labels []string) error {
	return tx.SetSetting(ownerLabelsSetting, labels)
}

func pack(content []byte) ([]byte, error) {
	var output bytes.Buffer
	writer := gzip.NewWriter(&output)
	_, err := writer.Write(content)
	err = errors.Join(err, writer.Close())
	return output.Bytes(), err
}

func unpack(content []byte) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(content))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(reader)
}

const ownershipColumns = `id, name, status, rows, actor, created_at, applied_at`

func (table *OwnershipTable) targets() []any {
	return []any{&table.ID, &table.Name, &table.Status, &table.Rows, &table.Actor, instant{&table.CreatedAt}, instant{&table.AppliedAt}}
}

// OwnershipTables returns the uploaded tables without drafts and content, the
// newest first.
func (store *Store) OwnershipTables(ctx context.Context) ([]OwnershipTable, error) {
	var tables []OwnershipTable
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item OwnershipTable
		if err := rows.Scan(item.targets()...); err != nil {
			return err
		}
		tables = append(tables, item)
		return nil
	}, `SELECT `+ownershipColumns+` FROM ownership_tables WHERE status <> 'draft' ORDER BY applied_at DESC, id DESC`)
	return tables, err
}

func ownershipTable(one single, id int64) (OwnershipTable, error) {
	var item OwnershipTable
	var content []byte
	if err := one(`SELECT `+ownershipColumns+`, content FROM ownership_tables WHERE id = ?`, []any{id}, append(item.targets(), &content)...); err != nil {
		return item, err
	}
	var err error
	item.Content, err = unpack(content)
	return item, err
}

// OwnershipTable returns one table with its content.
func (store *Store) OwnershipTable(ctx context.Context, id int64) (OwnershipTable, error) {
	return ownershipTable(func(statement string, arguments []any, targets ...any) error {
		return store.one(ctx, statement, arguments, targets...)
	}, id)
}

func (tx *Tx) OwnershipTable(id int64) (OwnershipTable, error) { return ownershipTable(tx.one, id) }

// DraftOwnership stores an upload that nobody has confirmed yet.
func (tx *Tx) DraftOwnership(item OwnershipTable) (int64, error) {
	content, err := pack(item.Content)
	if err != nil {
		return 0, err
	}
	var id int64
	err = tx.one(`INSERT INTO ownership_tables (name, status, content, rows, actor, created_at) VALUES (?, 'draft', ?, ?, ?, ?) RETURNING id`, []any{item.Name, content, item.Rows, item.Actor, millis(tx.Now)}, &id)
	return id, err
}

// ApplyOwnership makes a draft or an older table the active one. The ID zero
// leaves no table.
func (tx *Tx) ApplyOwnership(id int64) error {
	if err := tx.exec(`UPDATE ownership_tables SET status = 'replaced' WHERE status = 'active' AND id <> ?`, id); err != nil {
		return err
	}
	if id != 0 {
		count, err := tx.changed(`UPDATE ownership_tables SET status = 'active', applied_at = ? WHERE id = ? AND status <> 'active'`, millis(tx.Now), id)
		if err := expect(count, err); err != nil {
			return err
		}
	}
	return tx.exec(`DELETE FROM ownership_tables WHERE status = 'replaced' AND id NOT IN (SELECT id FROM ownership_tables WHERE status = 'replaced' ORDER BY applied_at DESC, id DESC LIMIT ?)`, keptTables)
}

// OwnedFinding is what decides about the team of a finding.
type OwnedFinding struct {
	ID, Kind, Namespace, Name, Object, Team, Declared string
}

// OwnedFindings returns every finding on an object of a cluster.
func (tx *Tx) OwnedFindings(cluster string) ([]OwnedFinding, error) {
	var items []OwnedFinding
	err := tx.query(func(rows *sql.Rows) error {
		var item OwnedFinding
		if err := rows.Scan(&item.ID, &item.Kind, &item.Namespace, &item.Name, &item.Object, &item.Team, &item.Declared); err != nil {
			return err
		}
		items = append(items, item)
		return nil
	}, `SELECT id, kind, namespace, name, object, team, declared_team FROM findings WHERE cluster_id = ? AND source <> ?`, cluster, SourceCode)
	return items, err
}

func (tx *Tx) OwnFinding(id, team string) error {
	return tx.exec(`UPDATE findings SET team = ? WHERE id = ?`, team, id)
}

func (tx *Tx) OwnResource(id int64, team, source string) error {
	return tx.exec(`UPDATE resources SET team = ?, team_source = ? WHERE id = ?`, team, source, id)
}

// OwnEntity stores who owns an entity by the current settings.
func (tx *Tx) OwnEntity(item Entity) error {
	return tx.exec(`UPDATE entities SET team = ?, team_source = ?, environment = ?, environment_source = ?, criticality = ?, criticality_source = ?, labeled = ?, signals = ? WHERE id = ?`,
		item.Team, item.TeamSource, item.Environment, item.EnvironmentSource, item.Criticality, item.CriticalitySource, item.Labeled, encode(signals(item.Signals)), item.ID)
}

// SetOwner stores the team that a person chose, if nobody was faster. An empty
// team leaves the decision to the labels again.
func (tx *Tx) SetOwner(id int64, version int, team, note, actor string) error {
	count, err := tx.changed(`UPDATE entities SET owner = ?, owner_note = ?, owner_actor = ?, owned_at = ?, version = version + 1 WHERE id = ? AND version = ?`, team, note, actor, millis(tx.Now), id, version)
	return expect(count, err)
}
