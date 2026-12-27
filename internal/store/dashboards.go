package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"
)

// Dashboard is a dashboard that a person made. The definition is JSON.
type Dashboard struct {
	ID         int64           `json:"id"`
	Title      string          `json:"title"`
	OwnerID    int64           `json:"owner_id"`
	Owner      string          `json:"owner"`
	Shared     bool            `json:"shared"`
	Version    int             `json:"version"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
	Definition json.RawMessage `json:"definition,omitempty"`
}

const dashboardQuery = `SELECT d.id, d.title, d.owner_id, COALESCE(u.username, ''), d.shared, d.version, d.created_at, d.updated_at, v.definition FROM dashboards d
JOIN dashboard_versions v ON v.dashboard_id = d.id AND v.version = d.version LEFT JOIN users u ON u.id = d.owner_id
WHERE (d.owner_id = ? OR d.shared = 1)`

func scanDashboard(rows *sql.Rows) (Dashboard, error) {
	var item Dashboard
	var definition string
	err := rows.Scan(&item.ID, &item.Title, &item.OwnerID, &item.Owner, &item.Shared, &item.Version, instant{&item.CreatedAt}, instant{&item.UpdatedAt}, &definition)
	item.Definition = json.RawMessage(definition)
	return item, err
}

// Dashboards returns the dashboards of a person and the shared ones.
func (store *Store) Dashboards(ctx context.Context, user int64) ([]Dashboard, error) {
	var items []Dashboard
	err := store.query(ctx, func(rows *sql.Rows) error {
		item, err := scanDashboard(rows)
		items = append(items, item)
		return err
	}, dashboardQuery+` ORDER BY d.title COLLATE NOCASE, d.id`, user)
	return items, err
}

// Dashboard returns one dashboard if the person may see it.
func (store *Store) Dashboard(ctx context.Context, id, user int64) (Dashboard, error) {
	var item Dashboard
	err := store.query(ctx, func(rows *sql.Rows) (err error) {
		item, err = scanDashboard(rows)
		return err
	}, dashboardQuery+` AND d.id = ?`, user, id)
	if err == nil && item.ID == 0 {
		err = ErrNotFound
	}
	return item, err
}

func (tx *Tx) saveDashboardVersion(id int64, version int, definition []byte, actor string) error {
	return tx.exec(`INSERT INTO dashboard_versions (dashboard_id, version, definition, actor, at) VALUES (?, ?, ?, ?, ?)`, id, version, string(definition), actor, millis(tx.Now))
}

// CreateDashboard stores the first version.
func (tx *Tx) CreateDashboard(item Dashboard, actor string) (int64, error) {
	id, err := tx.insert(`INSERT INTO dashboards (title, owner_id, shared, version, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?)`, item.Title, item.OwnerID, item.Shared, millis(tx.Now), millis(tx.Now))
	if err != nil {
		return 0, err
	}
	return id, tx.saveDashboardVersion(id, 1, item.Definition, actor)
}

// UpdateDashboard adds a version. It fails with ErrConflict if someone else
// saved since the caller read item.Version.
func (tx *Tx) UpdateDashboard(item Dashboard, actor string) (int, error) {
	changed, err := tx.changed(`UPDATE dashboards SET title = ?, shared = ?, version = version + 1, updated_at = ? WHERE id = ? AND version = ?`, item.Title, item.Shared, millis(tx.Now), item.ID, item.Version)
	if err != nil {
		return 0, err
	}
	if changed == 0 {
		return 0, ErrConflict
	}
	return item.Version + 1, tx.saveDashboardVersion(item.ID, item.Version+1, item.Definition, actor)
}

// DeleteDashboard removes a dashboard with its versions.
func (tx *Tx) DeleteDashboard(id int64) error {
	return tx.exec(`DELETE FROM dashboards WHERE id = ?`, id)
}

// DashboardVersion is one saved state of a dashboard.
type DashboardVersion struct {
	Version    int             `json:"version"`
	Actor      string          `json:"actor"`
	At         time.Time       `json:"at"`
	Definition json.RawMessage `json:"definition"`
}

// DashboardVersions returns the newest versions first.
func (store *Store) DashboardVersions(ctx context.Context, id int64) ([]DashboardVersion, error) {
	var items []DashboardVersion
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item DashboardVersion
		var definition string
		if err := rows.Scan(&item.Version, &item.Actor, instant{&item.At}, &definition); err != nil {
			return err
		}
		item.Definition = json.RawMessage(definition)
		items = append(items, item)
		return nil
	}, `SELECT version, actor, at, definition FROM dashboard_versions WHERE dashboard_id = ? ORDER BY version DESC LIMIT 200`, id)
	return items, err
}

// Favorites returns the dashboards that a person marked.
func (store *Store) Favorites(ctx context.Context, user int64) (map[string]bool, error) {
	marked := map[string]bool{}
	err := store.query(ctx, func(rows *sql.Rows) error {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		marked[name] = true
		return nil
	}, `SELECT dashboard FROM favorites WHERE user_id = ?`, user)
	return marked, err
}

// SetFavorite adds or removes a mark.
func (tx *Tx) SetFavorite(user int64, dashboard string, marked bool) error {
	if !marked {
		return tx.exec(`DELETE FROM favorites WHERE user_id = ? AND dashboard = ?`, user, dashboard)
	}
	return tx.exec(`INSERT INTO favorites (user_id, dashboard) VALUES (?, ?) ON CONFLICT DO NOTHING`, user, dashboard)
}

// SavedView is a named list with its filters. It always runs with the access of
// the person who opens it.
type SavedView struct {
	ID         int64     `json:"id"`
	Page       string    `json:"page"`
	Name       string    `json:"name"`
	Parameters string    `json:"parameters"`
	OwnerID    int64     `json:"owner_id"`
	Shared     bool      `json:"shared"`
	CreatedAt  time.Time `json:"created_at"`
}

// SavedViews returns the views of a person and the shared ones.
func (store *Store) SavedViews(ctx context.Context, page string, user int64) ([]SavedView, error) {
	var items []SavedView
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item SavedView
		if err := rows.Scan(&item.ID, &item.Page, &item.Name, &item.Parameters, &item.OwnerID, &item.Shared, instant{&item.CreatedAt}); err != nil {
			return err
		}
		items = append(items, item)
		return nil
	}, `SELECT id, page, name, parameters, owner_id, shared, created_at FROM saved_views WHERE page = ? AND (owner_id = ? OR shared = 1) ORDER BY name COLLATE NOCASE, id`, page, user)
	return items, err
}

func (tx *Tx) CreateSavedView(item SavedView) (int64, error) {
	return tx.insert(`INSERT INTO saved_views (page, name, parameters, owner_id, shared, created_at) VALUES (?, ?, ?, ?, ?, ?)`, item.Page, item.Name, item.Parameters, item.OwnerID, item.Shared, millis(tx.Now))
}

// DeleteSavedView removes a view that belongs to a person.
func (tx *Tx) DeleteSavedView(id, owner int64) error {
	changed, err := tx.changed(`DELETE FROM saved_views WHERE id = ? AND owner_id = ?`, id, owner)
	if err == nil && changed == 0 {
		err = ErrNotFound
	}
	return err
}
