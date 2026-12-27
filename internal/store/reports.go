package store

import (
	"context"
	"database/sql"
	"time"
)

const (
	ReportFindings  = "findings"
	ReportDashboard = "dashboard"

	// ReportDays is how long a file of a report is kept.
	ReportDays = 30

	deliverySetting = "report_delivery"
)

// Report repeats a list of findings or a dashboard as a file.
type Report struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Source string `json:"source"`
	// Dashboard is the key of the dashboard if that is the source.
	Dashboard string `json:"dashboard,omitempty"`
	// Query holds the filters and the time range, as in the address of the page.
	Query      string    `json:"query"`
	Format     string    `json:"format"`
	Paper      string    `json:"paper"`
	Expression string    `json:"expression"`
	Timezone   string    `json:"timezone"`
	OwnerID    int64     `json:"-"`
	Owner      string    `json:"owner"`
	Channel    int64     `json:"channel_id,omitempty"`
	Recipients []string  `json:"recipients"`
	Enabled    bool      `json:"enabled"`
	Problem    string    `json:"problem,omitempty"`
	NextRun    time.Time `json:"next_run"`
	Failures   int       `json:"-"`
	Version    int       `json:"version"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// ReportFile is one file that a report made, or the reason why there is none.
type ReportFile struct {
	ID       int64  `json:"id"`
	ReportID int64  `json:"report_id,omitempty"`
	Name     string `json:"name"`
	// File is the name on the disk of KubeHunt.
	File    string    `json:"-"`
	Format  string    `json:"format"`
	Planned time.Time `json:"planned_at,omitzero"`
	Created time.Time `json:"created_at"`
	Size    int64     `json:"size"`
	// Rows is how many of all matching findings are in the file.
	Rows    int    `json:"rows"`
	Total   int    `json:"total"`
	SHA256  string `json:"sha256,omitempty"`
	Problem string `json:"problem,omitempty"`
	OwnerID int64  `json:"-"`
}

// ReportFilter selects reports and files. Everyone ignores the owner.
type ReportFilter struct {
	ID, Report int64
	Owner      int64
	Everyone   bool
	Before     int64
	Limit      int
}

const reportColumns = `SELECT id, name, source, dashboard, query, format, paper, expression, timezone, owner_id, owner, COALESCE(channel_id, 0), recipients, enabled, problem, next_run, failures, version, created_at, updated_at FROM reports`

func (store *Store) Reports(ctx context.Context, filter ReportFilter) ([]Report, error) {
	var conditions conditions
	if filter.ID != 0 {
		conditions.add("id = ?", filter.ID)
	}
	if !filter.Everyone {
		conditions.add("owner_id = ?", filter.Owner)
	}
	where, arguments := conditions.where()
	items := []Report{}
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var item Report
		err := rows.Scan(&item.ID, &item.Name, &item.Source, &item.Dashboard, &item.Query, &item.Format, &item.Paper, &item.Expression, &item.Timezone, &item.OwnerID, &item.Owner, &item.Channel, document{&item.Recipients}, &item.Enabled, &item.Problem, instant{&item.NextRun}, &item.Failures, &item.Version, instant{&item.CreatedAt}, instant{&item.UpdatedAt})
		items = append(items, item)
		return err
	}, reportColumns+where+` ORDER BY name COLLATE NOCASE, id`, arguments...)
}

func orNull(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

func (tx *Tx) CreateReport(item Report) (int64, error) {
	return tx.insert(`INSERT INTO reports (name, source, dashboard, query, format, paper, expression, timezone, owner_id, owner, channel_id, recipients, enabled, next_run, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.Name, item.Source, item.Dashboard, item.Query, item.Format, item.Paper, item.Expression, item.Timezone, item.OwnerID, item.Owner, orNull(item.Channel), list(item.Recipients), item.Enabled, millis(item.NextRun), millis(tx.Now), millis(tx.Now))
}

// UpdateReport stores everything but the owner, and clears the problem.
func (tx *Tx) UpdateReport(item Report) error {
	return expect(tx.changed(`UPDATE reports SET name = ?, source = ?, dashboard = ?, query = ?, format = ?, paper = ?, expression = ?, timezone = ?, channel_id = ?, recipients = ?, enabled = ?, problem = '', failures = 0, next_run = ?, updated_at = ?, version = version + 1 WHERE id = ? AND version = ?`,
		item.Name, item.Source, item.Dashboard, item.Query, item.Format, item.Paper, item.Expression, item.Timezone, orNull(item.Channel), list(item.Recipients), item.Enabled, millis(item.NextRun), millis(tx.Now), item.ID, item.Version))
}

// PlanReport sets the next run and the number of tries that failed so far.
func (tx *Tx) PlanReport(id int64, next time.Time, failures int) error {
	return tx.exec(`UPDATE reports SET next_run = ?, failures = ? WHERE id = ?`, millis(next), failures, id)
}

// StopReport turns a report off that KubeHunt cannot make any more.
func (tx *Tx) StopReport(id int64, problem string) error {
	return tx.exec(`UPDATE reports SET enabled = 0, problem = ?, updated_at = ?, version = version + 1 WHERE id = ?`, problem, millis(tx.Now), id)
}

// DeleteReport keeps the files that the report made until they are too old.
func (tx *Tx) DeleteReport(id int64) error {
	changed, err := tx.changed(`DELETE FROM reports WHERE id = ?`, id)
	if err == nil && changed == 0 {
		return ErrNotFound
	}
	return err
}

func (tx *Tx) AddReportFile(item ReportFile) (int64, error) {
	var planned any
	if !item.Planned.IsZero() {
		planned = millis(item.Planned)
	}
	return tx.insert(`INSERT INTO report_files (report_id, name, file, format, planned_at, created_at, size, row_count, total, sha256, problem, owner_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		orNull(item.ReportID), item.Name, item.File, item.Format, planned, millis(tx.Now), item.Size, item.Rows, item.Total, item.SHA256, item.Problem, item.OwnerID)
}

// ReportFiles returns the newest first.
func (store *Store) ReportFiles(ctx context.Context, filter ReportFilter) ([]ReportFile, error) {
	var conditions conditions
	if filter.ID != 0 {
		conditions.add("id = ?", filter.ID)
	}
	if filter.Report != 0 {
		conditions.add("report_id = ?", filter.Report)
	}
	if !filter.Everyone {
		conditions.add("owner_id = ?", filter.Owner)
	}
	if filter.Before != 0 {
		conditions.add("id < ?", filter.Before)
	}
	where, arguments := conditions.where()
	return store.reportFiles(ctx, where+` ORDER BY id DESC LIMIT ?`, append(arguments, limit(filter.Limit))...)
}

func (store *Store) reportFiles(ctx context.Context, where string, arguments ...any) ([]ReportFile, error) {
	items := []ReportFile{}
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var item ReportFile
		err := rows.Scan(&item.ID, &item.ReportID, &item.Name, &item.File, &item.Format, instant{&item.Planned}, instant{&item.Created}, &item.Size, &item.Rows, &item.Total, &item.SHA256, &item.Problem, &item.OwnerID)
		items = append(items, item)
		return err
	}, `SELECT id, COALESCE(report_id, 0), name, file, format, planned_at, created_at, size, row_count, total, sha256, problem, owner_id FROM report_files`+where, arguments...)
}

// OldReportFiles are the files that must go.
func (store *Store) OldReportFiles(ctx context.Context) ([]ReportFile, error) {
	return store.reportFiles(ctx, ` WHERE created_at < ? ORDER BY id`, millis(store.Now().AddDate(0, 0, -ReportDays)))
}

// AllReportFiles is what the directory of reports should hold.
func (store *Store) AllReportFiles(ctx context.Context) ([]ReportFile, error) {
	return store.reportFiles(ctx, ` WHERE file <> ''`)
}

func (tx *Tx) DeleteReportFile(id int64) error {
	return tx.exec(`DELETE FROM report_files WHERE id = ?`, id)
}

// Delivery limits where reports can go.
type Delivery struct {
	// Domains are the domains of all allowed recipients. Without one, reports
	// stay in the console.
	Domains []string `json:"domains"`
}

func (store *Store) Delivery(ctx context.Context) (Delivery, error) {
	var delivery Delivery
	err := store.Setting(ctx, deliverySetting, &delivery)
	return delivery, err
}

func (tx *Tx) SetDelivery(delivery Delivery) error { return tx.SetSetting(deliverySetting, delivery) }
