package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const (
	ScanRunning     = "running"
	ScanSucceeded   = "succeeded"
	ScanFailed      = "failed"
	ScanInterrupted = "interrupted"

	// maxSnapshotBytes stops a damaged snapshot from filling the memory.
	maxSnapshotBytes = 1 << 30
)

// Cluster is a cluster that was scanned at least once.
type Cluster struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Context   string    `json:"context"`
	Server    string    `json:"-"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Scan is the record of one attempt, successful or not.
type Scan struct {
	ID        int64     `json:"id"`
	ClusterID string    `json:"cluster_id,omitempty"`
	Cluster   string    `json:"cluster,omitempty"`
	Target    string    `json:"target"`
	Scope     []string  `json:"namespaces"`
	Status    string    `json:"status"`
	Trigger   string    `json:"trigger"`
	Actor     string    `json:"actor"`
	Version   string    `json:"kubehunt_version"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at,omitzero"`
	Error     string    `json:"error,omitempty"`
	Gaps      int       `json:"gaps"`
	// Rules is the number of rules that the scan could assess.
	Rules int `json:"rules"`
	// Score is the posture score from 0 to 100. It is nil if no rule was assessed.
	Score       *int `json:"score"`
	Open        int  `json:"open"`
	Critical    int  `json:"critical"`
	High        int  `json:"high"`
	Exploited   int  `json:"known_exploited"`
	Opened      int  `json:"opened"`
	Reopened    int  `json:"reopened"`
	Resolved    int  `json:"resolved"`
	NotObserved int  `json:"not_observed"`
}

// Duration is zero while the scan runs.
func (scan Scan) Duration() time.Duration {
	if scan.EndedAt.IsZero() {
		return 0
	}
	return scan.EndedAt.Sub(scan.StartedAt)
}

// StartScan records a new attempt.
func (tx *Tx) StartScan(scan Scan) (int64, error) {
	return tx.insert(`INSERT INTO scans (target, scope, status, trigger, actor, version, started_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		scan.Target, list(scan.Scope), ScanRunning, scan.Trigger, scan.Actor, scan.Version, millis(tx.Now))
}

// EndScan records a scan that produced no result.
func (tx *Tx) EndScan(id int64, status, message string) error {
	return tx.exec(`UPDATE scans SET status = ?, error = ?, ended_at = ? WHERE id = ? AND status = ?`, status, message, millis(tx.Now), id, ScanRunning)
}

// CompleteScan records the totals of a successful scan.
func (tx *Tx) CompleteScan(scan Scan) error {
	return tx.exec(`UPDATE scans SET cluster_id = ?, scope = ?, status = ?, ended_at = ?, gaps = ?, rules = ?, score = ?, open = ?, critical = ?, high = ?, exploited = ?, opened = ?, reopened = ?, resolved = ?, not_observed = ? WHERE id = ?`,
		scan.ClusterID, list(scan.Scope), ScanSucceeded, millis(tx.Now), scan.Gaps, scan.Rules, scan.Score, scan.Open, scan.Critical, scan.High, scan.Exploited, scan.Opened, scan.Reopened, scan.Resolved, scan.NotObserved, scan.ID)
}

// InterruptScans closes the scans that a stopped process left behind.
func (store *Store) InterruptScans(ctx context.Context) error {
	return store.Write(ctx, func(tx *Tx) error {
		return tx.exec(`UPDATE scans SET status = ?, error = 'KubeHunt stopped before the scan ended.', ended_at = ? WHERE status = ?`, ScanInterrupted, millis(tx.Now), ScanRunning)
	})
}

// SaveCluster inserts or updates a cluster and returns its lasting ID. The ID is
// the UID of the kube-system namespace. If that cannot be read, a cluster with
// the same name and API server keeps its ID, and a new one gets the fallback ID.
func (tx *Tx) SaveCluster(uid, fallback string, metadata domain.ClusterMetadata) (string, error) {
	name := metadata.Name
	if name == "" {
		name = metadata.Context
	}
	id := uid
	var known string
	err := tx.one(`SELECT id FROM clusters WHERE server = ? AND name = ? AND (? = '' OR id = ? OR id = ?) ORDER BY last_seen DESC LIMIT 1`, []any{metadata.Server, name, uid, uid, fallback}, &known)
	switch {
	case err != nil && !errors.Is(err, ErrNotFound):
		return "", err
	case err == nil && uid == "":
		id = known
	case err == nil && known == fallback && uid != fallback:
		// The scanner can now read the real ID, so the history moves to it.
		var taken int
		if err := tx.one(`SELECT COUNT(*) FROM clusters WHERE id = ?`, []any{uid}, &taken); err != nil {
			return "", err
		}
		if taken == 0 {
			if err := tx.exec(`UPDATE clusters SET id = ? WHERE id = ?`, uid, fallback); err != nil {
				return "", err
			}
		}
	case uid == "":
		id = fallback
	}
	return id, tx.exec(`INSERT INTO clusters (id, name, context, server, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET name = excluded.name, context = excluded.context, server = excluded.server, last_seen = excluded.last_seen`,
		id, name, metadata.Context, metadata.Server, millis(tx.Now), millis(tx.Now))
}

const clusterQuery = `SELECT id, name, context, server, first_seen, last_seen FROM clusters ORDER BY name, id`

func scanClusters(clusters *[]Cluster) func(*sql.Rows) error {
	return func(rows *sql.Rows) error {
		var item Cluster
		if err := rows.Scan(&item.ID, &item.Name, &item.Context, &item.Server, instant{&item.FirstSeen}, instant{&item.LastSeen}); err != nil {
			return err
		}
		*clusters = append(*clusters, item)
		return nil
	}
}

// Clusters returns every scanned cluster by name.
func (store *Store) Clusters(ctx context.Context) ([]Cluster, error) {
	var clusters []Cluster
	err := store.query(ctx, scanClusters(&clusters), clusterQuery)
	return clusters, err
}

// Clusters returns every scanned cluster by name.
func (tx *Tx) Clusters() ([]Cluster, error) {
	var clusters []Cluster
	err := tx.query(scanClusters(&clusters), clusterQuery)
	return clusters, err
}

// SaveSnapshot stores the complete result of a scan.
func (tx *Tx) SaveSnapshot(scan int64, result domain.ScanResult) error {
	var data bytes.Buffer
	compressor := gzip.NewWriter(&data)
	if err := errors.Join(json.NewEncoder(compressor).Encode(result), compressor.Close()); err != nil {
		return fmt.Errorf("compress scan result: %w", err)
	}
	return tx.exec(`INSERT INTO scan_snapshots (scan_id, result) VALUES (?, ?)`, scan, data.Bytes())
}

// Snapshot loads the complete result of a scan.
func (store *Store) Snapshot(ctx context.Context, scan int64) (*domain.ScanResult, error) {
	var data []byte
	if err := store.one(ctx, `SELECT result FROM scan_snapshots WHERE scan_id = ?`, []any{scan}, &data); err != nil {
		return nil, err
	}
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("read scan result: %w", err)
	}
	var result domain.ScanResult
	if err := json.NewDecoder(io.LimitReader(reader, maxSnapshotBytes)).Decode(&result); err != nil {
		return nil, fmt.Errorf("read scan result: %w", err)
	}
	return &result, nil
}

// ScanFilter selects scans. Empty fields match everything.
type ScanFilter struct {
	ID       int64
	Clusters []string
	Targets  []string
	Statuses []string
	Before   int64
	Limit    int
}

const scanColumns = `s.id, COALESCE(s.cluster_id, ''), COALESCE(c.name, ''), s.target, s.scope, s.status, s.trigger, s.actor, s.version, s.started_at, s.ended_at, s.error, s.gaps, s.rules, s.score, s.open, s.critical, s.high, s.exploited, s.opened, s.reopened, s.resolved, s.not_observed`

// Scans returns the newest scans first.
func (store *Store) Scans(ctx context.Context, filter ScanFilter) ([]Scan, error) {
	var conditions conditions
	conditions.in("s.cluster_id", filter.Clusters)
	conditions.in("s.target", filter.Targets)
	conditions.in("s.status", filter.Statuses)
	if filter.ID > 0 {
		conditions.add("s.id = ?", filter.ID)
	}
	if filter.Before > 0 {
		conditions.add("s.id < ?", filter.Before)
	}
	where, arguments := conditions.where()
	var scans []Scan
	err := store.query(ctx, func(rows *sql.Rows) error {
		var scan Scan
		if err := rows.Scan(&scan.ID, &scan.ClusterID, &scan.Cluster, &scan.Target, document{&scan.Scope}, &scan.Status, &scan.Trigger, &scan.Actor, &scan.Version, instant{&scan.StartedAt}, instant{&scan.EndedAt}, &scan.Error, &scan.Gaps, &scan.Rules, &scan.Score, &scan.Open, &scan.Critical, &scan.High, &scan.Exploited, &scan.Opened, &scan.Reopened, &scan.Resolved, &scan.NotObserved); err != nil {
			return err
		}
		scans = append(scans, scan)
		return nil
	}, `SELECT `+scanColumns+` FROM scans s LEFT JOIN clusters c ON c.id = s.cluster_id`+where+` ORDER BY s.id DESC LIMIT ?`, append(arguments, limit(filter.Limit))...)
	return scans, err
}

// Scan returns one scan.
func (store *Store) Scan(ctx context.Context, id int64) (Scan, error) {
	scans, err := store.Scans(ctx, ScanFilter{ID: id})
	if err != nil {
		return Scan{}, err
	}
	if id <= 0 || len(scans) == 0 {
		return Scan{}, ErrNotFound
	}
	return scans[0], nil
}
