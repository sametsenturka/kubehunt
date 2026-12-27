package store

import (
	"context"
	"database/sql"
	"time"
)

// Types of changes between two scans.
const (
	ChangeAdded    = "added"
	ChangeRemoved  = "removed"
	ChangeModified = "changed"
	// ChangeRecreated is a new object with the name of an old one.
	ChangeRecreated = "recreated"
)

// Resource is a cluster object with its security-relevant settings. A setting
// with its default value is absent.
type Resource struct {
	ID         int64             `json:"id"`
	ClusterID  string            `json:"cluster_id"`
	Cluster    string            `json:"cluster"`
	Object     string            `json:"object"`
	Kind       string            `json:"kind"`
	Namespace  string            `json:"namespace"`
	Name       string            `json:"name"`
	Team       string            `json:"team"`
	TeamSource string            `json:"team_source"`
	Settings   map[string]string `json:"settings"`
	FirstSeen  time.Time         `json:"first_seen"`
	LastSeen   time.Time         `json:"last_seen"`
	GoneAt     time.Time         `json:"gone_at,omitzero"`
	UID        string            `json:"-"`
	Declared   string            `json:"-"`
}

// FieldChange is one setting before and after. An empty side means "not set".
type FieldChange struct {
	Field  string `json:"field"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// ResourceChange is what one scan saw happen to one object.
type ResourceChange struct {
	ID        int64         `json:"id"`
	ScanID    int64         `json:"scan_id"`
	ClusterID string        `json:"cluster_id"`
	Cluster   string        `json:"cluster"`
	At        time.Time     `json:"at"`
	Type      string        `json:"type"`
	Area      string        `json:"area"`
	Object    string        `json:"object"`
	Kind      string        `json:"kind"`
	Namespace string        `json:"namespace"`
	Name      string        `json:"name"`
	Team      string        `json:"team"`
	Fields    []FieldChange `json:"fields"`
	// Opened and Resolved count the findings on the same object in the same scan.
	Opened   int `json:"findings_opened"`
	Resolved int `json:"findings_resolved"`
}

// Resources returns every known object of a cluster, including the gone ones.
func (tx *Tx) Resources(cluster string) (map[string]Resource, error) {
	resources := map[string]Resource{}
	err := tx.query(func(rows *sql.Rows) error {
		var item Resource
		if err := rows.Scan(&item.ID, &item.Object, &item.Kind, &item.Namespace, &item.Name, &item.Team, &item.TeamSource, document{&item.Settings}, instant{&item.FirstSeen}, instant{&item.LastSeen}, instant{&item.GoneAt}, &item.UID, &item.Declared); err != nil {
			return err
		}
		resources[item.Object] = item
		return nil
	}, `SELECT id, object, kind, namespace, name, team, team_source, settings, first_seen, last_seen, gone_at, uid, declared_team FROM resources WHERE cluster_id = ?`, cluster)
	return resources, err
}

// SaveResource inserts or updates an object that the scan has seen.
func (tx *Tx) SaveResource(item Resource) error {
	return tx.exec(`INSERT INTO resources (cluster_id, object, kind, namespace, name, team, team_source, settings, uid, declared_team, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(cluster_id, object) DO UPDATE SET team = excluded.team, team_source = excluded.team_source, settings = excluded.settings, uid = CASE excluded.uid WHEN '' THEN resources.uid ELSE excluded.uid END, declared_team = excluded.declared_team, last_seen = excluded.last_seen, gone_at = NULL`,
		item.ClusterID, item.Object, item.Kind, item.Namespace, item.Name, item.Team, item.TeamSource, encode(item.Settings), item.UID, item.Declared, millis(tx.Now), millis(tx.Now))
}

// SeeResource notes that an object is still there and unchanged.
func (tx *Tx) SeeResource(id int64) error {
	return tx.exec(`UPDATE resources SET last_seen = ? WHERE id = ?`, millis(tx.Now), id)
}

// LoseResource notes that a complete scan no longer saw an object.
func (tx *Tx) LoseResource(id int64) error {
	return tx.exec(`UPDATE resources SET gone_at = ? WHERE id = ?`, millis(tx.Now), id)
}

func (tx *Tx) AddResourceChange(item ResourceChange) error {
	return tx.exec(`INSERT INTO resource_changes (scan_id, cluster_id, at, type, area, object, kind, namespace, name, team, fields) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.ScanID, item.ClusterID, millis(tx.Now), item.Type, item.Area, item.Object, item.Kind, item.Namespace, item.Name, item.Team, encode(item.Fields))
}

// Observed returns the namespaces that scans have read for each kind of object.
// The namespace "*" stands for all of them.
func (tx *Tx) Observed(cluster string) (map[string][]string, error) {
	observed := map[string][]string{}
	err := tx.one(`SELECT observed FROM clusters WHERE id = ?`, []any{cluster}, document{&observed})
	return observed, err
}

func (tx *Tx) SetObserved(cluster string, observed map[string][]string) error {
	return tx.exec(`UPDATE clusters SET observed = ? WHERE id = ?`, encode(observed), cluster)
}

// ChangeFilter selects changes. Empty fields match everything.
type ChangeFilter struct {
	Access     Access
	Cluster    string
	Scans      []int64
	Object     string
	Types      []string
	Areas      []string
	Namespaces []string
	Since      time.Time
	Until      time.Time
	Limit      int
	Offset     int
}

func (filter ChangeFilter) conditions() conditions {
	var conditions conditions
	conditions.access(filter.Access, "r.namespace", "r.team")
	conditions.in("r.type", filter.Types)
	conditions.in("r.area", filter.Areas)
	conditions.in("r.namespace", filter.Namespaces)
	if filter.Cluster != "" {
		conditions.add("r.cluster_id = ?", filter.Cluster)
	}
	if len(filter.Scans) > 0 {
		arguments := make([]any, len(filter.Scans))
		for index, scan := range filter.Scans {
			arguments[index] = scan
		}
		conditions.add("r.scan_id IN ("+placeholders(len(arguments))+")", arguments...)
	}
	if filter.Object != "" {
		conditions.add("r.object = ?", filter.Object)
	}
	if !filter.Since.IsZero() {
		conditions.add("r.at >= ?", millis(filter.Since))
	}
	if !filter.Until.IsZero() {
		conditions.add("r.at < ?", millis(filter.Until))
	}
	return conditions
}

const relatedFindings = `(SELECT COUNT(*) FROM finding_events e JOIN findings f ON f.id = e.finding_id WHERE e.scan_id = r.scan_id AND f.cluster_id = r.cluster_id AND f.object = r.object AND e.type IN `

// ResourceChanges returns the newest changes first.
func (store *Store) ResourceChanges(ctx context.Context, filter ChangeFilter) ([]ResourceChange, error) {
	conditions := filter.conditions()
	where, arguments := conditions.where()
	var changes []ResourceChange
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item ResourceChange
		if err := rows.Scan(&item.ID, &item.ScanID, &item.ClusterID, &item.Cluster, instant{&item.At}, &item.Type, &item.Area, &item.Object, &item.Kind, &item.Namespace, &item.Name, &item.Team, document{&item.Fields}, &item.Opened, &item.Resolved); err != nil {
			return err
		}
		changes = append(changes, item)
		return nil
	}, `SELECT r.id, r.scan_id, r.cluster_id, c.name, r.at, r.type, r.area, r.object, r.kind, r.namespace, r.name, r.team, r.fields, `+relatedFindings+`('opened', 'reopened')), `+relatedFindings+`('resolved'))
FROM resource_changes r JOIN clusters c ON c.id = r.cluster_id`+where+` ORDER BY r.id DESC LIMIT ? OFFSET ?`, append(arguments, limit(filter.Limit), filter.Offset)...)
	return changes, err
}

// ChangeFacet counts changes by "type", "area", or "namespace".
func (store *Store) ChangeFacet(ctx context.Context, filter ChangeFilter, name string) ([]Count, error) {
	column := map[string]string{"type": "r.type", "area": "r.area", "namespace": "r.namespace"}[name]
	if column == "" {
		return nil, ErrNotFound
	}
	conditions := filter.conditions()
	where, arguments := conditions.where()
	return store.counts(ctx, `SELECT `+column+`, COUNT(*) AS total FROM resource_changes r`+where+` GROUP BY 1 ORDER BY total DESC, 1 LIMIT 50`, arguments...)
}

// ChangeTimes returns the time of every change, for marks on a chart.
func (store *Store) ChangeTimes(ctx context.Context, filter ChangeFilter) ([]time.Time, error) {
	conditions := filter.conditions()
	where, arguments := conditions.where()
	var times []time.Time
	err := store.query(ctx, func(rows *sql.Rows) error {
		var at time.Time
		if err := rows.Scan(instant{&at}); err != nil {
			return err
		}
		times = append(times, at)
		return nil
	}, `SELECT r.at FROM resource_changes r`+where+` ORDER BY r.at`, arguments...)
	return times, err
}
