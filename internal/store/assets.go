package store

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/query"
)

// AssetSchema lists the fields of the catalog. The risk and the findings come
// from what the person can see, so they are calculated for each request.
var AssetSchema = &query.Schema{
	Name: "assets",
	Text: []string{"e.object", "e.team"},
	Fields: []query.Field{
		{Name: "risk", Label: "Risk", Help: "The risk score of the asset from 0 to 100.", Type: query.Number, Column: "COALESCE(s.score, 0)", Sort: true},
		{Name: "state", Label: "State", Help: "What the last scan saw. An asset is not_observed if the scan could not read its kind.", Column: "(" + entityState + ")", Facet: true, Values: []string{AssetPresent, AssetNotObserved, AssetGone}},
		{Name: "team", Label: "Team", Help: "The owner. Use team:none for assets without one.", Column: "e.team", Facet: true, Sort: true},
		{Name: "owner_source", Label: "Owner from", Help: "Which step decided the owner.", Column: "e.team_source", Facet: true},
		{Name: "kind", Label: "Kind", Help: "The kind of the object.", Column: "e.kind", Facet: true, Sort: true},
		{Name: "cluster", Label: "Cluster", Help: "The name of the cluster.", Column: "c.name", Facet: true, Sort: true},
		{Name: "namespace", Label: "Namespace", Help: "The namespace of the asset.", Column: "e.namespace", Facet: true, Sort: true},
		{Name: "environment", Label: "Environment", Help: "The environment from labels or the ownership table.", Column: "e.environment", Facet: true, Sort: true},
		{Name: "critical_asset", Label: "Critical asset", Help: "Whether the organization depends on the asset.", Type: query.Bool, Column: "(e.labeled = 1 OR e.mark = 'critical')", Facet: true, Values: []string{"yes", "no"}},
		{Name: "exposed", Label: "Internet exposed", Help: "Whether the asset can be reached from outside.", Type: query.Bool, Column: "e.exposed", Facet: true, Values: []string{"yes", "no"}},
		{Name: "findings", Label: "Open findings", Help: "How many open findings count on the asset.", Type: query.Number, Column: "COALESCE(s.findings, 0)", Sort: true},
		{Name: "name", Label: "Name", Help: "The name of the asset.", Column: "e.name", Sort: true},
		{Name: "object", Label: "Asset", Help: "Kind, namespace, and name together.", Column: "e.object", Sort: true},
		{Name: "label", Label: "Label", Help: "A label such as label:app=web.", Column: "(l.key || '=' || l.value)", Within: `EXISTS (SELECT 1 FROM json_each(e.labels) l WHERE %s)`},
		{Name: "first_seen", Label: "First seen", Help: "When KubeHunt first saw the asset.", Type: query.Time, Column: "e.first_seen", Sort: true},
		{Name: "last_seen", Label: "Last seen", Help: "When a scan last saw the asset.", Type: query.Time, Column: "e.last_seen", Sort: true},
		{Name: "recreated", Label: "Recreated", Help: "When a scan last saw a new object with the same name.", Type: query.Time, Column: "e.recreated_at", SortColumn: "COALESCE(e.recreated_at, 0)", Nullable: true},
	},
}

// AssetScore is what the visible findings say about an asset.
type AssetScore struct{ Score, Findings int }

// AssetQuery selects assets of the catalog.
type AssetQuery struct {
	Query   query.Query
	Access  Access
	Cluster string
	Kinds   []string
	Scores  map[int64]AssetScore
	Now     time.Time
}

// from returns the statement up to the conditions, for the columns and the
// conditions that need it. The scores travel as one bound value, and only if one
// of them reads a score. SQLite makes no index for the join without the casts.
func (selection AssetQuery) from(needs ...string) (with, tables string, arguments []any) {
	if !slices.ContainsFunc(needs, func(part string) bool { return strings.Contains(part, "COALESCE(s.") }) {
		return "", entityTables, nil
	}
	rows := make([][3]int64, 0, len(selection.Scores))
	for id, item := range selection.Scores {
		rows = append(rows, [3]int64{id, int64(item.Score), int64(item.Findings)})
	}
	return `WITH s(id, score, findings) AS MATERIALIZED (SELECT CAST(value ->> 0 AS INTEGER), CAST(value ->> 1 AS INTEGER), CAST(value ->> 2 AS INTEGER) FROM json_each(?)) `, entityTables + ` LEFT JOIN s ON s.id = e.id`, []any{encode(rows)}
}

func (selection AssetQuery) conditions() conditions {
	conditions := EntityFilter{Access: selection.Access, Cluster: selection.Cluster}.conditions()
	conditions.in("e.kind", selection.Kinds)
	if !selection.Query.Empty() {
		expression, arguments := selection.Query.SQL(selection.Now)
		conditions.add(expression, arguments...)
	}
	return conditions
}

// Assets returns one page of the catalog.
func (store *Store) Assets(ctx context.Context, selection AssetQuery, page Page) ([]Entity, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	field := AssetSchema.Field(page.Sort)
	if field == nil || !field.Sort {
		field = AssetSchema.Field("risk")
	}
	column, direction := field.Column, " DESC"
	if field.SortColumn != "" {
		column = field.SortColumn
	}
	if page.Ascending {
		direction = " ASC"
	}
	conditions := selection.conditions()
	where, bound := conditions.where()
	const order = `, COALESCE(s.findings, 0) DESC, e.object, e.id LIMIT ? OFFSET ?`
	with, tables, arguments := selection.from(order)
	var items []Entity
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item Entity
		if err := rows.Scan(item.targets()...); err != nil {
			return err
		}
		items = append(items, item)
		return nil
	}, with+`SELECT `+entityColumns+tables+where+` ORDER BY `+column+direction+order, append(append(arguments, bound...), limit(page.Limit), page.Offset)...)
	return items, err
}

// AssetFacet counts the values of a field among the assets that match.
func (store *Store) AssetFacet(ctx context.Context, selection AssetQuery, name string) ([]Count, error) {
	field := AssetSchema.Field(name)
	if field == nil || !field.Facet {
		return nil, fmt.Errorf("the field %q has no facet: %w", name, ErrNotFound)
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conditions := selection.conditions()
	where, bound := conditions.where()
	with, tables, arguments := selection.from(where, field.Column)
	counts, err := store.counts(ctx, with+`SELECT `+facetColumn(field)+`, COUNT(*) AS total`+tables+where+` GROUP BY 1 ORDER BY total DESC, 1 LIMIT ?`, append(append(arguments, bound...), facetValues)...)
	if len(field.Values) > 0 {
		slices.SortStableFunc(counts, func(left, right Count) int {
			return slices.Index(field.Values, left.Value) - slices.Index(field.Values, right.Value)
		})
	}
	return counts, err
}

// AssetGroup adds up the assets of one team, namespace, or cluster.
type AssetGroup struct {
	Name string
	// Assets counts all of them, and Highest is the highest score.
	Assets, Unowned, Findings, Highest int
	// Average is the mean score of all of them.
	Average float64
}

// AssetGroups adds up the assets that match by a field, the most first.
func (store *Store) AssetGroups(ctx context.Context, selection AssetQuery, name string) ([]AssetGroup, error) {
	field := AssetSchema.Field(name)
	if field == nil || !field.Facet {
		return nil, fmt.Errorf("the field %q makes no groups: %w", name, ErrNotFound)
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conditions := selection.conditions()
	where, bound := conditions.where()
	const sums = `, COUNT(*) AS total, SUM(e.team = ''), SUM(COALESCE(s.findings, 0)), MAX(COALESCE(s.score, 0)), AVG(COALESCE(s.score, 0))`
	with, tables, arguments := selection.from(sums)
	var groups []AssetGroup
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item AssetGroup
		if err := rows.Scan(&item.Name, &item.Assets, &item.Unowned, &item.Findings, &item.Highest, &item.Average); err != nil {
			return err
		}
		groups = append(groups, item)
		return nil
	}, with+`SELECT `+facetColumn(field)+sums+tables+where+` GROUP BY 1 ORDER BY total DESC, 1`, append(arguments, bound...)...)
	return groups, err
}

// Asset returns one asset with its labels, also if it is gone.
func (store *Store) Asset(ctx context.Context, id int64, access Access) (Entity, error) {
	conditions := EntityFilter{Access: access, ID: id}.conditions()
	where, arguments := conditions.where()
	var item Entity
	err := store.one(ctx, `SELECT `+entityColumns+`, e.labels, e.annotations`+entityTables+where, arguments, append(item.targets(), document{&item.Labels}, document{&item.Annotations})...)
	return item, err
}

// AssetByObject returns the ID of an asset that a person can see.
func (store *Store) AssetByObject(ctx context.Context, cluster, object string, access Access) (int64, error) {
	conditions := EntityFilter{Access: access, Cluster: cluster}.conditions()
	conditions.add("e.object = ?", object)
	where, arguments := conditions.where()
	var id int64
	err := store.one(ctx, `SELECT e.id`+entityTables+where, arguments, &id)
	return id, err
}

// Resource returns the security-relevant settings of an object.
func (store *Store) Resource(ctx context.Context, cluster, object string) (map[string]string, error) {
	settings := map[string]string{}
	err := store.one(ctx, `SELECT settings FROM resources WHERE cluster_id = ? AND object = ?`, []any{cluster, object}, document{&settings})
	return settings, err
}

// Types of relations, read from the first asset to the second.
const (
	RelationRunsAs  = "runs_as"
	RelationUses    = "uses_image"
	RelationRunsOn  = "runs_on"
	RelationServes  = "sends_traffic_to"
	RelationRoutes  = "routes_to"
	RelationGranted = "is_granted"
)

// Relation connects two assets of a scan by their objects.
type Relation struct{ From, Type, To, Detail string }

// SaveRelations replaces the relations of a cluster.
func (tx *Tx) SaveRelations(cluster string, ids map[string]int64, relations []Relation) error {
	if err := tx.exec(`DELETE FROM entity_relations WHERE from_id IN (SELECT id FROM entities WHERE cluster_id = ?)`, cluster); err != nil {
		return err
	}
	for _, item := range relations {
		from, to := ids[item.From], ids[item.To]
		if from == 0 || to == 0 {
			continue
		}
		if err := tx.exec(`INSERT INTO entity_relations (from_id, type, to_id, detail) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`, from, item.Type, to, item.Detail); err != nil {
			return err
		}
	}
	return nil
}

// ImageUsers returns the workloads that run each image, by their objects.
func (store *Store) ImageUsers(ctx context.Context, cluster string) (map[string][]string, error) {
	return imageUsers(store.reader(ctx), cluster)
}

func (tx *Tx) ImageUsers(cluster string) (map[string][]string, error) {
	return imageUsers(tx.query, cluster)
}

func imageUsers(query reader, cluster string) (map[string][]string, error) {
	users := map[string][]string{}
	err := query(func(rows *sql.Rows) error {
		var image, workload string
		if err := rows.Scan(&image, &workload); err != nil {
			return err
		}
		users[image] = append(users[image], workload)
		return nil
	}, `SELECT i.object, w.object FROM entity_relations r JOIN entities i ON i.id = r.to_id JOIN entities w ON w.id = r.from_id WHERE r.type = ? AND i.cluster_id = ? ORDER BY i.object, w.object`, RelationUses, cluster)
	return users, err
}

// RelatedAsset is the other end of a relation.
type RelatedAsset struct {
	ID       int64  `json:"id"`
	Object   string `json:"object"`
	Kind     string `json:"kind"`
	Relation string `json:"relation"`
	Detail   string `json:"detail,omitempty"`
	// Outgoing is set if the relation starts at the asset itself.
	Outgoing bool `json:"outgoing"`
}

// RelatedAssets returns what is directly connected to an asset. Assets that the
// person cannot see are left out, and nothing says that they exist.
func (store *Store) RelatedAssets(ctx context.Context, id int64, access Access) ([]RelatedAsset, error) {
	conditions := EntityFilter{Access: access}.conditions()
	conditions.add("e.gone_at IS NULL")
	where, bound := conditions.where()
	var items []RelatedAsset
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item RelatedAsset
		if err := rows.Scan(&item.ID, &item.Object, &item.Kind, &item.Relation, &item.Detail, &item.Outgoing); err != nil {
			return err
		}
		items = append(items, item)
		return nil
	}, `WITH near(id, type, detail, outgoing) AS (SELECT to_id, type, detail, 1 FROM entity_relations WHERE from_id = ? UNION ALL SELECT from_id, type, detail, 0 FROM entity_relations WHERE to_id = ?)
SELECT e.id, e.object, e.kind, n.type, n.detail, n.outgoing`+entityTables+` JOIN near n ON n.id = e.id`+where+` ORDER BY n.outgoing, n.type, e.object`, append([]any{id, id}, bound...)...)
	return items, err
}

// AssetCounts returns how many assets of some kinds exist, and how many of them
// have no owner.
func (tx *Tx) AssetCounts(cluster string, kinds []string) (total, unowned int, err error) {
	err = tx.one(`SELECT COUNT(*), COALESCE(SUM(team = ''), 0) FROM entities WHERE cluster_id = ? AND gone_at IS NULL AND kind IN (SELECT value FROM json_each(?))`, []any{cluster, list(kinds)}, &total, &unowned)
	return total, unowned, err
}

// CountAssets corrects the numbers of the last scan after the owners changed.
func (tx *Tx) CountAssets(cluster string, total, unowned int) error {
	return tx.exec(`UPDATE scans SET assets = ?, unowned = ? WHERE id = (SELECT MAX(id) FROM scans WHERE cluster_id = ? AND status = ?)`, total, unowned, cluster, ScanSucceeded)
}

// ObservedKinds returns the namespaces that scans have read for each kind of
// object. The namespace "*" stands for all of them.
func (store *Store) ObservedKinds(ctx context.Context, cluster string) (map[string][]string, error) {
	observed := map[string][]string{}
	err := store.one(ctx, `SELECT observed FROM clusters WHERE id = ?`, []any{cluster}, document{&observed})
	return observed, err
}
