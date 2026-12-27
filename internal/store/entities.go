package store

import (
	"context"
	"database/sql"
	"time"
)

// Decisions about an entity.
const (
	MarkCritical = "critical"
	MarkRejected = "rejected"
)

// Signal is a reason to think that the organization depends on an entity.
type Signal struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
}

// Entity is something that findings add up on.
type Entity struct {
	ID        int64  `json:"id"`
	ClusterID string `json:"cluster_id"`
	Cluster   string `json:"cluster"`
	Object    string `json:"object"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Team      string `json:"team"`
	// TeamSource says which step of the ownership order decided the team.
	TeamSource string `json:"team_source"`
	Exposed    bool   `json:"exposed"`
	// Reachable is the number of workloads that a workload can connect to. It is
	// nil for other kinds, and if the network was not assessed.
	Reachable         *int     `json:"reachable_workloads"`
	Signals           []Signal `json:"signals"`
	Missing           []string `json:"not_assessed"`
	Environment       string   `json:"environment"`
	EnvironmentSource string   `json:"environment_source"`
	Criticality       string   `json:"criticality"`
	CriticalitySource string   `json:"criticality_source"`
	// Labeled is set if a label or the ownership table marks the entity as critical.
	Labeled   bool      `json:"labeled_critical"`
	Mark      string    `json:"decision"`
	MarkNote  string    `json:"decision_note,omitempty"`
	MarkActor string    `json:"decided_by,omitempty"`
	MarkedAt  time.Time `json:"decided_at,omitzero"`
	// Owner is the team that a person chose. It wins over every label.
	Owner      string    `json:"chosen_owner,omitempty"`
	OwnerNote  string    `json:"owner_note,omitempty"`
	OwnerActor string    `json:"owner_chosen_by,omitempty"`
	OwnedAt    time.Time `json:"owner_chosen_at,omitzero"`
	Version    int       `json:"version"`
	FirstSeen  time.Time `json:"first_seen"`
	LastSeen   time.Time `json:"last_seen"`
	GoneAt     time.Time `json:"gone_at,omitzero"`
	// RecreatedAt is when a scan last saw a new object with the same name.
	RecreatedAt time.Time `json:"recreated_at,omitzero"`
	// State is what the last scan saw of the entity.
	State string `json:"state"`

	// Declared, UID, Labels, and Annotations are only for storing.
	Declared    Declared          `json:"-"`
	UID         string            `json:"-"`
	Labels      map[string]string `json:"-"`
	Annotations map[string]string `json:"-"`
}

// States of an entity.
const (
	AssetPresent     = "present"
	AssetNotObserved = "not_observed"
	AssetGone        = "gone"
)

const (
	// entityNamespace lets the people of a namespace see the namespace itself.
	entityNamespace = `CASE e.kind WHEN 'Namespace' THEN e.name ELSE e.namespace END`
	// A scan writes the same time into the cluster and into everything it saw.
	entityState = `CASE WHEN e.gone_at IS NOT NULL THEN 'gone' WHEN e.last_seen < c.last_seen THEN 'not_observed' ELSE 'present' END`

	entityColumns = `e.id, e.cluster_id, c.name, e.object, e.kind, e.namespace, e.name, e.team, e.team_source, e.exposed, e.reachable, e.signals, e.missing, e.environment, e.environment_source, e.criticality, e.criticality_source, e.labeled, e.mark, e.mark_note, e.mark_actor, e.marked_at, e.owner, e.owner_note, e.owner_actor, e.owned_at, e.version, e.first_seen, e.last_seen, e.gone_at, e.recreated_at, ` + entityState + `, e.declared_team, e.declared_environment, e.declared_criticality`
	entityTables  = ` FROM entities e JOIN clusters c ON c.id = e.cluster_id`
)

func (entity *Entity) targets() []any {
	return []any{&entity.ID, &entity.ClusterID, &entity.Cluster, &entity.Object, &entity.Kind, &entity.Namespace, &entity.Name, &entity.Team, &entity.TeamSource, &entity.Exposed, &entity.Reachable, document{&entity.Signals}, document{&entity.Missing},
		&entity.Environment, &entity.EnvironmentSource, &entity.Criticality, &entity.CriticalitySource, &entity.Labeled, &entity.Mark, &entity.MarkNote, &entity.MarkActor, instant{&entity.MarkedAt}, &entity.Owner, &entity.OwnerNote, &entity.OwnerActor, instant{&entity.OwnedAt}, &entity.Version,
		instant{&entity.FirstSeen}, instant{&entity.LastSeen}, instant{&entity.GoneAt}, instant{&entity.RecreatedAt}, &entity.State, &entity.Declared.Team, &entity.Declared.Environment, &entity.Declared.Criticality}
}

// Critical reports whether the organization depends on the entity.
func (entity Entity) Critical() bool { return entity.Labeled || entity.Mark == MarkCritical }

// EntityFilter selects entities that still exist. Empty fields match everything.
type EntityFilter struct {
	Access  Access
	Cluster string
	ID      int64
}

func (filter EntityFilter) conditions() conditions {
	var conditions conditions
	conditions.access(filter.Access, entityNamespace, "e.team")
	if filter.Cluster != "" {
		conditions.add("e.cluster_id = ?", filter.Cluster)
	}
	if filter.ID != 0 {
		conditions.add("e.id = ?", filter.ID)
	}
	return conditions
}

func entities(query reader, conditions conditions) ([]Entity, error) {
	where, arguments := conditions.where()
	var items []Entity
	err := query(func(rows *sql.Rows) error {
		var item Entity
		if err := rows.Scan(item.targets()...); err != nil {
			return err
		}
		items = append(items, item)
		return nil
	}, `SELECT `+entityColumns+entityTables+where+` ORDER BY e.id`, arguments...)
	return items, err
}

// Entities returns the entities of the last scans.
func (store *Store) Entities(ctx context.Context, filter EntityFilter) ([]Entity, error) {
	conditions := filter.conditions()
	conditions.add("e.gone_at IS NULL")
	return entities(store.reader(ctx), conditions)
}

// Entities also returns the ones that are gone.
func (tx *Tx) Entities(filter EntityFilter) ([]Entity, error) {
	return entities(tx.query, filter.conditions())
}

func signals(items []Signal) []Signal {
	if items == nil {
		return []Signal{}
	}
	return items
}

func pairs(values map[string]string) string {
	if values == nil {
		return "{}"
	}
	return encode(values)
}

// SaveEntity stores what a scan saw, and returns the lasting ID. The decisions
// of people stay, also for an entity that was gone. The UID only tells if the
// object was made again under the same name.
func (tx *Tx) SaveEntity(item Entity) (int64, error) {
	var id int64
	err := tx.one(`INSERT INTO entities (cluster_id, object, kind, namespace, name, team, team_source, declared_team, declared_environment, declared_criticality, environment, environment_source, criticality, criticality_source, exposed, reachable, signals, missing, labeled, uid, labels, annotations, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(cluster_id, object) DO UPDATE SET team = excluded.team, team_source = excluded.team_source, declared_team = excluded.declared_team, declared_environment = excluded.declared_environment, declared_criticality = excluded.declared_criticality,
  environment = excluded.environment, environment_source = excluded.environment_source, criticality = excluded.criticality, criticality_source = excluded.criticality_source,
  exposed = excluded.exposed, reachable = excluded.reachable, signals = excluded.signals, missing = excluded.missing, labeled = excluded.labeled, labels = excluded.labels, annotations = excluded.annotations, last_seen = excluded.last_seen, gone_at = NULL,
  recreated_at = CASE WHEN entities.uid <> '' AND excluded.uid <> '' AND entities.uid <> excluded.uid THEN excluded.last_seen ELSE entities.recreated_at END,
  uid = CASE excluded.uid WHEN '' THEN entities.uid ELSE excluded.uid END
RETURNING id`, []any{item.ClusterID, item.Object, item.Kind, item.Namespace, item.Name, item.Team, item.TeamSource, item.Declared.Team, item.Declared.Environment, item.Declared.Criticality, item.Environment, item.EnvironmentSource, item.Criticality, item.CriticalitySource,
		item.Exposed, item.Reachable, encode(signals(item.Signals)), list(item.Missing), item.Labeled, item.UID, pairs(item.Labels), pairs(item.Annotations), millis(tx.Now), millis(tx.Now)}, &id)
	return id, err
}

// LoseEntity notes that a complete scan no longer saw an entity.
func (tx *Tx) LoseEntity(id int64) error {
	return tx.exec(`UPDATE entities SET gone_at = ? WHERE id = ?`, millis(tx.Now), id)
}

// LinkEntities says on which entities a finding counts.
func (tx *Tx) LinkEntities(finding string, ids []int64) error {
	if err := tx.exec(`DELETE FROM entity_findings WHERE finding_id = ? AND entity_id NOT IN (SELECT value FROM json_each(?))`, finding, encode(ids)); err != nil {
		return err
	}
	return tx.exec(`INSERT INTO entity_findings (finding_id, entity_id) SELECT ?, value FROM json_each(?) WHERE true ON CONFLICT DO NOTHING`, finding, encode(ids))
}

// MarkEntity stores the decision of a person, if nobody was faster.
func (tx *Tx) MarkEntity(id int64, version int, mark, note, actor string) error {
	count, err := tx.changed(`UPDATE entities SET mark = ?, mark_note = ?, mark_actor = ?, marked_at = ?, version = version + 1 WHERE id = ? AND version = ?`, mark, note, actor, millis(tx.Now), id, version)
	return expect(count, err)
}

// RefreshCriticalAssets repeats on each finding whether it is on a critical
// entity, so that a query can use it.
func (tx *Tx) RefreshCriticalAssets(cluster string) error {
	const critical = `EXISTS (SELECT 1 FROM entity_findings l JOIN entities e ON e.id = l.entity_id WHERE l.finding_id = findings.id AND (e.labeled = 1 OR e.mark = 'critical'))`
	return tx.exec(`UPDATE findings SET critical_asset = `+critical+` WHERE cluster_id = ? AND critical_asset <> `+critical, cluster)
}

// EntityFinding is an open finding with what a score needs.
type EntityFinding struct {
	ID       string
	Source   string
	Rule     string
	Title    string
	Severity string
	Rank     int
	Risk     int
	Package  string
	Object   string
	Muted    bool
}

// entityFindings returns the open findings by entity. A person without access
// to a finding does not see its effect either.
func entityFindings(query reader, filter EntityFilter) (map[int64][]*EntityFinding, error) {
	var findings conditions
	findings.access(filter.Access, "f.namespace", "f.team")
	findings.add("f.state <> 'resolved'")
	if filter.Cluster != "" {
		findings.add("f.cluster_id = ?", filter.Cluster)
	}
	if filter.ID != 0 {
		findings.add("f.id IN (SELECT finding_id FROM entity_findings WHERE entity_id = ?)", filter.ID)
	}
	where, arguments := findings.where()
	byID := map[string]*EntityFinding{}
	err := query(func(rows *sql.Rows) error {
		var item EntityFinding
		if err := rows.Scan(&item.ID, &item.Source, &item.Rule, &item.Title, &item.Severity, &item.Rank, &item.Risk, &item.Package, &item.Object, &item.Muted); err != nil {
			return err
		}
		byID[item.ID] = &item
		return nil
	}, `SELECT f.id, f.source, f.rule, f.title, f.severity, f.severity_rank, f.risk, f.package, f.object, f.muted FROM findings f`+where, arguments...)
	if err != nil {
		return nil, err
	}
	statement, arguments := `SELECT entity_id, finding_id FROM entity_findings`, nil
	if filter.ID != 0 {
		statement, arguments = statement+` WHERE entity_id = ?`, []any{filter.ID}
	} else if filter.Cluster != "" {
		statement, arguments = `SELECT l.entity_id, l.finding_id FROM entity_findings l JOIN entities e ON e.id = l.entity_id WHERE e.cluster_id = ?`, []any{filter.Cluster}
	}
	result := map[int64][]*EntityFinding{}
	err = query(func(rows *sql.Rows) error {
		var entity int64
		var finding sql.RawBytes
		if err := rows.Scan(&entity, &finding); err != nil {
			return err
		}
		if item := byID[string(finding)]; item != nil {
			result[entity] = append(result[entity], item)
		}
		return nil
	}, statement, arguments...)
	return result, err
}

func (store *Store) EntityFindings(ctx context.Context, filter EntityFilter) (map[int64][]*EntityFinding, error) {
	return entityFindings(store.reader(ctx), filter)
}

func (tx *Tx) EntityFindings(filter EntityFilter) (map[int64][]*EntityFinding, error) {
	return entityFindings(tx.query, filter)
}

// EntityScore is the score of an entity on one day.
type EntityScore struct {
	Day time.Time `json:"day"`
	// Score is at least this high if the scan could not check everything.
	Score   int    `json:"score"`
	Partial bool   `json:"partial"`
	Model   string `json:"model"`
}

// SaveEntityScore stores the score of today if it differs from the last one.
func (tx *Tx) SaveEntityScore(entity int64, score EntityScore) error {
	day := millis(tx.Now.UTC().Truncate(24 * time.Hour))
	return tx.exec(`INSERT INTO entity_scores (entity_id, day, score, partial, model)
SELECT ?1, ?2, ?3, ?4, ?5 WHERE NOT EXISTS (SELECT 1 FROM (SELECT * FROM entity_scores WHERE entity_id = ?1 AND day < ?2 ORDER BY day DESC LIMIT 1) WHERE score = ?3 AND partial = ?4 AND model = ?5)
  OR EXISTS (SELECT 1 FROM entity_scores WHERE entity_id = ?1 AND day = ?2)
ON CONFLICT DO UPDATE SET score = excluded.score, partial = excluded.partial, model = excluded.model`, entity, day, score.Score, score.Partial, score.Model)
}

// EntityScores returns the stored scores since a day by entity, oldest first,
// and the last one before that day.
func (store *Store) EntityScores(ctx context.Context, ids []int64, since time.Time) (map[int64][]EntityScore, error) {
	result := map[int64][]EntityScore{}
	err := store.query(ctx, func(rows *sql.Rows) error {
		var id int64
		var item EntityScore
		if err := rows.Scan(&id, instant{&item.Day}, &item.Score, &item.Partial, &item.Model); err != nil {
			return err
		}
		result[id] = append(result[id], item)
		return nil
	}, `SELECT s.entity_id, s.day, s.score, s.partial, s.model FROM entity_scores s WHERE s.entity_id IN (SELECT value FROM json_each(?1))
AND s.day >= COALESCE((SELECT MAX(b.day) FROM entity_scores b WHERE b.entity_id = s.entity_id AND b.day <= ?2), 0) ORDER BY s.entity_id, s.day`, encode(ids), millis(since))
	return result, err
}
