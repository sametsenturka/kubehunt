package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"
)

// Sources of findings.
const (
	SourcePosture       = "posture"
	SourceVulnerability = "vulnerability"
	SourceCode          = "code"
	SourcePath          = "path"
)

// States of a finding, as the scanner sees it.
const (
	StateOpen     = "open"
	StateResolved = "resolved"
	// StateNotObserved means that the scan could not check the finding again.
	// It still counts as open.
	StateNotObserved = "not_observed"
)

// Types of finding events.
const (
	EventOpened   = "opened"
	EventResolved = "resolved"
	// EventRetired closes a finding because its rule no longer counts.
	EventRetired         = "retired"
	EventReopened        = "reopened"
	EventSeverityChanged = "severity_changed"
)

func ObjectName(kind, namespace, name string) string {
	if namespace == "" {
		return kind + "/" + name
	}
	return kind + "/" + namespace + "/" + name
}

// Finding is the lasting record of one problem across scans.
type Finding struct {
	ID           string `json:"id"`
	ClusterID    string `json:"cluster_id"`
	Cluster      string `json:"cluster"`
	Key          string `json:"-"`
	Source       string `json:"source"`
	Rule         string `json:"rule"`
	Title        string `json:"title"`
	Severity     string `json:"severity"`
	SeverityRank int    `json:"-"`
	Category     string `json:"category"`
	Kind         string `json:"kind"`
	Namespace    string `json:"namespace"`
	Name         string `json:"name"`
	Object       string `json:"object"`
	Team         string `json:"team"`
	// Declared is the team from the own labels of the object.
	Declared string `json:"-"`
	Risk     int    `json:"risk"`
	Exposed  bool   `json:"exposed"`
	// CriticalAsset is set if the finding is on something that the organization
	// depends on.
	CriticalAsset bool `json:"critical_asset"`
	// Signaled is set while a signal is about the same identity or workload.
	Signaled       bool      `json:"attack_signal"`
	Image          string    `json:"image,omitempty"`
	Package        string    `json:"package,omitempty"`
	FixAvailable   bool      `json:"fix_available"`
	KnownExploited bool      `json:"known_exploited"`
	CVSS           float64   `json:"cvss,omitempty"`
	EPSS           float64   `json:"epss,omitempty"`
	State          string    `json:"state"`
	FirstSeen      time.Time `json:"first_seen"`
	LastSeen       time.Time `json:"last_seen"`
	ResolvedAt     time.Time `json:"resolved_at,omitzero"`
	Reopened       int       `json:"reopened_count"`
	Version        int       `json:"version"`
	Triage
	// Scope is the namespace scope of the scan that last saw the finding.
	Scope []string `json:"-"`
	// Payload is the complete result from the scanner.
	Payload json.RawMessage `json:"details,omitempty"`
	// Cloud provenance columns. Empty on non-cloud scans.
	Provider      string `json:"provider,omitempty"`
	CloudAccount  string `json:"cloud_account,omitempty"`
	Region        string `json:"region,omitempty"`
	CloudPlatform string `json:"cloud_platform,omitempty"`
}

// Open reports whether the problem still counts.
func (finding Finding) Open() bool { return finding.State != StateResolved }

const findingColumns = `f.id, f.cluster_id, c.name, f.key, f.source, f.rule, f.title, f.severity, f.severity_rank, f.category, f.kind, f.namespace, f.name, f.object, f.team, f.risk, f.exposed, f.image, f.package, f.fix_available, f.exploited, f.cvss, f.epss, f.state, f.first_seen, f.last_seen, f.resolved_at, f.reopened_count, f.version, f.observed_scope, f.critical_asset, f.signaled, f.provider, f.cloud_account, f.region, f.cloud_platform, ` + triageColumns

const findingTables = ` FROM findings f JOIN clusters c ON c.id = f.cluster_id`

func scanFinding(rows *sql.Rows, extra ...any) (Finding, error) {
	var item Finding
	fields := []any{&item.ID, &item.ClusterID, &item.Cluster, &item.Key, &item.Source, &item.Rule, &item.Title, &item.Severity, &item.SeverityRank, &item.Category, &item.Kind, &item.Namespace, &item.Name, &item.Object, &item.Team, &item.Risk, &item.Exposed, &item.Image, &item.Package, &item.FixAvailable, &item.KnownExploited, &item.CVSS, &item.EPSS, &item.State, instant{&item.FirstSeen}, instant{&item.LastSeen}, instant{&item.ResolvedAt}, &item.Reopened, &item.Version, document{&item.Scope}, &item.CriticalAsset, &item.Signaled, &item.Provider, &item.CloudAccount, &item.Region, &item.CloudPlatform}
	tags := ""
	fields = append(append(fields, item.Triage.fields(&tags)...), extra...)
	if err := rows.Scan(fields...); err != nil {
		return item, err
	}
	item.Tags = splitTags(tags)
	if item.WorkingSeverity == "" {
		item.WorkingSeverity = item.Severity
	}
	return item, nil
}

// ClusterFindings returns every finding of a cluster, without its details.
func (tx *Tx) ClusterFindings(cluster string) ([]Finding, error) {
	var findings []Finding
	err := tx.query(func(rows *sql.Rows) error {
		item, err := scanFinding(rows)
		findings = append(findings, item)
		return err
	}, `SELECT `+findingColumns+findingTables+` WHERE f.cluster_id = ?`, cluster)
	return findings, err
}

// SaveFinding inserts or replaces the scanner's view of a finding.
func (tx *Tx) SaveFinding(item Finding) error {
	fixAt := time.Time{}
	if item.FixAvailable {
		fixAt = tx.Now
	}
	return tx.exec(`INSERT INTO findings (id, cluster_id, key, source, rule, title, severity, severity_rank, category, kind, namespace, name, object, team, risk, exposed, image, package, fix_available, exploited, cvss, epss, state, first_seen, last_seen, resolved_at, reopened_count, observed_scope, payload, fix_at, declared_team, provider, cloud_account, region, cloud_platform)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET title = excluded.title, severity = excluded.severity, severity_rank = excluded.severity_rank, category = excluded.category, object = excluded.object, team = excluded.team, risk = excluded.risk, exposed = excluded.exposed, image = excluded.image, package = excluded.package, fix_available = excluded.fix_available, exploited = excluded.exploited, cvss = excluded.cvss, epss = excluded.epss, state = excluded.state, last_seen = excluded.last_seen, resolved_at = excluded.resolved_at, reopened_count = excluded.reopened_count, observed_scope = excluded.observed_scope, payload = excluded.payload, declared_team = excluded.declared_team,
  provider = excluded.provider, cloud_account = excluded.cloud_account, region = excluded.region, cloud_platform = excluded.cloud_platform,
  fix_at = CASE WHEN excluded.fix_available THEN COALESCE(findings.fix_at, excluded.fix_at) END`,
		item.ID, item.ClusterID, item.Key, item.Source, item.Rule, item.Title, item.Severity, item.SeverityRank, item.Category, item.Kind, item.Namespace, item.Name, item.Object, item.Team, item.Risk, item.Exposed, item.Image, item.Package, item.FixAvailable, item.KnownExploited, item.CVSS, item.EPSS, item.State, millis(item.FirstSeen), millis(item.LastSeen), nullMillis(item.ResolvedAt), item.Reopened, list(item.Scope), []byte(item.Payload), nullMillis(fixAt), item.Declared, item.Provider, item.CloudAccount, item.Region, item.CloudPlatform)
}

// SetFindingState changes only the state, when a scan did not see the finding.
func (tx *Tx) SetFindingState(id, state string, resolvedAt time.Time) error {
	return tx.exec(`UPDATE findings SET state = ?, resolved_at = ? WHERE id = ?`, state, nullMillis(resolvedAt), id)
}

// OpenPeriod marks the start of a period in which the finding is open. The
// baseline is what the first scan of a cluster finds.
func (tx *Tx) OpenPeriod(finding string, baseline bool) error {
	return tx.exec(`INSERT INTO finding_periods (finding_id, opened_at, baseline) VALUES (?, ?, ?) ON CONFLICT DO UPDATE SET closed_at = NULL`, finding, millis(tx.Now), baseline)
}

// ClosePeriod ends the open period of a finding.
func (tx *Tx) ClosePeriod(finding string) error {
	return tx.exec(`UPDATE finding_periods SET closed_at = ? WHERE finding_id = ? AND closed_at IS NULL`, millis(tx.Now), finding)
}

// FindingEvent is one step in the life of a finding.
type FindingEvent struct {
	ID        int64     `json:"id"`
	FindingID string    `json:"finding_id"`
	ScanID    int64     `json:"scan_id,omitempty"`
	Type      string    `json:"type"`
	At        time.Time `json:"at"`
	Actor     string    `json:"actor,omitempty"`
	Before    string    `json:"before,omitempty"`
	After     string    `json:"after,omitempty"`
}

// AddFindingEvent records an event at the time of the transaction.
func (tx *Tx) AddFindingEvent(event FindingEvent) error {
	var scan any
	if event.ScanID != 0 {
		scan = event.ScanID
	}
	return tx.exec(`INSERT INTO finding_events (finding_id, scan_id, type, at, actor, before, after) VALUES (?, ?, ?, ?, ?, ?, ?)`, event.FindingID, scan, event.Type, millis(tx.Now), event.Actor, event.Before, event.After)
}

// FindingEvents returns the timeline of a finding, oldest first.
func (store *Store) FindingEvents(ctx context.Context, id string) ([]FindingEvent, error) {
	var events []FindingEvent
	err := store.query(ctx, func(rows *sql.Rows) error {
		event := FindingEvent{FindingID: id}
		if err := rows.Scan(&event.ID, &event.ScanID, &event.Type, instant{&event.At}, &event.Actor, &event.Before, &event.After); err != nil {
			return err
		}
		events = append(events, event)
		return nil
	}, `SELECT id, COALESCE(scan_id, 0), type, at, actor, before, after FROM finding_events WHERE finding_id = ? ORDER BY id`, id)
	return events, err
}

// Access limits the findings that a person can see. The zero value sees none.
type Access struct {
	// All shows everything, including objects without a namespace.
	All bool
	// Grants are alternatives. A finding is visible if one of them matches.
	Grants []Grant
}

// Everything is the access of KubeHunt itself and of people without a scope.
var Everything = Access{All: true}

// Grant allows namespaces and teams. An empty list allows every value.
type Grant struct {
	Namespaces []string
	Teams      []string
}

// Allows applies the same rule as the SQL condition.
func (access Access) Allows(namespace, team string) bool {
	if access.All {
		return true
	}
	for _, grant := range access.Grants {
		if (len(grant.Namespaces) == 0 || slices.Contains(grant.Namespaces, namespace)) && (len(grant.Teams) == 0 || slices.Contains(grant.Teams, team)) {
			return true
		}
	}
	return false
}

func (conditions *conditions) access(access Access, namespace, team string) {
	if access.All {
		return
	}
	alternatives := []string{"0"}
	var arguments []any
	for _, grant := range access.Grants {
		var part conditionsPart
		part.in(namespace, grant.Namespaces)
		part.in(team, grant.Teams)
		if len(part.expressions) == 0 {
			return
		}
		alternatives = append(alternatives, part.all())
		arguments = append(arguments, part.arguments...)
	}
	conditions.add(either(alternatives), arguments...)
}
