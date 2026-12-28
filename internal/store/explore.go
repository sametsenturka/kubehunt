package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/query"
)

const (
	facetValues  = 50
	queryTimeout = 5 * time.Second

	inPeriod = `EXISTS (SELECT 1 FROM finding_periods p WHERE p.finding_id = f.id AND %s)`
)

// ErrCursor means that a page cursor is damaged or belongs to another list.
var ErrCursor = errors.New("the cursor does not belong to this list")

var severityNames = []string{string(domain.SeverityCritical), string(domain.SeverityHigh), string(domain.SeverityMedium), string(domain.SeverityLow), string(domain.SeverityInfo)}

// FindingSchema lists the fields of findings. Lists, dashboards, help, and the
// API read this one list.
var FindingSchema = &query.Schema{
	Name: "findings",
	Text: []string{"f.title", "f.object", "f.rule", "f.package", "f.image"},
	Fields: []query.Field{
		{Name: "severity", Label: "Severity", Help: "How serious the rule rates the problem.", Type: query.Severity, Column: "f.severity", RankColumn: "f.severity_rank", SortColumn: "(f.severity_rank * 1000 + f.risk)", Facet: true, Sort: true, Values: severityNames},
		{Name: "source", Label: "Source", Help: "The module that found the problem.", Column: "f.source", Facet: true, Values: []string{SourcePosture, SourceVulnerability, SourcePath, SourceCode}},
		{Name: "state", Label: "State", Help: "What the last scan saw.", Column: "f.state", Facet: true, Values: []string{StateOpen, StateNotObserved, StateResolved}},
		{Name: "status", Label: "Status", Help: "How far the work on the finding is.", Column: "f.status", Facet: true, Sort: true, Decision: true, Values: Statuses},
		{Name: "assignee", Label: "Assignee", Help: "The person who works on the finding.", Column: "f.assignee", Facet: true, Sort: true, Decision: true},
		{Name: "target", Label: "Target", Help: "Where the finding stands against its due date.", Column: "f.due_state", Facet: true, Decision: true, Values: DueStates},
		{Name: "cluster", Label: "Cluster", Help: "The name of the cluster.", Column: "c.name", Facet: true, Sort: true},
		{Name: "provider", Label: "Cloud provider", Help: "The cloud provider of a cloud scan (aws, gcp, azure).", Column: "f.provider", Facet: true, Sort: true},
		{Name: "account", Label: "Cloud account", Help: "The cloud account ID, project, or subscription of the cluster.", Column: "f.cloud_account", Facet: true, Sort: true},
		{Name: "region", Label: "Cloud region", Help: "The cloud region or location of the cluster.", Column: "f.region", Facet: true, Sort: true},
		{Name: "cloud_platform", Label: "Cloud platform", Help: "The managed platform of the cluster, such as eks.", Column: "f.cloud_platform", Facet: true, Sort: true},
		{Name: "namespace", Label: "Namespace", Help: "The namespace of the object.", Column: "f.namespace", Facet: true, Sort: true},
		{Name: "team", Label: "Team", Help: "The owner from labels.", Column: "f.team", Facet: true, Sort: true},
		{Name: "category", Label: "OWASP category", Help: "The OWASP Kubernetes Top 10 category.", Column: "f.category", Facet: true, Sort: true},
		{Name: "kind", Label: "Kind", Help: "The Kubernetes kind of the object.", Column: "f.kind", Facet: true, Sort: true},
		{Name: "exposed", Label: "Internet exposed", Help: "Whether the workload can be reached from outside.", Type: query.Bool, Column: "f.exposed", Facet: true, Values: []string{"yes", "no"}},
		{Name: "critical_asset", Label: "Critical asset", Help: "Whether the finding is on an asset that the organization depends on.", Type: query.Bool, Column: "f.critical_asset", Facet: true, Values: []string{"yes", "no"}},
		{Name: "signal", Label: "Attack signal", Help: "Whether an open signal from the audit log is about the same identity or workload.", Type: query.Bool, Column: "f.signaled", Facet: true, Decision: true, Values: []string{"yes", "no"}},
		{Name: "exploited", Alias: "kev", Label: "Known exploited", Help: "Whether the vulnerability is in the KEV catalog.", Type: query.Bool, Column: "f.exploited", Facet: true, Values: []string{"yes", "no"}},
		{Name: "fix", Label: "Fix available", Help: "Whether a fixed package version exists.", Type: query.Bool, Column: "f.fix_available", Facet: true, Values: []string{"yes", "no"}},
		{Name: "rule", Label: "Rule", Help: "The rule or vulnerability ID.", Column: "f.rule", Facet: true, Sort: true},
		{Name: "title", Label: "Title", Help: "The title of the finding.", Column: "f.title", Sort: true},
		{Name: "name", Label: "Name", Help: "The name of the object.", Column: "f.name"},
		{Name: "object", Label: "Object", Help: "Kind, namespace, and name together.", Column: "f.object", Group: true, Sort: true},
		{Name: "image", Label: "Image", Help: "The container image.", Column: "f.image", Group: true},
		{Name: "package", Label: "Package", Help: "The vulnerable package.", Column: "f.package", Group: true},
		{Name: "risk", Label: "Risk", Help: "The contextual risk score from 0 to 100.", Type: query.Number, Column: "f.risk", Sort: true},
		{Name: "cvss", Label: "CVSS", Help: "The CVSS base score.", Type: query.Number, Column: "f.cvss", Sort: true},
		{Name: "epss", Label: "EPSS", Help: "The probability of exploitation in 30 days, from 0 to 1.", Type: query.Number, Column: "f.epss", Sort: true},
		{Name: "reopened", Label: "Times reopened", Help: "How often the finding came back.", Type: query.Number, Column: "f.reopened_count", Sort: true},
		{Name: "first_seen", Label: "First seen", Help: "When KubeHunt first saw the finding.", Type: query.Time, Column: "f.first_seen", Sort: true},
		{Name: "last_seen", Label: "Last seen", Help: "When a scan last saw the finding.", Type: query.Time, Column: "f.last_seen", Sort: true},
		{Name: "resolved_at", Label: "Resolved", Help: "When a scan proved that the problem is gone.", Type: query.Time, Column: "f.resolved_at", SortColumn: "COALESCE(f.resolved_at, 0)", Sort: true, Nullable: true},
		{Name: "opened", Label: "Opened during", Help: "New or returning findings in a period. What the first scan of a cluster found does not count as new.", Type: query.Time, Column: "p.opened_at", Within: `EXISTS (SELECT 1 FROM finding_periods p WHERE p.finding_id = f.id AND p.baseline = 0 AND %s)`},
		{Name: "came_back", Label: "Came back during", Help: "Findings that returned in a period after they had been resolved.", Type: query.Time, Column: "p.opened_at", Within: `EXISTS (SELECT 1 FROM finding_periods p WHERE p.finding_id = f.id AND p.opened_at > f.first_seen AND %s)`},
		{Name: "closed", Label: "Closed during", Help: "Findings that were resolved in a period, even if they came back later.", Type: query.Time, Column: "p.closed_at", Within: inPeriod},
		{Name: "open_at", Label: "Open at", Help: "Findings that were open at one point in time.", Type: query.Moment, Column: "p.opened_at", EndColumn: "p.closed_at", Within: inPeriod},
		{Name: "due", Label: "Due", Help: "When the finding should be fixed. Use +7d for the next seven days.", Type: query.Time, Column: "f.due_at", SortColumn: "COALESCE(-f.due_at, -9e15)", Sort: true, Nullable: true, Decision: true},
		{Name: "assigned_team", Label: "Assigned team", Help: "The team that works on the finding. The owner from labels is in team.", Column: "f.assigned_team", Group: true, Sort: true, Decision: true},
		{Name: "disposition", Label: "Disposition", Help: "What the investigation concluded.", Column: "f.disposition", Group: true, Decision: true, Values: Dispositions},
		{Name: "working_severity", Label: "Working severity", Help: "The severity after automation rules. The severity of the rule stays in severity.", Type: query.Severity, Column: workingSeverity, RankColumn: workingRank, SortColumn: "(" + workingRank + " * 1000 + f.risk)", Group: true, Sort: true, Values: severityNames},
		{Name: "tag", Label: "Tag", Help: "A tag from a person or an automation rule.", Column: "t.tag", Within: `EXISTS (SELECT 1 FROM finding_tags t WHERE t.finding_id = f.id AND %s)`},
		{Name: "asset", Label: "Asset", Help: "Everything that the finding counts on, such as Node/worker-1 or Namespace/shop.", Column: "e.object", Within: `EXISTS (SELECT 1 FROM entity_findings l JOIN entities e ON e.id = l.entity_id WHERE l.finding_id = f.id AND %s)`},
		{Name: "muted", Label: "Muted", Help: "Whether someone took the finding off the lists for a time.", Type: query.Bool, Column: "f.muted", Group: true, Decision: true, Values: []string{"yes", "no"}},
		{Name: "mute_reason", Label: "Mute reason", Help: "Why the finding is muted.", Column: "f.mute_reason", Group: true, Decision: true, Values: MuteReasons},
		{Name: "mute_until", Label: "Muted until", Help: "When the mute ends.", Type: query.Time, Column: "f.mute_until", Nullable: true, Decision: true},
		{Name: "inbox", Label: "Inbox", Help: "1 if a rule adds the finding to the inbox, and -1 if a rule removes it.", Type: query.Number, Column: "f.inbox", Hidden: true, Decision: true},
		{Name: "not_fixed", Label: "Not fixed", Help: "Whether the finding was marked as done, and a later scan still found it.", Type: query.Bool, Column: "f.not_fixed", Decision: true, Values: []string{"yes", "no"}},
		{Name: "id", Label: "ID", Help: "The lasting ID of the finding.", Column: "f.id"},
	},
}

// FindingQuery selects findings. Relative times and dates use the time zone of Now.
type FindingQuery struct {
	Query   query.Query
	Access  Access
	Cluster string
	// IDs limits the findings to a list. Nil means every finding.
	IDs []string
	Now time.Time
	// scans limits the findings to what these scans opened or reopened.
	scans []int64
}

func (selection FindingQuery) conditions() conditions {
	var conditions conditions
	conditions.access(selection.Access, "f.namespace", "f.team")
	if selection.Cluster != "" {
		conditions.add("f.cluster_id = ?", selection.Cluster)
	}
	if selection.IDs != nil {
		conditions.add("f.id IN (SELECT value FROM json_each(?))", list(selection.IDs))
	}
	if selection.scans != nil {
		conditions.add("f.id IN (SELECT finding_id FROM finding_events WHERE type IN ('opened', 'reopened') AND scan_id IN (SELECT value FROM json_each(?)))", encode(selection.scans))
	}
	if !selection.Query.Empty() {
		expression, arguments := selection.Query.SQL(selection.Now)
		conditions.add(expression, arguments...)
	}
	return conditions
}

// Page selects a part of a sorted list. After is the cursor of the page before.
type Page struct {
	Sort      string
	Ascending bool
	Limit     int
	Offset    int
	After     string
	// Details adds the complete scanner result to each finding.
	Details bool
}

type cursor struct {
	Sort      string `json:"s"`
	Ascending bool   `json:"a"`
	Value     any    `json:"v"`
	ID        string `json:"i"`
}

func (cursor cursor) encode() string {
	return base64.RawURLEncoding.EncodeToString([]byte(encode(cursor)))
}

// CountFindings returns the number of findings that match.
func (store *Store) CountFindings(ctx context.Context, selection FindingQuery) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conditions := selection.conditions()
	where, arguments := conditions.where()
	count := 0
	err := store.one(ctx, `SELECT COUNT(*)`+findingTables+where, arguments, &count)
	return count, err
}

// Findings returns one page and the cursor of the next one, if there is more.
func (store *Store) Findings(ctx context.Context, selection FindingQuery, page Page) ([]Finding, string, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	field := FindingSchema.Field(page.Sort)
	if field == nil || !field.Sort {
		field = FindingSchema.Field("severity")
	}
	column, direction, comparison := field.Column, " DESC", "<"
	if field.SortColumn != "" {
		column = field.SortColumn
	}
	if page.Ascending {
		direction, comparison = " ASC", ">"
	}
	conditions := selection.conditions()
	if page.After != "" {
		var after cursor
		data, err := base64.RawURLEncoding.DecodeString(page.After)
		if err != nil || json.Unmarshal(data, &after) != nil || after.Sort != field.Name || after.Ascending != page.Ascending {
			return nil, "", ErrCursor
		}
		conditions.add("("+column+", f.id) "+comparison+" (?, ?)", after.Value, after.ID)
	}
	where, arguments := conditions.where()
	size := limit(page.Limit)
	details := ""
	if page.Details {
		details = ", f.payload"
	}
	var findings []Finding
	var last, value any
	err := store.query(ctx, func(rows *sql.Rows) error {
		extra := []any{&value}
		var payload []byte
		if page.Details {
			extra = append(extra, &payload)
		}
		item, err := scanFinding(rows, extra...)
		item.Payload = payload
		if len(findings) < size {
			last = value
		}
		findings = append(findings, item)
		return err
	}, `SELECT `+findingColumns+`, `+column+details+findingTables+where+` ORDER BY `+column+direction+`, f.id`+direction+` LIMIT ? OFFSET ?`, append(arguments, size+1, page.Offset)...)
	if err != nil || len(findings) <= size {
		return findings, "", err
	}
	findings = findings[:size]
	return findings, cursor{field.Name, page.Ascending, last, findings[size-1].ID}.encode(), nil
}

// Finding returns one finding with its details, if the access allows it.
func (store *Store) Finding(ctx context.Context, id string, access Access) (Finding, error) {
	conditions := FindingQuery{Access: access}.conditions()
	conditions.add("f.id = ?", id)
	where, arguments := conditions.where()
	var result Finding
	err := store.query(ctx, func(rows *sql.Rows) (err error) {
		var payload []byte
		result, err = scanFinding(rows, &payload)
		result.Payload = payload
		return err
	}, `SELECT `+findingColumns+`, f.payload`+findingTables+where, arguments...)
	if err == nil && result.ID == "" {
		err = ErrNotFound
	}
	return result, err
}

// facetColumn returns the value of a field the way a person writes it.
func facetColumn(field *query.Field) string {
	if field.Type == query.Bool {
		return "CASE " + field.Column + " WHEN 1 THEN 'yes' ELSE 'no' END"
	}
	return field.Column
}

// FindingFacet counts the values of a field among the findings that match. The
// natural order wins over the count for fields such as severity.
func (store *Store) FindingFacet(ctx context.Context, selection FindingQuery, name string) ([]Count, error) {
	field := FindingSchema.Field(name)
	if field == nil || !field.Facet && !field.Groupable() {
		return nil, fmt.Errorf("the field %q has no facet: %w", name, ErrNotFound)
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conditions := selection.conditions()
	where, arguments := conditions.where()
	counts, err := store.counts(ctx, `SELECT `+facetColumn(field)+`, COUNT(*) AS total`+findingTables+where+` GROUP BY 1 ORDER BY total DESC, 1 LIMIT ?`, append(arguments, facetValues)...)
	if len(field.Values) > 0 {
		slices.SortStableFunc(counts, func(left, right Count) int {
			return slices.Index(field.Values, left.Value) - slices.Index(field.Values, right.Value)
		})
	}
	return counts, err
}

// RuleCount is the number of findings of a rule with one severity.
type RuleCount struct {
	Rule      string
	Severity  domain.Severity
	Exploited bool
	Count     int
}

// RuleCounts counts the findings that match by rule and severity.
func (store *Store) RuleCounts(ctx context.Context, selection FindingQuery) ([]RuleCount, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conditions := selection.conditions()
	where, arguments := conditions.where()
	var counts []RuleCount
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item RuleCount
		err := rows.Scan(&item.Rule, &item.Severity, &item.Exploited, &item.Count)
		counts = append(counts, item)
		return err
	}, `SELECT f.rule, f.severity, f.exploited, COUNT(*)`+findingTables+where+` GROUP BY 1, 2, 3 ORDER BY 1, 2, 3`, arguments...)
	return counts, err
}

// RuleTitles returns the title of each rule that has found something.
func (store *Store) RuleTitles(ctx context.Context) (map[string]string, error) {
	titles := map[string]string{}
	err := store.query(ctx, func(rows *sql.Rows) error {
		var rule, title string
		err := rows.Scan(&rule, &title)
		titles[rule] = title
		return err
	}, `SELECT rule, MAX(title) FROM findings WHERE source != ? GROUP BY rule`, SourceVulnerability)
	return titles, err
}

// Fact is one period in which a finding was open, for analytics. Groups holds
// the values of the requested fields.
type Fact struct {
	// Number counts the findings of one answer from 0. Two periods of the same
	// finding have the same number.
	Number    int
	Object    string
	Groups    []string
	Risk      int
	FirstSeen int64
	// Resolved is the time of the last resolution, or 0.
	Resolved int64
	Opened   int64
	// Baseline is set for what the first scan of a cluster found.
	Baseline bool
	// Closed is 0 while the period goes on.
	Closed int64
}

// FindingFacts returns the periods that touch the time from start on.
func (store *Store) FindingFacts(ctx context.Context, selection FindingQuery, fields []string, start time.Time) ([]Fact, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	columns := make([]string, len(fields))
	for index, name := range fields {
		field := FindingSchema.Field(name)
		if !field.Groupable() {
			return nil, fmt.Errorf("the field %q cannot group findings", name)
		}
		columns[index] = ", " + facetColumn(field)
	}
	conditions := selection.conditions()
	conditions.add("(d.closed_at IS NULL OR d.closed_at >= ?)", millis(start))
	where, arguments := conditions.where()
	var facts []Fact
	// Few distinct values repeat many times, so each is copied only once.
	names, numbers := map[string]string{}, map[int64]int{}
	keep := func(value sql.RawBytes) string {
		name, known := names[string(value)]
		if !known {
			name = string(value)
			names[name] = name
		}
		return name
	}
	var row int64
	var object sql.RawBytes
	values := make([]sql.RawBytes, len(fields))
	err := store.query(ctx, func(rows *sql.Rows) error {
		fact := Fact{Groups: make([]string, len(fields))}
		targets := []any{&row, &object, &fact.Risk, &fact.FirstSeen, &fact.Resolved, &fact.Opened, &fact.Baseline, &fact.Closed}
		for index := range values {
			targets = append(targets, &values[index])
		}
		if err := rows.Scan(targets...); err != nil {
			return err
		}
		fact.Object = keep(object)
		for index, value := range values {
			fact.Groups[index] = keep(value)
		}
		number, known := numbers[row]
		if !known {
			number = len(numbers)
			numbers[row] = number
		}
		fact.Number = number
		facts = append(facts, fact)
		return nil
	}, `SELECT f.rowid, f.cluster_id || ' ' || f.object, f.risk, f.first_seen, COALESCE(f.resolved_at, 0), d.opened_at, d.baseline, COALESCE(d.closed_at, 0)`+strings.Join(columns, "")+findingTables+` JOIN finding_periods d ON d.finding_id = f.id`+where, arguments...)
	return facts, err
}
