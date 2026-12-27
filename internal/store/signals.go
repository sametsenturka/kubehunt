package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sametsenturka/kubehunt/internal/query"
)

// AuditEvent is what KubeHunt keeps of a request to the Kubernetes API. It never
// has a part of the content.
type AuditEvent struct {
	At     time.Time `json:"at"`
	User   string    `json:"user"`
	Groups []string  `json:"groups,omitempty"`
	// As is the identity that the user took on.
	As          string `json:"impersonated_user,omitempty"`
	Verb        string `json:"verb"`
	APIGroup    string `json:"api_group,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Subresource string `json:"subresource,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Name        string `json:"name,omitempty"`
	// Path is set for requests that are not about a resource.
	Path    string `json:"path,omitempty"`
	Code    int    `json:"response_code"`
	Address string `json:"source_address,omitempty"`
	Agent   string `json:"user_agent,omitempty"`
	// Detail is what a rule saw in the request.
	Detail string `json:"detail,omitempty"`
}

// What a request was about, such as pods/exec.
func (event AuditEvent) What() string {
	if event.Resource == "" {
		return event.Path
	}
	if event.Subresource != "" {
		return event.Resource + "/" + event.Subresource
	}
	return event.Resource
}

// Where is the namespace and the name of the object.
func (event AuditEvent) Where() string {
	switch {
	case event.Namespace == "":
		return event.Name
	case event.Name == "":
		return event.Namespace
	}
	return event.Namespace + "/" + event.Name
}

// Outcomes of requests.
const (
	RequestAllowed = "allowed"
	RequestDenied  = "denied"
	RequestFailed  = "failed"
)

// Outcome sums up the response code.
func (event AuditEvent) Outcome() string {
	switch {
	case event.Code == 401 || event.Code == 403:
		return RequestDenied
	case event.Code >= 100 && event.Code < 400:
		return RequestAllowed
	}
	return RequestFailed
}

// AuditLog is the stream of events of one cluster.
type AuditLog struct {
	ID        int64     `json:"-"`
	ClusterID string    `json:"cluster_id"`
	Cluster   string    `json:"cluster"`
	FirstAt   time.Time `json:"first_event_at"`
	LastAt    time.Time `json:"last_event_at"`
	HeardAt   time.Time `json:"last_received_at"`
	Accepted  int64     `json:"accepted"`
	Refused   int64     `json:"refused"`
	Outdated  int64     `json:"outdated"`
	Broken    int64     `json:"broken"`
	// Blind lists the resources that arrive without the content that rules need.
	Blind  []string        `json:"without_content"`
	Place  json.RawMessage `json:"-"`
	Silent bool            `json:"silent"`
}

const auditLogColumns = `SELECT l.id, l.cluster_id, c.name, l.first_at, l.last_at, l.heard_at, l.accepted, l.refused, l.outdated, l.broken, l.blind, l.place, l.silent FROM audit_logs l JOIN clusters c ON c.id = l.cluster_id`

func auditLogs(query reader, tail string, arguments ...any) ([]AuditLog, error) {
	items := []AuditLog{}
	err := query(func(rows *sql.Rows) error {
		var item AuditLog
		var place string
		err := rows.Scan(&item.ID, &item.ClusterID, &item.Cluster, instant{&item.FirstAt}, instant{&item.LastAt}, instant{&item.HeardAt}, &item.Accepted, &item.Refused, &item.Outdated, &item.Broken, document{&item.Blind}, &place, &item.Silent)
		item.Place = json.RawMessage(place)
		items = append(items, item)
		return err
	}, auditLogColumns+tail, arguments...)
	return items, err
}

// AuditLogs returns the streams, of one cluster or of all.
func (store *Store) AuditLogs(ctx context.Context, cluster string) ([]AuditLog, error) {
	return auditLogs(store.reader(ctx), ` WHERE ? = '' OR l.cluster_id = ? ORDER BY c.name`, cluster, cluster)
}

// AuditLog returns the stream of a cluster, and starts it with the first event.
func (tx *Tx) AuditLog(cluster string, first time.Time) (AuditLog, error) {
	if err := tx.exec(`INSERT INTO audit_logs (cluster_id, first_at, last_at, heard_at) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`, cluster, millis(first), millis(first), millis(tx.Now)); err != nil {
		return AuditLog{}, err
	}
	return only(auditLogs(tx.query, ` WHERE l.cluster_id = ?`, cluster))
}

// SaveAuditLog stores the counters and the place of a stream.
func (tx *Tx) SaveAuditLog(item AuditLog) error {
	return tx.exec(`UPDATE audit_logs SET first_at = ?, last_at = ?, heard_at = ?, accepted = ?, refused = ?, outdated = ?, broken = ?, blind = ?, place = ?, silent = ? WHERE id = ?`,
		millis(item.FirstAt), millis(item.LastAt), millis(item.HeardAt), item.Accepted, item.Refused, item.Outdated, item.Broken, list(item.Blind), string(item.Place), item.Silent, item.ID)
}

// SeeAuditEvent reports whether an event is new, and remembers it.
func (tx *Tx) SeeAuditEvent(log int64, id []byte, at time.Time) (bool, error) {
	count, err := tx.changed(`INSERT INTO audit_seen (log_id, id, at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, log, id, millis(at))
	return count > 0, err
}

// AuditHour counts equal requests within an hour.
type AuditHour struct {
	Hour      time.Time `json:"hour"`
	Identity  string    `json:"identity"`
	Verb      string    `json:"verb"`
	Resource  string    `json:"resource"`
	Namespace string    `json:"namespace"`
	Outcome   string    `json:"outcome"`
}

func (tx *Tx) CountAuditEvents(log int64, item AuditHour, count int) error {
	return tx.exec(`INSERT INTO audit_hours (log_id, hour, identity, verb, resource, namespace, outcome, count) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET count = count + excluded.count`,
		log, millis(item.Hour), item.Identity, item.Verb, item.Resource, item.Namespace, item.Outcome, count)
}

// SeeAuditValue remembers a value of a rule, and reports whether it is new.
func (tx *Tx) SeeAuditValue(log int64, rule, value string, at time.Time) (bool, error) {
	count, err := tx.changed(`INSERT INTO audit_values (log_id, rule, value, first_at, last_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, log, rule, value, millis(at), millis(at))
	if err != nil || count > 0 {
		return count > 0, err
	}
	// One write in an hour is enough to know that a value is still in use.
	return false, tx.exec(`UPDATE audit_values SET last_at = ? WHERE log_id = ? AND rule = ? AND value = ? AND last_at < ?`, millis(at), log, rule, value, millis(at.Add(-time.Hour)))
}

// AuditMark is an event that a rule with a limit counts.
type AuditMark struct {
	AuditEvent
	// Value is what makes the event different from the others.
	Value string `json:"value"`
	// Told is set after the event became part of a signal.
	Told bool `json:"told,omitempty"`
}

// AuditMarks returns the last events that a rule with a limit counts.
func (tx *Tx) AuditMarks(log int64, rule, identity string) ([]AuditMark, error) {
	var marks []AuditMark
	err := tx.one(`SELECT marks FROM audit_windows WHERE log_id = ? AND rule = ? AND identity = ?`, []any{log, rule, identity}, document{&marks})
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return marks, err
}

func (tx *Tx) SaveAuditMarks(log int64, rule, identity string, marks []AuditMark, at time.Time) error {
	return tx.exec(`INSERT INTO audit_windows (log_id, rule, identity, marks, last_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET marks = excluded.marks, last_at = excluded.last_at`, log, rule, identity, encode(marks), millis(at))
}

// Statuses of signals.
const (
	SignalOpen   = "open"
	SignalReview = "review"
	SignalClosed = "closed"
)

// SignalStatuses lists the statuses in the order of the work.
var SignalStatuses = []string{SignalOpen, SignalReview, SignalClosed}

// Why a person closed a signal.
var SignalReasons = []string{"attack", "expected", "test", "other"}

// Types of signal changes.
const (
	SignalOpened  = "opened"
	SignalChanged = "changed"
	SignalEnded   = "closed"
)

// AuditSignal is a sign of an attack: one rule and one identity within an hour.
type AuditSignal struct {
	ID        int64     `json:"id"`
	ClusterID string    `json:"cluster_id"`
	Cluster   string    `json:"cluster"`
	Rule      string    `json:"rule"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	Rank      int       `json:"-"`
	Identity  string    `json:"identity"`
	Address   string    `json:"source_address"`
	Detail    string    `json:"detail"`
	FirstAt   time.Time `json:"first_event_at"`
	LastAt    time.Time `json:"last_event_at"`
	Count     int       `json:"events"`
	Objects   []string  `json:"assets"`
	Status    string    `json:"status"`
	Reason    string    `json:"reason,omitempty"`
	Note      string    `json:"note,omitempty"`
	DecidedBy string    `json:"decided_by,omitempty"`
	DecidedAt time.Time `json:"decided_at,omitzero"`
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
}

const (
	signalColumns = `g.id, g.cluster_id, c.name, g.rule, g.title, g.severity, g.severity_rank, g.identity, g.address, g.detail, g.first_at, g.last_at, g.count, g.objects, g.status, g.reason, g.note, g.decided_by, g.decided_at, g.version, g.created_at`
	signalTables  = ` FROM signals g JOIN clusters c ON c.id = g.cluster_id`
)

func (item *AuditSignal) targets() []any {
	return []any{&item.ID, &item.ClusterID, &item.Cluster, &item.Rule, &item.Title, &item.Severity, &item.Rank, &item.Identity, &item.Address, &item.Detail, instant{&item.FirstAt}, instant{&item.LastAt}, &item.Count, document{&item.Objects}, &item.Status, &item.Reason, &item.Note, &item.DecidedBy, instant{&item.DecidedAt}, &item.Version, instant{&item.CreatedAt}}
}

func signalRows(query reader, statement string, arguments ...any) ([]AuditSignal, error) {
	items := []AuditSignal{}
	err := query(func(rows *sql.Rows) error {
		var item AuditSignal
		err := rows.Scan(item.targets()...)
		items = append(items, item)
		return err
	}, statement, arguments...)
	return items, err
}

// SignalSchema lists the fields of signals.
var SignalSchema = &query.Schema{
	Name: "signals",
	Text: []string{"g.title", "g.identity", "g.detail", "g.address", "g.rule"},
	Fields: []query.Field{
		{Name: "severity", Label: "Severity", Help: "How serious the rule rates the sign.", Type: query.Severity, Column: "g.severity", RankColumn: "g.severity_rank", SortColumn: "g.severity_rank", Facet: true, Sort: true, Values: severityNames},
		{Name: "status", Label: "Status", Help: "How far the work on the signal is.", Column: "g.status", Facet: true, Values: SignalStatuses},
		{Name: "rule", Label: "Rule", Help: "The ID of the detection.", Column: "g.rule", Facet: true, Sort: true},
		{Name: "identity", Label: "Identity", Help: "The user or service account that sent the requests.", Column: "g.identity", Facet: true, Sort: true},
		{Name: "address", Label: "Source address", Help: "Where the last request came from.", Column: "g.address", Facet: true},
		{Name: "cluster", Label: "Cluster", Help: "The name of the cluster.", Column: "c.name", Facet: true, Sort: true},
		{Name: "reason", Label: "Reason", Help: "Why someone closed the signal.", Column: "g.reason", Group: true, Values: SignalReasons},
		{Name: "asset", Label: "Asset", Help: "An asset that the signal is about, such as ServiceAccount/shop/web.", Column: "o.value", Within: `EXISTS (SELECT 1 FROM json_each(g.objects) o WHERE %s)`},
		{Name: "events", Label: "Events", Help: "How many events are in the signal.", Type: query.Number, Column: "g.count", Sort: true},
		{Name: "first_event", Label: "First event", Help: "When the first event happened.", Type: query.Time, Column: "g.first_at", Sort: true},
		{Name: "last_event", Label: "Last event", Help: "When the last event happened.", Type: query.Time, Column: "g.last_at", Sort: true},
	},
}

// SignalQuery selects signals.
type SignalQuery struct {
	Query   query.Query
	Cluster string
	// Since leaves out signals whose last event is older.
	Since time.Time
	Now   time.Time
}

func (selection SignalQuery) conditions() conditions {
	var conditions conditions
	if selection.Cluster != "" {
		conditions.add("g.cluster_id = ?", selection.Cluster)
	}
	if !selection.Since.IsZero() {
		conditions.add("g.last_at >= ?", millis(selection.Since))
	}
	if !selection.Query.Empty() {
		expression, arguments := selection.Query.SQL(selection.Now)
		conditions.add(expression, arguments...)
	}
	return conditions
}

// Signals returns one page, and Before limits it to smaller IDs for the API.
func (store *Store) Signals(ctx context.Context, selection SignalQuery, page Page, before int64) ([]AuditSignal, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conditions := selection.conditions()
	column, direction := "g.id", " DESC"
	if field := SignalSchema.Field(page.Sort); field != nil && field.Sort {
		column = field.Column
		if field.SortColumn != "" {
			column = field.SortColumn
		}
	}
	if page.Ascending {
		direction = " ASC"
	}
	if before > 0 {
		conditions.add("g.id < ?", before)
	}
	where, arguments := conditions.where()
	return signalRows(store.reader(ctx), `SELECT `+signalColumns+signalTables+where+` ORDER BY `+column+direction+`, g.id DESC LIMIT ? OFFSET ?`, append(arguments, limit(page.Limit), page.Offset)...)
}

// SignalFacet counts the values of a field among the signals that match.
func (store *Store) SignalFacet(ctx context.Context, selection SignalQuery, name string) ([]Count, error) {
	field := SignalSchema.Field(name)
	if field == nil || !field.Facet {
		return nil, fmt.Errorf("the field %q has no facet: %w", name, ErrNotFound)
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	conditions := selection.conditions()
	where, arguments := conditions.where()
	counts, err := store.counts(ctx, `SELECT `+facetColumn(field)+`, COUNT(*) AS total`+signalTables+where+` GROUP BY 1 ORDER BY total DESC, 1 LIMIT ?`, append(arguments, facetValues)...)
	if len(field.Values) > 0 {
		slices.SortStableFunc(counts, func(left, right Count) int {
			return slices.Index(field.Values, left.Value) - slices.Index(field.Values, right.Value)
		})
	}
	return counts, err
}

func (store *Store) CountSignals(ctx context.Context, selection SignalQuery) (int, error) {
	conditions := selection.conditions()
	where, arguments := conditions.where()
	var count int
	return count, store.one(ctx, `SELECT COUNT(*)`+signalTables+where, arguments, &count)
}

// SignalTime is one signal in a chart.
type SignalTime struct {
	At       time.Time
	Severity string
}

func (store *Store) SignalTimes(ctx context.Context, selection SignalQuery, since time.Time) ([]SignalTime, error) {
	conditions := selection.conditions()
	conditions.add("g.first_at >= ?", millis(since))
	where, arguments := conditions.where()
	var items []SignalTime
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var item SignalTime
		err := rows.Scan(instant{&item.At}, &item.Severity)
		items = append(items, item)
		return err
	}, `SELECT g.first_at, g.severity`+signalTables+where+` LIMIT ?`, append(arguments, maxLimit)...)
}

// LastSignals tells when each rule last found something in the chosen clusters.
func (store *Store) LastSignals(ctx context.Context, cluster string) (map[string]time.Time, map[string]int, error) {
	last, counts := map[string]time.Time{}, map[string]int{}
	err := store.query(ctx, func(rows *sql.Rows) error {
		var rule string
		var at time.Time
		var count int
		err := rows.Scan(&rule, instant{&at}, &count)
		last[rule], counts[rule] = at, count
		return err
	}, `SELECT rule, MAX(last_at), COUNT(*) FROM signals WHERE ? = '' OR cluster_id = ? GROUP BY rule`, cluster, cluster)
	return last, counts, err
}

func (store *Store) Signal(ctx context.Context, id int64) (AuditSignal, error) {
	return only(signalRows(store.reader(ctx), `SELECT `+signalColumns+signalTables+` WHERE g.id = ?`, id))
}

func (tx *Tx) Signal(id int64) (AuditSignal, error) {
	return only(signalRows(tx.query, `SELECT `+signalColumns+signalTables+` WHERE g.id = ?`, id))
}

// SignalFor returns the signal that an event belongs to. A signal that somebody
// closed gets no event that happened after that.
func (tx *Tx) SignalFor(cluster, rule, identity string, at time.Time, window time.Duration) (AuditSignal, error) {
	return only(signalRows(tx.query, `SELECT `+signalColumns+signalTables+` WHERE g.cluster_id = ? AND g.rule = ? AND g.identity = ? AND g.first_at > ? AND g.first_at < ? AND (g.status <> 'closed' OR g.decided_at >= ?) ORDER BY g.first_at DESC LIMIT 1`,
		cluster, rule, identity, millis(at.Add(-window)), millis(at.Add(window)), millis(at)))
}

func (tx *Tx) CreateSignal(item AuditSignal) (int64, error) {
	id, err := tx.insert(`INSERT INTO signals (cluster_id, rule, title, severity, severity_rank, identity, address, detail, first_at, last_at, count, objects, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.ClusterID, item.Rule, item.Title, item.Severity, item.Rank, item.Identity, item.Address, item.Detail, millis(item.FirstAt), millis(item.LastAt), item.Count, list(item.Objects), millis(tx.Now))
	if err != nil {
		return 0, err
	}
	return id, tx.signalChange(id, SignalOpened, "")
}

// GrowSignal stores more events of a signal. The decision of a person stays.
func (tx *Tx) GrowSignal(item AuditSignal) error {
	return tx.exec(`UPDATE signals SET address = ?, detail = ?, first_at = ?, last_at = ?, count = ?, objects = ? WHERE id = ?`, item.Address, item.Detail, millis(item.FirstAt), millis(item.LastAt), item.Count, list(item.Objects), item.ID)
}

func (tx *Tx) signalChange(id int64, kind, actor string) error {
	return tx.exec(`INSERT INTO signal_changes (signal_id, type, at, actor) VALUES (?, ?, ?, ?)`, id, kind, millis(tx.Now), actor)
}

// AddSignalEvent keeps an event of a signal, up to a number.
func (tx *Tx) AddSignalEvent(signal int64, event AuditEvent, most int) error {
	return tx.exec(`INSERT INTO signal_events (signal_id, at, event) SELECT ?, ?, ? WHERE (SELECT COUNT(*) FROM signal_events WHERE signal_id = ?) < ?`, signal, millis(event.At), encode(event), signal, most)
}

func (store *Store) SignalEvents(ctx context.Context, signal int64) ([]AuditEvent, error) {
	items := []AuditEvent{}
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var item AuditEvent
		err := rows.Scan(document{&item})
		items = append(items, item)
		return err
	}, `SELECT event FROM signal_events WHERE signal_id = ? ORDER BY at DESC, id DESC`, signal)
}

// DecideSignal stores the decision of a person, if nobody was faster.
func (tx *Tx) DecideSignal(id int64, version int, status, reason, note, actor string) error {
	if err := expect(tx.changed(`UPDATE signals SET status = ?, reason = ?, note = ?, decided_by = ?, decided_at = ?, version = version + 1 WHERE id = ? AND version = ?`, status, reason, note, actor, millis(tx.Now), id, version)); err != nil {
		return err
	}
	kind := SignalChanged
	if status == SignalClosed {
		kind = SignalEnded
	}
	return tx.signalChange(id, kind, actor)
}

// RefreshSignaled repeats on each finding whether a signal that nobody closed
// is about the same identity or workload, so that a query can use it.
func (tx *Tx) RefreshSignaled(cluster string) error {
	const about = `(SELECT o.value FROM signals g, json_each(g.objects) o WHERE g.cluster_id = ? AND g.status <> 'closed')`
	const signaled = `(state <> 'resolved' AND EXISTS (SELECT 1 FROM entity_findings l JOIN entities e ON e.id = l.entity_id WHERE l.finding_id = findings.id AND e.object IN ` + about + `))`
	return tx.exec(`UPDATE findings SET signaled = `+signaled+` WHERE cluster_id = ? AND signaled <> `+signaled, cluster, cluster, cluster)
}

// RunningAs returns the workloads that use a service account.
func (tx *Tx) RunningAs(cluster, account string) ([]string, error) {
	var objects []string
	return objects, tx.query(func(rows *sql.Rows) error {
		var object string
		err := rows.Scan(&object)
		objects = append(objects, object)
		return err
	}, `SELECT w.object FROM entity_relations r JOIN entities s ON s.id = r.to_id JOIN entities w ON w.id = r.from_id WHERE r.type = ? AND s.cluster_id = ? AND s.object = ? ORDER BY w.object LIMIT 50`, RelationRunsAs, cluster, account)
}

// OwnerOfPod guesses the workload of a pod, whose name starts with the name of
// its workload.
func (tx *Tx) OwnerOfPod(cluster, namespace, name string) (string, error) {
	var object string
	err := tx.one(`SELECT object FROM entities WHERE cluster_id = ? AND namespace = ? AND gone_at IS NULL AND kind IN ('Pod', 'Deployment', 'StatefulSet', 'DaemonSet', 'Job', 'CronJob', 'ReplicaSet', 'ReplicationController') AND (name = ? OR substr(?, 1, length(name) + 1) = name || '-') ORDER BY length(name) DESC LIMIT 1`, []any{cluster, namespace, name, name}, &object)
	if errors.Is(err, ErrNotFound) {
		return "", nil
	}
	return object, err
}

// Activity adds up what an identity did in a cluster.
type Activity struct {
	AuditHour
	Count int `json:"count"`
}

// AuditActivity returns the requests of an identity since a time, the most
// frequent first. Hour is the last hour with such a request.
func (store *Store) AuditActivity(ctx context.Context, cluster, identity string, since time.Time, count int) ([]Activity, error) {
	items := []Activity{}
	return items, store.query(ctx, func(rows *sql.Rows) error {
		item := Activity{AuditHour: AuditHour{Identity: identity}}
		err := rows.Scan(&item.Verb, &item.Resource, &item.Namespace, &item.Outcome, instant{&item.Hour}, &item.Count)
		items = append(items, item)
		return err
	}, `SELECT h.verb, h.resource, h.namespace, h.outcome, MAX(h.hour), SUM(h.count) AS total FROM audit_hours h JOIN audit_logs l ON l.id = h.log_id WHERE l.cluster_id = ? AND h.identity = ? AND h.hour >= ? GROUP BY 1, 2, 3, 4 ORDER BY total DESC, 1, 2, 3 LIMIT ?`, cluster, identity, millis(since), limit(count))
}

// HourCount is the number of requests in an hour with one outcome.
type HourCount struct {
	Hour    time.Time
	Outcome string
	Count   int
}

// AuditHours returns the requests of each hour. An empty identity means all.
func (store *Store) AuditHours(ctx context.Context, cluster, identity string, since time.Time) ([]HourCount, error) {
	var items []HourCount
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var item HourCount
		err := rows.Scan(instant{&item.Hour}, &item.Outcome, &item.Count)
		items = append(items, item)
		return err
	}, `SELECT h.hour, h.outcome, SUM(h.count) FROM audit_hours h JOIN audit_logs l ON l.id = h.log_id WHERE (? = '' OR l.cluster_id = ?) AND (? = '' OR h.identity = ?) AND h.hour >= ? GROUP BY 1, 2 ORDER BY 1`, cluster, cluster, identity, identity, millis(since))
}

// SignalException is a list of identities whose work is normal.
type SignalException struct {
	ID         int64    `json:"id"`
	Name       string   `json:"name"`
	Identities []string `json:"identities"`
	// Rules limits the exception. Empty means every rule.
	Rules   []string  `json:"rules"`
	Enabled bool      `json:"enabled"`
	Builtin bool      `json:"builtin"`
	Version int       `json:"version"`
	Author  string    `json:"author"`
	Updated time.Time `json:"updated_at,omitzero"`
}

func signalExceptions(query reader) ([]SignalException, error) {
	items := []SignalException{}
	return items, query(func(rows *sql.Rows) error {
		var item SignalException
		err := rows.Scan(&item.ID, &item.Name, document{&item.Identities}, document{&item.Rules}, &item.Enabled, &item.Builtin, &item.Version, &item.Author, instant{&item.Updated})
		items = append(items, item)
		return err
	}, `SELECT id, name, identities, rules, enabled, builtin, version, author, NULLIF(updated_at, 0) FROM signal_exceptions ORDER BY id`)
}

func (store *Store) SignalExceptions(ctx context.Context) ([]SignalException, error) {
	return signalExceptions(store.reader(ctx))
}

func (tx *Tx) SignalExceptions() ([]SignalException, error) { return signalExceptions(tx.query) }

// SaveSignalException adds an exception, or changes it if nobody was faster.
func (tx *Tx) SaveSignalException(item SignalException) (int64, error) {
	if item.ID == 0 {
		return tx.insert(`INSERT INTO signal_exceptions (name, identities, rules, enabled, author, updated_at) VALUES (?, ?, ?, ?, ?, ?)`, item.Name, list(item.Identities), list(item.Rules), item.Enabled, item.Author, millis(tx.Now))
	}
	return item.ID, expect(tx.changed(`UPDATE signal_exceptions SET name = ?, identities = ?, rules = ?, enabled = ?, author = ?, updated_at = ?, version = version + 1 WHERE id = ? AND version = ?`, item.Name, list(item.Identities), list(item.Rules), item.Enabled, item.Author, millis(tx.Now), item.ID, item.Version))
}

func (tx *Tx) DeleteSignalException(id int64, version int) error {
	return expect(tx.changed(`DELETE FROM signal_exceptions WHERE id = ? AND version = ?`, id, version))
}

// SignalChange is what happened to a signal.
type SignalChange struct {
	ID     int64
	Type   string
	At     time.Time
	Actor  string
	Signal AuditSignal
}

// ChangedSignals returns the changes after a position.
func (store *Store) ChangedSignals(ctx context.Context, after int64, count int) ([]SignalChange, error) {
	var items []SignalChange
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var item SignalChange
		err := rows.Scan(append([]any{&item.ID, &item.Type, instant{&item.At}, &item.Actor}, item.Signal.targets()...)...)
		items = append(items, item)
		return err
	}, `SELECT h.id, h.type, h.at, h.actor, `+signalColumns+signalTables+` JOIN signal_changes h ON h.signal_id = g.id WHERE h.id > ? ORDER BY h.id LIMIT ?`, after, limit(count))
}

// LastSignalChange is the newest position.
func (store *Store) LastSignalChange(ctx context.Context) (int64, error) {
	var id int64
	return id, store.one(ctx, `SELECT COALESCE(MAX(id), 0) FROM signal_changes`, nil, &id)
}
