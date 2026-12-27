package web

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/schedule"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	defaultPage = 100
	maximumPage = 1000
)

// apiRoutes is version 1 of the API. It only ever gains fields and addresses.
// The file openapi.json describes it, and a test compares both.
var apiRoutes = []route{
	{http.MethodGet, "openapi.json", auth.Public, "", (*visit).apiDocument},
	{http.MethodGet, "clusters", auth.View, "", (*visit).apiClusters},
	{http.MethodGet, "findings", auth.View, "", (*visit).apiFindings},
	{http.MethodGet, "findings/{id}", auth.View, "", (*visit).apiFinding},
	{http.MethodGet, "scans", auth.View, "", (*visit).apiScans},
	{http.MethodPost, "scans", auth.Scan, "scan.start", (*visit).apiStartScan},
	{http.MethodGet, "scans/{id}", auth.View, "", (*visit).apiScan},
	{http.MethodGet, "changes", auth.View, "", (*visit).apiChanges},
	{http.MethodGet, "metrics", auth.View, "", (*visit).apiMetrics},
	{http.MethodGet, "analytics", auth.View, "", (*visit).apiAnalytics},
	{http.MethodGet, "dashboards", auth.View, "", (*visit).apiDashboards},
	{http.MethodPost, "dashboards", auth.Triage, "dashboard.create", (*visit).apiCreateDashboard},
	{http.MethodGet, "dashboards/{id}", auth.View, "", (*visit).apiDashboard},
	{http.MethodPut, "dashboards/{id}", auth.Triage, "dashboard.update", (*visit).apiUpdateDashboard},
	{http.MethodDelete, "dashboards/{id}", auth.Triage, "dashboard.delete", (*visit).apiDeleteDashboard},
	{http.MethodGet, "audit", auth.Audit, "", (*visit).apiAudit},
}

// list is one page of an API answer.
type list struct {
	Data any    `json:"data"`
	Next string `json:"next_cursor,omitempty"`
}

// known refuses misspelled parameters, which would otherwise return everything.
func (visit *visit) known(names ...string) error {
	for name := range visit.r.URL.Query() {
		if name != "cluster" && !slices.Contains(names, name) {
			return refuse(http.StatusBadRequest, "There is no parameter %q. This address knows: %s.", name, strings.Join(append(names, "cluster"), ", "))
		}
	}
	return nil
}

func (visit *visit) pageSize() (int, error) {
	text := visit.r.URL.Query().Get("limit")
	if text == "" {
		return defaultPage, nil
	}
	size, err := strconv.Atoi(text)
	if err != nil || size < 1 || size > maximumPage {
		return 0, refuse(http.StatusBadRequest, "The limit must be between 1 and %d.", maximumPage)
	}
	return size, nil
}

func (visit *visit) numberCursor() (int64, error) {
	text := visit.r.URL.Query().Get("cursor")
	if text == "" {
		return 0, nil
	}
	number, err := strconv.ParseInt(text, 10, 64)
	if err != nil || number <= 0 {
		return 0, store.ErrCursor
	}
	return number, nil
}

// recorder keeps an answer so that it can be repeated.
type recorder struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (recorder *recorder) WriteHeader(status int) {
	recorder.status = status
	recorder.ResponseWriter.WriteHeader(status)
}

func (recorder *recorder) Write(data []byte) (int, error) {
	recorder.body.Write(data)
	return recorder.ResponseWriter.Write(data)
}

// once lets a client repeat a request with the same Idempotency-Key. The second
// request gets the first answer and changes nothing.
func once(handle func(*visit) error) func(*visit) error {
	return func(visit *visit) error {
		name := visit.r.Header.Get("Idempotency-Key")
		if name == "" || visit.who.KeyID == 0 {
			return handle(visit)
		}
		if len(name) > 255 {
			return refuse(http.StatusBadRequest, "The Idempotency-Key can have at most 255 characters.")
		}
		body, err := io.ReadAll(visit.r.Body)
		if err != nil {
			return err
		}
		visit.r.Body = io.NopCloser(bytes.NewReader(body))
		sum := sha256.Sum256(append([]byte(visit.r.Method+" "+visit.r.URL.RequestURI()+"\n"), body...))
		visit.repeats.Lock()
		defer visit.repeats.Unlock()
		stored, err := visit.database.StoredResponse(visit.ctx(), visit.who.KeyID, name)
		if err != nil {
			return err
		}
		if stored != nil {
			if !bytes.Equal(stored.Fingerprint, sum[:]) {
				return refuse(http.StatusUnprocessableEntity, "This Idempotency-Key belongs to a different request.")
			}
			visit.w.Header().Set("Content-Type", stored.ContentType)
			visit.w.Header().Set("Idempotent-Replayed", "true")
			visit.w.WriteHeader(stored.Status)
			_, _ = visit.w.Write(stored.Body)
			return nil
		}
		record := &recorder{ResponseWriter: visit.w, status: http.StatusOK}
		visit.w = record
		if err := handle(visit); err != nil {
			return err
		}
		return visit.database.StoreResponse(visit.ctx(), visit.who.KeyID, name, store.Response{Fingerprint: sum[:], Status: record.status, ContentType: record.Header().Get("Content-Type"), Body: record.body.Bytes()})
	}
}

func (visit *visit) apiDocument() error {
	document, err := embeddedFiles.ReadFile("openapi.json")
	if err != nil {
		return err
	}
	visit.w.Header().Set("Content-Type", "application/json")
	_, _ = visit.w.Write(document)
	return nil
}

func (visit *visit) apiClusters() error {
	if err := visit.known(); err != nil {
		return err
	}
	type item struct {
		ID       string    `json:"id"`
		Name     string    `json:"name"`
		LastScan time.Time `json:"last_scan,omitzero"`
		Stale    bool      `json:"stale"`
		Scanning bool      `json:"scanning"`
	}
	schedules, err := visit.database.Schedules(visit.ctx())
	if err != nil {
		return err
	}
	items := []item{}
	for _, option := range visit.cluster.options {
		if option.ID == "" || !visit.cluster.All && option.Key != visit.cluster.Key {
			continue
		}
		single := *visit
		single.cluster = selection{option: option, options: visit.cluster.options}
		scans, err := single.lastScans()
		if err != nil {
			return err
		}
		entry := item{ID: option.ID, Name: option.Name}
		if len(scans) > 0 {
			entry.LastScan = scans[0].EndedAt
		}
		if option.target != nil {
			entry.Scanning, entry.Stale = option.target.snapshot().Scanning, visit.console.health(option.Key, entry.LastScan, schedules).Stale
		}
		items = append(items, entry)
	}
	return visit.json(http.StatusOK, list{Data: items})
}

func (visit *visit) apiSelection() (store.FindingQuery, error) {
	text := visit.r.URL.Query().Get("q")
	if !visit.r.URL.Query().Has("q") {
		text = openFindings.String()
	}
	parsed, err := query.Parse(store.FindingSchema, text)
	return store.FindingQuery{Query: parsed, Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}, err
}

func (visit *visit) apiFindings() error {
	if err := visit.known("q", "sort", "order", "limit", "cursor"); err != nil {
		return err
	}
	selection, err := visit.apiSelection()
	if err != nil {
		return err
	}
	size, err := visit.pageSize()
	if err != nil {
		return err
	}
	values := visit.r.URL.Query()
	page := store.Page{Sort: cmp.Or(values.Get("sort"), "severity"), Ascending: values.Get("order") == "asc", Limit: size, After: values.Get("cursor")}
	if field := store.FindingSchema.Field(page.Sort); field == nil || !field.Sort {
		return refuse(http.StatusBadRequest, "Findings cannot be sorted by %q.", page.Sort)
	}
	if order := values.Get("order"); !slices.Contains([]string{"", "asc", "desc"}, order) {
		return refuse(http.StatusBadRequest, `The order must be "asc" or "desc".`)
	}
	items, next, err := visit.database.Findings(visit.ctx(), selection, page)
	if err != nil {
		return err
	}
	for index := range items {
		items[index].Payload = nil
	}
	return visit.json(http.StatusOK, list{Data: append([]store.Finding{}, items...), Next: next})
}

func (visit *visit) apiFinding() error {
	if err := visit.known(); err != nil {
		return err
	}
	item, err := visit.database.Finding(visit.ctx(), visit.r.PathValue("id"), visit.access())
	if err != nil {
		return err
	}
	complete, err := visit.complete(item)
	if err != nil {
		return err
	}
	events, err := visit.database.FindingEvents(visit.ctx(), item.ID)
	if err != nil {
		return err
	}
	visit.w.Header().Set("ETag", etag(item.Version))
	return visit.json(http.StatusOK, struct {
		exportedFinding
		Events []store.FindingEvent `json:"events"`
	}{complete, append([]store.FindingEvent{}, events...)})
}

func etag(version int) string { return `"` + strconv.Itoa(version) + `"` }

// expectedVersion reads If-Match, which every change of a record needs.
func (visit *visit) expectedVersion() (int, error) {
	text := visit.r.Header.Get("If-Match")
	if text == "" {
		return 0, refuse(http.StatusPreconditionRequired, "Send the ETag of the record in the If-Match header, so that you do not overwrite the change of somebody else.")
	}
	version, err := strconv.Atoi(strings.Trim(strings.TrimPrefix(text, "W/"), `"`))
	if err != nil {
		return 0, refuse(http.StatusBadRequest, "The If-Match header is not an ETag of this API.")
	}
	return version, nil
}

func (visit *visit) apiScans() error {
	if err := visit.known("status", "limit", "cursor"); err != nil {
		return err
	}
	if err := visit.needsEverything(); err != nil {
		return err
	}
	size, err := visit.pageSize()
	if err != nil {
		return err
	}
	filter := visit.scanFilter()
	if filter.Before, err = visit.numberCursor(); err != nil {
		return err
	}
	if status := visit.r.URL.Query().Get("status"); status != "" {
		if !slices.Contains(scanStatuses, status) {
			return refuse(http.StatusBadRequest, "The status must be one of: %s.", strings.Join(scanStatuses, ", "))
		}
		filter.Statuses = []string{status}
	}
	filter.Limit = size + 1
	scans, err := visit.database.Scans(visit.ctx(), filter)
	if err != nil {
		return err
	}
	answer := list{Data: append([]store.Scan{}, scans[:min(len(scans), size)]...)}
	if len(scans) > size {
		answer.Next = strconv.FormatInt(scans[size-1].ID, 10)
	}
	return visit.json(http.StatusOK, answer)
}

func (visit *visit) apiScan() error {
	if err := visit.known(); err != nil {
		return err
	}
	if err := visit.needsEverything(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	scan, err := visit.database.Scan(visit.ctx(), id)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, scan)
}

func (visit *visit) apiStartScan() error {
	if err := visit.known(); err != nil {
		return err
	}
	if visit.cluster.target == nil {
		return refuse(http.StatusBadRequest, "Name one configured cluster with the cluster parameter.")
	}
	id, err := visit.startScan(visit.cluster.target)
	if errors.Is(err, schedule.ErrBusy) {
		return refuse(http.StatusConflict, "%s.", capitalize(err.Error()))
	} else if err != nil {
		return err
	}
	scan, err := visit.database.Scan(visit.ctx(), id)
	if err != nil {
		return err
	}
	visit.w.Header().Set("Location", apiPrefix+"scans/"+strconv.FormatInt(id, 10))
	return visit.json(http.StatusAccepted, scan)
}

func (visit *visit) apiChanges() error {
	if err := visit.known("since", "until", "object", "type", "area", "namespace", "limit", "cursor"); err != nil {
		return err
	}
	size, err := visit.pageSize()
	if err != nil {
		return err
	}
	offset, err := visit.numberCursor()
	if err != nil {
		return err
	}
	values := visit.r.URL.Query()
	filter := store.ChangeFilter{Access: visit.access(), Cluster: visit.cluster.filter(), Object: values.Get("object"), Types: values["type"], Areas: values["area"], Namespaces: values["namespace"], Limit: size + 1, Offset: int(offset)}
	for name, target := range map[string]*time.Time{"since": &filter.Since, "until": &filter.Until} {
		if text := values.Get(name); text != "" {
			if *target, err = time.Parse(time.RFC3339, text); err != nil {
				return refuse(http.StatusBadRequest, "The parameter %q needs a time such as 2026-01-31T12:00:00Z.", name)
			}
		}
	}
	items, err := visit.database.ResourceChanges(visit.ctx(), filter)
	if err != nil {
		return err
	}
	answer := list{Data: append([]store.ResourceChange{}, items[:min(len(items), size)]...)}
	if len(items) > size {
		answer.Next = strconv.Itoa(filter.Offset + size)
	}
	return visit.json(http.StatusOK, answer)
}

func (visit *visit) apiMetrics() error {
	if err := visit.known(); err != nil {
		return err
	}
	return visit.json(http.StatusOK, list{Data: analytics.Metrics})
}

// analysis is a question about numbers. The API and the tools for AI ask it.
type analysis struct {
	Metric string
	Query  string
	Groups []string
	// Range is the name of a span. From and To choose another one.
	Range, From, To   string
	Timeline, Compare bool
	Limit             int
}

type analysisAnswer struct {
	Metric  analytics.Metric   `json:"metric"`
	Range   analytics.Span     `json:"range"`
	Buckets []analytics.Bucket `json:"buckets,omitempty"`
	Series  []analytics.Series `json:"series,omitempty"`
	Rows    []analytics.Row    `json:"rows,omitempty"`
}

func (visit *visit) apiAnalytics() error {
	if err := visit.known("metric", "by", "q", "range", "from", "to", "timeline", "compare", "limit"); err != nil {
		return err
	}
	values := visit.r.URL.Query()
	question := analysis{
		Metric: values.Get("metric"), Query: values.Get("q"), Groups: values["by"], Range: values.Get("range"), From: values.Get("from"), To: values.Get("to"),
		Timeline: values.Get("timeline") == "true", Compare: values.Get("compare") == "true",
	}
	if values.Has("limit") {
		var err error
		if question.Limit, err = strconv.Atoi(values.Get("limit")); err != nil || question.Limit < 1 || question.Limit > 50 {
			return refuse(http.StatusBadRequest, "The limit must be between 1 and 50.")
		}
	}
	answer, err := visit.analyze(question)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, answer)
}

func (visit *visit) analyze(question analysis) (analysisAnswer, error) {
	var none analysisAnswer
	metric := analytics.FindMetric(question.Metric)
	if metric == nil {
		return none, refuse(http.StatusBadRequest, "There is no metric %q. The address %smetrics lists them.", question.Metric, apiPrefix)
	}
	if len(question.Groups) > 2 || len(question.Groups) > 1 && question.Timeline {
		return none, refuse(http.StatusBadRequest, "Choose at most two groups, or one for a timeline.")
	}
	for _, name := range question.Groups {
		if !store.FindingSchema.Field(name).Groupable() || !metric.Filtered() {
			return none, refuse(http.StatusBadRequest, "The metric %q cannot be grouped by %q.", metric.Name, name)
		}
	}
	filter, err := query.Parse(store.FindingSchema, question.Query)
	if err != nil {
		return none, err
	}
	span := analytics.NewSpan(question.Range, visit.now)
	if question.From != "" || question.To != "" {
		if span, err = analytics.CustomSpan(question.From, question.To, visit.now); err != nil {
			return none, refuse(http.StatusBadRequest, "%s.", capitalize(err.Error()))
		}
	} else if question.Range != "" && span.Name != question.Range {
		return none, refuse(http.StatusBadRequest, "There is no range %q.", question.Range)
	}
	engine := analytics.Engine{Store: visit.database, Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}
	request := analytics.Request{Metric: metric, Query: filter, Groups: question.Groups, Span: span, Limit: question.Limit, Compare: question.Compare}
	answer := analysisAnswer{Metric: *metric, Range: span}
	switch {
	case question.Timeline:
		answer.Buckets = span.Buckets
		answer.Series, err = engine.Timeline(visit.ctx(), request)
	case len(question.Groups) == 0:
		var total analytics.Row
		total, err = engine.Total(visit.ctx(), request)
		total.Keys = []string{}
		answer.Rows = []analytics.Row{total}
	default:
		answer.Rows, err = engine.Breakdown(visit.ctx(), request)
		if question.Limit > 0 {
			answer.Rows = answer.Rows[:min(len(answer.Rows), question.Limit)]
		}
	}
	return answer, err
}

func (visit *visit) apiDashboards() error {
	if err := visit.known(); err != nil {
		return err
	}
	items, err := visit.database.Dashboards(visit.ctx(), visit.who.UserID)
	if err != nil {
		return err
	}
	for index := range items {
		items[index].Definition = nil
	}
	return visit.json(http.StatusOK, list{Data: append([]store.Dashboard{}, items...)})
}

// apiBoard returns a dashboard that a person made.
func (visit *visit) apiBoard() (*board, error) {
	item, err := visit.board(visit.r.PathValue("id"))
	if err != nil {
		return nil, err
	}
	if item.Ready {
		return nil, store.ErrNotFound
	}
	return item, nil
}

func (visit *visit) sendBoard(status int, id string) error {
	item, err := visit.board(id)
	if err != nil {
		return err
	}
	visit.w.Header().Set("ETag", etag(item.Version))
	return visit.json(status, item.Updated)
}

func (visit *visit) apiDashboard() error {
	if err := visit.known(); err != nil {
		return err
	}
	item, err := visit.apiBoard()
	if err != nil {
		return err
	}
	return visit.sendBoard(http.StatusOK, item.Key)
}

type sentBoard struct {
	Definition json.RawMessage `json:"definition"`
	Shared     bool            `json:"shared"`
}

func (visit *visit) apiCreateDashboard() error {
	var sent sentBoard
	if err := visit.body(&sent); err != nil {
		return err
	}
	definition, err := parseBoard(sent.Definition)
	if err != nil {
		return err
	}
	id, err := visit.createBoard(definition, sent.Shared)
	if err != nil {
		return err
	}
	visit.w.Header().Set("Location", apiPrefix+"dashboards/"+strconv.FormatInt(id, 10))
	return visit.sendBoard(http.StatusCreated, strconv.FormatInt(id, 10))
}

func (visit *visit) apiUpdateDashboard() error {
	item, err := visit.apiBoard()
	if err != nil {
		return err
	}
	if !visit.editable(item) {
		return refuse(http.StatusForbidden, "Only the owner or an administrator can change this dashboard.")
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	var sent sentBoard
	if err := visit.body(&sent); err != nil {
		return err
	}
	definition, err := parseBoard(sent.Definition)
	if err != nil {
		return err
	}
	if _, err := visit.updateBoard(item, definition, version, sent.Shared); err != nil {
		return err
	}
	return visit.sendBoard(http.StatusOK, item.Key)
}

func (visit *visit) apiDeleteDashboard() error {
	item, err := visit.apiBoard()
	if err != nil {
		return err
	}
	if !visit.editable(item) {
		return refuse(http.StatusForbidden, "Only the owner or an administrator can delete this dashboard.")
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	if version != item.Version {
		return store.ErrConflict
	}
	if err := visit.change("dashboard", item.Key, store.Changes{"title": store.Change{Before: item.Definition.Title}}, func(tx *store.Tx) error { return tx.DeleteDashboard(item.ID) }); err != nil {
		return err
	}
	visit.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (visit *visit) apiAudit() error {
	if err := visit.known("actor", "action", "entity_type", "entity_id", "outcome", "since", "limit", "cursor"); err != nil {
		return err
	}
	size, err := visit.pageSize()
	if err != nil {
		return err
	}
	values := visit.r.URL.Query()
	filter := store.AuditFilter{Actors: values["actor"], Actions: values["action"], Entities: values["entity_type"], EntityID: values.Get("entity_id"), Outcomes: values["outcome"], Limit: size + 1}
	if filter.Before, err = visit.numberCursor(); err != nil {
		return err
	}
	if text := values.Get("since"); text != "" {
		if filter.From, err = time.Parse(time.RFC3339, text); err != nil {
			return refuse(http.StatusBadRequest, "The parameter %q needs a time such as 2026-01-31T12:00:00Z.", "since")
		}
	}
	events, err := visit.database.AuditEvents(visit.ctx(), filter)
	if err != nil {
		return err
	}
	type item struct {
		Seq        int64         `json:"seq"`
		At         time.Time     `json:"at"`
		ActorType  string        `json:"actor_type"`
		ActorID    string        `json:"actor_id"`
		Actor      string        `json:"actor"`
		Address    string        `json:"address,omitempty"`
		RequestID  string        `json:"request_id,omitempty"`
		Action     string        `json:"action"`
		EntityType string        `json:"entity_type"`
		EntityID   string        `json:"entity_id"`
		Outcome    string        `json:"outcome"`
		Changes    store.Changes `json:"changes,omitempty"`
		Hash       string        `json:"hash"`
		Previous   string        `json:"previous_hash"`
	}
	items := []item{}
	for _, event := range events[:min(len(events), size)] {
		items = append(items, item{event.Seq, event.At, event.Actor.Type, event.Actor.ID, event.Actor.Name, event.Actor.Address, event.Actor.RequestID, event.Action, event.EntityType, event.EntityID, event.Outcome, event.Changes, event.Hash, event.Previous})
	}
	answer := list{Data: items}
	if len(events) > size {
		answer.Next = strconv.FormatInt(events[size-1].Seq, 10)
	}
	return visit.json(http.StatusOK, answer)
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// handleMetrics writes counts in the Prometheus text format. It never names an
// object, because metrics systems often have many readers.
func (visit *visit) handleMetrics() error {
	var output bytes.Buffer
	family := func(name, help string) {
		fmt.Fprintf(&output, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
	}
	schedules, err := visit.database.Schedules(visit.ctx())
	if err != nil {
		return err
	}
	var open, times, failures bytes.Buffer
	for _, option := range visit.cluster.options {
		if option.ID == "" {
			continue
		}
		cluster := `"` + labelEscaper.Replace(option.Name) + `"`
		counts, err := visit.database.FindingFacet(visit.ctx(), store.FindingQuery{Query: openFindings, Access: visit.access(), Cluster: option.ID, Now: visit.now}, "severity")
		if err != nil {
			return err
		}
		for _, severity := range store.FindingSchema.Field("severity").Values {
			index := slices.IndexFunc(counts, func(count store.Count) bool { return count.Value == severity })
			number := 0
			if index >= 0 {
				number = counts[index].Count
			}
			fmt.Fprintf(&open, "kubehunt_findings_open{cluster=%s,severity=%q} %d\n", cluster, severity, number)
		}
		single := *visit
		single.cluster = selection{option: option, options: visit.cluster.options}
		scans, err := single.lastScans()
		if err != nil {
			return err
		}
		if len(scans) > 0 {
			fmt.Fprintf(&times, "kubehunt_last_successful_scan_timestamp_seconds{cluster=%s} %d\n", cluster, scans[0].EndedAt.Unix())
		}
		if option.target != nil {
			fmt.Fprintf(&failures, "kubehunt_scan_failures_in_a_row{cluster=%s} %d\n", cluster, visit.console.health(option.Key, time.Time{}, schedules).Failures)
		}
	}
	family("kubehunt_findings_open", "Open findings by severity.")
	output.Write(open.Bytes())
	family("kubehunt_last_successful_scan_timestamp_seconds", "End of the last successful scan.")
	output.Write(times.Bytes())
	family("kubehunt_scan_failures_in_a_row", "Scheduled scans that failed since the last success.")
	output.Write(failures.Bytes())
	visit.w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = visit.w.Write(output.Bytes())
	return nil
}
