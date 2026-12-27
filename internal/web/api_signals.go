package web

import (
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/detect"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const ingestPrefix = apiPrefix + "ingest/"

// signalRoutes are the addresses for audit logs and what KubeHunt finds in them.
var signalRoutes = []route{
	{http.MethodGet, "signals", auth.View, "", (*visit).apiSignals},
	{http.MethodGet, "signals/{id}", auth.View, "", (*visit).apiSignal},
	{http.MethodPost, "signals/{id}/status", auth.Triage, "signal.decide", (*visit).apiDecideSignal},
	{http.MethodGet, "detections", auth.View, "", (*visit).apiDetections},
	{http.MethodGet, "audit-logs", auth.View, "", (*visit).apiAuditLogs},
	{http.MethodGet, "signal-exceptions", auth.View, "", (*visit).apiSignalExceptions},
	{http.MethodPost, "signal-exceptions", auth.Configure, "signal_exception.create", (*visit).apiCreateSignalException},
	{http.MethodPut, "signal-exceptions/{id}", auth.Configure, "signal_exception.update", (*visit).apiUpdateSignalException},
	{http.MethodDelete, "signal-exceptions/{id}", auth.Configure, "signal_exception.delete", (*visit).apiDeleteSignalException},
	{http.MethodPost, "ingest/audit", auth.Ingest, "audit_log.ingest", (*visit).apiIngest},
	{http.MethodPost, "ingest/audit/{target}", auth.Ingest, "audit_log.ingest", (*visit).apiIngest},
}

func (visit *visit) apiSignals() error {
	if err := visit.whole("q", "sort", "order", "limit", "cursor"); err != nil {
		return err
	}
	values := visit.r.URL.Query()
	size, err := visit.pageSize()
	if err != nil {
		return err
	}
	before, err := visit.numberCursor()
	if err != nil {
		return err
	}
	selected, err := query.Parse(store.SignalSchema, values.Get("q"))
	if err != nil {
		return err
	}
	page := store.Page{Sort: values.Get("sort"), Ascending: values.Get("order") == "asc", Limit: size + 1}
	if page.Sort != "" {
		// Another order has no cursor that stays true while signals arrive.
		page.Offset, before = int(before), 0
	} else if page.Ascending {
		return refuse(http.StatusBadRequest, "Name a field to sort by, or leave out the order.")
	}
	items, err := visit.database.Signals(visit.ctx(), store.SignalQuery{Query: selected, Cluster: visit.cluster.filter(), Now: visit.now}, page, before)
	if err != nil {
		return err
	}
	answer := list{}
	if len(items) > size {
		items = items[:size]
		answer.Next = strconv.FormatInt(items[size-1].ID, 10)
		if page.Sort != "" {
			answer.Next = strconv.Itoa(page.Offset + size)
		}
	}
	answer.Data = items
	return visit.json(http.StatusOK, answer)
}

type sentSignal struct {
	store.AuditSignal
	Examples []store.AuditEvent `json:"examples"`
}

func (visit *visit) apiSignal() error {
	if err := visit.whole(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	return visit.sendSignal(id)
}

func (visit *visit) sendSignal(id int64) error {
	item, err := visit.database.Signal(visit.ctx(), id)
	if err != nil {
		return err
	}
	events, err := visit.database.SignalEvents(visit.ctx(), id)
	if err != nil {
		return err
	}
	visit.w.Header().Set("ETag", etag(item.Version))
	return visit.json(http.StatusOK, sentSignal{item, events})
}

func (visit *visit) apiDecideSignal() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	var sent struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
		Note   string `json:"note"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	if err := visit.decideSignal(id, version, sent.Status, sent.Reason, sent.Note); err != nil {
		return err
	}
	return visit.sendSignal(id)
}

type sentDetection struct {
	detect.Rule
	State   string    `json:"state"`
	Reasons []string  `json:"reasons"`
	Signals int       `json:"signals"`
	LastAt  time.Time `json:"last_signal_at,omitzero"`
}

func (visit *visit) apiDetections() error {
	if err := visit.whole(); err != nil {
		return err
	}
	rows, err := visit.detectionRows()
	if err != nil {
		return err
	}
	items := make([]sentDetection, len(rows))
	for index, row := range rows {
		items[index] = sentDetection{row.Rule, map[string]string{"watching": "watching", "partly": "partly_assessed", "blind": "not_assessed"}[row.State], append([]string{}, row.Reasons...), row.Count, row.LastAt}
	}
	return visit.json(http.StatusOK, list{Data: items})
}

type sentLog struct {
	Cluster   string    `json:"cluster"`
	ClusterID string    `json:"cluster_id,omitempty"`
	State     string    `json:"state"`
	Problem   string    `json:"problem,omitempty"`
	FirstAt   time.Time `json:"first_event_at,omitzero"`
	LastAt    time.Time `json:"last_event_at,omitzero"`
	HeardAt   time.Time `json:"last_received_at,omitzero"`
	Learned   time.Time `json:"learning_until,omitzero"`
	Accepted  int64     `json:"accepted"`
	Refused   int64     `json:"refused"`
	Outdated  int64     `json:"outdated"`
	Broken    int64     `json:"broken"`
	Missing   []string  `json:"not_assessed"`
}

func (visit *visit) apiAuditLogs() error {
	if err := visit.whole(); err != nil {
		return err
	}
	logs, err := visit.logStates()
	if err != nil {
		return err
	}
	items := make([]sentLog, len(logs))
	for index, log := range logs {
		items[index] = sentLog{Cluster: log.Name, State: map[string]string{"receiving": "receiving", "silent": "silent", "none": "no_data"}[log.State], Problem: log.Problem, Missing: append([]string{}, log.Missing...)}
		if log.ID != 0 {
			item := &items[index]
			item.ClusterID, item.FirstAt, item.LastAt, item.HeardAt, item.Learned = log.ClusterID, log.FirstAt, log.LastAt, log.HeardAt, detect.Learned(log.AuditLog)
			item.Accepted, item.Refused, item.Outdated, item.Broken = log.Accepted, log.Refused, log.Outdated, log.Broken
		}
	}
	return visit.json(http.StatusOK, list{Data: items})
}

func (visit *visit) apiSignalExceptions() error {
	if err := visit.whole(); err != nil {
		return err
	}
	items, err := visit.database.SignalExceptions(visit.ctx())
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, list{Data: items})
}

type sentException struct {
	Name       string   `json:"name"`
	Identities []string `json:"identities"`
	Rules      []string `json:"rules"`
	Enabled    *bool    `json:"enabled"`
}

func (sent sentException) exception() store.SignalException {
	return store.SignalException{Name: sent.Name, Identities: sent.Identities, Rules: sent.Rules, Enabled: sent.Enabled == nil || *sent.Enabled}
}

func (visit *visit) sendException(status int, id int64) error {
	items, err := visit.database.SignalExceptions(visit.ctx())
	if err != nil {
		return err
	}
	for _, item := range items {
		if item.ID == id {
			visit.w.Header().Set("ETag", etag(item.Version))
			return visit.json(status, item)
		}
	}
	return store.ErrNotFound
}

func (visit *visit) apiCreateSignalException() error {
	var sent sentException
	if err := visit.body(&sent); err != nil {
		return err
	}
	id, err := visit.saveException(sent.exception())
	if err != nil {
		return err
	}
	return visit.sendException(http.StatusCreated, id)
}

func (visit *visit) apiUpdateSignalException() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	var sent sentException
	if err := visit.body(&sent); err != nil {
		return err
	}
	item := sent.exception()
	item.ID, item.Version = id, version
	if _, err := visit.saveException(item); err != nil {
		return err
	}
	return visit.sendException(http.StatusOK, id)
}

func (visit *visit) apiDeleteSignalException() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	if err := visit.deleteException(id, version); err != nil {
		return err
	}
	visit.w.WriteHeader(http.StatusNoContent)
	return nil
}

// apiIngest takes events of the audit log of a cluster. The webhook of an API
// server drops the query of an address, so the cluster can also be in the path.
func (visit *visit) apiIngest() error {
	// An API server adds its own timeout to the address.
	if err := visit.known("timeout"); err != nil {
		return err
	}
	target := visit.cluster.target
	if name := visit.r.PathValue("target"); name != "" {
		target = nil
		for _, item := range visit.targets {
			if item.name == name {
				target = item
			}
		}
		if target == nil {
			return refuse(http.StatusNotFound, "There is no cluster %q. Use its name in KubeHunt.", name)
		}
	} else if visit.cluster.All || target == nil {
		return refuse(http.StatusBadRequest, "Say which cluster sends the log: %saudit/NAME.", ingestPrefix)
	}
	cluster := target.snapshot().ClusterID
	if cluster == "" {
		return refuse(http.StatusConflict, "KubeHunt has not scanned %s yet, so it cannot tell which cluster it is. Send the log after the first scan.", target.name)
	}
	body := io.Reader(visit.r.Body)
	switch visit.r.Header.Get("Content-Encoding") {
	case "", "identity":
	case "gzip":
		unpacked, err := gzip.NewReader(body)
		if err != nil {
			return refuse(http.StatusBadRequest, "The body is not gzip.")
		}
		body = http.MaxBytesReader(visit.w, unpacked, detect.LargestBody)
	default:
		return refuse(http.StatusUnsupportedMediaType, "Send the log as plain JSON or with gzip.")
	}
	batch, err := detect.Read(body)
	if large := (*http.MaxBytesError)(nil); errors.As(err, &large) {
		return refuse(http.StatusRequestEntityTooLarge, "One request can have up to %d MB. Send smaller batches.", detect.LargestBody>>20)
	} else if err != nil {
		return refuse(http.StatusBadRequest, "%s.", capitalize(err.Error()))
	}
	outcome, err := visit.detect.Take(visit.ctx(), cluster, batch)
	if errors.Is(err, detect.ErrTooMany) {
		visit.w.Header().Set("Retry-After", strconv.Itoa(60-visit.now.Second()))
		return refuse(http.StatusTooManyRequests, "%s sent more than %d events in a minute. KubeHunt judged none of this request.", target.name, detect.PerMinute)
	} else if err != nil {
		return err
	}
	return visit.json(http.StatusOK, outcome)
}
