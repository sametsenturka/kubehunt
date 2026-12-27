package connect

import (
	"cmp"
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/attack"
	"github.com/sametsenturka/kubehunt/internal/detect"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	classDetection   = 2004
	splunkSignalType = "kubehunt:signal"
)

// SignalRecord is what a SIEM gets about a sign of an attack in the audit log of
// a cluster. Names that a Record has too mean the same there.
type SignalRecord struct {
	EventID   string            `json:"event_id"`
	Event     string            `json:"event"`
	Time      time.Time         `json:"time"`
	Actor     string            `json:"actor,omitempty"`
	Signal    int64             `json:"signal_id"`
	URL       string            `json:"url,omitempty"`
	Cluster   string            `json:"cluster"`
	ClusterID string            `json:"cluster_id"`
	Rule      string            `json:"rule"`
	Title     string            `json:"title"`
	Severity  string            `json:"severity"`
	Identity  string            `json:"identity"`
	Address   string            `json:"source_address,omitempty"`
	Detail    string            `json:"detail,omitempty"`
	Count     int               `json:"events"`
	Assets    []string          `json:"assets,omitempty"`
	Status    string            `json:"status"`
	Reason    string            `json:"reason,omitempty"`
	FirstAt   time.Time         `json:"first_event_at"`
	LastAt    time.Time         `json:"last_event_at"`
	Technique *attack.Technique `json:"technique,omitempty"`
}

func (service *Service) signal(change store.SignalChange) SignalRecord {
	item := change.Signal
	result := SignalRecord{
		EventID: eventID("signal", item.ID, change.ID), Event: "signal_" + change.Type, Time: change.At.UTC(), Actor: change.Actor, Signal: item.ID, Cluster: item.Cluster, ClusterID: item.ClusterID, Rule: item.Rule, Title: item.Title, Severity: item.Severity,
		Identity: item.Identity, Address: item.Address, Detail: item.Detail, Count: item.Count, Assets: item.Objects, Status: item.Status, Reason: item.Reason, FirstAt: item.FirstAt.UTC(), LastAt: item.LastAt.UTC(),
	}
	if service.Address != "" {
		result.URL = service.Address + "/signals/" + strconv.FormatInt(item.ID, 10) + "?" + url.Values{"cluster": {"all"}}.Encode()
	}
	if rule := detect.FindRule(item.Rule); rule != nil {
		if technique, known := attack.Containers.Technique(rule.Technique); known {
			result.Technique = &technique
		}
	}
	return result
}

// formatSignal returns the bytes of one event in the way that a target expects.
func (service *Service) formatSignal(kind string, config Config, record SignalRecord) []byte {
	text := record.Title + ": " + record.Detail + ", in " + record.Cluster
	switch kind {
	case Splunk:
		event := object{"time": json.RawMessage(seconds(record.Time)), "host": record.Cluster, "source": "kubehunt", "sourcetype": splunkSignalType, "event": record}
		put(event, "index", config.Index)
		return encode(event)
	case Datadog:
		at := record.Time
		if oldest := service.Store.Now().Add(-datadogAge); at.Before(oldest) {
			at = oldest
		}
		status := "ok"
		if record.Status != store.SignalClosed {
			status = cmp.Or(datadogStatuses[record.Severity], "info")
		}
		return encode(object{"ddsource": "kubehunt", "service": "kubehunt", "hostname": record.Cluster, "ddtags": "cluster:" + record.Cluster + ",severity:" + record.Severity + ",source_module:signal", "timestamp": millis(at), "status": status, "message": text, "kubehunt": record})
	case Elastic:
		return append(append(encode(object{"create": object{"_id": record.EventID}}), '\n'), encode(ecsSignal(record, text))...)
	}
	return encode(ocsfSignal(record, text))
}

func ecsSignal(record SignalRecord, text string) object {
	event := object{
		"@timestamp": record.Time, "message": text, "ecs": object{"version": "9.0.0"},
		"event":        object{"id": record.EventID, "kind": "alert", "category": []string{"intrusion_detection"}, "type": []string{"info"}, "action": record.Event, "dataset": "kubehunt.signal", "module": "kubehunt", "provider": "kubehunt", "severity": severityIDs[record.Severity], "start": record.FirstAt, "end": record.LastAt},
		"rule":         object{"id": record.Rule, "name": record.Title},
		"orchestrator": object{"type": "kubernetes", "cluster": object{"id": record.ClusterID, "name": record.Cluster}},
		"user":         object{"name": record.Identity},
		"kubehunt":     record,
	}
	if record.URL != "" {
		event["event"].(object)["url"] = record.URL
	}
	if record.Address != "" {
		event["source"] = object{"ip": record.Address}
	}
	if record.Technique != nil {
		event["threat"] = object{"framework": "MITRE ATT&CK", "technique": object{"id": []string{record.Technique.ID}, "name": []string{record.Technique.Name}}}
	}
	return event
}

// ocsfSignal returns a Detection Finding.
func ocsfSignal(record SignalRecord, text string) object {
	done, status := 2, 1
	switch record.Event {
	case "signal_" + store.SignalOpened:
		done = 1
	case "signal_" + store.SignalEnded:
		done = 3
	}
	switch record.Status {
	case store.SignalReview:
		status = 2
	case store.SignalClosed:
		status = 4
	}
	const name = "Detection Finding"
	severity := severityIDs[record.Severity]
	info := object{"uid": "signal-" + strconv.FormatInt(record.Signal, 10), "title": record.Title, "desc": record.Detail, "first_seen_time": millis(record.FirstAt), "last_seen_time": millis(record.LastAt), "created_time": millis(record.FirstAt), "modified_time": millis(record.Time),
		"analytic": object{"type_id": 1, "type": "Rule", "uid": record.Rule, "name": record.Title}}
	put(info, "src_url", record.URL)
	if record.Technique != nil {
		technique := object{"technique": object{"uid": record.Technique.ID, "name": record.Technique.Name}, "version": attack.Containers.Major()}
		for _, tactic := range attack.Containers.Tactics {
			if tactic.Short == record.Technique.Tactics[0] {
				technique["tactic"] = object{"uid": tactic.ID, "name": tactic.Name}
			}
		}
		info["attacks"] = []object{technique}
	}
	evidence := object{"actor": object{"user": object{"name": record.Identity}}}
	if record.Address != "" {
		evidence["src_endpoint"] = object{"ip": record.Address}
	}
	event := object{
		"activity_id": done, "activity_name": activityNames[done], "category_uid": 2, "category_name": "Findings", "class_uid": classDetection, "class_name": name, "type_uid": classDetection*100 + done, "type_name": name + ": " + activityNames[done],
		"time": millis(record.Time), "severity_id": severity, "severity": severityNames[severity], "status_id": status, "status": statusNames[status], "message": text, "count": record.Count, "start_time": millis(record.FirstAt), "end_time": millis(record.LastAt),
		"metadata":     object{"version": OCSFVersion, "uid": record.EventID, "product": object{"name": "KubeHunt", "vendor_name": "KubeHunt", "version": product()}},
		"finding_info": info, "evidences": []object{evidence},
		"unmapped": object{"kubehunt": object{"event": record.Event, "actor": record.Actor, "status": record.Status, "reason": record.Reason}},
	}
	resources := []object{{"uid": record.ClusterID, "name": record.Cluster, "type": "Cluster"}}
	for _, asset := range record.Assets {
		kind, name, _ := strings.Cut(asset, "/")
		resource := object{"uid": record.ClusterID + "/" + asset, "name": name, "type": kind, "labels": []string{"cluster:" + record.Cluster}}
		if namespace, own, found := strings.Cut(name, "/"); found {
			resource["namespace"], resource["name"] = namespace, own
		}
		resources = append(resources, resource)
	}
	event["resources"] = resources
	return event
}

// signals sends what happened to the signs of an attack since the last time. It
// reports whether it made an attempt, because a round makes only one.
func (service *Service) signals(ctx context.Context, item store.Connection, config Config) (bool, error) {
	changes, err := service.Store.ChangedSignals(ctx, item.SignalPosition, mostEvents)
	if err != nil || len(changes) == 0 {
		return false, err
	}
	last := changes[len(changes)-1].ID
	if !config.Signals { // Turned on later, the connection gets only what is new by then.
		return len(changes) == mostEvents, service.write(ctx, func(tx *store.Tx) error { return tx.MoveSignals(item, last, 0) })
	}
	var batch [][]byte
	size := 0
	for index, change := range changes {
		event := service.formatSignal(item.Kind, config, service.signal(change))
		if size+len(event)+1 > mostBytes && index > 0 {
			last = changes[index-1].ID
			break
		}
		batch, size = append(batch, event), size+len(event)+1
	}
	if _, err := service.deliver(ctx, item.Kind, config, batch); err != nil {
		return true, service.failed(ctx, item, err)
	}
	return true, service.write(ctx, func(tx *store.Tx) error { return tx.MoveSignals(item, last, len(batch)) })
}

var datadogStatuses = map[string]string{string(domain.SeverityCritical): "critical", string(domain.SeverityHigh): "error", string(domain.SeverityMedium): "warning"}
