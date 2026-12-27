package connect

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	// mostEvents and mostBytes limit one request to a target.
	mostEvents = 500
	mostBytes  = 1 << 20

	splunkPath = "/services/collector/event"
	splunkType = "kubehunt:finding"
	// Datadog drops the time of a log that is older than 18 hours.
	datadogAge = 17 * time.Hour
)

var datadogAddress = "https://http-intake.logs.%s/api/v2/logs"

func encode(value any) []byte {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		panic(fmt.Sprintf("encode event: %v", err)) // Only plain data types reach this function.
	}
	return bytes.TrimSuffix(output.Bytes(), []byte("\n"))
}

func seconds(at time.Time) string {
	return fmt.Sprintf("%d.%03d", at.Unix(), at.Nanosecond()/int(time.Millisecond))
}

// format returns the bytes of one event in the way that a target expects them.
func (service *Service) format(kind string, config Config, record Record) []byte {
	switch kind {
	case Splunk:
		event := object{"time": json.RawMessage(seconds(record.Time)), "host": record.Cluster, "source": "kubehunt", "sourcetype": splunkType, "event": record}
		put(event, "index", config.Index)
		return encode(event)
	case Datadog:
		at := record.Time
		if oldest := service.Store.Now().Add(-datadogAge); at.Before(oldest) {
			at = oldest
		}
		tags := []string{"cluster:" + record.Cluster, "severity:" + record.Working, "source_module:" + record.Source}
		if record.Namespace != "" {
			tags = append(tags, "kube_namespace:"+record.Namespace)
		}
		if record.Team != "" {
			tags = append(tags, "team:"+strings.ReplaceAll(record.Team, ",", "_"))
		}
		return encode(object{"ddsource": "kubehunt", "service": "kubehunt", "hostname": record.Cluster, "ddtags": strings.Join(tags, ","), "timestamp": millis(at), "status": datadogStatus(record), "message": line(record), "kubehunt": record})
	case Elastic:
		return append(append(encode(object{"create": object{"_id": record.EventID}}), '\n'), encode(ecs(record))...)
	}
	return encode(ocsf(record))
}

func line(record Record) string {
	return fmt.Sprintf("%s: %s on %s in %s", strings.ReplaceAll(record.Event, "_", " "), record.Title, record.Object, record.Cluster)
}

func datadogStatus(record Record) string {
	if record.State == store.StateResolved {
		return "ok"
	}
	return cmp.Or(map[string]string{string(domain.SeverityCritical): "critical", string(domain.SeverityHigh): "error", string(domain.SeverityMedium): "warning"}[record.Working], "info")
}

// ecs describes a finding in the Elastic Common Schema. What it has no field for
// is below kubehunt.
func ecs(record Record) object {
	category := "configuration"
	if record.Source == store.SourceVulnerability || record.Source == store.SourceCode {
		category = "vulnerability"
	}
	event := object{
		"@timestamp": record.Time, "message": line(record), "ecs": object{"version": "9.0.0"},
		"event":        object{"id": record.EventID, "kind": "state", "category": []string{category}, "type": []string{"info"}, "action": record.Event, "dataset": "kubehunt.finding", "module": "kubehunt", "provider": "kubehunt", "severity": severityIDs[record.Working], "risk_score": record.Risk},
		"rule":         object{"id": record.Rule, "name": record.Title, "category": record.Category},
		"orchestrator": object{"type": "kubernetes", "namespace": record.Namespace, "cluster": object{"id": record.ClusterID, "name": record.Cluster}, "resource": object{"type": record.Kind, "name": record.Name}},
		"kubehunt":     record,
	}
	if record.URL != "" {
		event["event"].(object)["url"] = record.URL
	}
	if record.Image != "" {
		event["container"] = object{"image": object{"name": record.Image}}
	}
	if record.Source == store.SourceVulnerability {
		event["vulnerability"] = object{"id": cmp.Or(record.CVE, record.Rule), "severity": record.Severity, "description": record.Description, "score": object{"base": record.CVSS}}
		event["package"] = object{"name": record.Package, "version": record.Installed}
	}
	return event
}

// deliver makes one attempt for a batch. It returns the status of the answer, or
// 0 for a file.
func (service *Service) deliver(ctx context.Context, kind string, config Config, events [][]byte) (int, error) {
	if kind == File {
		return 0, service.append(config.File, events)
	}
	secret := ""
	if config.Secret != "" {
		var err error
		if secret, err = service.Sender.Secrets.Read(config.Secret); err != nil {
			return 0, fmt.Errorf("cannot read the secret: %w", err)
		}
	}
	list := func() []byte {
		return slices.Concat([]byte("["), bytes.Join(events, []byte(",")), []byte("]"))
	}
	var target string
	var body []byte
	headers := map[string]string{}
	switch kind {
	case Splunk:
		target, body = config.URL+splunkPath, bytes.Join(events, []byte("\n"))
		headers["Authorization"] = "Splunk " + secret
	case Datadog:
		target, body = fmt.Sprintf(datadogAddress, config.Site), list()
		headers["DD-API-KEY"] = secret
	case Elastic:
		target, body = config.URL+"/"+config.Index+"/_bulk?filter_path=errors,items.*.status,items.*.error.type", append(bytes.Join(events, []byte("\n")), '\n')
		headers["Authorization"], headers["Content-Type"] = "ApiKey "+secret, "application/x-ndjson"
	default:
		target, body = config.URL, list()
		if secret != "" {
			headers["Authorization"] = "Bearer " + secret
		}
	}
	answer, err := service.request(ctx, http.MethodPost, target, body, headers, secret)
	if err == nil && kind == Elastic {
		err = bulkProblem(answer.Body, len(events))
	}
	return answer.Status, err
}

// bulkProblem reads the answer of Elastic, which is a success even if it refused
// some events. An event that is already there was sent before.
func bulkProblem(body []byte, events int) error {
	var answer struct {
		Errors bool
		Items  []map[string]struct {
			Status int
			Error  struct{ Type string }
		}
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return errors.New("the target gave no answer that Elasticsearch gives")
	}
	if !answer.Errors {
		return nil
	}
	refused, status, reason := 0, 0, ""
	for _, item := range answer.Items {
		for _, result := range item {
			if result.Status > 299 && result.Status != http.StatusConflict {
				refused++
				status, reason = result.Status, result.Error.Type
			}
		}
	}
	if refused == 0 {
		return nil
	}
	return &notify.StatusError{Status: status, Detail: fmt.Sprintf("%d of %d events were refused, %s", refused, events, shorten(reason, 100))}
}

// request sends a request and adds what the target said about a problem. The
// text never contains the secret.
func (service *Service) request(ctx context.Context, method, target string, body []byte, headers map[string]string, secret string) (notify.Answer, error) {
	answer, err := service.Sender.Request(ctx, method, target, body, headers)
	var refused *notify.StatusError
	if errors.As(err, &refused) {
		detail := said(answer.Body)
		if secret != "" && strings.Contains(detail, secret) {
			detail = ""
		}
		refused.Detail = detail
	}
	return answer, err
}

// said finds the reason in the answers of the systems that KubeHunt knows. It
// returns nothing else from an answer, because that could be anything.
func said(body []byte) string {
	var answer struct {
		Text     string          `json:"text"`    // Splunk
		Message  string          `json:"message"` // GitHub
		Messages []string        `json:"errorMessages"`
		Errors   json.RawMessage `json:"errors"`
		Error    json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return ""
	}
	parts := append([]string{answer.Text, answer.Message}, answer.Messages...)
	var fields map[string]string // Jira
	if json.Unmarshal(answer.Errors, &fields) == nil {
		for name, problem := range fields {
			parts = append(parts, name+": "+problem)
		}
	}
	var single struct{ Message, Reason, Type string } // ServiceNow and Elastic
	if json.Unmarshal(answer.Error, &single) == nil {
		parts = append(parts, single.Message, single.Reason)
	}
	parts = slices.DeleteFunc(parts, func(part string) bool { return strings.TrimSpace(part) == "" })
	return shorten(strings.Join(strings.Fields(strings.Join(parts, ", ")), " "), 200)
}

func shorten(text string, most int) string {
	if utf8.RuneCountInString(text) <= most {
		return text
	}
	return string([]rune(text)[:most-1]) + "…"
}

func basic(user, secret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+secret))
}
