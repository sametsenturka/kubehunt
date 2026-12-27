package connect

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/store"
)

var at = time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)

const token = "s3cret-token-value"

type request struct {
	method, path string
	query        map[string][]string
	headers      http.Header
	body         string
}

// system is another system that the test plays.
type system struct {
	*httptest.Server
	mu       sync.Mutex
	requests []request
	// answer replaces the answer to the next requests.
	answer func(w http.ResponseWriter, r request) bool
	normal func(w http.ResponseWriter, r request)
}

func (system *system) got() []request {
	system.mu.Lock()
	defer system.mu.Unlock()
	return slices.Clone(system.requests)
}

func (system *system) reply(answer func(w http.ResponseWriter, r request) bool) {
	system.mu.Lock()
	defer system.mu.Unlock()
	system.requests, system.answer = nil, answer
}

func status(code int, header ...string) func(http.ResponseWriter, request) bool {
	return func(w http.ResponseWriter, _ request) bool {
		if len(header) == 2 {
			w.Header().Set(header[0], header[1])
		}
		w.WriteHeader(code)
		fmt.Fprint(w, `{"message":"the reason, not `+token+`"}`)
		return true
	}
}

type world struct {
	*testing.T
	*Service
	system *system
	now    time.Time
}

func newWorld(t *testing.T, normal func(w http.ResponseWriter, r request)) *world {
	t.Helper()
	database, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	world := &world{T: t, now: at, system: &system{normal: normal}}
	database.Now = func() time.Time { return world.now }
	world.system.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		item := request{r.Method, r.URL.Path, r.URL.Query(), r.Header, string(body)}
		world.system.mu.Lock()
		defer world.system.mu.Unlock()
		world.system.requests = append(world.system.requests, item)
		if world.system.answer == nil || !world.system.answer(w, item) {
			world.system.normal(w, item)
		}
	}))
	t.Cleanup(world.system.Close)
	t.Setenv("KUBEHUNT_TOKEN", token)
	roots := x509.NewCertPool()
	roots.AddCert(world.system.Certificate())
	allowed, err := notify.ParseAllowed([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	world.Service = New(database, &notify.Sender{Secrets: notify.Secrets{Directory: t.TempDir()}, Allowed: allowed, Roots: roots, Now: database.Now})
	world.Address, world.Exports = "https://kubehunt.example.com", t.TempDir()
	return world
}

func (world *world) write(change func(*store.Tx) error) {
	world.Helper()
	if err := world.Store.Write(world.Context(), change); err != nil {
		world.Fatal(err)
	}
}

func problem(where string, severity domain.Severity) domain.Finding {
	namespace, name, _ := strings.Cut(where, "/")
	return domain.Finding{RuleID: "KSCAN-K01-001", Title: "Problem", Description: "It is bad.", Remediation: "Fix it.", Severity: severity, Evidence: []domain.Evidence{{Message: "hidden-value"}}, Resource: domain.ResourceReference{Kind: "Deployment", Namespace: namespace, Name: name}}
}

// scan records a complete scan one minute later.
func (world *world) scan(cluster string, findings ...domain.Finding) {
	world.Helper()
	world.now = world.now.Add(time.Minute)
	var id int64
	world.write(func(tx *store.Tx) (err error) {
		id, err = tx.StartScan(store.Scan{Target: cluster, Trigger: "test"})
		return err
	})
	world.now = world.now.Add(time.Second)
	result := domain.ScanResult{State: domain.ClusterState{Cluster: domain.ClusterMetadata{Name: cluster, Context: cluster}}, Findings: findings, Coverage: []domain.CategoryCoverage{{Rules: []domain.RuleCoverage{{RuleID: "KSCAN-K01-001", Severity: domain.SeverityHigh, Status: domain.CoverageEvaluated}}}}}
	if _, err := history.Record(world.Context(), world.Store, id, result); err != nil {
		world.Fatal(err)
	}
}

// add makes a connection and turns it on.
func (world *world) add(kind, query string, config Config) int64 {
	world.Helper()
	if config.URL == "" && kind != Datadog && kind != File {
		config.URL = world.system.URL
	}
	if kind != File {
		config.Secret = "env:KUBEHUNT_TOKEN"
	}
	config, err := world.Check(kind, config)
	if err != nil {
		world.Fatal(err)
	}
	var id int64
	world.write(func(tx *store.Tx) (err error) {
		if id, err = tx.CreateConnection(store.Connection{Name: "The " + kind, Kind: kind, Query: query, Config: encode(config), CreatedBy: "test"}); err != nil {
			return err
		}
		return tx.TurnConnection(id, true, 1)
	})
	return id
}

// run works until there is nothing more to do now.
func (world *world) run() {
	world.Helper()
	for range 50 {
		more, err := world.Tick(world.Context())
		if err != nil {
			world.Fatal(err)
		}
		if !more {
			return
		}
	}
	world.Fatal("the connections never come to an end")
}

func (world *world) connection(id int64) store.Connection {
	world.Helper()
	item, err := world.Store.Connection(world.Context(), id)
	if err != nil {
		world.Fatal(err)
	}
	return item
}

func splitEvents(t *testing.T, kind, body string) []map[string]any {
	t.Helper()
	var events []map[string]any
	switch kind {
	case Splunk, Elastic, File:
		for line := range strings.SplitSeq(strings.TrimSpace(body), "\n") {
			var event map[string]any
			if err := json.Unmarshal([]byte(line), &event); err != nil {
				t.Fatalf("%v: %s", err, line)
			}
			events = append(events, event)
		}
	default:
		if err := json.Unmarshal([]byte(body), &events); err != nil {
			t.Fatalf("%v: %s", err, body)
		}
	}
	return events
}

// Each target gets the address, the headers, and the body that its maker
// documents, and an answer of 429 or 500 leads to another attempt.
func TestStreamContracts(t *testing.T) {
	for _, test := range []struct {
		kind    string
		config  Config
		path    string
		headers map[string]string
		answer  string
		status  int
		check   func(t *testing.T, events []map[string]any)
	}{
		{Splunk, Config{Index: "security"}, "/services/collector/event", map[string]string{"Authorization": "Splunk " + token}, `{"text":"Success","code":0}`, 200, func(t *testing.T, events []map[string]any) {
			event := events[0]
			inner := event["event"].(map[string]any)
			if event["sourcetype"] != "kubehunt:finding" || event["host"] != "prod" || event["index"] != "security" || event["time"] != float64(at.Unix()+122) || inner["event"] != "opened" || inner["severity"] != "high" || inner["event_id"] == "" {
				t.Errorf("event %v", event)
			}
		}},
		{Datadog, Config{Site: "datadoghq.eu"}, "/datadoghq.eu/api/v2/logs", map[string]string{"DD-API-KEY": token, "Content-Type": "application/json"}, ``, 202, func(t *testing.T, events []map[string]any) {
			event := events[0]
			if event["ddsource"] != "kubehunt" || event["service"] != "kubehunt" || !strings.Contains(event["ddtags"].(string), "kube_namespace:shop") || event["status"] != "error" || event["kubehunt"].(map[string]any)["rule"] != "KSCAN-K01-001" {
				t.Errorf("event %v", event)
			}
		}},
		{Elastic, Config{}, "/logs-kubehunt.finding-default/_bulk", map[string]string{"Authorization": "ApiKey " + token, "Content-Type": "application/x-ndjson"}, `{"errors":false}`, 200, func(t *testing.T, events []map[string]any) {
			action, event := events[0]["create"].(map[string]any), events[1]
			if action["_id"] != event["event"].(map[string]any)["id"] || event["@timestamp"] == nil || event["rule"].(map[string]any)["id"] != "KSCAN-K01-001" || event["orchestrator"].(map[string]any)["cluster"].(map[string]any)["name"] != "prod" {
				t.Errorf("events %v", events)
			}
		}},
		{HTTP, Config{}, "/", map[string]string{"Authorization": "Bearer " + token}, `{}`, 200, func(t *testing.T, events []map[string]any) {
			schema := readSchema(t)
			for _, event := range events {
				if problems := schema.check(encode(event)); len(problems) > 0 {
					t.Error(problems)
				}
			}
		}},
	} {
		t.Run(test.kind, func(t *testing.T) {
			world := newWorld(t, func(w http.ResponseWriter, _ request) {
				w.WriteHeader(test.status)
				fmt.Fprint(w, test.answer)
			})
			if test.kind == Datadog {
				before := datadogAddress
				datadogAddress = world.system.URL + "/%s/api/v2/logs"
				t.Cleanup(func() { datadogAddress = before })
			}
			if test.kind == HTTP {
				test.config.URL = world.system.URL + "/"
			}
			world.scan("prod", problem("shop/old", domain.SeverityHigh))
			id := world.add(test.kind, "severity:>=high", test.config)
			world.run()
			if requests := world.system.got(); len(requests) != 0 {
				t.Fatalf("a new connection sent what was there before: %v", requests)
			}

			// 429 asks for more time than KubeHunt would wait.
			world.system.reply(status(http.StatusTooManyRequests, "Retry-After", "600"))
			world.scan("prod", problem("shop/old", domain.SeverityHigh), problem("shop/new", domain.SeverityHigh), problem("shop/small", domain.SeverityLow))
			world.run()
			item := world.connection(id)
			if len(world.system.got()) != 1 || item.Attempts != 1 || !item.NextAt.Equal(world.now.Add(10*time.Minute)) || !strings.Contains(item.Problem, "status 429") || strings.Contains(item.Problem, token) {
				t.Fatalf("after 429: %+v", item)
			}
			first := world.system.got()[0]
			world.system.reply(status(http.StatusInternalServerError))
			world.now = world.now.Add(10 * time.Minute)
			world.run()
			if item = world.connection(id); item.Attempts != 2 || !item.NextAt.Equal(world.now.Add(5*time.Minute)) {
				t.Fatalf("after 500: %+v", item)
			}
			world.system.reply(nil)
			world.now = world.now.Add(5 * time.Minute)
			world.run()
			item = world.connection(id)
			requests := world.system.got()
			if len(requests) != 1 || item.Attempts != 0 || item.Problem != "" || !item.DeliveredAt.Equal(world.now) {
				t.Fatalf("after a success: %d requests, %+v", len(requests), item)
			}
			got := requests[0]
			if got.method != http.MethodPost || got.path != test.path || got.body != first.body {
				t.Errorf("request %s %s, the same body: %v", got.method, got.path, got.body == first.body)
			}
			for name, value := range test.headers {
				if got.headers.Get(name) != value {
					t.Errorf("header %s is %q", name, got.headers.Get(name))
				}
			}
			if strings.Contains(got.body, "shop/small") || strings.Contains(got.body, "shop/old") || !strings.Contains(got.body, "shop/new") || strings.Contains(got.body, "hidden-value") {
				t.Errorf("body %s", got.body)
			}
			test.check(t, splitEvents(t, test.kind, got.body))
			days, err := world.Store.ConnectionDays(t.Context(), id, at)
			if err != nil || len(days) != 1 || days[0].Sent != 1 || days[0].Failed != 2 {
				t.Errorf("days %+v, %v", days, err)
			}

			// A finding that a scan no longer sees sends its end.
			world.system.reply(nil)
			world.scan("prod", problem("shop/old", domain.SeverityHigh))
			world.run()
			if requests = world.system.got(); len(requests) != 1 || !strings.Contains(requests[0].body, "resolved") {
				t.Errorf("after the fix: %v", requests)
			}
			trial, err := world.Try(t.Context(), item)
			if err != nil || trial.Status != test.status || trial.Problem != "" {
				t.Errorf("trial %+v, %v", trial, err)
			}
		})
	}
}

// Elastic answers with a success even if it refused events.
func TestElasticRefusesSomeEvents(t *testing.T) {
	if err := bulkProblem([]byte(`{"errors":true,"items":[{"create":{"status":409,"error":{"type":"version_conflict_engine_exception"}}},{"create":{"status":201}}]}`), 2); err != nil {
		t.Errorf("an event that is already there is a problem: %v", err)
	}
	if err := bulkProblem([]byte(`{"errors":true,"items":[{"create":{"status":429,"error":{"type":"es_rejected_execution_exception"}}},{"create":{"status":201}}]}`), 2); err == nil || !strings.Contains(err.Error(), "1 of 2") {
		t.Errorf("a refused event: %v", err)
	}
	if err := bulkProblem([]byte(`<html>`), 2); err == nil {
		t.Error("a page passes as an answer")
	}
}

func TestStopAfterTheLastAttempt(t *testing.T) {
	world := newWorld(t, func(w http.ResponseWriter, _ request) { w.WriteHeader(http.StatusOK) })
	id := world.add(Splunk, "", Config{})
	world.system.reply(status(http.StatusForbidden))
	world.scan("prod", problem("shop/a", domain.SeverityHigh))
	for range 10 {
		world.run()
		world.now = world.now.Add(24 * time.Hour)
	}
	item := world.connection(id)
	if len(world.system.got()) != 6 || !item.Stopped {
		t.Fatalf("%d attempts, %+v", len(world.system.got()), item)
	}
	world.scan("prod", problem("shop/a", domain.SeverityHigh), problem("shop/b", domain.SeverityHigh))
	world.system.reply(nil)
	world.write(func(tx *store.Tx) error { return tx.RetryConnection(id) })
	world.run()
	body := world.system.got()[0].body
	if !strings.Contains(body, "shop/a") || !strings.Contains(body, "shop/b") {
		t.Errorf("events got lost: %s", body)
	}
}

// A batch has at most 500 events, and each event has its own lasting ID.
func TestBatches(t *testing.T) {
	world := newWorld(t, func(w http.ResponseWriter, _ request) { w.WriteHeader(http.StatusOK) })
	world.add(HTTP, "", Config{Snapshot: true})
	var findings []domain.Finding
	for number := range 1201 {
		findings = append(findings, problem(fmt.Sprintf("shop/app-%d", number), domain.SeverityHigh))
	}
	world.scan("prod", findings...)
	world.run()
	seen, kinds := map[string]bool{}, map[string]int{}
	for _, request := range world.system.got() {
		events := splitEvents(t, HTTP, request.body)
		if len(events) > mostEvents || len(request.body) > mostBytes+2 {
			t.Errorf("a batch has %d events and %d bytes", len(events), len(request.body))
		}
		for _, event := range events {
			seen[event["metadata"].(map[string]any)["uid"].(string)] = true
			kinds[event["unmapped"].(map[string]any)["kubehunt"].(map[string]any)["event"].(string)]++
		}
	}
	if len(seen) != 2402 || kinds["opened"] != 1201 || kinds["snapshot"] != 1201 {
		t.Errorf("%d IDs, %v", len(seen), kinds)
	}

	// Without a change, only the complete list goes out again.
	world.system.reply(nil)
	world.scan("prod", findings[:3]...)
	world.scan("test", findings[:2]...)
	world.run()
	total := 0
	for _, request := range world.system.got() {
		total += len(splitEvents(t, HTTP, request.body))
	}
	if total != 1198+3+2+2 {
		t.Errorf("%d events", total)
	}
	world.system.reply(nil)
	world.run()
	if requests := world.system.got(); len(requests) != 0 {
		t.Errorf("a list went out twice: %v", len(requests))
	}
}

func TestFiles(t *testing.T) {
	world := newWorld(t, nil)
	world.add(File, "", Config{File: "findings.jsonl"})
	world.scan("prod", problem("shop/a", domain.SeverityHigh))
	world.run()
	name := filepath.Join(world.Exports, "findings.jsonl")
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if problems := readSchema(t).check(data[:len(data)-1]); len(problems) > 0 {
		t.Error(problems)
	}
	world.largest = int64(len(data)) + 10
	for number := range keptFiles + 3 {
		world.scan("prod", problem(fmt.Sprintf("shop/b%d", number), domain.SeverityHigh))
		world.run()
	}
	files, err := os.ReadDir(world.Exports)
	if err != nil || len(files) != keptFiles+1 {
		t.Errorf("%d files, %v", len(files), err)
	}
	for _, bad := range []string{"", "../x.json", "a/b.json", "/etc/x.json", "x.sh", ".json", "x.json.1"} {
		if _, err := world.Check(File, Config{File: bad}); err == nil {
			t.Errorf("the name %q passes", bad)
		}
	}
	world.Exports = ""
	if _, err := world.Check(File, Config{File: "a.json"}); err == nil {
		t.Error("a file passes without a directory")
	}
}

func TestSettings(t *testing.T) {
	world := newWorld(t, nil)
	good := Config{URL: "https://example.com", Secret: "env:KUBEHUNT_TOKEN", Username: "a@example.com", Project: "SEC", Repository: "acme/ops"}
	for _, kind := range Kinds {
		config := good
		config.File = "a.json"
		if _, err := world.Check(kind, config); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
		if kind == File {
			continue
		}
		for name, change := range map[string]func(*Config){
			"a secret as text": func(config *Config) { config.Secret = token }, "another variable": func(config *Config) { config.Secret = "env:PATH" }, "http": func(config *Config) { config.URL = "http://example.com" }, "a password in the address": func(config *Config) { config.URL = "https://a:b@example.com" },
		} {
			bad := config
			change(&bad)
			if _, err := world.Check(kind, bad); err == nil && !(kind == Datadog && bad.Secret == config.Secret) {
				t.Errorf("%s with %s passes", kind, name)
			} else if err != nil && strings.Contains(err.Error(), token) {
				t.Errorf("%s repeats the secret: %v", kind, err)
			}
		}
	}
	for _, bad := range []struct {
		kind   string
		change func(*Config)
	}{
		{Jira, func(config *Config) { config.Project = `X" OR project = "Y` }}, {GitHub, func(config *Config) { config.Repository = "acme/../x" }}, {GitHub, func(config *Config) { config.Repository = "acme" }}, {ServiceNow, func(config *Config) { config.Table = "incident/x" }}, {ServiceNow, func(config *Config) { config.Table, config.Close = "problem", true }},
		{Splunk, func(config *Config) { config.Index = "Main" }}, {Elastic, func(config *Config) { config.Index = "a/_search" }}, {Datadog, func(config *Config) { config.Site = "example.com" }}, {Jira, func(config *Config) { config.Limit = 1000 }}, {Jira, func(config *Config) { config.Each = "scan" }},
	} {
		config := good
		bad.change(&config)
		if _, err := world.Check(bad.kind, config); err == nil {
			t.Errorf("%s with %+v passes", bad.kind, config)
		}
	}
	for text, valid := range map[string]bool{"severity:>=high namespace:shop": true, "": true, "state:open": false, "status:new": false, "nothing:here": false} {
		if _, err := ParseQuery(text); (err == nil) != valid {
			t.Errorf("query %q: %v", text, err)
		}
	}
}

// An internal address is closed unless the operator allows it.
func TestInternalTargetsAreClosed(t *testing.T) {
	world := newWorld(t, func(w http.ResponseWriter, _ request) { w.WriteHeader(http.StatusOK) })
	id := world.add(Splunk, "", Config{})
	world.Sender.Allowed = notify.Allowed{}
	trial, err := world.Try(t.Context(), world.connection(id))
	if err != nil || !strings.Contains(trial.Problem, "private address") || len(world.system.got()) != 0 {
		t.Errorf("%+v, %v", trial, err)
	}
}

func statusOf(t *testing.T, world *world, id string) store.Finding {
	t.Helper()
	item, err := world.Store.Finding(t.Context(), id, store.Everything)
	if err != nil {
		t.Fatal(err)
	}
	return item
}
