package detect

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/attack"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const secretValue = "c3VwZXItc2VjcmV0LXZhbHVl"

// world is a console with one cluster and a clock that a test moves.
type world struct {
	*testing.T
	*Service
	now  time.Time
	next int
}

func newWorld(t *testing.T, learned bool) *world {
	t.Helper()
	database, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	world := &world{T: t, Service: New(database), now: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	database.Now = func() time.Time { return world.now }
	if err := database.Write(t.Context(), func(tx *store.Tx) error {
		_, err := tx.SaveCluster("c", "", domain.ClusterMetadata{Name: "production"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	world.Service.Cluster = func(string) string { return "c" }
	if learned {
		world.send(world.event("system:kube-scheduler", "get", "pods", "shop", "web", 200))
		world.now = world.now.Add(Learning + time.Hour)
	}
	return world
}

type fields = map[string]any

func (world *world) event(user, verb, resource, namespace, name string, code int, extra ...fields) fields {
	world.next++
	resource, subresource, _ := strings.Cut(resource, "/")
	event := fields{
		"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": fmt.Sprint("id-", world.next), "stage": "ResponseComplete",
		"requestURI": "/api/v1/namespaces/" + namespace + "/" + resource + "/" + name, "verb": verb, "user": fields{"username": user, "groups": []string{"system:authenticated"}}, "sourceIPs": []string{"10.0.0.7"}, "userAgent": "kubectl/v1.36",
		"objectRef": fields{"resource": resource, "subresource": subresource, "namespace": namespace, "name": name}, "responseStatus": fields{"code": code}, "stageTimestamp": world.now.Add(time.Duration(world.next) * time.Microsecond).Format(time.RFC3339Nano),
	}
	for _, more := range extra {
		for key, value := range more {
			event[key] = value
		}
	}
	return event
}

func (world *world) send(events ...fields) Outcome {
	world.Helper()
	data, _ := json.Marshal(fields{"kind": "EventList", "apiVersion": "audit.k8s.io/v1", "items": events})
	batch, err := Read(strings.NewReader(string(data)))
	if err != nil {
		world.Fatal(err)
	}
	outcome, err := world.Take(world.Context(), "c", batch)
	if err != nil {
		world.Fatal(err)
	}
	return outcome
}

func (world *world) signals(text string) []store.AuditSignal {
	world.Helper()
	parsed, err := query.Parse(store.SignalSchema, text)
	if err != nil {
		world.Fatal(err)
	}
	items, err := world.Store.Signals(world.Context(), store.SignalQuery{Query: parsed, Now: world.now}, store.Page{}, 0)
	if err != nil {
		world.Fatal(err)
	}
	return items
}

func pod(settings fields) fields {
	spec := fields{"containers": []fields{{"name": "app", "image": "app"}}}
	for key, value := range settings {
		spec[key] = value
	}
	return fields{"level": "Request", "requestObject": fields{"spec": spec}}
}

func binding(role string, subjects ...fields) fields {
	return fields{"level": "RequestResponse", "responseObject": fields{"metadata": fields{"name": "b"}, "roleRef": fields{"name": role}, "subjects": subjects}}
}

func path(address string) fields { return fields{"requestURI": address, "objectRef": nil} }

func from(addresses ...string) fields { return fields{"sourceIPs": addresses} }

// Every rule has events that it must find and similar ones that it must not.
func TestRules(t *testing.T) {
	const web = "system:serviceaccount:shop:web"
	privileged := pod(fields{"containers": []fields{{"securityContext": fields{"privileged": true}}}})
	many := func(count int, step time.Duration, make func(int) fields) func(*world) []fields {
		return func(world *world) []fields {
			var events []fields
			for index := range count {
				event := make(index)
				event["stageTimestamp"] = world.now.Add(time.Duration(index-count) * step).Format(time.RFC3339Nano)
				event["auditID"] = fmt.Sprint("many-", index)
				events = append(events, event)
			}
			return events
		}
	}
	type sample struct {
		name string
		make func(*world) []fields
	}
	one := func(name, user, verb, resource, namespace, object string, code int, extra ...fields) sample {
		return sample{name, func(world *world) []fields {
			return []fields{world.event(user, verb, resource, namespace, object, code, extra...)}
		}}
	}
	helper := &world{T: t, now: time.Now()}
	for id, samples := range map[string]struct{ bad, good []sample }{
		"KDET-001": {
			bad: []sample{one("reads nodes", anonymous, "list", "nodes", "", "", 200), one("reads an address", anonymous, "get", "", "", "", 200, path("/api"))},
			good: []sample{
				one("refused", anonymous, "list", "nodes", "", "", 403), one("signed in", "dana", "list", "nodes", "", "", 200), one("health", anonymous, "get", "", "", "", 200, path("/livez/etcd?verbose=true")),
				one("version", anonymous, "get", "", "", "", 200, path("/version")), one("joins a cluster", anonymous, "get", "configmaps", "kube-public", "cluster-info", 200),
			},
		},
		"KDET-002": {
			bad: []sample{
				one("exec with SPDY", "dana", "create", "pods/exec", "shop", "web-1", 101), one("exec with WebSocket", "dana", "get", "pods/exec", "shop", "web-1", 101), one("attach", "dana", "create", "pods/attach", "shop", "web-1", 200),
				one("debug container", "dana", "patch", "pods/ephemeralcontainers", "shop", "web-1", 200),
			},
			good: []sample{one("refused", "dana", "create", "pods/exec", "shop", "web-1", 403), one("logs", "dana", "get", "pods/log", "shop", "web-1", 200), one("known tool", "system:kube-controller-manager", "create", "pods/exec", "shop", "web-1", 101)},
		},
		"KDET-003": {
			bad: []sample{{"twenty in five minutes", many(20, 10*time.Second, func(index int) fields {
				return helper.event(web, "get", "secrets", "shop", fmt.Sprint("s", index), 200)
			})}},
			good: []sample{
				{"nineteen", many(19, time.Second, func(index int) fields {
					return helper.event(web, "get", "secrets", "shop", fmt.Sprint("s", index), 200)
				})},
				{"the same one", many(100, time.Second, func(int) fields { return helper.event(web, "get", "secrets", "shop", "s", 200) })},
				{"slowly", many(40, time.Minute, func(index int) fields {
					return helper.event(web, "get", "secrets", "shop", fmt.Sprint("s", index), 200)
				})},
				{"a kubelet", many(40, time.Second, func(index int) fields {
					return helper.event("system:node:worker-1", "get", "secrets", "shop", fmt.Sprint("s", index), 200)
				})},
			},
		},
		"KDET-004": {
			bad:  []sample{one("get", web, "get", "secrets", "shop", "db", 200), one("list", web, "list", "secrets", "", "", 200)},
			good: []sample{one("refused", web, "get", "secrets", "shop", "db", 403), one("missing", web, "get", "secrets", "shop", "db", 404), one("creates", web, "create", "secrets", "shop", "db", 201), one("config", web, "get", "configmaps", "shop", "db", 200)},
		},
		"KDET-005": {
			bad: []sample{
				one("cluster wide", "dana", "create", "clusterrolebindings", "", "b", 201, binding("cluster-admin", fields{"kind": "ServiceAccount", "namespace": "shop", "name": "web"})),
				one("in a namespace", "dana", "create", "rolebindings", "shop", "b", 201, binding("cluster-admin", fields{"kind": "User", "name": "eve"})),
				one("one more subject", "dana", "patch", "clusterrolebindings", "", "b", 200, binding("cluster-admin", fields{"kind": "User", "name": "eve"})),
			},
			good: []sample{
				one("another role", "dana", "create", "clusterrolebindings", "", "b", 201, binding("view", fields{"kind": "User", "name": "eve"})), one("refused", "dana", "create", "clusterrolebindings", "", "b", 403, binding("cluster-admin")),
				one("trial run", "dana", "create", "clusterrolebindings", "", "b", 201, binding("cluster-admin"), fields{"requestURI": "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings?dryRun=All"}),
			},
		},
		"KDET-006": {
			bad:  []sample{one("asks for a token", "dana", "create", "serviceaccounts/token", "shop", "web", 201)},
			good: []sample{one("kubelet", "system:node:worker-1", "create", "serviceaccounts/token", "shop", "web", 201), one("creates the account", "dana", "create", "serviceaccounts", "shop", "web", 201), one("refused", "dana", "create", "serviceaccounts/token", "shop", "web", 403)},
		},
		"KDET-007": {
			bad: []sample{
				one("privileged", "dana", "create", "pods", "shop", "p", 201, privileged), one("host path", "dana", "create", "pods", "shop", "p", 201, pod(fields{"volumes": []fields{{"hostPath": fields{"path": "/"}}}})),
				one("template", "dana", "create", "daemonsets", "shop", "d", 201, fields{"requestObject": fields{"spec": fields{"template": fields{"spec": fields{"hostPID": true}}}}}),
				one("job template", "dana", "create", "cronjobs", "shop", "d", 201, fields{"requestObject": fields{"spec": fields{"jobTemplate": fields{"spec": fields{"template": fields{"spec": fields{"hostNetwork": true}}}}}}}),
				one("capability", "dana", "create", "pods", "shop", "p", 201, pod(fields{"initContainers": []fields{{"securityContext": fields{"capabilities": fields{"add": []string{"CAP_SYS_ADMIN"}}}}}})),
			},
			good: []sample{
				one("plain", "dana", "create", "pods", "shop", "p", 201, pod(nil)), one("small capability", "dana", "create", "pods", "shop", "p", 201, pod(fields{"containers": []fields{{"securityContext": fields{"capabilities": fields{"add": []string{"NET_BIND_SERVICE"}}}}}})),
				one("refused", "dana", "create", "pods", "shop", "p", 403, privileged), one("made by a controller", "system:serviceaccount:kube-system:daemon-set-controller", "create", "pods", "shop", "p", 201, privileged),
			},
		},
		"KDET-008": {
			bad:  []sample{one("deployment", "dana", "create", "deployments", "kube-system", "helper", 201, pod(nil))},
			good: []sample{one("another namespace", "dana", "create", "deployments", "shop", "helper", 201, pod(nil)), one("a controller", "system:serviceaccount:kube-system:replicaset-controller", "create", "pods", "kube-system", "dns-1", 201, pod(nil)), one("config", "dana", "create", "configmaps", "kube-system", "x", 201)},
		},
		"KDET-009": {
			bad: []sample{{"fifty in ten minutes", many(50, 10*time.Second, func(index int) fields { return helper.event(web, "list", "nodes", "", "", 403) })}},
			good: []sample{
				{"forty-nine", many(49, time.Second, func(index int) fields { return helper.event(web, "list", "nodes", "", "", 403) })}, {"slowly", many(90, time.Minute, func(index int) fields { return helper.event(web, "list", "nodes", "", "", 403) })},
				{"not found", many(90, time.Second, func(index int) fields { return helper.event(web, "get", "pods", "shop", "x", 404) })},
			},
		},
		"KDET-010": {
			bad:  []sample{one("events", "dana", "deletecollection", "events", "shop", "", 200), one("webhook", "dana", "delete", "validatingwebhookconfigurations", "", "policy", 200), one("policy", "dana", "delete", "validatingadmissionpolicybindings", "", "p", 200)},
			good: []sample{one("a pod", "dana", "delete", "pods", "shop", "web", 200), one("reads events", "dana", "list", "events", "shop", "", 200), one("refused", "dana", "delete", "events", "shop", "e", 403)},
		},
		"KDET-011": {
			bad:  []sample{one("public address", web, "list", "pods", "shop", "", 200, from("203.0.113.9")), one("claims to be inside", web, "list", "pods", "shop", "", 200, from("10.0.0.1", "203.0.113.9")), one("behind a balancer", web, "list", "pods", "shop", "", 200, from("203.0.113.9", "10.0.0.1"))},
			good: []sample{one("pod address", web, "list", "pods", "shop", "", 200, from("10.42.0.9")), one("a person", "dana", "list", "pods", "shop", "", 200, from("203.0.113.9")), one("expired token", web, "list", "pods", "shop", "", 401, from("203.0.113.9")), one("provider network", web, "list", "pods", "shop", "", 200, from("100.64.3.2"))},
		},
		"KDET-012": {
			bad:  []sample{one("creates one", web, "create", "cronjobs", "shop", "beacon", 201, pod(nil))},
			good: []sample{one("changes one", web, "patch", "cronjobs", "shop", "beacon", 200), one("a job", web, "create", "jobs", "shop", "once", 201, pod(nil)), one("refused", web, "create", "cronjobs", "shop", "beacon", 403)},
		},
	} {
		rule := FindRule(id)
		if rule == nil {
			t.Fatalf("there is no rule %s", id)
		}
		if _, known := attack.Containers.Technique(rule.Technique); !known {
			t.Errorf("%s has the unknown technique %s", id, rule.Technique)
		}
		for wanted, items := range [][]sample{samples.good, samples.bad} {
			for _, item := range items {
				t.Run(id+"/"+item.name, func(t *testing.T) {
					world := newWorld(t, true)
					world.next = 1000
					events := item.make(world)
					world.send(events...)
					if found := world.signals("rule:" + id); len(found) != wanted {
						t.Fatalf("%d signals, want %d: %+v", len(found), wanted, found)
					} else if wanted == 1 && (found[0].Detail == "" || found[0].Identity == "" || found[0].Severity != string(rule.Severity)) {
						t.Errorf("signal = %+v", found[0])
					}
				})
			}
		}
	}
	if len(Rules) != 12 {
		t.Errorf("%d rules, and the test knows 12", len(Rules))
	}
}

func TestNewValuesNeedTimeToLearn(t *testing.T) {
	world := newWorld(t, false)
	read := func(user string) { world.send(world.event(user, "get", "secrets", "shop", "db", 200)) }
	read("system:serviceaccount:shop:web")
	world.now = world.now.Add(Learning - time.Hour)
	read("system:serviceaccount:shop:late")
	if found := world.signals(""); len(found) != 0 {
		t.Fatalf("signals while learning: %+v", found)
	}
	world.now = world.now.Add(2 * time.Hour)
	read("system:serviceaccount:shop:web")
	read("system:serviceaccount:shop:late")
	read("system:serviceaccount:shop:thief")
	if found := world.signals(""); len(found) != 1 || found[0].Identity != "system:serviceaccount:shop:thief" {
		t.Fatalf("signals after learning = %+v", found)
	}
	// What was away for a month is new again.
	world.now = world.now.Add(31 * 24 * time.Hour)
	if err := world.Store.Expire(t.Context()); err != nil {
		t.Fatal(err)
	}
	read("system:serviceaccount:shop:web")
	if found := world.signals("identity:*web"); len(found) != 1 {
		t.Errorf("a value that was away = %+v", found)
	}
}

func TestSignalsJoinEventsOfAnHour(t *testing.T) {
	world := newWorld(t, true)
	run := func(pod string) Outcome {
		return world.send(world.event("dana", "create", "pods/exec", "shop", pod, 101))
	}
	if outcome := run("web-1"); outcome.Signals != 1 {
		t.Fatalf("outcome = %+v", outcome)
	}
	world.now = world.now.Add(50 * time.Minute)
	if outcome := run("db-0"); outcome.Signals != 0 {
		t.Fatalf("outcome = %+v", outcome)
	}
	found := world.signals("")
	if len(found) != 1 || found[0].Count != 2 || found[0].LastAt.Sub(found[0].FirstAt) < 50*time.Minute || !slices.Contains(found[0].Objects, "Pod/shop/db-0") || !strings.Contains(found[0].Detail, "db-0") {
		t.Fatalf("signals = %+v", found)
	}
	if events, err := world.Store.SignalEvents(t.Context(), found[0].ID); err != nil || len(events) != 2 || events[0].Name != "db-0" || events[0].Agent != "kubectl/v1.36" {
		t.Errorf("events = %+v, %v", events, err)
	}
	world.now = world.now.Add(20 * time.Minute)
	run("web-1")
	if found := world.signals(""); len(found) != 2 {
		t.Fatalf("after an hour = %+v", found)
	}
	// A closed signal stays closed, and what happens later is a new one.
	latest := world.signals("")[0]
	decide := func(version int) error {
		return world.Store.Write(t.Context(), func(tx *store.Tx) error {
			return tx.DecideSignal(latest.ID, version, store.SignalClosed, "expected", "", "dana")
		})
	}
	if err := decide(latest.Version); err != nil {
		t.Fatal(err)
	}
	if err := decide(latest.Version); err != store.ErrConflict {
		t.Errorf("an old version = %v", err)
	}
	world.now = world.now.Add(time.Minute)
	run("web-1")
	if open := world.signals("-status:closed"); len(open) != 2 || open[0].ID == latest.ID {
		t.Errorf("open after closing = %+v", open)
	}
}

func TestThresholdsCountEveryEventOnce(t *testing.T) {
	world := newWorld(t, true)
	for index := range 24 {
		world.now = world.now.Add(time.Second)
		world.send(world.event("dana", "get", "secrets", "shop", fmt.Sprint("s", index), 200))
	}
	found := world.signals("rule:KDET-003")
	if len(found) != 1 || found[0].Count != 24 {
		t.Fatalf("signals = %+v", found)
	}
	if events, err := world.Store.SignalEvents(t.Context(), found[0].ID); err != nil || len(events) != 24 || events[23].Name != "s0" {
		t.Errorf("%d events, %v", len(events), err)
	}
}

func TestEventsCountOnce(t *testing.T) {
	world := newWorld(t, true)
	event := world.event("dana", "create", "pods/exec", "shop", "web", 101)
	started, panicked := world.event("dana", "create", "pods/exec", "shop", "web", 101, fields{"stage": "ResponseStarted"}), world.event("dana", "create", "pods/exec", "shop", "web", 200, fields{"stage": "Panic"})
	outcome := world.send(event, event, started, panicked)
	if outcome != (Outcome{Accepted: 2, Repeated: 1, Skipped: 1, Signals: 1}) {
		t.Fatalf("outcome = %+v", outcome)
	}
	if outcome := world.send(event); outcome != (Outcome{Repeated: 1}) {
		t.Fatalf("sent again = %+v", outcome)
	}
	old := world.event("dana", "create", "pods/exec", "shop", "web", 101, fields{"stageTimestamp": world.now.Add(-25 * time.Hour).Format(time.RFC3339Nano)})
	future := world.event("dana", "create", "pods/exec", "shop", "web", 101, fields{"stageTimestamp": world.now.Add(time.Hour).Format(time.RFC3339Nano)})
	if outcome := world.send(old, future); outcome != (Outcome{Outdated: 2}) {
		t.Fatalf("old and future = %+v", outcome)
	}
	if found := world.signals(""); len(found) != 1 || found[0].Count != 2 {
		t.Errorf("signals = %+v", found)
	}
	// An event stays known as long as it would be accepted.
	world.now = world.now.Add(23 * time.Hour)
	if err := world.Store.Expire(t.Context()); err != nil {
		t.Fatal(err)
	}
	if outcome := world.send(event); outcome != (Outcome{Repeated: 1}) {
		t.Errorf("a day later = %+v", outcome)
	}
}

func TestContentIsNeverStored(t *testing.T) {
	world := newWorld(t, true)
	content := fields{"level": "RequestResponse", "requestObject": fields{"kind": "Secret", "data": fields{"password": secretValue}}, "responseObject": fields{"status": fields{"token": secretValue}, "data": fields{"password": secretValue}}, "requestURI": "/api/v1/x?command=" + secretValue, "annotations": fields{"note": secretValue}, "responseStatus": fields{"code": 201, "message": secretValue}}
	world.send(
		world.event("dana", "create", "secrets", "shop", "db", 201, content), world.event("dana", "get", "secrets", "shop", "db", 200, content), world.event("dana", "create", "configmaps", "shop", "db", 201, content),
		world.event("dana", "create", "serviceaccounts/token", "shop", "web", 201, content), world.event("dana", "create", "pods/exec", "shop", "web", 101, content),
		world.event("dana", "create", "pods", "shop", "web", 201, fields{"requestObject": fields{"spec": fields{"hostPID": true, "containers": []fields{{"env": []fields{{"name": "PASSWORD", "value": secretValue}}, "args": []string{secretValue}}}}}}),
	)
	if found := world.signals(""); len(found) < 3 {
		t.Fatalf("signals = %+v", found)
	}
	directory := filepath.Dir(world.Store.Path())
	files, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	size := 0
	for _, file := range files {
		data, err := os.ReadFile(filepath.Join(directory, file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		size += len(data)
		if strings.Contains(string(data), secretValue) {
			t.Errorf("%s contains the content of a request", file.Name())
		}
	}
	if size < 100_000 {
		t.Errorf("only %d bytes were searched", size)
	}
}

func TestMissingContentIsSaid(t *testing.T) {
	world := newWorld(t, true)
	blind := func() []string {
		logs, err := world.Store.AuditLogs(t.Context(), "c")
		if err != nil {
			t.Fatal(err)
		}
		return logs[0].Blind
	}
	world.send(world.event("dana", "create", "clusterrolebindings", "", "b", 201), world.event("dana", "create", "pods", "shop", "p", 201))
	if got := blind(); !slices.Equal(got, []string{"bindings", "pods"}) || FindRule("KDET-005").Sees(got) || !FindRule("KDET-002").Sees(got) {
		t.Fatalf("blind = %v", got)
	}
	world.send(world.event("dana", "create", "clusterrolebindings", "", "b", 201, binding("view")), world.event("dana", "create", "pods", "shop", "p", 201, pod(nil)))
	if got := blind(); len(got) != 0 {
		t.Errorf("blind after a better policy = %v", got)
	}
}

func TestExceptionsAreEditable(t *testing.T) {
	world := newWorld(t, true)
	change := func(change func(*store.SignalException)) {
		t.Helper()
		if err := world.Store.Write(t.Context(), func(tx *store.Tx) error {
			items, err := tx.SignalExceptions()
			if err != nil {
				return err
			}
			change(&items[0])
			_, err = tx.SaveSignalException(items[0])
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	run := func() int {
		return world.send(world.event("system:apiserver", "create", "pods/exec", "shop", "web", 101)).Signals
	}
	if run() != 0 {
		t.Error("the control plane has a signal")
	}
	change(func(item *store.SignalException) { item.Rules = []string{"KDET-001"} })
	if run() != 1 {
		t.Error("an exception for another rule still counts")
	}
}

func TestPatterns(t *testing.T) {
	for _, test := range []struct {
		pattern, name string
		want          bool
	}{{"a", "a", true}, {"a", "ab", false}, {"a*", "ab", true}, {"*b", "ab", true}, {"a*c", "abc", true}, {"a*c", "abd", false}, {"a*b*c", "axbyc", true}, {"a*b*c", "acb", false}, {"ab*b", "ab", false}, {"*", "", true}, {"system:node:*", "system:nodes", false}} {
		if got := Matches(test.pattern, test.name); got != test.want {
			t.Errorf("Matches(%q, %q) = %v", test.pattern, test.name, got)
		}
	}
}

func TestReadRefusesOtherData(t *testing.T) {
	for _, text := range []string{"no JSON", `{"kind":"Pod"}`, `[1,2]`, `{"auditID":`} {
		if _, err := Read(strings.NewReader(text)); err == nil {
			t.Errorf("%q is an audit log", text)
		}
	}
	world := newWorld(t, false)
	first, _ := json.Marshal(world.event("dana", "get", "pods", "shop", "web", 200))
	second, _ := json.Marshal([]fields{world.event("dana", "get", "pods", "shop", "web", 200), {"kind": "Pod"}})
	batch, err := Read(strings.NewReader(string(first) + "\n" + string(second)))
	if err != nil || len(batch.Events) != 2 || batch.Broken != 1 {
		t.Errorf("batch = %+v, %v", batch, err)
	}
	if batch, err := Read(strings.NewReader("")); err != nil || batch.Size() != 0 {
		t.Errorf("nothing = %+v, %v", batch, err)
	}
}

func TestTooManyEventsAreRefusedAndCounted(t *testing.T) {
	world := newWorld(t, true)
	batch := Batch{Skipped: PerMinute - 1}
	if _, err := world.Take(t.Context(), "c", batch); err != nil {
		t.Fatal(err)
	}
	if _, err := world.Take(t.Context(), "c", Batch{Skipped: 2}); !strings.Contains(fmt.Sprint(err), ErrTooMany.Error()) {
		t.Fatalf("too many = %v", err)
	}
	world.now = world.now.Add(time.Minute)
	if _, err := world.Take(t.Context(), "c", Batch{Skipped: 2}); err != nil {
		t.Errorf("a minute later = %v", err)
	}
	if logs, err := world.Store.AuditLogs(t.Context(), ""); err != nil || logs[0].Refused != 2 {
		t.Errorf("logs = %+v, %v", logs, err)
	}
}

func TestSilenceIsNoted(t *testing.T) {
	world := newWorld(t, true)
	world.send(world.event("dana", "get", "pods", "shop", "web", 200))
	silent := func() (bool, int) {
		t.Helper()
		if err := world.Listen(t.Context()); err != nil {
			t.Fatal(err)
		}
		logs, err := world.Store.AuditLogs(t.Context(), "c")
		if err != nil {
			t.Fatal(err)
		}
		events, err := world.Store.SystemEvents(t.Context(), 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		return logs[0].Silent, len(events)
	}
	for _, step := range []struct {
		wait   time.Duration
		silent bool
		events int
	}{{14 * time.Minute, false, 0}, {time.Minute, true, 1}, {time.Hour, true, 1}} {
		world.now = world.now.Add(step.wait)
		if got, events := silent(); got != step.silent || events != step.events {
			t.Errorf("after %s: silent %v with %d events", step.wait, got, events)
		}
	}
	world.send(world.event("dana", "get", "pods", "shop", "web", 200))
	if got, _ := silent(); got {
		t.Error("the log is back, and still silent")
	}
}

// The API server renames its log file and starts a new one. No event is lost and
// none counts twice, also if KubeHunt was not running at that time.
func TestFilesAreFollowedThroughRotation(t *testing.T) {
	world := newWorld(t, true)
	directory := t.TempDir()
	name := filepath.Join(directory, "audit.log")
	line := func() string {
		data, _ := json.Marshal(world.event("dana", "create", "pods/exec", "shop", "web", 101))
		return string(data) + "\n"
	}
	write := func(text string) {
		t.Helper()
		file, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.WriteString(text); err != nil {
			t.Fatal(err)
		}
		_ = file.Close()
	}
	reader := &follower{service: world.Service, path: name, cluster: "c"}
	defer func() { reader.close() }()
	rotations := 0
	rotate := func() {
		t.Helper()
		rotations++
		if runtime.GOOS == "windows" {
			reader.close() // Windows does not rename an open file.
		}
		old := filepath.Join(directory, fmt.Sprintf("audit-2026-12-15T09-%02d-00.000.log", rotations))
		if err := os.Rename(name, old); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(time.Duration(rotations-100) * time.Minute)
		if err := os.Chtimes(old, at, at); err != nil {
			t.Fatal(err)
		}
	}
	want := int64(1)
	check := func(step string, more int64) {
		t.Helper()
		want += more
		if err := reader.read(context.Background()); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		logs, err := world.Store.AuditLogs(t.Context(), "c")
		if err != nil {
			t.Fatal(err)
		}
		if logs[0].Accepted != want || logs[0].Broken != 0 {
			t.Fatalf("%s: %d events, want %d, and %d broken", step, logs[0].Accepted, want, logs[0].Broken)
		}
	}
	write(line() + line())
	check("the first lines", 2)
	half := line()
	write(half[:40])
	check("half a line", 0)
	write(half[40:])
	check("the other half", 1)
	check("nothing new", 0)
	write(line())
	rotate()
	write(line() + line())
	check("a rotation with a rest", 3)
	rotate()
	write(line())
	rotate()
	write(line() + line())
	check("two rotations at once", 3)

	reader.close()
	reader = &follower{service: world.Service, path: name, cluster: "c"}
	check("a restart", 0)
	write(line())
	reader.close()
	rotate()
	write(line() + line())
	rotate()
	write(line())
	reader = &follower{service: world.Service, path: name, cluster: "c"}
	check("two rotations during a restart", 4)

	if err := os.Truncate(name, 0); err != nil {
		t.Fatal(err)
	}
	write(line())
	check("an emptied file", 1)
	write(strings.Repeat("x", 100) + "\n")
	if err := reader.read(t.Context()); err != nil {
		t.Fatal(err)
	}
	if logs, _ := world.Store.AuditLogs(t.Context(), "c"); logs[0].Broken != 1 || logs[0].Accepted != want {
		t.Errorf("a broken line = %+v", logs[0])
	}
}

func TestAnalyzeSaysWhatItCannotJudge(t *testing.T) {
	world := newWorld(t, false)
	world.now = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	data, _ := json.Marshal(world.event("dana", "create", "pods/exec", "shop", "web", 101))
	second, _ := json.Marshal(world.event("dana", "create", "clusterrolebindings", "", "b", 201))
	result, err := Analyze(t.Context(), strings.NewReader(string(data)), strings.NewReader(string(data)+string(second)))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || len(result.Findings[0].Events) != 1 || result.Accepted != 2 || result.Repeated != 1 || len(result.Unjudged) != 5 || !slices.Equal(result.Blind, []string{"KDET-005"}) {
		t.Errorf("analysis = %+v", result)
	}
}
