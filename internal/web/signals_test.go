package web

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/detect"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

type fields = map[string]any

const webAccount = "system:serviceaccount:checkout:web"

// auditLog builds the events of an API server.
type auditLog struct {
	now    time.Time
	number int
	events []fields
}

func (log *auditLog) add(user, verb, resource, namespace, name string, code int, extra ...fields) {
	log.number++
	at := log.now.Add(time.Duration(log.number) * time.Millisecond)
	resource, subresource, _ := strings.Cut(resource, "/")
	event := fields{
		"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": fmt.Sprint(log.now.UnixNano(), "-", log.number), "stage": "ResponseComplete", "verb": verb, "requestURI": "/api/v1/" + resource,
		"user": fields{"username": user}, "sourceIPs": []string{"10.42.0.17"}, "userAgent": "kubectl/v1.36.1 (linux/amd64)", "responseStatus": fields{"code": code}, "stageTimestamp": at.Format(time.RFC3339Nano),
		"objectRef": fields{"resource": resource, "subresource": subresource, "namespace": namespace, "name": name},
	}
	for _, more := range extra {
		for key, value := range more {
			event[key] = value
		}
	}
	log.events = append(log.events, event)
}

// body returns the collected events as the webhook of an API server sends them.
func (log *auditLog) body() string {
	data, _ := json.Marshal(fields{"kind": "EventList", "apiVersion": "audit.k8s.io/v1", "items": log.events})
	log.events = nil
	return string(data)
}

func from(address string) fields { return fields{"sourceIPs": []string{address}} }

func adminBinding(subject string) fields {
	return fields{"level": "RequestResponse", "responseObject": fields{"roleRef": fields{"name": "cluster-admin"}, "subjects": []fields{{"kind": "User", "name": subject}}}}
}

func privilegedPod() fields {
	return fields{"level": "Request", "requestObject": fields{"spec": fields{"hostPID": true, "containers": []fields{{"securityContext": fields{"privileged": true}}}}}}
}

func (console *console) hear(t testing.TB, cluster string, log *auditLog) detect.Outcome {
	t.Helper()
	batch, err := detect.Read(strings.NewReader(log.body()))
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := console.detect.Take(t.Context(), cluster, batch)
	if err != nil {
		t.Fatal(err)
	}
	return outcome
}

// exampleSignals has a quiet audit log with an attack in it, and a second log
// that went silent.
func (console *console) exampleSignals(t testing.TB, days int) {
	t.Helper()
	end := console.now().UTC()
	clock := end
	console.database.Now = func() time.Time { return clock }
	defer func() { console.database.Now = func() time.Time { return end } }()
	production, staging := console.targets[0].snapshot().ClusterID, console.targets[1].snapshot().ClusterID
	for day := days; day >= 0; day-- {
		for _, hour := range []int{20, 14, 8, 3, 0} {
			clock = end.Add(-time.Duration(day)*24*time.Hour - time.Duration(hour)*time.Hour)
			log := &auditLog{now: clock.Add(-time.Minute)}
			for index := range 30 + (day*7+hour*5)%25 {
				log.add(webAccount, "get", "configmaps", "checkout", fmt.Sprint("settings-", index%3), 200)
				log.add("system:serviceaccount:payments:api", "get", "secrets", "payments", "database", 200)
				if index%4 == 0 {
					log.add("dana", "list", "pods", "checkout", "", 200)
					log.add("system:serviceaccount:monitoring:web", "list", "nodes", "", "", 403)
				}
			}
			switch {
			case day%6 == 2 && hour == 8:
				log.add("dana", "create", "pods/exec", "checkout", "web-7d4b9c-x2x9z", 101)
			case day == 9 && hour == 14:
				log.add("release-bot", "create", "cronjobs", "platform", "nightly-cleanup", 201)
			case day == 5 && hour == 3:
				log.add("release-bot", "create", "daemonsets", "kube-system", "node-agent", 201, privilegedPod())
			case day == 3 && hour == 14:
				log.add("eren", "delete", "validatingwebhookconfigurations", "", "image-policy", 200)
			case day == 0 && hour == 3:
				for index := range 26 {
					log.add(webAccount, "get", "secrets", "checkout", fmt.Sprint("credential-", index), 200, from("203.0.113.45"), fields{"userAgent": "python-requests/2.32"})
				}
				for range 60 {
					log.add(webAccount, "list", "secrets", "payments", "", 403, from("203.0.113.45"), fields{"userAgent": "python-requests/2.32"})
				}
			case day == 0 && hour == 0:
				log.add("system:serviceaccount:payments:api", "create", "clusterrolebindings", "", "support", 201, adminBinding("support-team"), from("203.0.113.45"))
			}
			console.hear(t, production, log)
			if day > 2 {
				log.add("dana", "list", "pods", "checkout", "", 200)
				console.hear(t, staging, log)
			}
		}
	}
	clock = end
	items, err := console.database.Signals(t.Context(), store.SignalQuery{Query: parseSignals("rule:KDET-002")}, store.Page{Limit: 10}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := console.database.Write(t.Context(), func(tx *store.Tx) error {
		for index, item := range items {
			status, reason := store.SignalClosed, "expected"
			if index == 0 {
				status, reason = store.SignalReview, ""
			}
			if err := tx.DecideSignal(item.ID, item.Version, status, reason, "Debugging of the checkout", "dana"); err != nil {
				return err
			}
		}
		return tx.RefreshSignaled(production)
	}); err != nil {
		t.Fatal(err)
	}
}

func TestIngest(t *testing.T) {
	console, people := newAccounts(t, everyone)
	fresh, err := console.addTarget("fresh", &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	console.history(t, 2, &shop{name: "production", seed: 1})
	key := people["admin"].withKey(t, "ingest")
	log := &auditLog{now: console.now().Add(-time.Minute)}
	const address = apiPrefix + "ingest/audit/"

	log.add("dana", "create", "pods/exec", "checkout", "web-7d4b9c-x2x9z", 101)
	body := log.body()
	send := func(path, body string, headers ...string) (int, detect.Outcome) {
		t.Helper()
		answer := key.json(http.MethodPost, path, body, headers...)
		var outcome detect.Outcome
		if answer.Code == http.StatusOK {
			if err := json.Unmarshal(answer.Body.Bytes(), &outcome); err != nil {
				t.Fatal(err)
			}
		}
		return answer.Code, outcome
	}
	if code, outcome := send(address+"production?timeout=30s", body); code != http.StatusOK || outcome != (detect.Outcome{Accepted: 1, Signals: 1}) {
		t.Fatalf("first = %d %+v", code, outcome)
	}
	if code, outcome := send(apiPrefix+"ingest/audit?cluster=production", body); code != http.StatusOK || outcome != (detect.Outcome{Repeated: 1}) {
		t.Errorf("again = %d %+v", code, outcome)
	}
	log.add("dana", "list", "pods", "checkout", "", 200)
	var packed bytes.Buffer
	writer := gzip.NewWriter(&packed)
	_, _ = writer.Write([]byte(log.body()))
	_ = writer.Close()
	if code, outcome := send(address+"production", packed.String(), "Content-Encoding", "gzip"); code != http.StatusOK || outcome.Accepted != 1 {
		t.Errorf("gzip = %d %+v", code, outcome)
	}
	var bomb bytes.Buffer
	writer = gzip.NewWriter(&bomb)
	blank := bytes.Repeat([]byte(" "), 1<<20)
	for range 11 {
		_, _ = writer.Write(blank)
	}
	_ = writer.Close()
	for name, item := range map[string]struct {
		path, body, encoding string
		want                 int
	}{
		"no cluster":       {apiPrefix + "ingest/audit", body, "", http.StatusBadRequest},
		"unknown cluster":  {address + "other", body, "", http.StatusNotFound},
		"not scanned yet":  {address + fresh.name, body, "", http.StatusConflict},
		"not a log":        {address + "production", `{"hello":1}`, "", http.StatusBadRequest},
		"not gzip":         {address + "production", body, "gzip", http.StatusBadRequest},
		"another encoding": {address + "production", body, "br", http.StatusUnsupportedMediaType},
		"too large":        {address + "production", strings.Repeat(" ", detect.LargestBody+1), "", http.StatusRequestEntityTooLarge},
		"grows too large":  {address + "production", bomb.String(), "gzip", http.StatusRequestEntityTooLarge},
	} {
		if code, _ := send(item.path, item.body, "Content-Encoding", item.encoding); code != item.want {
			t.Errorf("%s = %d, want %d", name, code, item.want)
		}
	}
	// The key can send a log and do nothing else.
	for _, path := range []string{"findings", "signals", "audit-logs", "clusters"} {
		if answer := key.get(apiPrefix + path); answer.Code != http.StatusForbidden {
			t.Errorf("a key for logs reads %s: %d", path, answer.Code)
		}
	}
	if answer := people["admin"].withKey(t, "view", "scan", "triage", "configure").json(http.MethodPost, address+"production", body); answer.Code != http.StatusForbidden {
		t.Errorf("another key sends a log: %d", answer.Code)
	}
	if answer := people["analyst"].withKey(t, "ingest").json(http.MethodPost, address+"production", body); answer.Code != http.StatusForbidden {
		t.Errorf("a key gives its owner more: %d", answer.Code)
	}
}

func TestIngestSaysWhenItIsTooMuch(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 1, &shop{name: "production", seed: 1})
	lines := strings.Repeat("{}\n", detect.PerMinute)
	log := &auditLog{now: console.now().Add(-time.Minute)}
	log.add("dana", "list", "pods", "checkout", "", 200)
	one, _ := json.Marshal(log.events[0])
	key := people["admin"].withKey(t, "ingest")
	answer := key.json(http.MethodPost, apiPrefix+"ingest/audit", string(one)+"\n"+lines)
	if answer.Code != http.StatusTooManyRequests || answer.Header().Get("Retry-After") == "" {
		t.Fatalf("too much = %d %s", answer.Code, answer.Body)
	}
	if page := people["viewer"].get(signalsPath + "/logs").Body.String(); !strings.Contains(page, "<strong>100,001</strong>") {
		t.Error("the page does not count what was lost")
	}
}

func TestSignalPages(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 3, &shop{name: "production", seed: 1}, &shop{name: "staging", seed: 40})
	viewer, analyst := people["viewer"], people["analyst"]
	if page := viewer.get(signalsPath).Body.String(); !strings.Contains(page, "No audit log arrives yet") {
		t.Error("the page looks safe without a log")
	}
	console.exampleSignals(t, 30)
	contains := func(person *person, path string, texts ...string) string {
		t.Helper()
		answer := person.get(path)
		if answer.Code != http.StatusOK {
			t.Fatalf("%s = %d", path, answer.Code)
		}
		for _, text := range texts {
			if !strings.Contains(answer.Body.String(), text) {
				t.Errorf("%s does not say %q", path, text)
			}
		}
		return answer.Body.String()
	}
	contains(viewer, signalsPath, "Many Secrets read in a short time", "Nobody watches one cluster at the moment.", "the audit log went silent", "203.0.113.45")
	contains(viewer, signalsPath+"?q=rule:KDET-010", "image-policy", "eren")
	contains(viewer, signalsPath+"?q=wrong:x", "query-problem")
	contains(viewer, signalsPath+"/rules", "KDET-012", "Partly assessed", "staging: the audit log is silent", "T1609")
	contains(viewer, signalsPath+"/logs", "Receiving", "Silent", "Requests in the past 7 days")
	if page := contains(viewer, signalsPath+"/exceptions", "The control plane", "Built in"); strings.Contains(page, "Save exception") {
		t.Error("a viewer can write exceptions")
	}
	contains(people["admin"], signalsPath+"/exceptions?identity="+webAccount+"&rule=KDET-003", webAccount+"\n</textarea>", `value="KDET-003" checked`)
	if text := contains(viewer, signalsPath+"/logs/webhook.yaml?cluster=production", "/api/v1/ingest/audit/production", "tokenFile"); strings.Contains(text, "khp_") {
		t.Error("the file has a key")
	}
	contains(viewer, signalsPath+"/logs/policy.yaml", "audit.k8s.io/v1")
	if text := contains(viewer, signalsPath+"/suggest?field=identity"); !strings.Contains(text, webAccount) {
		t.Errorf("suggestions = %s", text)
	}

	items, err := console.database.Signals(t.Context(), store.SignalQuery{Query: parseSignals("rule:KDET-003")}, store.Page{Limit: 5}, 0)
	if err != nil || len(items) != 1 {
		t.Fatal(items, err)
	}
	path := fmt.Sprint(signalsPath, "/", items[0].ID)
	contains(viewer, path, "python-requests/2.32", "What this identity did", "Deployment/checkout/web", "Show 16 more events", "Open findings of these assets")
	for _, denied := range []string{signalsPath, path, signalsPath + "/rules", signalsPath + "/logs", signalsPath + "/exceptions", signalsPath + "/suggest?field=identity"} {
		if answer := people["scoped"].get(denied); answer.Code != http.StatusForbidden {
			t.Errorf("a person of one namespace opens %s: %d", denied, answer.Code)
		}
	}
	signaled := func() int {
		t.Helper()
		found, err := query.Parse(store.FindingSchema, "signal:yes state:open")
		if err != nil {
			t.Fatal(err)
		}
		count, err := console.database.CountFindings(t.Context(), store.FindingQuery{Query: found, Access: store.Everything, Now: console.now()})
		if err != nil {
			t.Fatal(err)
		}
		return count
	}
	if signaled() == 0 {
		t.Fatal("no finding is linked to the attack")
	}
	contains(people["admin"], "/inbox", "Signs of exploitation")
	if answer := analyst.post(path+"/status", url.Values{"version": {"1"}, "status": {store.SignalClosed}}); answer.Code != http.StatusBadRequest {
		t.Errorf("closed without a reason: %d", answer.Code)
	}
	if answer := viewer.post(path+"/status", url.Values{"version": {"1"}, "status": {store.SignalReview}}); answer.Code != http.StatusForbidden {
		t.Errorf("a viewer decides: %d", answer.Code)
	}
	open, err := console.database.Signals(t.Context(), store.SignalQuery{Query: openSignals}, store.Page{Limit: 50}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range open {
		if answer := analyst.post(fmt.Sprint(signalsPath, "/", item.ID, "/status"), url.Values{"version": {fmt.Sprint(item.Version)}, "status": {store.SignalClosed}, "reason": {"test"}, "note": {"An exercise"}}); answer.Code != http.StatusSeeOther {
			t.Fatalf("close = %d %s", answer.Code, answer.Body)
		}
	}
	if signaled() != 0 {
		t.Error("findings stay marked after every signal is closed")
	}
	if answer := analyst.post(path+"/status", url.Values{"version": {"1"}, "status": {store.SignalReview}}); answer.Code != http.StatusConflict {
		t.Errorf("an old version = %d", answer.Code)
	}
	contains(viewer, path, "An exercise", "A test or an exercise")
}

func TestExceptionsAreChecked(t *testing.T) {
	_, people := newAccounts(t, everyone)
	admin := people["admin"].withKey(t, "view", "configure")
	for _, body := range []string{
		`{"name":"","identities":["a"]}`, `{"name":"x","identities":[]}`, `{"name":"x","identities":["*"]}`, `{"name":"x","identities":["**"]}`, `{"name":"x","identities":["a"],"rules":["KDET-999"]}`,
		`{"name":"` + strings.Repeat("x", 101) + `","identities":["a"]}`, `{"name":"x","identities":["a"` + strings.Repeat(`,"a"`, 50) + `]}`,
	} {
		if answer := admin.json(http.MethodPost, apiPrefix+"signal-exceptions", body); answer.Code != http.StatusBadRequest {
			t.Errorf("%.60s = %d", body, answer.Code)
		}
	}
	if answer := admin.json(http.MethodDelete, apiPrefix+"signal-exceptions/1", "", "If-Match", `"1"`); answer.Code != http.StatusBadRequest {
		t.Errorf("a built-in exception was deleted: %d", answer.Code)
	}
}
