package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// write is one request that changes something.
type write struct {
	route, path string
	form        url.Values
	json        string
	headers     []string
}

// notHere are writes with a reason to be missing below.
var notHere = map[string]string{
	"POST /login":                                        "TestPasswordSignIn reads its records",
	"POST /dashboards/preview":                           "a preview stores nothing",
	"POST /automation/preview":                           "a preview stores nothing",
	"POST /api/v1/automation/preview":                    "a preview stores nothing",
	"POST /monitors/preview":                             "a preview stores nothing",
	"POST /api/v1/monitors/preview":                      "a preview stores nothing",
	"POST /api/v1/ownership/table/preview":               "a preview stores nothing",
	"POST /rules/try":                                    "a try stores nothing",
	"POST /api/v1/rules/try":                             "a try stores nothing",
	"POST /api/v1/ingest/audit":                          "a record for each batch of a log would hide the others",
	"POST /api/v1/ingest/audit/{target}":                 "a record for each batch of a log would hide the others",
	"POST /ai/analyze":                                   "TestOperationsAreRecorded",
	"POST /ai/verify":                                    "TestOperationsAreRecorded",
	"POST /paths/verify":                                 "TestOperationsAreRecorded",
	"POST /workflows/run":                                "TestOperationsAreRecorded",
	"POST /workflows/approve":                            "TestOperationsAreRecorded",
	"POST /workflows/cancel":                             "TestOperationsAreRecorded",
	"POST /mcp":                                          "TestMCP",
	"POST /investigations":                               "TestInvestigation",
	"POST /investigations/{id}/case":                     "TestInvestigation",
	"POST /investigations/{id}/delete":                   "TestInvestigation",
	"POST /investigations/{id}/stop":                     "TestInvestigationsStopAndFail",
	"POST /settings/assistant/test":                      "TestInvestigationsStopAndFail",
	"POST /clouds/accounts/{id}/test":                    "cloud_test.go tests preflight with fake control plane",
	"POST /clouds/accounts/{id}/discovery":               "cloud_test.go tests discovery with fake control plane",
	"POST /clouds/clusters/{id}/enroll":                  "cloud_test.go tests enrollment and version conflict",
	"POST /clouds/clusters/{id}/scan":                    "cloud_test.go tests background cloud scan",
	"POST /api/v1/cloud-accounts/{id}/credentials":       "cloud_test.go tests encrypted credential roundtrip",
	"POST /api/v1/cloud-accounts/{id}/credentials/clear": "cloud_test.go tests encrypted credential clear",
	"POST /api/v1/cloud-accounts/{id}/test":              "cloud_test.go tests preflight API",
	"POST /api/v1/cloud-accounts/{id}/discovery":         "cloud_test.go tests discovery API",
	"POST /api/v1/cloud-clusters/{id}/enroll":            "cloud_test.go tests enrollment API",
	"POST /api/v1/cloud-clusters/{id}/scan":              "cloud_test.go tests scan API and busy lock",
}

func oneFinding() *domain.ScanResult {
	return &domain.ScanResult{Findings: []domain.Finding{{RuleID: "KH-1", Title: "Problem", Severity: domain.SeverityCritical, Resource: domain.ResourceReference{Kind: "Deployment", Namespace: "shop", Name: "web"}}}}
}

// TestEveryWriteLeavesAnAuditRecord makes one change through every address.
func TestEveryWriteLeavesAnAuditRecord(t *testing.T) {
	console, people := newAccounts(t, everyone)
	target, err := console.addTarget("test", &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	give(t, target, oneFinding())
	log := &auditLog{now: console.now().Add(-time.Minute)}
	log.add("dana", "create", "pods/exec", "shop", "web-1", 101)
	console.hear(t, target.snapshot().ClusterID, log)
	admin := people["admin"]
	items, _, err := console.database.Findings(t.Context(), store.FindingQuery{Access: store.Everything, Now: console.now()}, store.Page{Limit: 1})
	if err != nil || len(items) != 1 {
		t.Fatal(items, err)
	}
	finding := items[0].ID
	goal := url.Values{"name": {"On time"}, "goal": {"95"}, "days": {"30"}}
	definition := `{"schema":1,"title":"Mine","widgets":[]}`
	viewer := fmt.Sprint(people["viewer"].id)
	secret := "a password that must not be stored"
	// Channel 1 and an undeliverable message.
	if err := console.database.Write(t.Context(), func(tx *store.Tx) error {
		channel, err := tx.CreateChannel(store.Channel{Name: "Down", Kind: "webhook", Config: json.RawMessage(`{"url":"https://example.com/down"}`), Enabled: true})
		if err != nil {
			return err
		}
		if err := tx.QueueNotification(store.Notification{Event: "e", ChannelID: channel, Kind: "test", Message: json.RawMessage("{}")}); err != nil {
			return err
		}
		desk, err := tx.CreateConnection(store.Connection{Name: "Desk", Kind: "github", Config: json.RawMessage(`{"repository":"acme/ops","ticket_per":"finding"}`)})
		if err != nil {
			return err
		}
		if err := tx.TurnConnection(desk, true, 1); err != nil {
			return err
		}
		return tx.EndAttempt(1, "no answer", time.Time{})
	}); err != nil {
		t.Fatal(err)
	}
	console.connections.Exports = t.TempDir()
	connection := url.Values{"kind": {"file"}, "name": {"File"}, "file": {"findings.json"}, "secret": {secret}, "version": {"1"}}
	channel := url.Values{"kind": {"webhook"}, "name": {"Hook"}, "url": {"https://example.com/hook"}, "secret": {"env:KUBEHUNT_HOOK"}, "version": {"1"}}
	watch := url.Values{"kind": {"threshold"}, "name": {"Open"}, "metric": {"open"}, "alarm": {"5"}, "max_age": {"7"}, "channel": {"2"}, "message": {secret}, "version": {"1"}}
	weekly := url.Values{"name": {"Weekly"}, "source": {"findings"}, "query": {"q=severity:critical"}, "format": {"csv"}, "frequency": {"weekly"}, "weekday": {"1"}, "time": {"08:00"}, "version": {"1"}}
	plan := `{"name":"Daily","source":"findings","format":"json","expression":"0 8 * * *"}`
	settings := `"config":{"metric":"open","alarm":5}`
	hook := `"config":{"url":"https://example.com/api","secret":"env:KUBEHUNT_HOOK"}`
	soon, later := time.Now().UTC().Add(time.Hour), time.Now().UTC().Add(2*time.Hour)
	writes := []write{
		{route: "/settings/channels", form: channel},
		{route: "/settings/channels/{id}", path: "/settings/channels/2", form: channel},
		{route: "/settings/channels/{id}/test", path: "/settings/channels/2/test"},
		{route: apiPrefix + "channels", json: `{"name":"API","kind":"webhook",` + hook + `}`},
		{route: "PUT " + apiPrefix + "channels/{id}", path: apiPrefix + "channels/3", json: `{"name":"Other",` + hook + `}`, headers: []string{"If-Match", `"1"`}},
		{route: "DELETE " + apiPrefix + "channels/{id}", path: apiPrefix + "channels/3", json: "{}", headers: []string{"If-Match", `"2"`}},
		{route: "/monitors", form: watch},
		{route: "/monitors/{id}", path: "/monitors/1", form: watch},
		{route: "/monitors/{id}/enable", path: "/monitors/1/enable", form: url.Values{"enabled": {"yes"}}},
		{route: "/monitors/{id}/mute", path: "/monitors/1/mute", form: url.Values{"muted": {"yes"}}},
		{route: "/monitors/{id}/test", path: "/monitors/1/test"},
		{route: "/monitors/{id}/delete", path: "/monitors/1/delete"},
		{route: "/monitors/messages/{id}/retry", path: "/monitors/messages/1/retry"},
		{route: apiPrefix + "monitors", json: `{"name":"API","kind":"threshold","channel_ids":[2],` + settings + `}`},
		{route: "PUT " + apiPrefix + "monitors/{id}", path: apiPrefix + "monitors/2", json: `{"name":"Other","channel_ids":[2],` + settings + `}`, headers: []string{"If-Match", `"1"`}},
		{route: apiPrefix + "monitors/{id}/mute", path: apiPrefix + "monitors/2/mute", json: `{"muted":true}`},
		{route: apiPrefix + "monitors/{id}/test", path: apiPrefix + "monitors/2/test", json: "{}"},
		{route: "DELETE " + apiPrefix + "monitors/{id}", path: apiPrefix + "monitors/2", json: "{}", headers: []string{"If-Match", `"2"`}},
		{route: "/downtimes", form: url.Values{"name": {"Work"}, "scope": {"all"}, "timezone": {"UTC"}, "starts": {soon.Format(localMinute)}, "ends": {later.Format(localMinute)}}},
		{route: "/downtimes/{id}/delete", path: "/downtimes/1/delete"},
		{route: apiPrefix + "downtimes", json: `{"name":"Work","scope":"all","starts_at":"` + soon.Format(time.RFC3339) + `","ends_at":"` + later.Format(time.RFC3339) + `"}`},
		{route: "DELETE " + apiPrefix + "downtimes/{id}", path: apiPrefix + "downtimes/2", json: "{}"},
		{route: "/settings/channels/{id}/delete", path: "/settings/channels/2/delete"},
		{route: connectionsPath, form: connection},
		{route: connectionsPath + "/{id}", path: connectionsPath + "/2", form: connection},
		{route: connectionsPath + "/{id}/turn", path: connectionsPath + "/2/turn", form: url.Values{"version": {"2"}, "enabled": {"yes"}}},
		{route: connectionsPath + "/{id}/try", path: connectionsPath + "/2/try"},
		{route: connectionsPath + "/{id}/retry", path: connectionsPath + "/2/retry"},
		{route: connectionsPath + "/{id}/delete", path: connectionsPath + "/2/delete", form: url.Values{"confirm": {"File"}}},
		{route: "/findings/ticket", form: url.Values{"id": {finding}, "connection": {"1"}}},
		{route: apiPrefix + "findings/{id}/tickets", path: apiPrefix + "findings/" + finding + "/tickets", json: `{"connection_id":1}`},
		{route: apiPrefix + "connections", json: `{"name":"API","kind":"file","config":{"file":"api.json"}}`},
		{route: "PUT " + apiPrefix + "connections/{id}", path: apiPrefix + "connections/3", json: `{"name":"Other","config":{"file":"api.json"}}`, headers: []string{"If-Match", `"1"`}},
		{route: apiPrefix + "connections/{id}/state", path: apiPrefix + "connections/3/state", json: `{"enabled":true}`, headers: []string{"If-Match", `"2"`}},
		{route: apiPrefix + "connections/{id}/test", path: apiPrefix + "connections/3/test", json: "{}"},
		{route: apiPrefix + "connections/{id}/retry", path: apiPrefix + "connections/3/retry", json: "{}"},
		{route: "DELETE " + apiPrefix + "connections/{id}", path: apiPrefix + "connections/3", json: "{}", headers: []string{"If-Match", `"3"`}},
		{route: signalsPath + "/exceptions", form: url.Values{"name": {"Backup"}, "identities": {"system:serviceaccount:velero:*"}, "rule": {"KDET-003", "KDET-004"}, "enabled": {"yes"}}},
		{route: signalsPath + "/exceptions/{id}/delete", path: signalsPath + "/exceptions/EXCEPTION/delete", form: url.Values{"version": {"1"}}},
		{route: apiPrefix + "signal-exceptions", json: `{"name":"Backup","identities":["system:serviceaccount:velero:*"]}`},
		{route: "PUT " + apiPrefix + "signal-exceptions/{id}", path: apiPrefix + "signal-exceptions/EXCEPTION", json: `{"name":"Backup","identities":["system:serviceaccount:velero:server"],"rules":["KDET-003"]}`, headers: []string{"If-Match", `"1"`}},
		{route: "DELETE " + apiPrefix + "signal-exceptions/{id}", path: apiPrefix + "signal-exceptions/EXCEPTION", json: "{}", headers: []string{"If-Match", `"2"`}},
		{route: signalsPath + "/{id}/status", path: signalsPath + "/1/status", form: url.Values{"version": {"1"}, "status": {"review"}, "note": {secret}}},
		{route: apiPrefix + "signals/{id}/status", path: apiPrefix + "signals/1/status", json: `{"status":"closed","reason":"test","note":"` + secret + `"}`, headers: []string{"If-Match", `"2"`}},
		{route: "/settings/frameworks", form: url.Values{"definition": {frameworkText}}},
		{route: "/settings/frameworks/{id}", path: "/settings/frameworks/house", form: url.Values{"version": {"1"}, "definition": {frameworkText}}},
		{route: "/settings/frameworks/{id}/delete", path: "/settings/frameworks/house/delete"},
		{route: apiPrefix + "frameworks", json: definitionOf(frameworkText)},
		{route: "PUT " + apiPrefix + "frameworks/{id}", path: apiPrefix + "frameworks/house", json: definitionOf(frameworkText), headers: []string{"If-Match", `"1"`}},
		{route: "DELETE " + apiPrefix + "frameworks/{id}", path: apiPrefix + "frameworks/house", json: "{}", headers: []string{"If-Match", `"2"`}},
		{route: "/rules", form: url.Values{"definition": {seccompRule}}},
		{route: "/rules/{id}", path: "/rules/ORG-001", form: url.Values{"version": {"1"}, "definition": {seccompRule + "# Changed\n"}}},
		{route: "/rules/{id}/restore", path: "/rules/ORG-001/restore", form: url.Values{"version": {"2"}, "number": {"1"}}},
		{route: "/rules/{id}/state", path: "/rules/ORG-001/state", form: url.Values{"version": {"3"}, "state": {"on"}}},
		{route: "PUT " + apiPrefix + "rules/{id}/state", path: apiPrefix + "rules/ORG-001/state", json: `{"state":"off"}`, headers: []string{"If-Match", `"4"`}},
		{route: "PUT " + apiPrefix + "rules/{id}", path: apiPrefix + "rules/ORG-001", json: definitionJSON(seccompRule + "# Again\n"), headers: []string{"If-Match", `"5"`}},
		{route: "/rules/{id}/delete", path: "/rules/ORG-001/delete", form: url.Values{"version": {"6"}}},
		{route: apiPrefix + "rules", json: definitionJSON(seccompRule)},
		{route: "DELETE " + apiPrefix + "rules/{id}", path: apiPrefix + "rules/ORG-001", json: "{}", headers: []string{"If-Match", `"1"`}},
		{route: apiPrefix + "rules/import", json: strings.Replace(definitionJSON(seccompRule), "definition", "definitions", 1)},
		{route: "/rules/import", json: "--x\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\n" + admin.csrf + "\r\n--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"rules.yaml\"\r\n\r\n" + seccompRule + "\r\n--x--\r\n", headers: []string{"Content-Type", "multipart/form-data; boundary=x"}},
		{route: "/settings/reports", form: url.Values{"domains": {"example.com\n@Example.org"}}},
		{route: "/settings/assistant", form: url.Values{"url": {"https://llm.example.com/v1"}, "model": {"m"}, "secret": {"env:KUBEHUNT_X"}}},
		{route: "/settings/assistant/remove"},
		{route: "PUT " + apiPrefix + "reports/delivery", path: apiPrefix + "reports/delivery", json: `{"domains":["example.com"]}`},
		{route: "/reports", form: weekly},
		{route: "/reports/{id}", path: "/reports/1", form: weekly},
		{route: "/reports/{id}/run", path: "/reports/1/run"},
		{route: "/reports/{id}/enable", path: "/reports/1/enable", form: url.Values{"enabled": {"no"}}},
		{route: "/reports/{id}/delete", path: "/reports/1/delete"},
		{route: apiPrefix + "reports", json: plan},
		{route: "PUT " + apiPrefix + "reports/{id}", path: apiPrefix + "reports/2", json: plan, headers: []string{"If-Match", `"1"`}},
		{route: apiPrefix + "reports/{id}/run", path: apiPrefix + "reports/2/run", json: "{}"},
		{route: "DELETE " + apiPrefix + "reports/{id}", path: apiPrefix + "reports/2", json: "{}", headers: []string{"If-Match", `"2"`}},
		{route: "/findings/triage", form: url.Values{"id": {finding}, "status": {"fixing"}, "note": {secret}}},
		{route: "/findings/undo/{id}", path: "/findings/undo/1"},
		{route: "PATCH " + apiPrefix + "findings/{id}", path: apiPrefix + "findings/" + finding, json: `{"status":"fixing"}`, headers: []string{"If-Match", "VERSION"}},
		{route: apiPrefix + "findings/changes", json: `{"ids":["` + finding + `"],"change":{"status":"waiting"}}`},
		{route: apiPrefix + "findings/changes/{id}/undo", path: apiPrefix + "findings/changes/3/undo", json: "{}"},
		{route: "/asset-risk/{id}/decision", path: "/asset-risk/1/decision", form: url.Values{"version": {"1"}, "decision": {"critical"}, "note": {secret}}},
		{route: "PUT " + apiPrefix + "asset-risk/{id}/decision", path: apiPrefix + "asset-risk/1/decision", json: `{"decision":"rejected","note":"` + secret + `"}`, headers: []string{"If-Match", `"2"`}},
		{route: "/catalog/{id}/owner", path: "/catalog/1/owner", form: url.Values{"version": {"3"}, "team": {"billing"}, "note": {secret}}},
		{route: "PUT " + apiPrefix + "assets/{id}/owner", path: apiPrefix + "assets/1/owner", json: `{"team":"","note":"` + secret + `"}`, headers: []string{"If-Match", `"4"`}},
		{route: ownersPath, json: "--x\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\n" + admin.csrf + "\r\n--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"owners.csv\"\r\n\r\n" + ownersTable + "\r\n--x--\r\n", headers: []string{"Content-Type", "multipart/form-data; boundary=x"}},
		{route: ownersPath + "/{id}/apply", path: ownersPath + "/1/apply"},
		{route: ownersPath + "/remove"},
		{route: ownersPath + "/labels", form: url.Values{"labels": {"squad\nteam"}}},
		{route: "PUT " + apiPrefix + "ownership/labels", path: apiPrefix + "ownership/labels", json: `{"labels":[]}`},
		{route: "PUT " + apiPrefix + "ownership/table", path: apiPrefix + "ownership/table", json: ownersTable, headers: []string{"Content-Type", "text/csv"}},
		{route: "DELETE " + apiPrefix + "ownership/table", path: apiPrefix + "ownership/table", json: "{}"},
		{route: "/cases", form: url.Values{"id": {finding}, "title": {"First"}, "summary": {secret}, "plan": {"1"}}},
		{route: "/cases/add", form: url.Values{"id": {finding}, "case": {"1"}}},
		{route: "/cases/{id}/notes", path: "/cases/1/notes", form: url.Values{"text": {secret}}},
		{route: "/cases/{id}/tasks", path: "/cases/1/tasks", form: url.Values{"title": {"Call the owner"}}},
		{route: "/cases/{id}/tasks/{task}", path: "/cases/1/tasks/1", form: url.Values{"status": {"in_progress"}, "version": {"1"}, "note": {secret}}},
		{route: "/cases/{id}/plan", path: "/cases/1/plan", form: url.Values{"plan": {"2"}}},
		{route: "/cases/{id}/assets", path: "/cases/1/assets", form: url.Values{"cluster": {items[0].ClusterID}, "object": {"Deployment/shop/web"}, "remove": {"yes"}}},
		{route: "/cases/{id}", path: "/cases/1", form: url.Values{"version": {"1"}, "status": {"waiting"}, "summary": {secret}}},
		{route: "/cases/{id}/findings/remove", path: "/cases/1/findings/remove", form: url.Values{"finding": {finding}}},
		{route: apiPrefix + "cases", json: `{"title":"Second","summary":"` + secret + `"}`},
		{route: apiPrefix + "cases/{id}/findings", path: apiPrefix + "cases/2/findings", json: `{"ids":["` + finding + `"]}`},
		{route: apiPrefix + "cases/{id}/notes", path: apiPrefix + "cases/2/notes", json: `{"text":"` + secret + `"}`},
		{route: apiPrefix + "cases/{id}/tasks", path: apiPrefix + "cases/2/tasks", json: `{"title":"Call"}`},
		{route: "PATCH " + apiPrefix + "cases/{id}/tasks/{task}", path: apiPrefix + "cases/2/tasks/LAST", json: `{"status":"done"}`, headers: []string{"If-Match", `"1"`}},
		{route: "PATCH " + apiPrefix + "cases/{id}", path: apiPrefix + "cases/2", json: `{"status":"closed","resolution":"other","explanation":"` + secret + `","confirm":true}`, headers: []string{"If-Match", `"1"`}},
		{route: "/plans", form: url.Values{"name": {"Mine"}, "phase": {"", ""}, "task": {"Look", ""}, "needs_note": {"no", "no"}}},
		{route: "/plans/{id}", path: "/plans/1", form: url.Values{"name": {"Changed"}, "phase": {""}, "task": {"Look"}, "needs_note": {"yes"}, "version": {"1"}}},
		{route: "/plans/{id}/delete", path: "/plans/1/delete"},
		{route: "/automation", form: url.Values{"kind": {"tag"}, "name": {"First"}, "q": {"severity:critical"}, "tags": {"seen"}}},
		{route: apiPrefix + "automation", json: `{"kind":"tag","name":"Second","query":"severity:critical","action":{"tags":["seen"]}}`},
		{route: "/automation/order", form: url.Values{"kind": {"tag"}, "order": {"2,1"}}},
		{route: "/automation/{id}", path: "/automation/1", form: url.Values{"version": {"1"}, "name": {"Other"}, "q": {"severity:critical"}, "tags": {"seen"}}},
		{route: "/automation/{id}/enable", path: "/automation/1/enable", form: url.Values{"enabled": {"no"}}},
		{route: "/automation/{id}/delete", path: "/automation/1/delete"},
		{route: "PUT " + apiPrefix + "automation/{id}", path: apiPrefix + "automation/2", json: `{"name":"Second","query":"severity:critical","action":{"tags":["seen"]}}`, headers: []string{"If-Match", `"1"`}},
		{route: "DELETE " + apiPrefix + "automation/{id}", path: apiPrefix + "automation/2", json: "{}", headers: []string{"If-Match", `"2"`}},
		{route: "/targets/policy", form: url.Values{"severity": {"critical"}, "query": {""}, "days": {"5"}, "start": {"first_seen"}}},
		{route: "PUT " + apiPrefix + "targets/policy", path: apiPrefix + "targets/policy", json: `{"policy":[]}`},
		{route: "/targets/goals", form: goal},
		{route: "/targets/goals/{id}", path: "/targets/goals/1", form: url.Values{"name": {"On time"}, "goal": {"90"}, "days": {"30"}, "version": {"1"}}},
		{route: "/targets/goals/{id}/delete", path: "/targets/goals/1/delete"},
		{route: apiPrefix + "targets/goals", json: `{"name":"On time","goal":95,"days":30}`},
		{route: "PUT " + apiPrefix + "targets/goals/{id}", path: apiPrefix + "targets/goals/2", json: `{"name":"On time","goal":90,"days":30}`, headers: []string{"If-Match", `"1"`}},
		{route: "DELETE " + apiPrefix + "targets/goals/{id}", path: apiPrefix + "targets/goals/2", json: "{}", headers: []string{"If-Match", `"2"`}},
		{route: "/expected", form: url.Values{"series": {"a"}, "day": {"2026-01-02"}}},
		{route: "/views", form: url.Values{"name": {"Mine"}, "address": {"/findings?q=risk:>50"}}},
		{route: "/views/{id}/delete", path: "/views/1/delete"},
		{route: "/dashboards", form: url.Values{"title": {"First"}}},
		{route: "/dashboards/widgets", form: url.Values{"dashboard": {"1"}, "widget": {`{"type":"value","width":3,"height":2,"metrics":["open"]}`}}},
		{route: "/dashboards/{id}", path: "/dashboards/1", json: `{"version":2,"definition":` + definition + `}`},
		{route: "/dashboards/{id}/restore", path: "/dashboards/1/restore", form: url.Values{"version": {"1"}}},
		{route: "/dashboards/{id}/favorite", path: "/dashboards/1/favorite", form: url.Values{"marked": {"yes"}}},
		{route: "/dashboards/{id}/delete", path: "/dashboards/1/delete", form: url.Values{"confirm": {"First"}}},
		{route: "/scan"},
		{route: "/settings/scans", form: url.Values{"target": {"test"}, "expression": {"6h"}}},
		{route: "/settings/scans/{id}/enable", path: "/settings/scans/1/enable", form: url.Values{"enabled": {"no"}}},
		{route: "/settings/scans/{id}/delete", path: "/settings/scans/1/delete"},
		{route: "/settings/users", form: url.Values{"username": {"new"}, "password": {secret}, "role": {"viewer"}}},
		{route: "/settings/users/{id}", path: "/settings/users/" + viewer, form: url.Values{"role": {"analyst"}, "version": {"1"}}},
		{route: "/settings/users/{id}/sign-out", path: "/settings/users/" + viewer + "/sign-out"},
		{route: "/settings/users/{id}/password", path: "/settings/users/" + viewer + "/password", form: url.Values{"password": {secret}}},
		{route: "/settings/users/{id}/delete", path: "/settings/users/" + viewer + "/delete", form: url.Values{"confirm": {"viewer"}}},
		{route: "/settings/groups", form: url.Values{"group": {"security"}, "role": {"analyst"}}},
		{route: "/settings/groups/{id}/delete", path: "/settings/groups/GROUP/delete"},
		{route: "/settings/teams", form: url.Values{"name": {"finance"}, "members": {"analyst"}}},
		{route: "/settings/teams/{id}/delete", path: "/settings/teams/1/delete"},
		{route: "/settings/keys", form: url.Values{"name": {"ci"}, "days": {"30"}, "scope": {"view"}}},
		{route: "/settings/keys/{id}/revoke", path: "/settings/keys/1/revoke"},
		{route: "/settings/retention", form: url.Values{"snapshots": {"30"}, "measurements": {"400"}, "audit": {"200"}}},
		{route: apiPrefix + "dashboards", json: `{"definition":` + definition + `}`},
		{route: "PUT " + apiPrefix + "dashboards/{id}", path: apiPrefix + "dashboards/2", json: `{"definition":` + definition + `}`, headers: []string{"If-Match", `"1"`}},
		{route: "DELETE " + apiPrefix + "dashboards/{id}", path: apiPrefix + "dashboards/2", json: "{}", headers: []string{"If-Match", `"2"`}},
		{route: apiPrefix + "scans", json: "{}"},
		{route: "/clouds/accounts", form: url.Values{"name": {"AWS cloud"}, "provider": {"aws"}, "auth_method": {"default-chain"}, "default_region": {"eu-north-1"}, "regions": {"eu-north-1"}, "enabled": {"yes"}}},
		{route: "/clouds/accounts/{id}", path: "/clouds/accounts/1", form: url.Values{"name": {"AWS cloud v2"}, "provider": {"aws"}, "auth_method": {"default-chain"}, "default_region": {"eu-north-1"}, "regions": {"eu-north-1"}, "version": {"1"}, "enabled": {"yes"}}},
		{route: "/clouds/accounts/{id}/delete", path: "/clouds/accounts/1/delete", form: url.Values{"confirm": {"AWS cloud v2"}}},
		{route: apiPrefix + "cloud-accounts", json: `{"name":"API cloud","provider":"aws","default_region":"eu-north-1","regions":["eu-north-1"]}`},
		{route: "PUT " + apiPrefix + "cloud-accounts/{id}", path: apiPrefix + "cloud-accounts/2", json: `{"name":"API cloud","provider":"aws","version":1,"default_region":"eu-north-1"}`},
		{route: "DELETE " + apiPrefix + "cloud-accounts/{id}", path: apiPrefix + "cloud-accounts/2?confirm=API+cloud", json: "{}"},
		{route: "/account/password", form: url.Values{"current": {testPassword}, "password": {secret}, "repeat": {secret}}},
		{route: "/logout"},
	}
	actions := map[string]string{}
	for _, route := range console.routes {
		if route.method != http.MethodGet {
			actions[route.method+" "+route.pattern] = route.action
		}
	}
	var last int64
	for _, item := range writes {
		method, pattern, found := strings.Cut(item.route, " ")
		if !found {
			method, pattern = http.MethodPost, item.route
		}
		path := item.path
		if path == "" {
			path = pattern
		}
		if strings.Contains(path, "GROUP") {
			groups, err := console.database.GroupBindings(t.Context())
			if err != nil || len(groups) != 1 {
				t.Fatal(groups, err)
			}
			path = strings.Replace(path, "GROUP", fmt.Sprint(groups[0].ID), 1)
		}
		if strings.Contains(path, "EXCEPTION") {
			exceptions, err := console.database.SignalExceptions(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var last int64
			for _, item := range exceptions {
				last = max(last, item.ID)
			}
			path = strings.Replace(path, "EXCEPTION", fmt.Sprint(last), 1)
		}
		if strings.Contains(path, "LAST") {
			tasks, err := console.database.CaseTasks(t.Context(), 2)
			if err != nil || len(tasks) != 1 {
				t.Fatal(tasks, err)
			}
			path = strings.Replace(path, "LAST", fmt.Sprint(tasks[0].ID), 1)
		}
		console.scans.Wait()
		var answer *httptest.ResponseRecorder
		for index, header := range item.headers {
			if header == "VERSION" {
				current, err := console.database.Finding(t.Context(), finding, store.Everything)
				if err != nil {
					t.Fatal(err)
				}
				item.headers[index] = etag(current.Version)
			}
		}
		if item.json != "" {
			answer = admin.json(method, path, item.json, item.headers...)
		} else {
			answer = admin.post(path, item.form)
		}
		if answer.Code >= 400 {
			t.Fatalf("%s %s = %d %s", method, path, answer.Code, answer.Body)
		}
		events, err := console.database.AuditEvents(t.Context(), store.AuditFilter{Limit: 5})
		if err != nil || len(events) == 0 || events[0].Seq <= last {
			t.Fatalf("%s %s left no audit record: %v", method, path, err)
		}
		action, known := actions[method+" "+pattern]
		event := events[0]
		if event.Action == "session.login" && events[1].Seq > last {
			event = events[1] // A new password also starts a new session.
		}
		if !known || event.Action != action || event.Actor.Name != "admin" || event.EntityID == "" || event.Actor.Address == "" || event.Outcome != store.OutcomeSuccess {
			t.Errorf("%s %s left the record %+v, expected %q", method, path, event, action)
		}
		if text, _ := json.Marshal(event); strings.Contains(string(text), secret) {
			t.Errorf("%s stores the password", path)
		}
		last = events[0].Seq
		delete(actions, method+" "+pattern)
		if pattern == "/account/password" {
			// The new password ended the session.
			admin.enter(t)
		}
	}
	for pattern := range actions {
		if notHere[pattern] == "" {
			t.Errorf("%s has no test", pattern)
		}
	}
	report, err := console.database.VerifyAudit(t.Context())
	if err != nil || report.Broken != 0 || report.Checked < int64(len(writes)) {
		t.Errorf("chain = %+v %v", report, err)
	}
}

func TestOperationsAreRecorded(t *testing.T) {
	target, provider := workflowFixture(t)
	defer provider.Close()
	database := target.console.database
	count := func(action string) int {
		events, err := database.AuditEvents(t.Context(), store.AuditFilter{Actions: []string{action}, Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range events {
			if text, _ := json.Marshal(event); strings.Contains(string(text), "secret-key") {
				t.Errorf("%s stores the key", action)
			}
		}
		return len(events)
	}
	form := url.Values{"csrf_token": {target.csrfToken}, "data_egress_consent": {"yes"}, "base_url": {provider.URL}, "model": {"m"}, "api_key": {"secret-key"}}
	if answer := submit(t, target.Handler(), "/ai/analyze", form); answer.Code != http.StatusSeeOther || count("ai.analyze") != 1 {
		t.Errorf("analysis = %d %s", answer.Code, answer.Body)
	}
	target.console.scans.Wait()

	target.mu.Lock()
	target.state.AIPaths, target.state.AIRevision = []ai.AttackPath{{Title: "test"}}, 1
	target.mu.Unlock()
	form = url.Values{"csrf_token": {target.csrfToken}, "path_index": {"0"}, "revision": {"1"}}
	if answer := submit(t, target.Handler(), "/ai/verify", form); answer.Code != http.StatusSeeOther || count("path.verify") != 1 {
		t.Errorf("verification = %d %s", answer.Code, answer.Body)
	}
	target.console.scans.Wait()
	target.mu.Lock()
	target.state.Result.Findings[0].AttackPath = []domain.AttackPathStep{{}}
	target.mu.Unlock()
	if answer := submit(t, target.Handler(), "/paths/verify", form); answer.Code != http.StatusSeeOther || count("path.verify") != 2 {
		t.Errorf("deterministic verification = %d %s", answer.Code, answer.Body)
	}
	target.console.scans.Wait()

	local := &person{console: target.console, csrf: target.csrfToken}
	send := func(path, body string) *httptest.ResponseRecorder {
		return local.json(http.MethodPost, path, body, "X-CSRF-Token", target.csrfToken)
	}
	revision := fmt.Sprint(target.snapshot().ScanRevision)
	if answer := send("/workflows/run", `{"definition":{"version":1,"nodes":[{"id":"s","type":"source"},{"id":"a","type":"approval"},{"id":"r","type":"report"}],"edges":[{"from":"s","to":"a"},{"from":"a","to":"r"}]},"revision":`+revision+`,"consent":true}`); answer.Code != http.StatusAccepted || count("workflow.run") != 1 {
		t.Fatalf("run = %d %s", answer.Code, answer.Body)
	}
	run := target.currentRun()
	body := `{"runID":"` + run.Snapshot().ID + `","nodeID":"a"}`
	for range 1000 {
		if answer := send("/workflows/approve", body); answer.Code == http.StatusOK {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if count("workflow.approve") != 1 {
		t.Error("the approval left no record")
	}
	if answer := send("/workflows/cancel", body); answer.Code != http.StatusOK || count("workflow.cancel") != 1 {
		t.Errorf("cancel = %d %s", answer.Code, answer.Body)
	}
}
