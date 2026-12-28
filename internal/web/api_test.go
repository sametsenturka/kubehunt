package web

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/store"
)

type (
	object = map[string]any
	array  = []any
)

// contract is the published description of the API.
type contract struct {
	object
	t testing.TB
}

func readContract(t testing.TB) contract {
	data, err := embeddedFiles.ReadFile("openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var document object
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	return contract{document, t}
}

// resolve follows a reference inside the document.
func (contract contract) resolve(value any) object {
	item, _ := value.(object)
	reference, found := item["$ref"].(string)
	if !found {
		return item
	}
	var current any = contract.object
	for _, name := range strings.Split(strings.TrimPrefix(reference, "#/"), "/") {
		next, known := current.(object)[name]
		if !known {
			contract.t.Fatalf("%s leads nowhere", reference)
		}
		current = next
	}
	return current.(object)
}

func (contract contract) operation(method, path string) object {
	paths := contract.object["paths"].(object)
	item, _ := paths[path].(object)
	operation, _ := item[strings.ToLower(method)].(object)
	return operation
}

// check compares a value with a schema. It knows the keywords that the document
// uses, and also refuses fields that the document does not mention.
func (contract contract) check(place string, reference, value any) {
	schema := contract.resolve(reference)
	wrong := func(format string, values ...any) {
		contract.t.Errorf("%s: %s", place, fmt.Sprintf(format, values...))
	}
	if constant, found := schema["const"]; found && constant != value {
		wrong("%v is not %v", value, constant)
	}
	if choices, found := schema["enum"].(array); found && !slices.Contains(choices, value) {
		wrong("%v is not one of %v", value, choices)
	}
	kinds, found := schema["type"]
	if !found {
		return
	}
	kind := "null"
	switch value := value.(type) {
	case string:
		kind = "string"
		if schema["format"] == "date-time" {
			if _, err := time.Parse(time.RFC3339, value); err != nil {
				wrong("%v", err)
			}
		}
	case bool:
		kind = "boolean"
	case array:
		kind = "array"
		for index, item := range value {
			contract.check(fmt.Sprintf("%s[%d]", place, index), schema["items"], item)
		}
	case object:
		kind = "object"
		properties, described := schema["properties"].(object)
		if !described {
			break
		}
		required, _ := schema["required"].(array)
		for _, name := range required {
			if _, found := value[name.(string)]; !found {
				wrong("the field %q is missing", name)
			}
		}
		for name, item := range value {
			if property, known := properties[name]; known {
				contract.check(place+"."+name, property, item)
			} else {
				wrong("the field %q is not described", name)
			}
		}
	case float64:
		kind = "number"
		if limit, found := schema["maximum"].(float64); found && value > limit {
			wrong("%v is too large", value)
		}
		if limit, found := schema["minimum"].(float64); found && value < limit {
			wrong("%v is too small", value)
		}
	}
	names, several := kinds.(array)
	if !several {
		names = array{kinds}
	}
	if number, isNumber := value.(float64); isNumber && number == math.Trunc(number) && slices.Contains(names, any("integer")) {
		return
	}
	if !slices.Contains(names, any(kind)) {
		wrong("%s is not %v", kind, kinds)
	}
}

// answer checks an answer against the description of its operation.
func (contract contract) answer(method, path string, answer *httptest.ResponseRecorder) any {
	contract.t.Helper()
	place := fmt.Sprintf("%s %s %d", method, path, answer.Code)
	operation := contract.operation(method, path)
	responses, _ := operation["responses"].(object)
	described, known := responses[fmt.Sprint(answer.Code)]
	if !known {
		contract.t.Errorf("%s is not described: %s", place, answer.Body)
		return nil
	}
	response := contract.resolve(described)
	headers, _ := response["headers"].(object)
	for name := range headers {
		if answer.Header().Get(name) == "" {
			contract.t.Errorf("%s has no header %s", place, name)
		}
	}
	content, _ := response["content"].(object)
	if len(content) == 0 {
		if answer.Body.Len() > 0 {
			contract.t.Errorf("%s has a body", place)
		}
		return nil
	}
	media, known := content[answer.Header().Get("Content-Type")].(object)
	if !known {
		contract.t.Errorf("%s has the type %q", place, answer.Header().Get("Content-Type"))
		return nil
	}
	var value any
	if err := json.Unmarshal(answer.Body.Bytes(), &value); err != nil {
		contract.t.Errorf("%s: %v", place, err)
		return nil
	}
	contract.check(place, media["schema"], value)
	return value
}

func TestAPIDocumentListsEveryRoute(t *testing.T) {
	contract := readContract(t)
	routes := map[string]bool{}
	for _, route := range slices.Concat(apiRoutes, workRoutes, caseRoutes, monitorRoutes, reportRoutes, complianceRoutes, attackRoutes, assetRiskRoutes, catalogRoutes, ruleRoutes, connectionRoutes, signalRoutes, imageRoutes, cloudRoutes) {
		operation := contract.operation(route.method, "/"+route.pattern)
		if operation == nil {
			t.Errorf("%s %s is not in the document", route.method, route.pattern)
			continue
		}
		routes[route.method+" /"+route.pattern] = true
		if operation["x-permission"] != string(route.permission) {
			t.Errorf("%s %s needs %q, not %v", route.method, route.pattern, route.permission, operation["x-permission"])
		}
	}
	for path, item := range contract.object["paths"].(object) {
		for method := range item.(object) {
			if !routes[strings.ToUpper(method)+" "+path] {
				t.Errorf("%s %s does not exist", method, path)
			}
		}
	}
}

func TestAPIAnswersFollowTheDocument(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 8, &shop{name: "production", seed: 1}, &shop{name: "staging", seed: 2})
	client := people["admin"].withKey(t, "view", "scan", "triage", "audit", "configure", "administer")
	contract := readContract(t)
	ask := func(method, path, body string, headers ...string) any {
		t.Helper()
		address, _, _ := strings.Cut(path, "?")
		pattern := address
		for _, resource := range []string{"/findings/", "/scans/", "/dashboards/", "/automation/", "/targets/goals/", "/cases/", "/monitors/", "/downtimes/", "/channels/", "/compliance/", "/frameworks/", "/asset-risk/", "/assets/", "/rules/", "/connections/", "/signals/", "/signal-exceptions/", "/images/"} {
			if strings.HasPrefix(address, resource) && address != "/findings/changes" && address != "/automation/preview" && address != "/monitors/preview" && address != "/rules/try" && address != "/rules/import" {
				pattern = resource + "{id}"
			}
		}
		if parts := strings.Split(address, "/"); (parts[1] == "cases" || parts[1] == "asset-risk" || parts[1] == "assets" || parts[1] == "connections" || parts[1] == "signals" || parts[1] == "images" || parts[1] == "findings" && parts[len(parts)-1] == "tickets") && len(parts) > 3 {
			parts[2] = "{id}"
			if len(parts) > 4 {
				parts[4] = "{task}"
			}
			pattern = strings.Join(parts, "/")
		}
		if parts := strings.Split(address, "/"); (parts[1] == "monitors" || parts[1] == "rules") && len(parts) == 4 {
			pattern = "/" + parts[1] + "/{id}/" + parts[3]
		}
		return contract.answer(method, pattern, client.json(method, strings.TrimSuffix(apiPrefix, "/")+path, body, headers...))
	}
	read := func(path string) any { t.Helper(); return ask(http.MethodGet, path, "") }
	first := func(value any) object {
		t.Helper()
		page, _ := value.(object)
		data, _ := page["data"].(array)
		if len(data) == 0 {
			t.Fatalf("no data in %v", value)
		}
		return data[0].(object)
	}
	read("/openapi.json")
	first(read("/clusters"))
	finding := first(read("/findings?limit=200"))
	read("/findings/" + finding["id"].(string))
	first(read("/findings?q=source:vulnerability&sort=epss&order=asc"))
	read("/findings/" + first(read("/findings?q=source:vulnerability"))["id"].(string))
	first(read("/findings?q=state:resolved"))
	first(read("/findings?cluster=staging"))
	first(read("/scans?status=succeeded"))
	read("/scans/1")
	first(read("/changes?type=changed&type=added&area=workload&since=2000-01-01T00:00:00Z"))
	first(read("/metrics"))
	read("/analytics?metric=open")
	read("/analytics?metric=open&by=severity&by=namespace&compare=true&limit=5")
	read("/analytics?metric=opened&by=severity&timeline=true&range=7d")
	read("/analytics?metric=score&timeline=true&from=2026-01-01&to=2026-02-01")

	// Problems follow the document as well.
	for path, status := range map[string]int{
		"/findings?q=severty:high": 400, "/findings?limt=1": 400, "/findings?limit=0": 400, "/findings?limit=1001": 400, "/findings?cursor=x": 400, "/findings?sort=payload": 400, "/findings?order=up": 400,
		"/findings/none": 404, "/scans/999": 404, "/scans?status=ok": 400, "/changes?since=yesterday": 400, "/dashboards/999": 404,
		"/analytics?metric=none": 400, "/analytics?metric=score&by=severity": 400, "/analytics?metric=open&range=8d": 400, "/analytics?metric=open&limit=51": 400,
	} {
		if value, _ := read(path).(object); value["status"] != float64(status) {
			t.Errorf("%s = %v, expected %d", path, value, status)
		}
	}
	wrong, _ := read("/findings?q=severty:high").(object)
	if wrong["suggestion"] != "severity" || wrong["start"] != 0.0 {
		t.Errorf("the problem does not help: %v", wrong)
	}

	// A dashboard from start to end.
	body := `{"definition":{"schema":1,"title":"From the API","widgets":[{"type":"value","width":3,"height":2,"metrics":["open"]}]},"shared":true}`
	made, _ := ask(http.MethodPost, "/dashboards", body).(object)
	path := fmt.Sprint("/dashboards/", made["id"])
	read("/dashboards")
	read(path)
	ask(http.MethodPut, path, body)
	ask(http.MethodPut, path, body, "If-Match", `"1"`)
	if value, _ := ask(http.MethodPut, path, body, "If-Match", `"1"`).(object); value["status"] != 409.0 {
		t.Errorf("a lost update = %v", value)
	}
	ask(http.MethodPost, "/dashboards", `{"definition":{"schema":2}}`)
	ask(http.MethodPost, "/dashboards", `{"unknown":1}`)
	ask(http.MethodDelete, path, "", "If-Match", `"2"`)
	if value, _ := read(path).(object); value["status"] != 404.0 {
		t.Errorf("the dashboard is still there: %v", value)
	}

	// Work on findings from start to end.
	item, _ := read("/findings/" + finding["id"].(string)).(object)
	path = "/findings/" + finding["id"].(string)
	version := etag(int(item["version"].(float64)))
	changed, _ := ask(http.MethodPatch, path, `{"status":"investigating","assignee":"admin","mute":{"reason":"pending_fix","note":"The next release has the fix.","until":"`+console.now().AddDate(0, 0, 5).Format(time.RFC3339)+`"},"add_tags":["critical-asset"]}`, "If-Match", version).(object)
	if changed["status"] != "investigating" || changed["muted"] != true || changed["due_state"] != "paused" {
		t.Errorf("changed finding = %v", changed)
	}
	for body, status := range map[string]float64{`{"status":"resolved"}`: 400, `{}`: 400, `{"due":"soon"}`: 400, `{"state":"resolved"}`: 400} {
		if value, _ := ask(http.MethodPatch, path, body, "If-Match", etag(int(changed["version"].(float64)))).(object); value["status"] != status {
			t.Errorf("%s = %v", body, value)
		}
	}
	if value, _ := ask(http.MethodPatch, path, `{"status":"new"}`, "If-Match", version).(object); value["status"] != 409.0 {
		t.Errorf("a lost change = %v", value)
	}
	ask(http.MethodPatch, path, `{"status":"new"}`)
	log := &auditLog{now: console.now().Add(-time.Minute)}
	log.add("dana", "create", "pods/exec", "checkout", "web-1", 101)
	log.add("dana", "delete", "events", "checkout", "", 200)
	sender := people["admin"].withKey(t, "ingest")
	contract.answer(http.MethodPost, "/ingest/audit/{target}", sender.json(http.MethodPost, apiPrefix+"ingest/audit/production", log.body()))
	contract.answer(http.MethodPost, "/ingest/audit", sender.json(http.MethodPost, apiPrefix+"ingest/audit", "{}"))
	first(read("/signals?q=-status:closed&limit=1"))
	first(read("/signals?sort=last_event&order=asc"))
	read("/signals/1")
	read("/signals/999")
	ask(http.MethodPost, "/signals/1/status", `{"status":"closed"}`, "If-Match", `"1"`)
	ask(http.MethodPost, "/signals/1/status", `{"status":"closed","reason":"expected","note":"Planned"}`, "If-Match", `"1"`)
	ask(http.MethodPost, "/signals/1/status", `{"status":"open"}`, "If-Match", `"1"`)
	first(read("/detections"))
	image := first(read("/images?q=severity:>=low&limit=1"))
	contents := fmt.Sprint("/images/", image["id"])
	read(contents)
	for _, path := range []string{contents + "/sbom", contents + "/sbom?format=spdx&vulnerabilities=yes", contents + "/sbom?format=word", "/images/99999", "/images/99999/sbom", "/images?sort=color", "/images?sort=risk&order=asc&cursor=2", "/packages/places?type=npm&name=module-0", "/packages/places"} {
		read(path)
	}
	first(read("/packages?sort=images&limit=2"))
	first(read("/audit-logs"))
	first(read("/signal-exceptions"))
	rest, _ := ask(http.MethodPost, "/signal-exceptions", `{"name":"Backup","identities":["system:serviceaccount:velero:*"],"rules":["KDET-003"]}`).(object)
	ask(http.MethodPost, "/signal-exceptions", `{"name":"Backup","identities":["*"]}`)
	link := fmt.Sprint("/signal-exceptions/", rest["id"])
	ask(http.MethodPut, link, `{"name":"Backup","identities":["velero"],"enabled":false}`, "If-Match", `"1"`)
	ask(http.MethodDelete, link, "", "If-Match", `"1"`)
	ask(http.MethodDelete, link, "", "If-Match", `"2"`)
	console.connections.Exports = t.TempDir()
	lake, _ := ask(http.MethodPost, "/connections", `{"name":"Lake","kind":"file","query":"severity:critical","config":{"file":"lake.jsonl","snapshot":true}}`).(object)
	if lake["health"] != "off" {
		t.Errorf("a new connection = %v", lake)
	}
	ask(http.MethodPost, "/connections", `{"name":"Bad","kind":"file","config":{"file":"../lake.jsonl"}}`)
	link = fmt.Sprint("/connections/", lake["id"])
	read(link)
	ask(http.MethodPut, link, `{"name":"Lake 2","config":{"file":"lake.jsonl"}}`, "If-Match", `"1"`)
	ask(http.MethodPost, link+"/state", `{"enabled":true}`, "If-Match", `"2"`)
	if value, _ := ask(http.MethodPost, link+"/test", "{}").(object); value["works"] != true {
		t.Errorf("test = %v", value)
	}
	ask(http.MethodPost, link+"/retry", "{}")
	first(read("/connections"))
	ask(http.MethodDelete, link, "", "If-Match", `"1"`)
	ask(http.MethodDelete, link, "", "If-Match", `"3"`)
	desk, _ := ask(http.MethodPost, "/connections", `{"name":"Issues","kind":"github","config":{"repository":"acme/ops","secret":"env:KUBEHUNT_GITHUB_TOKEN"}}`).(object)
	wish := fmt.Sprintf(`{"connection_id":%v}`, desk["id"])
	if value, _ := ask(http.MethodPost, path+"/tickets", wish).(object); value["status"] != 409.0 {
		t.Errorf("a ticket where the connection is off = %v", value)
	}
	ask(http.MethodPost, fmt.Sprint("/connections/", desk["id"], "/state"), `{"enabled":true}`, "If-Match", `"1"`)
	ask(http.MethodPost, path+"/tickets", wish)
	first(read(path + "/tickets"))
	first(read("/tickets?state=waiting"))

	bulk, _ := ask(http.MethodPost, "/findings/changes", `{"ids":["`+finding["id"].(string)+`"],"change":{"unmute":true,"due":"policy"}}`).(object)
	undo := fmt.Sprint(apiPrefix, "findings/changes/", bulk["id"], "/undo")
	if value, _ := contract.answer(http.MethodPost, "/findings/changes/{id}/undo", client.json(http.MethodPost, undo, "")).(object); value["undone"] != 1.0 {
		t.Errorf("undo = %v", value)
	}
	contract.answer(http.MethodPost, "/findings/changes/{id}/undo", client.json(http.MethodPost, undo, ""))
	first(read("/inbox"))
	read("/inbox?view=me")
	read("/inbox?view=team")
	read("/inbox?view=you")

	rule := `{"kind":"mute","name":"Hide all","query":"severity:*","action":{"reason":"other","note":"Everything at once","days":3}`
	if value, _ := ask(http.MethodPost, "/automation/preview", rule+"}").(object); value["needs_confirmation"] != true || len(value["examples"].(array)) == 0 {
		t.Errorf("preview = %v", value)
	}
	if value, _ := ask(http.MethodPost, "/automation", rule+"}").(object); value["status"] != 409.0 {
		t.Errorf("a wide mute without a confirmation = %v", value)
	}
	made, _ = ask(http.MethodPost, "/automation", rule+`,"confirm":true}`).(object)
	path = fmt.Sprint("/automation/", made["id"])
	read(path)
	first(read("/automation"))
	ask(http.MethodPut, path, `{"name":"Hide all","query":"severity:*","enabled":false,"action":{"reason":"other","note":"Everything at once","days":3}}`, "If-Match", `"1"`)
	ask(http.MethodPut, path, `{"kind":"tag","name":"Hide all","query":"severity:*","action":{}}`, "If-Match", `"2"`)
	ask(http.MethodDelete, path, "", "If-Match", `"1"`)
	ask(http.MethodDelete, path, "", "If-Match", `"2"`)
	read(path)

	ask(http.MethodPut, "/targets/policy", `{"policy":[{"severity":"critical","query":"exploited:yes","days":1,"start":"first_seen"}]}`)
	ask(http.MethodPut, "/targets/policy", `{"policy":[{"severity":"urgent","query":"","days":1,"start":"first_seen"}]}`)
	made, _ = ask(http.MethodPost, "/targets/goals", `{"name":"Critical","query":"severity:critical","goal":95,"days":30}`).(object)
	path = fmt.Sprint("/targets/goals/", made["id"])
	read("/targets")
	read("/targets?days=8")
	ask(http.MethodPut, path, `{"name":"Critical","goal":101,"days":30}`, "If-Match", `"1"`)
	ask(http.MethodPut, path, `{"name":"Critical","goal":100,"days":7}`, "If-Match", `"1"`)
	read("/targets?days=7")
	ask(http.MethodDelete, path, "", "If-Match", `"2"`)

	id := finding["id"].(string)
	ask(http.MethodPost, "/cases", `{"title":""}`)
	made, _ = ask(http.MethodPost, "/cases", `{"title":"Shop","priority":"P1","finding_ids":["`+id+`"],"plan_id":1,"due_at":"2030-01-01T00:00:00Z","watchers":["admin"]}`).(object)
	path = fmt.Sprint("/cases/", made["id"])
	first(read("/cases"))
	first(read("/cases?status=open&priority=P1&finding=" + id + "&q=sho"))
	read("/cases?status=late")
	ask(http.MethodPost, path+"/findings", `{"ids":["`+id+`"]}`)
	ask(http.MethodPost, path+"/findings", `{"ids":["nothing"]}`)
	ask(http.MethodPost, path+"/notes", `{"text":"Hello"}`)
	task, _ := ask(http.MethodPost, path+"/tasks", `{"title":"Call","owner":"admin","needs_note":true}`).(object)
	step := fmt.Sprint(path, "/tasks/", task["id"])
	ask(http.MethodPatch, step, `{"status":"done"}`, "If-Match", `"1"`)
	ask(http.MethodPatch, step, `{"status":"done","note":"Called"}`, "If-Match", `"1"`)
	ask(http.MethodPatch, step, `{"status":"open"}`, "If-Match", `"1"`)
	ask(http.MethodPatch, path, `{"status":"waiting","due_at":""}`, "If-Match", `"1"`)
	ask(http.MethodPatch, path, `{"status":"closed","resolution":"fixed","explanation":"It is fixed now."}`, "If-Match", `"2"`)
	ask(http.MethodPatch, path, `{"status":"closed","resolution":"fixed","explanation":"It is fixed now.","confirm":true}`, "If-Match", `"2"`)
	read(path)
	first(read("/plans"))

	risky := first(read("/asset-risk?limit=2"))
	read("/asset-risk?band=critical&importance=suggested&kind=Deployment&namespace=payments")
	read("/asset-risk?kind=Pet")
	asset := fmt.Sprint("/asset-risk/", risky["id"])
	read(asset)
	read("/asset-risk/999999")
	ask(http.MethodPut, asset+"/decision", `{"decision":"critical","note":"The shop needs it."}`, "If-Match", `"1"`)
	ask(http.MethodPut, asset+"/decision", `{"decision":"maybe"}`, "If-Match", `"2"`)
	ask(http.MethodPut, asset+"/decision", `{"decision":""}`, "If-Match", `"1"`)
	first(read("/assets?limit=3"))
	first(read("/assets?q=team:finance&sort=name&order=asc&group=workloads"))
	read("/assets?q=tem:finance")
	read("/assets?sort=labels")
	read("/assets?group=pets")
	listed := fmt.Sprint("/assets/", first(read("/assets?group=workloads&q=namespace:payments"))["id"])
	read(listed)
	read("/assets/999999")
	ask(http.MethodPut, listed+"/owner", `{"team":"billing","note":"They wrote it."}`)
	if value, _ := ask(http.MethodPut, listed+"/owner", `{"team":"billing","note":"They wrote it."}`, "If-Match", `"1"`).(object); value["team"] != "billing" || value["team_source"] != "manual" {
		t.Errorf("the owner is %v from %v", value["team"], value["team_source"])
	}
	ask(http.MethodPut, listed+"/owner", `{"team":"billing"}`, "If-Match", `"1"`)
	ask(http.MethodPut, listed+"/owner", `{"note":"?"}`, "If-Match", `"2"`)
	read("/ownership")
	ask(http.MethodPut, "/ownership/labels", `{"labels":["not a label"]}`)
	ask(http.MethodPut, "/ownership/labels", `{"labels":["squad"]}`)
	csv := []string{"Content-Type", "text/csv"}
	ask(http.MethodPost, "/ownership/table/preview", "{}")
	ask(http.MethodPost, "/ownership/table/preview", ownersTable, csv...)
	ask(http.MethodPut, "/ownership/table", "namespace,team\n", csv...)
	ask(http.MethodPut, "/ownership/table", ownersTable, csv...)
	read("/ownership")
	ask(http.MethodDelete, "/ownership/table", "")
	ask(http.MethodDelete, "/ownership/table", "")
	read("/attack")
	read("/attack?namespace=payments&cluster=production")
	first(read("/compliance"))
	first(read("/compliance?cluster=production"))
	read("/compliance/cis-2.0.0")
	read("/compliance/nothing?cluster=production")
	read("/compliance/nsa-cisa?cluster=production")
	ask(http.MethodPost, "/frameworks", `{"definition":{"id":"house"}}`)
	ask(http.MethodPost, "/frameworks", definitionOf(frameworkText))
	first(read("/frameworks"))
	read("/frameworks/house")
	read("/compliance/house?cluster=production")
	ask(http.MethodPut, "/frameworks/house", definitionOf(frameworkText))
	ask(http.MethodPut, "/frameworks/house", definitionOf(frameworkText), "If-Match", `"1"`)
	ask(http.MethodPut, "/frameworks/house", definitionOf(frameworkText), "If-Match", `"1"`)
	ask(http.MethodDelete, "/frameworks/house", "", "If-Match", `"2"`)
	read("/frameworks/house")

	first(read("/rules"))
	read("/rules/KSCAN-K01-001")
	ask(http.MethodPost, "/rules/try", definitionJSON(seccompRule))
	ask(http.MethodPost, "/rules/try", definitionJSON("id: ORG-001"))
	ask(http.MethodPost, "/rules", definitionJSON("id: ORG-001"))
	ask(http.MethodPost, "/rules", definitionJSON(seccompRule))
	ask(http.MethodPost, "/rules", definitionJSON(seccompRule))
	ask(http.MethodPut, "/rules/ORG-001", definitionJSON(seccompRule+"# Changed\n"), "If-Match", `"1"`)
	first(read("/rules/ORG-001/versions"))
	ask(http.MethodPut, "/rules/ORG-001/state", `{"state":"monitoring"}`, "If-Match", `"2"`)
	ask(http.MethodPost, "/scans?cluster=production", "")
	console.scans.Wait()
	if value, _ := read("/rules/ORG-001").(object); len(value["clusters"].(array)) != 1 {
		t.Errorf("the monitored rule = %v", value)
	}
	ask(http.MethodDelete, "/rules/ORG-001", "", "If-Match", `"3"`)
	ask(http.MethodPut, "/rules/ORG-001/state", `{"state":"off"}`, "If-Match", `"3"`)
	ask(http.MethodDelete, "/rules/ORG-001", "", "If-Match", `"4"`)
	read("/rules/ORG-001")
	definitions := strings.Replace(definitionJSON(seccompRule), "definition", "definitions", 1)
	first(ask(http.MethodPost, "/rules/import", definitions))
	ask(http.MethodPost, "/rules/import", `{"definitions":"id: ORG-001"}`)

	hook := `"config":{"url":"https://example.com/hook","secret":"env:KUBEHUNT_HOOK"}`
	ask(http.MethodPost, "/channels", `{"name":"Hook","kind":"webhook","config":{"url":"http://example.com"}}`)
	made, _ = ask(http.MethodPost, "/channels", `{"name":"Hook","kind":"webhook",`+hook+`}`).(object)
	place := fmt.Sprint("/channels/", made["id"])
	first(read("/channels"))
	read(place)
	watch := `"query":"severity:critical","config":{"metric":"open","alarm":1},"channel_ids":[` + fmt.Sprint(made["id"]) + `]`
	if value, _ := ask(http.MethodPost, "/monitors/preview", `{"name":"Critical","kind":"threshold",`+watch+`}`).(object); value["state"] != "alarm" {
		t.Errorf("preview = %v", value)
	}
	ask(http.MethodPost, "/monitors", `{"name":"Critical","kind":"threshold","query":"severty:high"}`)
	made, _ = ask(http.MethodPost, "/monitors", `{"name":"Critical","kind":"threshold",`+watch+`}`).(object)
	path = fmt.Sprint("/monitors/", made["id"])
	if first(read("/monitors?state=alarm"))["name"] != "Critical" {
		t.Error("the monitor is not in alarm")
	}
	ask(http.MethodPost, path+"/mute", `{"muted":true}`)
	ask(http.MethodPost, path+"/mute", `{}`)
	ask(http.MethodPost, path+"/test", "")
	first(read("/notifications?status=queued&monitor=" + fmt.Sprint(made["id"])))
	read("/notifications?status=lost")
	ask(http.MethodPut, path, `{"name":"Critical",`+watch+`}`)
	ask(http.MethodPut, path, `{"name":"Critical",`+watch+`}`, "If-Match", `"1"`)
	ask(http.MethodPut, path, `{"name":"Critical",`+watch+`}`, "If-Match", `"1"`)
	read(path)
	ask(http.MethodDelete, path, "", "If-Match", `"2"`)
	read(path)
	at := func(hours int) string {
		return console.now().Add(time.Duration(hours) * time.Hour).Format(time.RFC3339)
	}
	made, _ = ask(http.MethodPost, "/downtimes", `{"name":"Work","scope":"all","starts_at":"`+at(1)+`","ends_at":"`+at(3)+`","repeat":"weekly"}`).(object)
	ask(http.MethodPost, "/downtimes", `{"name":"Work","scope":"all","starts_at":"`+at(3)+`","ends_at":"`+at(1)+`"}`)
	first(read("/downtimes"))
	ask(http.MethodDelete, fmt.Sprint("/downtimes/", made["id"]), "")
	ask(http.MethodPut, place, `{"name":"Hook",`+hook+`,"enabled":false}`, "If-Match", `"1"`)
	ask(http.MethodDelete, place, "", "If-Match", `"2"`)

	ask(http.MethodPost, "/scans", "")
	ask(http.MethodPost, "/scans?cluster=staging", "")
	console.scans.Wait()

	first(read("/audit?outcome=success&limit=5"))

	client.key = "khp_wrong"
	if value, _ := read("/findings").(object); value["status"] != 401.0 {
		t.Errorf("a wrong key = %v", value)
	}
}

// TestAPIDocumentNamesEveryParameter sends each documented parameter, and
// compares the list with the one that a refused request names.
func TestAPIDocumentNamesEveryParameter(t *testing.T) {
	_, people := newAccounts(t, everyone)
	contract := readContract(t)
	for _, route := range slices.Concat(apiRoutes, workRoutes, caseRoutes, monitorRoutes, reportRoutes, complianceRoutes, attackRoutes, assetRiskRoutes, catalogRoutes, ruleRoutes, connectionRoutes, signalRoutes, imageRoutes, cloudRoutes) {
		if route.method != http.MethodGet || route.pattern == "openapi.json" {
			continue
		}
		answer := people["admin"].get(apiPrefix + address(route.pattern) + "?nothing=1")
		var refused struct{ Detail string }
		if err := json.Unmarshal(answer.Body.Bytes(), &refused); err != nil || answer.Code != http.StatusBadRequest {
			t.Errorf("%s accepts unknown parameters: %d", route.pattern, answer.Code)
			continue
		}
		_, text, _ := strings.Cut(strings.TrimSuffix(refused.Detail, "."), "knows: ")
		known := strings.Split(text, ", ")
		var documented []string
		parameters, _ := contract.operation(route.method, "/"+route.pattern)["parameters"].(array)
		for _, item := range parameters {
			if parameter := contract.resolve(item); parameter["in"] == "query" {
				documented = append(documented, parameter["name"].(string))
			}
		}
		slices.Sort(known)
		slices.Sort(documented)
		if !slices.Equal(known, documented) {
			t.Errorf("%s knows %v, but the document names %v", route.pattern, known, documented)
		}
	}
}

func TestPagesOfTheAPIAreComplete(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 4, &shop{name: "production", seed: 1})
	client := people["admin"].withKey(t, "view", "audit")
	for _, path := range []string{"findings?q=&limit=37", "scans?limit=1", "changes?limit=3"} {
		seen, cursor := map[string]bool{}, ""
		for pages := 0; ; pages++ {
			var page struct {
				Data []struct{ ID any }
				Next string `json:"next_cursor"`
			}
			answer := client.get(apiPrefix + path + "&cursor=" + url.QueryEscape(cursor))
			if err := json.Unmarshal(answer.Body.Bytes(), &page); err != nil || answer.Code != http.StatusOK {
				t.Fatalf("%s: %d %v", path, answer.Code, err)
			}
			for _, item := range page.Data {
				if id := fmt.Sprint(item.ID); seen[id] {
					t.Fatalf("%s repeats %s", path, id)
				} else {
					seen[id] = true
				}
			}
			if cursor = page.Next; cursor == "" {
				if pages < 2 {
					t.Errorf("%s has only %d pages", path, pages+1)
				}
				break
			}
		}
		var total int
		if strings.HasPrefix(path, "findings") {
			facets, err := console.database.CountFindings(t.Context(), store.FindingQuery{Access: store.Everything, Now: console.now()})
			if total = facets; err != nil || total != len(seen) {
				t.Errorf("%s lists %d of %d", path, len(seen), total)
			}
		}
	}
}

func TestAPIKeysNeverExceedTheirOwner(t *testing.T) {
	console, people := newAccounts(t, everyone)
	viewer, analyst := people["viewer"].withKey(t, "view", "audit", "administer"), people["analyst"].withKey(t, "view")
	for _, item := range []struct {
		client       *person
		method, path string
		want         int
	}{
		{viewer, "GET", apiPrefix + "findings", 200},
		{viewer, "GET", apiPrefix + "audit", 403},
		{analyst, "POST", apiPrefix + "scans", 403},
		{analyst, "GET", "/findings", 403},
		{analyst, "GET", "/metrics", 200},
		{analyst, "GET", apiPrefix + "findings?api_key=khp_1", 400},
	} {
		if answer := item.client.json(item.method, item.path, ""); answer.Code != item.want {
			t.Errorf("%s %s = %d, expected %d", item.method, item.path, answer.Code, item.want)
		}
	}
	now := time.Now().AddDate(0, 0, 91)
	console.database.Now = func() time.Time { return now }
	if answer := viewer.get(apiPrefix + "findings"); answer.Code != http.StatusUnauthorized || answer.Header().Get("WWW-Authenticate") == "" {
		t.Errorf("an expired key = %d", answer.Code)
	}
	if answer := get(t, console.handler, "/metrics"); answer.Code != http.StatusUnauthorized {
		t.Errorf("metrics without a key = %d", answer.Code)
	}
}

func TestAPIKeysAreSlowedDown(t *testing.T) {
	console, people := newAccounts(t, everyone)
	now := time.Now()
	console.database.Now = func() time.Time { return now }
	client := people["viewer"].withKey(t, "view")
	refused := 0
	for range requestsPerMinute + 10 {
		if answer := client.get(apiPrefix + "metrics"); answer.Code == http.StatusTooManyRequests {
			refused++
			if answer.Header().Get("Retry-After") == "" {
				t.Fatal("no Retry-After")
			}
		}
	}
	if refused != 10 {
		t.Errorf("%d requests were refused", refused)
	}
	if now = now.Add(time.Minute); client.get(apiPrefix+"metrics").Code != http.StatusOK {
		t.Error("the key does not work again after a minute")
	}
}

func TestRepeatedRequestRunsOnce(t *testing.T) {
	console, people := newAccounts(t, everyone)
	client := people["analyst"].withKey(t, "view", "triage")
	send := func(title string) *httptest.ResponseRecorder {
		return client.json("POST", apiPrefix+"dashboards", `{"definition":{"schema":1,"title":"`+title+`","widgets":[]}}`, "Idempotency-Key", "one")
	}
	first, second := send("A"), send("A")
	if first.Code != http.StatusCreated || second.Code != http.StatusCreated || first.Body.String() != second.Body.String() || second.Header().Get("Idempotent-Replayed") != "true" {
		t.Errorf("%d %s, then %d %s", first.Code, first.Body, second.Code, second.Body)
	}
	if answer := send("B"); answer.Code != http.StatusUnprocessableEntity {
		t.Errorf("a different request with the same key = %d", answer.Code)
	}
	if boards, err := console.database.Dashboards(t.Context(), client.id); err != nil || len(boards) != 1 {
		t.Errorf("%d dashboards %v", len(boards), err)
	}
}
