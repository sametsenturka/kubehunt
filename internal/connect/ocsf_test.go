package connect

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/store"
)

type schemaAttribute struct {
	Required, List, Deprecated bool
	Object, Type               string
	Enum                       []int
}

type schemaObject struct {
	Any         bool
	Attributes  map[string]schemaAttribute
	Constraints map[string][]string
}

type schema struct {
	Version string
	Classes map[string]schemaObject
	Objects map[string]schemaObject
}

func readSchema(t *testing.T) schema {
	t.Helper()
	data, err := os.ReadFile("testdata/ocsf-1.10.0.json")
	if err != nil {
		t.Fatal(err)
	}
	var result schema
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

// check returns what the official schema does not allow in an event.
func (schema schema) check(data []byte) []string {
	var event map[string]any
	if err := json.Unmarshal(data, &event); err != nil {
		return []string{err.Error()}
	}
	class, known := schema.Classes[fmt.Sprint(event["class_uid"])]
	if !known {
		return []string{"unknown class"}
	}
	problems := schema.object("event", class, event)
	if event["type_uid"] != event["class_uid"].(float64)*100+event["activity_id"].(float64) {
		problems = append(problems, "type_uid does not fit the class and the activity")
	}
	return problems
}

func (schema schema) object(path string, rule schemaObject, value map[string]any) []string {
	if rule.Any {
		return nil
	}
	var problems []string
	add := func(format string, values ...any) {
		problems = append(problems, path+": "+fmt.Sprintf(format, values...))
	}
	for name, attribute := range rule.Attributes {
		if _, found := value[name]; attribute.Required && !found {
			add("%s is missing", name)
		}
	}
	for kind, names := range rule.Constraints {
		count := 0
		for _, name := range names {
			if _, found := value[name]; found {
				count++
			}
		}
		if count == 0 || kind == "just_one" && count > 1 {
			add("%s of %v", kind, names)
		}
	}
	for name, item := range value {
		attribute, known := rule.Attributes[name]
		if !known || attribute.Deprecated {
			add("%s is not in the schema", name)
			continue
		}
		items := []any{item}
		if attribute.List {
			list, isList := item.([]any)
			if !isList {
				add("%s is no list", name)
				continue
			}
			items = list
		}
		for _, item := range items {
			if attribute.Object != "" {
				inner, isObject := item.(map[string]any)
				if !isObject {
					add("%s is no object", name)
					continue
				}
				problems = append(problems, schema.object(path+"."+name, schema.Objects[attribute.Object], inner)...)
				continue
			}
			number, isNumber := item.(float64)
			_, isText := item.(string)
			_, isBool := item.(bool)
			valid := map[string]bool{"string_t": isText, "boolean_t": isBool, "integer_t": isNumber && number == math.Trunc(number), "long_t": isNumber && number == math.Trunc(number), "float_t": isNumber, "json_t": true}[attribute.Type]
			if !valid || attribute.Enum != nil && !slices.Contains(attribute.Enum, int(number)) {
				add("%s has the value %v, which is no %s", name, item, attribute.Type)
			}
		}
	}
	return problems
}

func payload(t *testing.T, value any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func samples(t *testing.T) map[string]store.Finding {
	t.Helper()
	base := store.Finding{ID: "0123456789abcdef0123456789abcdef", ClusterID: "uid-1", Cluster: "prod", Severity: "high", Risk: 71, Namespace: "shop", Team: "storefront", State: store.StateOpen, FirstSeen: at.Add(-time.Hour), LastSeen: at}
	base.WorkingSeverity, base.Status, base.Disposition, base.CriticalAsset = "critical", store.StatusNew, store.DispositionUndetermined, true
	posture := base
	posture.Source, posture.Rule, posture.Title, posture.Category, posture.Kind, posture.Name, posture.Object = store.SourcePosture, "KSCAN-K01-001", "Container runs as root", "K01", "Deployment", "cart", "Deployment/shop/cart"
	posture.Payload = payload(t, domain.Finding{Description: "The container runs as root.", Remediation: "Set runAsNonRoot.", Evidence: []domain.Evidence{{Field: "spec.runAsUser", Value: "hidden-value", Message: "runAsUser is hidden-value"}}})
	image := base
	image.Source, image.Rule, image.Title, image.Category, image.Kind, image.Name, image.Object, image.Image, image.Package = store.SourceVulnerability, "GHSA-aaaa-bbbb-cccc", "Overflow in openssl", "Debian:12", "Image", "registry.example.com/cart", "registry.example.com/cart", "registry.example.com/cart:1", "openssl"
	image.FixAvailable, image.KnownExploited, image.CVSS, image.EPSS = true, true, 9.8, 0.42
	image.Payload = payload(t, history.VulnerabilityDetails{Vulnerability: domain.Vulnerability{ID: image.Rule, Aliases: []string{"CVE-2026-1234"}, Summary: "Overflow", CVSS: 9.8, CVSSVector: "CVSS:3.1/AV:N/AC:L", Package: "openssl", Version: "3.0.1", FixedVersion: "3.0.2", URL: "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc"}, Image: image.Image})
	advisory := image
	advisory.Payload = payload(t, history.VulnerabilityDetails{Vulnerability: domain.Vulnerability{ID: image.Rule, Package: "openssl", Version: "3.0.1"}})
	code := base
	code.Source, code.Rule, code.Title, code.Category, code.Kind, code.Name, code.Object, code.Namespace, code.Team = store.SourceCode, "KSAST-GO-001", "Command from input", "CWE-78", "File", "cmd/run.go", "cmd/run.go", "", ""
	code.Payload = payload(t, domain.CodeFinding{CWE: "CWE-78", Line: 12, Message: "The command comes from a request.", Remediation: "Use a fixed command.", Snippet: "exec.Command(hidden-value)"})
	resolved := posture
	resolved.State, resolved.ResolvedAt = store.StateResolved, at
	muted := posture
	muted.Muted = true
	old := posture
	old.Payload = nil
	return map[string]store.Finding{"posture": posture, "vulnerability": image, "advisory": advisory, "code": code, "resolved": resolved, "muted": muted, "without details": old}
}

func TestEventsFollowTheOfficialSchema(t *testing.T) {
	schema := readSchema(t)
	if schema.Version != OCSFVersion {
		t.Fatalf("the schema has version %s", schema.Version)
	}
	service := &Service{Address: "https://kubehunt.example.com"}
	for name, finding := range samples(t) {
		for _, kind := range []string{store.EventOpened, store.EventSeverityChanged, store.EventResolved, "muted"} {
			for _, evidence := range []bool{false, true} {
				change := store.Changed{Finding: finding, FindingEvent: store.FindingEvent{ID: 7, Type: kind, At: at}}
				data := encode(ocsf(service.changed(change, evidence)))
				if problems := schema.check(data); len(problems) > 0 {
					t.Errorf("%s, %s: %s\n%s", name, kind, strings.Join(problems, "\n"), data)
				}
			}
		}
	}

	var event struct {
		Class      int `json:"class_uid"`
		Activity   int `json:"activity_id"`
		Status     int `json:"status_id"`
		Severity   int `json:"severity_id"`
		Info       struct{ UID string }
		Weaknesses []struct {
			CVE struct{ UID string }
			CWE struct{ UID string }
		} `json:"vulnerabilities"`
	}
	for _, test := range []struct {
		name, event                       string
		class, activity, status, severity int
	}{
		{"posture", store.EventOpened, 2003, 1, 1, 5}, {"vulnerability", store.EventReopened, 2002, 2, 1, 5}, {"code", store.EventOpened, 2002, 1, 1, 5}, {"resolved", store.EventResolved, 2003, 3, 4, 5}, {"muted", "muted", 2003, 2, 3, 5},
	} {
		data := encode(ocsf(service.changed(store.Changed{Finding: samples(t)[test.name], FindingEvent: store.FindingEvent{Type: test.event, At: at}}, false)))
		event.Weaknesses = nil
		if err := json.Unmarshal(data, &event); err != nil {
			t.Fatal(err)
		}
		if event.Class != test.class || event.Activity != test.activity || event.Status != test.status || event.Severity != test.severity {
			t.Errorf("%s, %s: %+v", test.name, test.event, event)
		}
		if test.name == "vulnerability" && event.Weaknesses[0].CVE.UID != "CVE-2026-1234" || test.name == "code" && event.Weaknesses[0].CWE.UID != "78" {
			t.Errorf("%s: %+v", test.name, event.Weaknesses)
		}
	}
	if problems := schema.check([]byte(`{"class_uid":2003,"activity_id":1,"type_uid":200302,"compliance":{"colour":"red"}}`)); len(problems) < 5 {
		t.Errorf("the check misses problems: %v", problems)
	}
}

// Evidence leaves KubeHunt only if an administrator wants it.
func TestEvidenceStaysAtHome(t *testing.T) {
	service := &Service{Store: &store.Store{Now: func() time.Time { return at }}}
	for name, finding := range samples(t) {
		change := store.Changed{Finding: finding, FindingEvent: store.FindingEvent{Type: store.EventOpened, At: at}}
		for _, kind := range Kinds {
			if Tickets(kind) {
				continue
			}
			if text := string(service.format(kind, Config{}, service.changed(change, false))); strings.Contains(text, "hidden-value") {
				t.Errorf("%s gets the evidence of %s: %s", kind, name, text)
			}
			if text := string(service.format(kind, Config{}, service.changed(change, true))); name == "posture" && !strings.Contains(text, "hidden-value") {
				t.Errorf("%s misses the evidence", kind)
			}
		}
		without, with := []Record{service.record(finding, false)}, []Record{service.record(finding, true)}
		if text := string(encode(adf(describe(without)))) + markdown(describe(without)) + plain(describe(without)); strings.Contains(text, "hidden-value") {
			t.Errorf("a ticket shows the evidence of %s: %s", name, text)
		}
		if name == "posture" && !strings.Contains(plain(describe(with)), "hidden-value") {
			t.Error("a ticket misses the evidence")
		}
	}
}
