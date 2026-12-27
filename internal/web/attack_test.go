package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	rulecatalog "github.com/sametsenturka/kubehunt/internal/rules/catalog"
	"github.com/sametsenturka/kubehunt/internal/store"
)

type attackAnswer struct {
	Techniques []techniqueResult `json:"techniques"`
}

func (answer attackAnswer) find(t *testing.T, id string) techniqueResult {
	t.Helper()
	index := slices.IndexFunc(answer.Techniques, func(item techniqueResult) bool { return item.ID == id })
	if index < 0 {
		t.Fatalf("%s is missing", id)
	}
	return answer.Techniques[index]
}

func readAttack(t *testing.T, client *person, parameters string) (answer attackAnswer) {
	t.Helper()
	response := client.get(apiPrefix + "attack" + parameters)
	if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil || response.Code != http.StatusOK {
		t.Fatal(response.Code, response.Body, err)
	}
	return answer
}

// The number in a box is the number of findings in the list that it opens.
func TestAttackNumbersMatchTheLists(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 6, &shop{name: "production", seed: 1}, &shop{name: "staging", seed: 40})
	for _, name := range []string{"admin", "scoped"} {
		person := people[name]
		person.enter(t)
		opened := 0
		for _, parameters := range []string{"", "?cluster=production", "?cluster=production&namespace=checkout"} {
			for _, item := range readAttack(t, person, parameters).Techniques {
				if (item.State == techniqueNoRule) != (len(item.Rules) == 0) || (item.State == techniqueOpen) != (item.Open > 0) {
					t.Errorf("%s: %+v", parameters, item)
				}
				if item.Open == 0 {
					continue
				}
				opened++
				values, _ := url.ParseQuery(strings.TrimPrefix(parameters, "?"))
				values.Del("namespace")
				values.Set("q", item.Query)
				values.Set("limit", "1000")
				var list struct {
					Data []struct{} `json:"data"`
				}
				answer := person.get(apiPrefix + "findings?" + values.Encode())
				if err := json.Unmarshal(answer.Body.Bytes(), &list); err != nil || len(list.Data) != item.Open {
					t.Errorf("%s%s shows %d findings, and the list has %d: %v", item.ID, parameters, item.Open, len(list.Data), err)
				}
			}
		}
		if opened == 0 {
			t.Errorf("%s sees no open technique", name)
		}
	}
}

func TestAttackNeverHidesWhatWasNotAssessed(t *testing.T) {
	console, people := newAccounts(t, everyone)
	target, err := console.addTarget("production", &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	admin := people["admin"]
	if page := admin.get("/attack").Body.String(); !strings.Contains(page, "There is no completed scan yet") {
		t.Error("the page does not say that nothing was scanned")
	}
	if item := readAttack(t, admin, "").find(t, "T1611"); item.State != techniqueUnknown {
		t.Errorf("before a scan = %+v", item)
	}
	var checks []domain.RuleCoverage
	for _, rule := range rulecatalog.Rules() {
		check := domain.RuleCoverage{RuleID: rule.Metadata().ID, Severity: rule.Metadata().DefaultSeverity, Status: domain.CoverageEvaluated, Checked: 1}
		if check.RuleID == "KSCAN-K04-003" {
			check.Status, check.Reason = domain.CoverageNotAssessed, "admission policies could not be read"
		}
		checks = append(checks, check)
	}
	resource := domain.ResourceReference{Kind: "Deployment", Namespace: "shop", Name: "web"}
	give(t, target, &domain.ScanResult{
		Findings: []domain.Finding{
			{RuleID: "KSCAN-K01-001", Title: "Privileged container", Severity: domain.SeverityHigh, Resource: resource},
			{RuleID: "KSCAN-PATH-001", Title: "A path to the node", Severity: domain.SeverityCritical, Resource: resource, AttackPath: []domain.AttackPathStep{{Relationship: "runs"}}, SupportingFindings: []domain.SupportingFinding{{RuleID: "KSCAN-K01-001"}}},
		},
		Coverage: []domain.CategoryCoverage{{Rules: checks}},
	})
	answer := readAttack(t, admin, "")
	for id, want := range map[string]string{"T1611": techniqueOpen, "T1685": techniqueUnknown, "T1190": techniqueUnknown, "T1609": techniqueClear, "T1485": techniqueNoRule} {
		if item := answer.find(t, id); item.State != want {
			t.Errorf("%s = %+v, want %s", id, item, want)
		}
	}
	if item := answer.find(t, "T1685"); len(item.Missing) != 1 || !strings.Contains(item.Missing[0], "admission policies could not be read") {
		t.Errorf("missing = %v", item.Missing)
	}
	if item := answer.find(t, "T1611"); item.Open != 1 || item.Severity != "high" {
		t.Errorf("an attack path counts as a finding of a rule: %+v", item)
	}
	for id, texts := range map[string][]string{
		"T1611": {"Escape to Host", "A path to the node", "How to fix", "Show 1 open finding"},
		"T1685": {"Not assessed", "admission policies could not be read"},
		"T1190": {"did not look into images", "Known exploited vulnerabilities"},
		"T1485": {"has no rule for this technique"},
	} {
		part := admin.send(http.MethodGet, "/attack?open="+id, "", "", "X-Kubehunt-Part", "detail").Body.String()
		for _, text := range texts {
			if !strings.Contains(part, text) {
				t.Errorf("the panel of %s misses %q", id, text)
			}
		}
	}
	if answer := admin.get("/attack?open=T9999"); answer.Code != http.StatusNotFound {
		t.Errorf("an unknown technique = %d", answer.Code)
	}
	page := admin.get("/attack").Body.String()
	for _, text := range []string{"ATT&amp;CK v20", "royalty-free license", "Show as a table", `aria-label="Escape to Host, T1611: 1 open finding, highest severity high`} {
		if !strings.Contains(page, text) {
			t.Errorf("the page misses %q", text)
		}
	}
	items, _, err := console.database.Findings(t.Context(), store.FindingQuery{Query: mustParse("rule:KSCAN-K01-001"), Access: store.Everything, Now: console.now()}, store.Page{Limit: 1})
	if err != nil || len(items) != 1 {
		t.Fatal(items, err)
	}
	if page := admin.get("/findings?open=" + items[0].ID).Body.String(); !strings.Contains(page, "Escape to Host (T1611)") {
		t.Error("the finding does not lead to its technique")
	}
}

func TestAttackLayerIsForTheNavigator(t *testing.T) {
	console, people := newAccounts(t, everyone)
	console.history(t, 5, &shop{name: "production", seed: 1})
	admin := people["admin"]
	admin.enter(t)
	for _, name := range []string{layerExposure, layerCoverage} {
		answer := admin.get("/attack/layer.json?layer=" + name)
		var layer struct {
			Domain     string
			Versions   struct{ Layer string }
			Techniques []struct {
				TechniqueID string
				Score       *int
			}
		}
		if err := json.Unmarshal(answer.Body.Bytes(), &layer); err != nil || layer.Domain != "enterprise-attack" || layer.Versions.Layer != "4.5" || !strings.Contains(answer.Header().Get("Content-Disposition"), "kubehunt-attack-"+name+".json") {
			t.Fatal(answer.Code, answer.Header(), err)
		}
		for index, item := range readAttack(t, admin, "").Techniques {
			got := layer.Techniques[index]
			want := item.Open
			if name == layerCoverage {
				want = len(item.Rules)
			}
			scored := item.State != techniqueNoRule && (name == layerCoverage || item.State != techniqueUnknown)
			if got.TechniqueID != item.ID || (got.Score != nil) != scored || scored && *got.Score != want {
				t.Errorf("%s: %+v, but the map says %+v", name, got, item)
			}
		}
	}
	events, err := console.database.AuditEvents(t.Context(), store.AuditFilter{Actions: []string{"attack.export"}, Limit: 10})
	if err != nil || len(events) != 2 {
		t.Errorf("audit records = %+v %v", events, err)
	}
}
