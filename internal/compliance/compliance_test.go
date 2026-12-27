package compliance

import (
	"slices"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/rules/catalog"
	"github.com/sametsenturka/kubehunt/internal/rules/engine"
	"github.com/sametsenturka/kubehunt/internal/store"
)

func metadata() []rules.Metadata {
	var result []rules.Metadata
	for _, rule := range catalog.Rules() {
		result = append(result, rule.Metadata())
	}
	return result
}

func builtin(t *testing.T) []Framework {
	t.Helper()
	frameworks, err := Builtin(metadata())
	if err != nil {
		t.Fatal(err)
	}
	return frameworks
}

// every returns the same check for each rule.
func every(change func(*store.Check)) map[string]store.Check {
	checks := map[string]store.Check{}
	for _, rule := range metadata() {
		check := store.Check{Rule: rule.ID, Severity: rule.DefaultSeverity, Status: domain.CoverageEvaluated, Checked: 3}
		change(&check)
		checks[rule.ID] = check
	}
	return checks
}

func TestEveryControlPassesFailsAndStaysOpen(t *testing.T) {
	clean := every(func(*store.Check) {})
	broken := every(func(check *store.Check) { check.Failed = 1 })
	hidden := every(func(check *store.Check) {
		check.Status, check.Reason, check.Checked = domain.CoverageNotAssessed, "pods could not be read", 0
	})
	empty := every(func(check *store.Check) { check.Checked = 0 })
	for _, framework := range builtin(t) {
		results := [][]SectionReport{framework.Evaluate(clean).Results, framework.Evaluate(broken).Results, framework.Evaluate(hidden).Results, framework.Evaluate(empty).Results}
		for section, part := range framework.Sections {
			for index, control := range part.Controls {
				want := []string{Passed, Failed, NotAssessed, NotApplicable}
				switch {
				case len(control.Rules)+len(control.Partial) == 0:
					want = []string{Manual, Manual, Manual, Manual}
				case len(control.Partial) > 0:
					want[0] = Manual
				}
				if want[3] == NotApplicable && control.Component {
					want[3] = NotAssessed
				}
				for step, result := range results {
					outcome := result[section].Outcomes[index]
					if outcome.Result != want[step] {
						t.Errorf("%s %s in cluster %d = %s, want %s", framework.ID, control.ID, step, outcome.Result, want[step])
					}
					if outcome.Reason == "" && outcome.Result != Passed && outcome.Result != Failed {
						t.Errorf("%s %s is %s without a reason", framework.ID, control.ID, outcome.Result)
					}
				}
			}
		}
	}
}

func TestEveryRuleIsPartOfAFramework(t *testing.T) {
	used := builtin(t)[0].Uses()
	for _, rule := range metadata() {
		if !slices.Contains(used, rule.ID) {
			t.Errorf("%s is in no framework", rule.ID)
		}
	}
	if len(used) != len(metadata()) {
		t.Errorf("the framework has %d rules, the catalog %d", len(used), len(metadata()))
	}
}

func TestScoreMatchesACalculationByHand(t *testing.T) {
	for name, test := range map[string]struct {
		passed, failed, excepted map[string]int
		score, relaxed           int
	}{
		// (0.5² × 8 + 1 × 6) / (8 + 6) = 8 / 14
		"critical counts twice": {map[string]int{"critical": 1, "high": 1}, map[string]int{"critical": 1}, nil, 57, 57},
		// (1/3 × 3 + 1 × 2) / (3 + 2) = 3 / 5
		"missing severities do not count": {map[string]int{"medium": 1, "low": 2}, map[string]int{"medium": 2}, nil, 60, 60},
		// (0 × 6 + 1 × 1) / (6 + 1) = 1 / 7, and 7 / 7 with the exception
		"exceptions": {map[string]int{"info": 1}, nil, map[string]int{"high": 1}, 14, 100},
	} {
		framework, checks := Framework{Sections: []Section{{ID: "1"}}}, map[string]store.Check{}
		add := func(counts map[string]int, failed, excepted int) {
			for severity, count := range counts {
				for range count {
					id := string(rune('a' + len(checks)))
					checks[id] = store.Check{Rule: id, Severity: domain.Severity(severity), Status: domain.CoverageEvaluated, Checked: 1, Failed: failed, Excepted: excepted}
					framework.Sections[0].Controls = append(framework.Sections[0].Controls, Control{ID: id, Rules: []string{id}})
				}
			}
		}
		add(test.passed, 0, 0)
		add(test.failed, 1, 0)
		add(test.excepted, 1, 1)
		report := framework.Evaluate(checks)
		if report.Score == nil || *report.Score != test.score || *report.WithExceptions != test.relaxed {
			t.Errorf("%s: score = %v and %v, want %d and %d", name, *report.Score, *report.WithExceptions, test.score, test.relaxed)
		}
		if report.Coverage != 100 || report.Thin() {
			t.Errorf("%s: coverage = %d", name, report.Coverage)
		}
	}
	if report := (Framework{Sections: []Section{{Controls: []Control{{ID: "1", Note: "Look."}}}}}).Evaluate(nil); report.Score != nil || !report.Thin() || report.Total != 1 {
		t.Errorf("a framework with manual controls only = %+v", report)
	}
}

func TestMutedObjectsAreExceptionsOnlyTogether(t *testing.T) {
	control := Control{ID: "1", Rules: []string{"a", "b"}}
	check := func(rule string, failed, excepted int) store.Check {
		return store.Check{Rule: rule, Severity: domain.SeverityHigh, Status: domain.CoverageEvaluated, Checked: 5, Failed: failed, Excepted: excepted}
	}
	if outcome := control.evaluate(map[string]store.Check{"a": check("a", 2, 2), "b": check("b", 0, 0)}); outcome.Result != Failed || !outcome.Excepted {
		t.Errorf("all muted = %+v", outcome)
	}
	if outcome := control.evaluate(map[string]store.Check{"a": check("a", 2, 2), "b": check("b", 1, 0)}); outcome.Excepted {
		t.Error("one open finding is left, but the control counts as an exception")
	}
	if outcome := control.evaluate(map[string]store.Check{"a": check("a", 0, 0)}); outcome.Result != NotAssessed || outcome.Excepted {
		t.Errorf("a scan without one of the rules = %+v", outcome)
	}
}

// A real scan that cannot read the permissions says nothing about them.
func TestScanWithoutRBACAccessDoesNotAssessPermissions(t *testing.T) {
	scanner, err := engine.New(catalog.Rules()...)
	if err != nil {
		t.Fatal(err)
	}
	state := domain.ClusterState{Namespaces: []domain.Namespace{{Metadata: domain.Metadata{Name: "shop"}}}}
	for _, kind := range []domain.ResourceKind{domain.KindRoles, domain.KindClusterRoles, domain.KindRoleBindings, domain.KindClusterRoleBindings} {
		state.Gaps = append(state.Gaps, domain.CollectionGap{Kind: kind})
	}
	checks := map[string]store.Check{}
	for _, category := range scanner.Coverage(state) {
		for _, rule := range category.Rules {
			checks[rule.RuleID] = store.Check{Rule: rule.RuleID, Severity: rule.Severity, Status: rule.Status, Reason: rule.Reason, Checked: rule.Checked}
		}
	}
	frameworks, _ := Select(builtin(t), "v1.35.2")
	found := false
	for _, framework := range frameworks {
		if framework.ID != "cis-2.0.0" {
			continue
		}
		for _, section := range framework.Evaluate(checks).Results {
			for _, outcome := range section.Outcomes {
				// 5.1.5 and 5.1.6 are about service accounts, not permissions.
				if section.ID != "5.1" || outcome.ID == "5.1.5" || outcome.ID == "5.1.6" {
					if outcome.Result == Passed && len(outcome.Rules) > 0 && outcome.Checked == 0 {
						t.Errorf("%s passes without an object", outcome.ID)
					}
					continue
				}
				found = true
				if outcome.Result != NotAssessed || !strings.Contains(strings.ToLower(outcome.Reason), "role") {
					t.Errorf("%s = %s, %q", outcome.ID, outcome.Result, outcome.Reason)
				}
			}
		}
	}
	if !found {
		t.Error("section 5.1 is missing")
	}
}

func TestClusterVersionSelectsTheBenchmark(t *testing.T) {
	for version, want := range map[string]struct {
		id   string
		note bool
	}{
		"v1.35.1+k3s1": {"cis-2.0.0", false}, "v1.33.4": {"cis-1.12.0", false}, "1.28": {"cis-1.12.0", true}, "v1.40.0": {"cis-2.0.0", true}, "": {"cis-2.0.0", true},
	} {
		selected, notes := Select(builtin(t), version)
		var got []string
		for _, framework := range selected {
			if framework.Family == "cis" {
				got = append(got, framework.ID)
			}
		}
		if !slices.Equal(got, []string{want.id}) || (notes[want.id] != "") != want.note {
			t.Errorf("%q selects %v with the note %q", version, got, notes[want.id])
		}
		if len(selected) != 4 {
			t.Errorf("%q selects %d frameworks", version, len(selected))
		}
	}
}

func TestOwnFrameworksAreChecked(t *testing.T) {
	known := Known(metadata())
	valid := `{"id":"house","name":"House rules","version":"1","sections":[{"id":"1","title":"Pods","controls":[{"id":"1.1","title":"No privileged containers","severity":"critical","rules":["KSCAN-K01-001"]},{"id":"1.2","title":"Someone is on call","note":"Ask the team."}]}]}`
	framework, err := Parse([]byte(valid), known)
	if err != nil || !framework.Custom || !slices.Equal(framework.Uses(), []string{"KSCAN-K01-001"}) {
		t.Fatalf("framework = %+v, %v", framework, err)
	}
	report := framework.Evaluate(every(func(check *store.Check) { check.Failed = 1 }))
	if outcome := report.Results[0].Outcomes[0]; outcome.Severity != "critical" || report.Coverage != 50 {
		t.Errorf("own severity = %q, coverage = %d", outcome.Severity, report.Coverage)
	}
	for name, test := range map[string]struct{ old, new, message string }{
		"unknown rule":      {"KSCAN-K01-001", "KSCAN-K01-999", `no rule "KSCAN-K01-999"`},
		"unknown field":     {`"id":"house"`, `"id":"house","rulez":1`, "rulez"},
		"broken JSON":       {`"id":"house",`, "\n\"id\" \"house\",", "line 2"},
		"second document":   {`]}]}`, `]}]}{}`, "after the framework"},
		"cut off":           {`]}]}`, `]`, "ends too early"},
		"bad id":            {`"house"`, `"../house"`, "id of a framework"},
		"no name":           {`"House rules"`, `" "`, "name is missing"},
		"same control":      {`"1.2"`, `"1.1"`, "there twice"},
		"manual, no reason": {`"note":"Ask the team."`, `"note":""`, "note is missing"},
		"wrong severity":    {`"critical"`, `"huge"`, "severity"},
		"rule twice":        {`["KSCAN-K01-001"]`, `["KSCAN-K01-001","KSCAN-K01-001"]`, "there twice"},
		"insecure link":     {`"version":"1"`, `"version":"1","url":"javascript:alert(1)"`, "https://"},
		"Kubernetes":        {`"version":"1"`, `"version":"1","kubernetes":["2"]`, "Kubernetes version"},
	} {
		text := strings.Replace(valid, test.old, test.new, 1)
		if text == valid {
			t.Fatalf("%s: the test changes nothing", name)
		}
		if _, err := Parse([]byte(text), known); err == nil || !strings.Contains(err.Error(), test.message) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
	if _, err := Parse([]byte(`{"id":"`+strings.Repeat("a", MaxBytes)), known); err == nil || !strings.Contains(err.Error(), "1 MB") {
		t.Errorf("a large file: error = %v", err)
	}
	if _, err := Parse([]byte(`{"id":"a","name":"a","version":"1"}`), known); err == nil {
		t.Error("a framework without sections was accepted")
	}
}
