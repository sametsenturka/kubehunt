package history

import (
	"testing"

	"github.com/sametsenturka/kubehunt/internal/custom"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

func TestOwnRulesOnlyCloseWhatTheyChecked(t *testing.T) {
	database, _ := open(t, "")
	change := func(work func(tx *store.Tx) error) {
		t.Helper()
		if err := database.Write(t.Context(), work); err != nil {
			t.Fatal(err)
		}
	}
	version := store.RuleVersion{Digest: "d", Definition: "text", Author: "admin"}
	change(func(tx *store.Tx) error { return tx.AddRule("ORG-001", version) })
	change(func(tx *store.Tx) error { return tx.SetRuleState("ORG-001", store.RuleOn, 1) })
	own := func(coverage domain.RuleCoverage, names ...string) domain.ScanResult {
		var items []domain.Finding
		for _, name := range names {
			item := finding("KSCAN-K01-001", "shop", name)
			item.RuleID, item.PrimaryOWASP = "ORG-001", custom.Category
			items = append(items, item)
		}
		coverage.RuleID, coverage.Custom = "ORG-001", true
		if coverage.Status == "" {
			coverage.Status = domain.CoverageEvaluated
		}
		answer := result(items...)
		answer.Coverage = append(answer.Coverage, domain.CategoryCoverage{Category: custom.Category, Rules: []domain.RuleCoverage{coverage}})
		return answer
	}
	states := func(want map[string]string) {
		t.Helper()
		found := findings(t, database)
		for name, state := range want {
			if item := found["ORG-001 Deployment/shop/"+name]; item.State != state {
				t.Errorf("%s is %q, not %q", name, item.State, state)
			}
		}
	}
	scan(t, database, own(domain.RuleCoverage{Version: 1}, "web", "api"))
	states(map[string]string{"web": store.StateOpen, "api": store.StateOpen})

	// The expression could not check web, so only api is fixed.
	unassessed := []domain.UnassessedObject{{Resource: domain.ResourceReference{Kind: "Deployment", Namespace: "shop", Name: "web"}, Reason: "too costly"}}
	scan(t, database, own(domain.RuleCoverage{Version: 1, Status: domain.CoveragePartial, Unassessed: unassessed}))
	states(map[string]string{"api": store.StateResolved})
	if item := findings(t, database)["ORG-001 Deployment/shop/web"]; item.State == store.StateResolved {
		t.Error("an object that was not checked is fixed")
	}
	// So does a kind that the scan could not read, and a scan without the rule.
	scan(t, database, own(domain.RuleCoverage{Version: 1, Status: domain.CoveragePartial, MissingKinds: []string{"Deployment"}}))
	scan(t, database, result())
	if item := findings(t, database)["ORG-001 Deployment/shop/web"]; item.State == store.StateResolved {
		t.Error("a scan that did not run the rule closes its finding")
	}

	// Somebody publishes version 2 while a scan with version 1 is running.
	change(func(tx *store.Tx) error { return tx.ChangeRule("ORG-001", 2, version) })
	change(func(tx *store.Tx) error { return tx.SetRuleState("ORG-001", store.RuleOn, 3) })
	scan(t, database, own(domain.RuleCoverage{Version: 1}, "late"))
	if _, found := findings(t, database)["ORG-001 Deployment/shop/late"]; found {
		t.Error("an old version adds findings")
	}
	scan(t, database, own(domain.RuleCoverage{Version: 2}, "web"))
	states(map[string]string{"web": store.StateOpen})

	var closed int
	change(func(tx *store.Tx) (err error) {
		if err = tx.SetRuleState("ORG-001", store.RuleOff, 4); err != nil {
			return err
		}
		closed, err = tx.RetireRule("ORG-001", "admin")
		return err
	})
	states(map[string]string{"web": store.StateResolved})
	item := findings(t, database)["ORG-001 Deployment/shop/web"]
	if types := eventTypes(t, database, item.ID); closed != 1 || types[len(types)-1] != store.EventRetired && types[0] != store.EventRetired {
		t.Errorf("closed %d, events %v", closed, types)
	}
	// A scan that started before the rule was off adds nothing.
	scan(t, database, own(domain.RuleCoverage{Version: 2}, "web"))
	states(map[string]string{"web": store.StateResolved})
}
