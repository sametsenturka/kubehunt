package history

import (
	"slices"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/custom"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// currentRules drops what the rules of the organization found if someone turned
// them off or changed them while the scan was running, and returns the results
// of the others.
func currentRules(tx *store.Tx, result domain.ScanResult) (domain.ScanResult, []store.RuleResult, error) {
	on, err := tx.RulesOn()
	if err != nil {
		return result, nil, err
	}
	monitored, err := tx.RulesMonitored()
	if err != nil {
		return result, nil, err
	}
	var results []store.RuleResult
	add := func(rule domain.RuleCoverage, failed int, watched bool, examples []domain.MonitoredObject) {
		results = append(results, store.RuleResult{
			Rule: rule.RuleID, Version: rule.Version, Monitored: watched, Status: string(rule.Status), Reason: rule.Reason, Checked: rule.Checked, Failed: failed, Unassessed: len(rule.Unassessed), Examples: examples,
		})
	}
	failed, ran := map[string]int{}, map[string]bool{}
	for _, finding := range result.Findings {
		failed[finding.RuleID]++
	}
	coverage := make([]domain.CategoryCoverage, 0, len(result.Coverage))
	for _, category := range result.Coverage {
		if category.Category.ID != custom.Category.ID {
			coverage = append(coverage, category)
			continue
		}
		category.Rules = slices.DeleteFunc(slices.Clone(category.Rules), func(rule domain.RuleCoverage) bool { return on[rule.RuleID] != rule.Version || rule.Version == 0 })
		category.Findings = 0
		for _, rule := range category.Rules {
			ran[rule.RuleID] = true
			category.Findings += failed[rule.RuleID]
			add(rule, failed[rule.RuleID], false, nil)
		}
		if len(category.Rules) > 0 {
			coverage = append(coverage, category)
		}
	}
	result.Coverage = coverage
	result.Findings = slices.DeleteFunc(slices.Clone(result.Findings), func(finding domain.Finding) bool {
		return strings.HasPrefix(finding.RuleID, custom.Prefix) && !ran[finding.RuleID]
	})
	result.Monitored = slices.DeleteFunc(slices.Clone(result.Monitored), func(rule domain.MonitoredRule) bool {
		return monitored[rule.RuleID] != rule.Version || rule.Version == 0
	})
	for _, rule := range result.Monitored {
		add(rule.RuleCoverage, rule.Failed, true, rule.Examples)
	}
	return result, results, nil
}
