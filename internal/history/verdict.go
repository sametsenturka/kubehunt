package history

import (
	"slices"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/custom"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

type verdict int

const (
	// untouched means that the scan says nothing about the finding.
	untouched verdict = iota
	resolved
	notObserved
)

// evidence describes what one scan was able to check.
type evidence struct {
	result domain.ScanResult
	rules  map[string]domain.RuleCoverage
	images map[[2]string]bool // namespace and repository, true when fully assessed
}

func newEvidence(result domain.ScanResult) evidence {
	facts := evidence{result: result, rules: map[string]domain.RuleCoverage{}, images: map[[2]string]bool{}}
	for _, category := range result.Coverage {
		for _, rule := range category.Rules {
			facts.rules[rule.RuleID] = rule
		}
	}
	for _, rule := range result.CloudRules {
		facts.rules[rule.RuleID] = rule
	}
	if result.Images != nil {
		for _, image := range result.Images.Images {
			complete := image.Error == "" && len(image.NotAssessed) == 0 && image.Hidden == 0
			for _, workload := range image.Workloads {
				id := [2]string{workload.Namespace, domain.Repository(image.Reference)}
				previous, seen := facts.images[id]
				facts.images[id] = complete && (previous || !seen)
			}
		}
	}
	return facts
}

// judge decides what the absence of a finding means. Only a complete check of an
// object in scope proves that the problem is gone.
func (facts evidence) judge(finding store.Finding) verdict {
	if finding.Source == store.SourceCode {
		return facts.judgeCode(finding)
	}
	scope := facts.result.State.Cluster.NamespaceScope
	everything := len(scope) == 0
	// A scan with a narrower view can miss data that the finding depends on.
	sameView := everything || (len(finding.Scope) > 0 && !slices.ContainsFunc(finding.Scope, func(namespace string) bool { return !slices.Contains(scope, namespace) }))
	if finding.Namespace == "" && !sameView {
		return untouched
	}
	if !everything && finding.Namespace != "" && !slices.Contains(scope, finding.Namespace) {
		return untouched
	}
	gaps := len(facts.result.State.Gaps) > 0
	switch finding.Source {
	case store.SourcePath:
		if !sameView {
			return untouched
		}
		if gaps {
			return notObserved
		}
		return resolved
	case store.SourceVulnerability:
		if facts.result.Images == nil {
			return untouched
		}
		complete, running := facts.images[[2]string{finding.Namespace, finding.Name}]
		if running && !complete || !running && gaps {
			return notObserved
		}
		return resolved
	}
	rule, known := facts.rules[finding.Rule]
	if strings.HasPrefix(finding.Rule, custom.Prefix) {
		return judgeCustom(rule, known, finding)
	}
	if known && rule.CrossNamespace && !sameView {
		return untouched
	}
	if !known || rule.Status != domain.CoverageEvaluated {
		return notObserved
	}
	return resolved
}

// judgeCustom knows which objects a rule of the organization could not check, so
// one object that fails to evaluate does not hold back the others. A scan that
// ran without the rule says nothing.
func judgeCustom(rule domain.RuleCoverage, known bool, finding store.Finding) verdict {
	if !known {
		return untouched
	}
	if rule.Status == domain.CoverageNotAssessed || slices.Contains(rule.MissingKinds, finding.Kind) || slices.ContainsFunc(rule.Unassessed, func(item domain.UnassessedObject) bool {
		return store.ObjectName(item.Resource.Kind, item.Resource.Namespace, item.Resource.Name) == finding.Object
	}) {
		return notObserved
	}
	return resolved
}

func (facts evidence) judgeCode(finding store.Finding) verdict {
	code := facts.result.Code
	if code == nil || !slices.Contains(finding.Scope, code.Root) {
		return untouched
	}
	if slices.ContainsFunc(code.Skipped, func(file domain.SkippedFile) bool { return file.Path == finding.Name }) {
		return notObserved
	}
	return resolved
}
