package gate

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// Exit codes of the gate.
const (
	ExitPassed     = 0
	ExitFailed     = 1
	ExitUsage      = 2
	ExitIncomplete = 3
)

// The results of a gate.
const (
	Passed     = "passed"
	Failed     = "failed"
	Incomplete = "incomplete"
)

// Decision is the answer of the gate.
type Decision struct {
	Mode string `json:"mode"`
	// Status is what the policy says. In the mode observe it does not count.
	Status    string    `json:"status"`
	ExitCode  int       `json:"exitCode"`
	Baseline  *Accepted `json:"baseline,omitempty"`
	Checked   int       `json:"checked"`
	New       int       `json:"new"`
	Gone      int       `json:"gone"`
	Rules     []Applied `json:"rules"`
	Blocked   []Item    `json:"blocked"`
	Excepted  []Item    `json:"excepted"`
	Gaps      []Gap     `json:"notAssessed"`
	Warnings  []string  `json:"warnings"`
	DecidedAt time.Time `json:"decidedAt"`

	findings []store.Finding
	result   domain.ScanResult
}

// Accepted describes the baseline.
type Accepted struct {
	CreatedAt time.Time `json:"createdAt"`
	Tool      string    `json:"tool"`
	Findings  int       `json:"findings"`
}

// Applied is one rule with the number of findings that it blocks.
type Applied struct {
	Rule
	Blocked int `json:"blocked"`
}

// Item is a finding with the reason for its place in the answer.
type Item struct {
	Rule     string   `json:"rule"`
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Source   string   `json:"source"`
	Object   string   `json:"object"`
	Place    string   `json:"place,omitempty"`
	Fix      string   `json:"fix,omitempty"`
	New      bool     `json:"new"`
	Key      string   `json:"key"`
	Because  []string `json:"because"`
}

// Gap is something that the scan did not check.
type Gap struct {
	Area   string `json:"area"`
	Reason string `json:"reason"`
	// Accepted has the reason of the policy, if it accepts the gap.
	Accepted string `json:"accepted,omitempty"`
}

// Decide applies the policy. Without a baseline, missing has the reason.
func Decide(ctx context.Context, policy Policy, baseline *Baseline, missing string, scan Scan, now time.Time) (Decision, error) {
	decision := Decision{
		Mode: policy.Mode, Checked: len(scan.findings), Rules: make([]Applied, len(policy.Rules)), Blocked: []Item{}, Excepted: []Item{}, Gaps: []Gap{}, Warnings: []string{},
		DecidedAt: now.UTC().Truncate(time.Second), result: scan.Result,
	}
	matches, err := match(ctx, policy.Rules, scan.findings, now)
	if err != nil {
		return Decision{}, err
	}
	known := map[string]bool{}
	if baseline != nil {
		decision.Baseline = &Accepted{CreatedAt: baseline.CreatedAt, Tool: baseline.Tool, Findings: len(baseline.Findings)}
		for _, item := range baseline.Findings {
			known[item.Key] = true
		}
		if baseline.Tool != scan.Tool {
			decision.warn("Version %s of KubeHunt made the baseline, and version %s this scan. New rules can find old problems.", baseline.Tool, scan.Tool)
		}
	}
	decision.Gone = len(known)
	used := make([]bool, len(policy.Exceptions))
	for position, finding := range scan.findings {
		fresh := !known[finding.Key]
		if fresh {
			// Without a baseline nobody knows what is new.
			if baseline != nil {
				decision.New++
			}
		} else {
			decision.Gone--
		}
		var because []string
		var rules []int
		concerned := false
		for index, rule := range policy.Rules {
			if !matches[index][finding.ID] {
				continue
			}
			concerned = true
			if rule.NewOnly && (baseline == nil || !fresh) {
				continue
			}
			because, rules = append(because, rule.Name), append(rules, index)
		}
		excepted, expired := false, false
		for index, exception := range policy.Exceptions {
			if !fits(exception.ID, finding.Rule) || !fits(exception.Resource, finding.Object) {
				continue
			}
			used[index] = true
			if exception.expired(now) {
				// Also a rule for new findings counts then, because the baseline
				// must not hide what the exception was about.
				if !concerned {
					continue
				}
				expired = true
				because = append(because, fmt.Sprintf("The exception ended on %s: %s", exception.Expires, exception.Reason))
				continue
			}
			excepted = true
			if len(rules) > 0 {
				decision.Excepted = append(decision.Excepted, item(finding, fresh && baseline != nil, []string{fmt.Sprintf("%s, until %s", exception.Reason, exception.Expires)}))
			}
			break
		}
		if excepted || len(rules) == 0 && !expired {
			continue
		}
		for _, index := range rules {
			decision.Rules[index].Blocked++
		}
		decision.Blocked = append(decision.Blocked, item(finding, fresh && baseline != nil, because))
		decision.findings = append(decision.findings, scan.findings[position])
	}
	for index, rule := range policy.Rules {
		decision.Rules[index].Rule = rule
	}
	for index, exception := range policy.Exceptions {
		name := exception.ID + " on " + exception.Resource
		switch {
		case !used[index]:
			decision.warn("The exception for %s fits no finding. Remove it if the problem is fixed.", name)
		case exception.ending(now):
			decision.warn("The exception for %s ends on %s. After that day the gate blocks it.", name, exception.Expires)
		}
	}
	decision.gaps(policy, baseline, missing, scan.Result, now)
	decision.finish()
	return decision, nil
}

func (decision *Decision) warn(format string, values ...any) {
	decision.Warnings = append(decision.Warnings, fmt.Sprintf(format, values...))
}

// finish sets the status. A finding that is there is certain, also in a scan with
// gaps, so it comes first.
func (decision *Decision) finish() {
	decision.Status, decision.ExitCode = Passed, ExitPassed
	if slices.ContainsFunc(decision.Gaps, func(gap Gap) bool { return gap.Accepted == "" }) {
		decision.Status, decision.ExitCode = Incomplete, ExitIncomplete
	}
	if len(decision.Blocked) > 0 {
		decision.Status, decision.ExitCode = Failed, ExitFailed
	}
	if decision.Mode == Observe {
		decision.ExitCode = ExitPassed
	}
}

// gaps lists what nobody checked. An area without an answer is no success.
func (decision *Decision) gaps(policy Policy, baseline *Baseline, missing string, result domain.ScanResult, now time.Time) {
	ended := map[string]bool{}
	add := func(area, reason string) {
		gap := Gap{Area: area, Reason: cmp.Or(reason, "The scan gives no reason.")}
		for _, accepted := range policy.AcceptedGaps {
			if !fits(accepted.Area, area) {
				continue
			}
			if accepted.expired(now) {
				if !ended[accepted.Area] {
					ended[accepted.Area] = true
					decision.warn("The policy accepted the gap %s only until %s.", accepted.Area, accepted.Expires)
				}
				continue
			}
			gap.Accepted = accepted.Reason
			if accepted.ending(now) && !ended[accepted.Area] {
				ended[accepted.Area] = true
				decision.warn("The policy accepts the gap %s until %s.", accepted.Area, accepted.Expires)
			}
			break
		}
		if !slices.Contains(decision.Gaps, gap) {
			decision.Gaps = append(decision.Gaps, gap)
		}
	}
	current := modules(result)
	if len(current) == 0 {
		add("module:none", "The scan has no result.")
	}
	needsBaseline := slices.ContainsFunc(policy.Rules, func(rule Rule) bool { return rule.NewOnly })
	switch {
	case baseline == nil && needsBaseline:
		add("baseline:missing", "Nobody knows which findings are new. "+missing)
	case baseline != nil:
		for _, module := range baseline.Modules {
			if !slices.Contains(current, module) {
				add("module:"+module, "The baseline has this part, and the scan does not.")
			}
		}
		for _, module := range current {
			if needsBaseline && !slices.Contains(baseline.Modules, module) {
				add("baseline:"+module, "The baseline does not have this part, so all of its findings look new. Create a new baseline.")
			}
		}
		scope := result.State.Cluster.NamespaceScope
		if len(scope) > 0 && slices.Contains(baseline.Modules, moduleCluster) {
			if len(baseline.Namespaces) == 0 {
				add("scope:all", "The baseline is about every namespace, and the scan only about "+strings.Join(scope, ", ")+".")
			}
			for _, namespace := range baseline.Namespaces {
				if !slices.Contains(scope, namespace) {
					add("scope:"+namespace, "The baseline has this namespace, and the scan does not.")
				}
			}
		}
	}
	for _, gap := range result.State.Gaps {
		add("resource:"+string(gap.Kind), gap.Reason)
	}
	for _, category := range result.Coverage {
		for _, rule := range category.Rules {
			if rule.Status != domain.CoverageEvaluated {
				add("rule:"+rule.RuleID, rule.Reason)
			}
		}
	}
	if images := result.Images; images != nil {
		for _, image := range images.Images {
			if image.Error != "" {
				add("image:"+image.Reference, image.Error)
			}
			for _, note := range image.NotAssessed {
				add("image:"+image.Reference, note)
			}
			if image.Hidden > 0 {
				decision.warn("%d vulnerabilities without a fixed version in %s are hidden, because the scan ran with --ignore-unfixed.", image.Hidden, image.Reference)
			}
		}
		if images.Database.Stale {
			add("database:age", "The vulnerability data is more than 7 days old, from "+images.Database.UpdatedAt.UTC().Format(time.DateOnly)+".")
		}
		mentions := func(field string) bool {
			return slices.ContainsFunc(policy.Rules, func(rule Rule) bool { return rule.query.Mentions(field) })
		}
		if !images.Database.KEV && mentions("exploited") {
			add("database:kev", "The scan had no list of exploited vulnerabilities, but a rule needs it.")
		}
		if !images.Database.EPSS && mentions("epss") {
			add("database:epss", "The scan had no EPSS scores, but a rule needs them.")
		}
	}
	if result.Code != nil {
		for _, file := range result.Code.Skipped {
			add("code:"+file.Path, file.Reason)
		}
	}
}

// match runs the rules with the search of the web console, so that a query means
// the same in both places.
func match(ctx context.Context, rules []Rule, findings []store.Finding, now time.Time) ([]map[string]bool, error) {
	database, err := store.Open(ctx, "")
	if err != nil {
		return nil, err
	}
	defer database.Close()
	if err := database.Write(ctx, func(tx *store.Tx) error {
		cluster, err := tx.SaveCluster("", "gate", domain.ClusterMetadata{Name: "scan"})
		if err != nil {
			return err
		}
		for _, finding := range findings {
			finding.ClusterID, finding.FirstSeen, finding.LastSeen = cluster, now, now
			if err := tx.SaveFinding(finding); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("apply the policy: %w", err)
	}
	result := make([]map[string]bool, len(rules))
	for index, rule := range rules {
		result[index] = map[string]bool{}
		page := store.Page{Limit: 1000}
		for {
			items, next, err := database.Findings(ctx, store.FindingQuery{Query: rule.query, Access: store.Everything, Now: now}, page)
			if err != nil {
				return nil, fmt.Errorf("apply the rule %q: %w", rule.Name, err)
			}
			for _, item := range items {
				if atLeast(item, rule.Severity) {
					result[index][item.ID] = true
				}
			}
			if next == "" {
				break
			}
			page.After = next
		}
	}
	return result, nil
}

func item(finding store.Finding, fresh bool, because []string) Item {
	result := Item{Rule: finding.Rule, Title: finding.Title, Severity: finding.Severity, Source: finding.Source, Object: finding.Object, New: fresh, Key: finding.Key, Because: because}
	switch finding.Source {
	case store.SourceCode:
		var details domain.CodeFinding
		if json.Unmarshal(finding.Payload, &details) == nil {
			result.Place, result.Fix = fmt.Sprintf("%s:%d", details.Path, details.Line), details.Remediation
		}
	case store.SourceVulnerability:
		var details domain.Vulnerability
		if json.Unmarshal(finding.Payload, &details) == nil {
			result.Place = strings.TrimSpace(details.Package + " " + details.Version + " in " + finding.Image)
			result.Fix = "No fixed version is published."
			if details.FixedVersion != "" {
				result.Fix = "Update to " + details.FixedVersion + " or later."
			}
		}
	default:
		var details domain.Finding
		if json.Unmarshal(finding.Payload, &details) == nil {
			result.Fix = details.Remediation
		}
	}
	return result
}
