// Package compliance reads the results of rules in the terms of a framework,
// such as the CIS benchmark. A control passes only if something was checked.
package compliance

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// The results of a control.
const (
	Passed        = "passed"
	Failed        = "failed"
	Manual        = "manual"
	NotAssessed   = "not_assessed"
	NotApplicable = "not_applicable"
)

// Results lists every result, the ones that need attention first.
var Results = []string{Failed, Manual, NotAssessed, Passed, NotApplicable}

const (
	// MaxBytes and maxControls limit the frameworks that people add.
	MaxBytes    = 1 << 20
	maxControls = 1000
	maxText     = 1000

	// EnoughCoverage is the percentage below which a score says little.
	EnoughCoverage = 50
)

// Framework is a list of controls in sections.
type Framework struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Description string `json:"description,omitempty"`
	URL         string `json:"url,omitempty"`
	// Scope says what the framework leaves out here.
	Scope    string    `json:"scope,omitempty"`
	Sections []Section `json:"sections"`
	// Kubernetes lists the minor versions that this version was written for.
	Kubernetes []string `json:"kubernetes,omitempty"`
	// Family groups the versions of one benchmark. Only one of them applies to
	// a cluster.
	Family string `json:"-"`
	// Custom marks a framework that an administrator added.
	Custom bool `json:"-"`
}

// Section groups controls.
type Section struct {
	ID       string    `json:"id"`
	Title    string    `json:"title"`
	Controls []Control `json:"controls"`
}

// Control is one requirement and the rules that check it.
type Control struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// Severity replaces the highest severity of the rules.
	Severity string `json:"severity,omitempty"`
	// Rules check the control completely, all of them together.
	Rules []string `json:"rules,omitempty"`
	// Partial rules can show that a control fails, but never that it passes.
	Partial []string `json:"partial,omitempty"`
	// Note says what a person has to look at.
	Note string `json:"note,omitempty"`
	// Component marks settings that a scan sees only if the component runs as a
	// Pod. Without one, the control was not assessed.
	Component bool `json:"component,omitempty"`
}

// Outcome is the result of one control.
type Outcome struct {
	Control
	Result string `json:"result"`
	// Excepted is true if the control fails only because of muted findings.
	Excepted bool          `json:"excepted"`
	Severity string        `json:"severity,omitempty"`
	Reason   string        `json:"reason,omitempty"`
	Checks   []store.Check `json:"checks,omitempty"`
	// Checked and Failing are the numbers of the rule with the most objects.
	Checked int `json:"checked"`
	Failing int `json:"failing"`
}

// SectionReport is a section with its results.
type SectionReport struct {
	Section
	Outcomes []Outcome
	Counts   map[string]int
}

// Report is a framework with the results of one scan.
type Report struct {
	Framework
	Results []SectionReport
	Counts  map[string]int
	// Score counts muted findings as failures. WithExceptions does not. Both
	// are nil if nothing passed or failed.
	Score, WithExceptions *int
	// Coverage is the percentage of controls that passed or failed.
	Coverage int
	// Total is the number of controls that apply to the cluster.
	Total int
}

// Thin reports whether too few controls were assessed for a useful score.
func (report Report) Thin() bool { return report.Coverage < EnoughCoverage }

//go:embed frameworks/*.json
var definitions embed.FS

// Builtin returns the frameworks that come with KubeHunt.
func Builtin(catalog []rules.Metadata) ([]Framework, error) {
	result := []Framework{owasp(catalog)}
	for _, name := range []string{"cis", "nsa-cisa", "pod-security"} {
		data, err := definitions.ReadFile("frameworks/" + name + ".json")
		if err != nil {
			return nil, err
		}
		framework, err := decode(data)
		if err != nil {
			return nil, fmt.Errorf("framework %s: %w", name, err)
		}
		if name != "cis" {
			result = append(result, framework)
			continue
		}
		// Both versions number and word these controls the same way.
		for _, version := range []struct {
			name       string
			kubernetes []string
		}{{"2.0.0", []string{"1.34", "1.35"}}, {"1.12.0", []string{"1.32", "1.33"}}} {
			item := framework
			item.ID, item.Version, item.Kubernetes, item.Family = "cis-"+version.name, version.name, version.kubernetes, "cis"
			result = append(result, item)
		}
	}
	known := Known(catalog)
	for _, framework := range result {
		if err := framework.Validate(known); err != nil {
			return nil, fmt.Errorf("framework %s: %w", framework.ID, err)
		}
	}
	return result, nil
}

// Known returns the severity of each rule by its ID.
func Known(catalog []rules.Metadata) map[string]domain.Severity {
	known := make(map[string]domain.Severity, len(catalog))
	for _, rule := range catalog {
		known[rule.ID] = rule.DefaultSeverity
	}
	return known
}

// unseen says for each OWASP category what no rule can check.
var unseen = map[string]string{
	"K03": "Review how Secrets are rotated and encrypted, and who can read an external store.",
	"K04": "Review the default admission settings of the API server and the policies of other engines.",
	"K05": "Verify that the network plugin enforces the policies.",
	"K06": "Check cloud firewalls and which addresses the Internet can reach.",
	"K07": "Compare component versions with known vulnerabilities, and check the hosts.",
	"K08": "Review the permissions that the cloud identities have.",
	"K09": "Review the identity provider, its second factor, and the lifetime of credentials.",
	"K10": "Review what the audit policy records, how long records stay, and who gets the alerts.",
}

// owasp makes a framework from the mapping that every rule has.
func owasp(catalog []rules.Metadata) Framework {
	framework := Framework{
		ID: "owasp-k8s-2025", Name: "OWASP Kubernetes Top 10", Version: "2025", URL: "https://owasp.org/www-project-kubernetes-top-ten/",
		Description: "The ten most important risks for Kubernetes, with every rule of KubeHunt.",
		Scope:       "OWASP lists risks, not controls. The controls here are the rules of KubeHunt.",
	}
	for _, rule := range catalog {
		for _, mapping := range rule.OWASPMappings {
			if mapping.Type != rules.MappingPrimary {
				continue
			}
			index := slices.IndexFunc(framework.Sections, func(section Section) bool { return section.ID == mapping.Category.ID })
			if index < 0 {
				index = len(framework.Sections)
				framework.Sections = append(framework.Sections, Section{ID: mapping.Category.ID, Title: mapping.Category.Title})
			}
			framework.Sections[index].Controls = append(framework.Sections[index].Controls, Control{
				ID: strings.TrimPrefix(rule.ID, "KSCAN-"), Title: rule.Title, Rules: []string{rule.ID},
				Component: slices.Contains(rule.RequiredCapabilities, domain.CapabilityClusterComponentConfigurationObserve),
			})
		}
	}
	// DomainCloud rules have no primary OWASP mapping. Keep OWASP sections purely
	// OWASP-mapped and group them in their own section so every catalog rule is
	// still represented in KubeHunt's complete built-in framework.
	for _, rule := range catalog {
		if rule.Domain != rules.DomainCloud {
			continue
		}
		index := slices.IndexFunc(framework.Sections, func(section Section) bool { return section.ID == "CLOUD" })
		if index < 0 {
			index = len(framework.Sections)
			framework.Sections = append(framework.Sections, Section{ID: "CLOUD", Title: "Cloud platform governance and context"})
		}
		framework.Sections[index].Controls = append(framework.Sections[index].Controls, Control{
			ID: strings.TrimPrefix(rule.ID, "KSCAN-"), Title: rule.Title, Rules: []string{rule.ID},
		})
	}
	slices.SortFunc(framework.Sections, func(left, right Section) int { return strings.Compare(left.ID, right.ID) })
	for index := range framework.Sections {
		section := &framework.Sections[index]
		if note := unseen[section.ID]; note != "" {
			section.Controls = append(section.Controls, Control{ID: section.ID + "-review", Title: "What a scan cannot see", Note: note})
		}
	}
	return framework
}

// Parse reads a framework that a person wrote.
func Parse(data []byte, known map[string]domain.Severity) (Framework, error) {
	if len(data) > MaxBytes {
		return Framework{}, errors.New("the framework is larger than 1 MB")
	}
	framework, err := decode(data)
	if err != nil {
		return framework, err
	}
	framework.Custom = true
	return framework, framework.Validate(known)
}

func decode(data []byte) (Framework, error) {
	var framework Framework
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&framework); err != nil {
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) {
			line := 1 + bytes.Count(data[:min(int(syntax.Offset), len(data))], []byte("\n"))
			return framework, fmt.Errorf("line %d is not valid JSON: %w", line, err)
		}
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return framework, errors.New("the JSON ends too early")
		}
		return framework, fmt.Errorf("read the framework: %s", strings.TrimPrefix(err.Error(), "json: "))
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return framework, errors.New("there is text after the framework")
	}
	return framework, nil
}

var (
	frameworkID = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,62}[a-z0-9])?$`)
	controlID   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._()-]{0,62}[A-Za-z0-9)])?$`)
	minor       = regexp.MustCompile(`^1\.\d{1,3}$`)
)

// Validate refuses a framework that would give a wrong or empty report.
func (framework Framework) Validate(known map[string]domain.Severity) error {
	text := func(name, value string, needed bool) error {
		if needed && strings.TrimSpace(value) == "" {
			return fmt.Errorf("%s is missing", name)
		}
		if len(value) > maxText {
			return fmt.Errorf("%s is longer than %d characters", name, maxText)
		}
		return nil
	}
	if !frameworkID.MatchString(framework.ID) {
		return errors.New("the id of a framework has small letters, digits, dots, and dashes only")
	}
	if err := errors.Join(text("the name", framework.Name, true), text("the version", framework.Version, true), text("the description", framework.Description, false), text("the scope", framework.Scope, false)); err != nil {
		return err
	}
	if framework.URL != "" {
		if link, err := url.Parse(framework.URL); err != nil || link.Scheme != "https" || link.Host == "" {
			return errors.New("the url must begin with https://")
		}
	}
	for _, version := range framework.Kubernetes {
		if !minor.MatchString(version) {
			return fmt.Errorf("%q is not a Kubernetes version such as 1.35", version)
		}
	}
	sections, controls := map[string]bool{}, map[string]bool{}
	for _, section := range framework.Sections {
		if !controlID.MatchString(section.ID) || sections[section.ID] {
			return fmt.Errorf("the section id %q is not valid, or is there twice", section.ID)
		}
		sections[section.ID] = true
		if err := text("the title of section "+section.ID, section.Title, true); err != nil {
			return err
		}
		if len(section.Controls) == 0 {
			return fmt.Errorf("section %s has no controls", section.ID)
		}
		for _, control := range section.Controls {
			if !controlID.MatchString(control.ID) || controls[control.ID] {
				return fmt.Errorf("the control id %q is not valid, or is there twice", control.ID)
			}
			controls[control.ID] = true
			if err := control.validate(known, text); err != nil {
				return fmt.Errorf("control %s: %w", control.ID, err)
			}
		}
	}
	if len(controls) == 0 {
		return errors.New("the framework has no sections")
	}
	if len(controls) > maxControls {
		return fmt.Errorf("the framework has more than %d controls", maxControls)
	}
	return nil
}

func (control Control) validate(known map[string]domain.Severity, text func(string, string, bool) error) error {
	manual := len(control.Rules)+len(control.Partial) == 0
	if err := errors.Join(text("the title", control.Title, true), text("the note", control.Note, manual || len(control.Partial) > 0)); err != nil {
		return err
	}
	if control.Severity != "" && domain.Severity(control.Severity).Rank() == 0 {
		return fmt.Errorf("the severity %q is not critical, high, medium, low, or info", control.Severity)
	}
	seen := map[string]bool{}
	for _, rule := range slices.Concat(control.Rules, control.Partial) {
		if _, exists := known[rule]; !exists {
			return fmt.Errorf("there is no rule %q", rule)
		}
		if seen[rule] {
			return fmt.Errorf("the rule %s is there twice", rule)
		}
		seen[rule] = true
	}
	return nil
}

// Uses returns every rule of the framework once.
func (framework Framework) Uses() []string {
	var result []string
	for _, section := range framework.Sections {
		for _, control := range section.Controls {
			result = append(result, slices.Concat(control.Rules, control.Partial)...)
		}
	}
	slices.Sort(result)
	return slices.Compact(result)
}

// Evaluate reads the checks of one scan in the terms of the framework.
func (framework Framework) Evaluate(checks map[string]store.Check) Report {
	report := Report{Framework: framework, Counts: map[string]int{}}
	strict, relaxed := tally{}, tally{}
	for _, section := range framework.Sections {
		part := SectionReport{Section: section, Counts: map[string]int{}}
		for _, control := range section.Controls {
			outcome := control.evaluate(checks)
			part.Outcomes = append(part.Outcomes, outcome)
			part.Counts[outcome.Result]++
			report.Counts[outcome.Result]++
			if outcome.Result == Passed || outcome.Result == Failed {
				strict.add(outcome.Severity, outcome.Result == Passed)
				relaxed.add(outcome.Severity, outcome.Result == Passed || outcome.Excepted)
			}
			if outcome.Result != NotApplicable {
				report.Total++
			}
		}
		report.Results = append(report.Results, part)
	}
	if report.Total > 0 {
		report.Coverage = (report.Counts[Passed] + report.Counts[Failed]) * 100 / report.Total
	}
	report.Score, report.WithExceptions = strict.score(), relaxed.score()
	return report
}

func (control Control) evaluate(checks map[string]store.Check) Outcome {
	outcome := Outcome{Control: control, Severity: control.Severity, Reason: control.Note}
	used := slices.Concat(control.Rules, control.Partial)
	if len(used) == 0 {
		outcome.Result = Manual
		return outcome
	}
	skipped, active := "", false
	outcome.Excepted = true
	for _, id := range used {
		check, scanned := checks[id]
		if !scanned {
			check = store.Check{Rule: id, Status: domain.CoverageNotAssessed, Reason: "the last scan did not have this rule"}
		}
		outcome.Checks = append(outcome.Checks, check)
		if control.Severity == "" && check.Severity.Rank() > domain.Severity(outcome.Severity).Rank() {
			outcome.Severity = string(check.Severity)
		}
		if check.Checked > outcome.Checked {
			outcome.Checked = check.Checked
		}
		outcome.Failing = max(outcome.Failing, check.Failed)
		if check.Failed > 0 {
			outcome.Result = Failed
			outcome.Excepted = outcome.Excepted && check.Failed == check.Excepted
		}
		if check.Status != domain.CoverageEvaluated && skipped == "" {
			skipped = check.Reason
			if skipped == "" {
				skipped = "the scan could not check this"
			}
		}
		active = active || check.Checked > 0
	}
	// A finding is proof, even if the scan could not see everything.
	if outcome.Result == Failed {
		return outcome
	}
	outcome.Excepted = false
	switch {
	case skipped != "":
		outcome.Result, outcome.Reason = NotAssessed, sentence(skipped)
	case !active && control.Component:
		outcome.Result, outcome.Reason = NotAssessed, "No Pod of this component shows the setting. A managed control plane hides it."
	case !active:
		outcome.Result, outcome.Reason = NotApplicable, "The cluster has no object that this control applies to."
	case len(control.Partial) > 0:
		outcome.Result = Manual
	default:
		outcome.Result = Passed
	}
	return outcome
}

func sentence(text string) string {
	return strings.ToUpper(text[:1]) + strings.TrimSuffix(text[1:], ".") + "."
}

// weight says how much each severity counts. They are the ones of the posture
// score of Datadog, which also squares the critical share.
var weight = map[string]float64{"critical": 8, "high": 6, "medium": 3, "low": 2, "info": 1}

// tally counts passed and assessed controls by severity.
type tally map[string][2]int

func (tally tally) add(severity string, passed bool) {
	count := tally[severity]
	count[1]++
	if passed {
		count[0]++
	}
	tally[severity] = count
}

// score is nil without a control. A severity without controls does not count.
func (tally tally) score() *int {
	reached, possible := 0.0, 0.0
	for severity, count := range tally {
		share := float64(count[0]) / float64(count[1])
		if severity == string(domain.SeverityCritical) {
			share *= share
		}
		reached += share * weight[severity]
		possible += weight[severity]
	}
	if possible == 0 {
		return nil
	}
	// The score rounds down, so that 100 means that nothing failed.
	score := int(reached/possible*100 + 1e-9)
	return &score
}

// Select returns the frameworks for a cluster. Of a family, only the version for
// the Kubernetes version of the cluster stays. The note says if none fits.
func Select(frameworks []Framework, kubernetes string) (selected []Framework, notes map[string]string) {
	notes = map[string]string{}
	version, known := minorVersion(kubernetes)
	best := map[string]Framework{}
	for _, item := range frameworks {
		if item.Family == "" {
			continue
		}
		current, exists := best[item.Family]
		if !exists || distance(item, version, known) < distance(current, version, known) {
			best[item.Family] = item
		}
	}
	for _, item := range frameworks {
		if item.Family != "" && best[item.Family].ID != item.ID {
			continue
		}
		selected = append(selected, item)
		if item.Family == "" {
			continue
		}
		versions := strings.Join(item.Kubernetes, " and ")
		switch {
		case !known:
			notes[item.ID] = "The Kubernetes version of the cluster is not known. This version is for Kubernetes " + versions + "."
		case distance(item, version, true) > 0:
			notes[item.ID] = fmt.Sprintf("The cluster runs Kubernetes 1.%d. The nearest version of the benchmark is for %s.", version, versions)
		}
	}
	return selected, notes
}

var number = regexp.MustCompile(`^v?1\.(\d{1,3})`)

func minorVersion(text string) (int, bool) {
	match := number.FindStringSubmatch(text)
	if match == nil {
		return 0, false
	}
	value, err := strconv.Atoi(match[1])
	return value, err == nil
}

// distance is how far the versions of a framework are from the cluster. For an
// unknown cluster, the newest version is the nearest.
func distance(framework Framework, version int, known bool) int {
	if !known {
		version = 1000
	}
	result := 1 << 20
	for _, text := range framework.Kubernetes {
		if value, valid := minorVersion(text); valid {
			result = min(result, max(value-version, version-value))
		}
	}
	return result
}
