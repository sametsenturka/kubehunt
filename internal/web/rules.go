package web

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/compliance"
	"github.com/sametsenturka/kubehunt/internal/custom"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/entity"
	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	rulesPath          = "/rules"
	largestImport      = 2 << 20
	longestVersionNote = 500
	// triesAtOnce limits how many people can try expressions at the same time.
	triesAtOnce = 2
)

const contentYAML = "application/yaml; charset=utf-8"

// sampleRule is what a new rule starts with.
const sampleRule = `id: ORG-001
title: Production workloads must set memory limits
severity: medium
match:
  kinds: [Deployment, StatefulSet]
  namespaces: ["prod-*"]
expression: |
  object.containers.all(c, has(c.resources.limits.memory))
message: >-
  "A container of " + object.name + " has no memory limit."
remediation: Set resources.limits.memory for every container.
tests:
  - name: no limit
    object:
      containers: [{ name: app }]
    expect: fail
  - name: with a limit
    object:
      containers: [{ name: app, resources: { limits: { memory: 512Mi } } }]
    expect: pass
`

// organizationRule is a rule that the organization wrote.
type organizationRule struct {
	store.CustomRule
	custom.Rule `json:"-"`
	// Problem says why the newest version cannot be read any more.
	Problem string
}

// organizationRules reads the rules once for each request.
func (visit *visit) organizationRules() ([]organizationRule, error) {
	if visit.organization != nil {
		return visit.organization, nil
	}
	stored, err := visit.database.CustomRules(visit.ctx(), "")
	if err != nil {
		return nil, err
	}
	visit.organization = make([]organizationRule, 0, len(stored))
	for _, item := range stored {
		visit.organization = append(visit.organization, newOrganizationRule(item))
	}
	return visit.organization, nil
}

func newOrganizationRule(item store.CustomRule) organizationRule {
	rule, err := custom.Read([]byte(item.Definition))
	result := organizationRule{CustomRule: item, Rule: rule}
	if err != nil {
		result.Problem = err.Error()
		result.Rule = custom.Rule{Title: item.ID, Severity: domain.SeverityLow}
	}
	result.Rule.ID = item.ID
	return result
}

// activeRules returns what the next scan runs. A scan never fails because of
// the rules of the organization.
func (console *console) activeRules(ctx context.Context) []custom.Version {
	stored, err := console.database.CustomRules(ctx, "")
	if err != nil {
		slog.Error("cannot read the rules of the organization", "error", err)
		return nil
	}
	var versions []custom.Version
	for _, item := range stored {
		if item.Runs() {
			versions = append(versions, custom.Version{Rule: custom.Load(item.ID, []byte(item.Running)), Number: item.Active, Monitor: item.State == store.RuleMonitoring})
		}
	}
	return versions
}

func (visit *visit) withRules(organization []organizationRule) map[string]domain.Severity {
	known := maps.Clone(visit.knownRules)
	for _, rule := range organization {
		known[rule.CustomRule.ID] = rule.Severity
	}
	return known
}

// mapped adds the rules that name a control of an added framework. A control
// with a note needs a person too, so a rule checks only a part of it.
func mapped(framework compliance.Framework, organization []organizationRule) compliance.Framework {
	for _, section := range framework.Sections {
		for index := range section.Controls {
			control := &section.Controls[index]
			for _, rule := range organization {
				id := rule.CustomRule.ID
				if rule.State != store.RuleOn || !slices.Contains(rule.Frameworks, "custom:"+framework.ID+"/"+control.ID) || slices.Contains(control.Rules, id) || slices.Contains(control.Partial, id) {
					continue
				}
				if control.Note != "" {
					control.Partial = append(control.Partial, id)
				} else {
					control.Rules = append(control.Rules, id)
				}
			}
		}
	}
	return framework
}

func (visit *visit) ruleTitle(id string) string {
	if title, known := visit.ruleTitles[id]; known {
		return title
	}
	organization, _ := visit.organizationRules()
	for _, rule := range organization {
		if rule.CustomRule.ID == id {
			return rule.Title
		}
	}
	return id
}

// The sources and the last results of rules.
const (
	sourceBuiltin = "kubehunt"
	sourceCustom  = "organization"

	ruleFailing    = "failing"
	rulePassing    = "passing"
	ruleUnassessed = "not_assessed"
	ruleUnmatched  = "never_matched"
	ruleNotRun     = "not_run"
)

var (
	ruleSources = map[string]string{sourceBuiltin: "KubeHunt", sourceCustom: "Your organization"}
	ruleStates  = map[string]string{store.RuleDraft: "Draft", store.RuleMonitoring: "Monitoring", store.RuleOn: "On", store.RuleOff: "Off"}
	ruleResults = []struct{ name, label, color string }{
		{ruleFailing, "Failing", "color-bad"}, {ruleUnassessed, "Not assessed", "color-warning"}, {rulePassing, "Passing", "color-good"}, {ruleUnmatched, "Never matched", "color-1"}, {ruleNotRun, "Not run yet", "color-other"},
	}
)

func ruleResultLabel(name string) string {
	for _, item := range ruleResults {
		if item.name == name {
			return item.label
		}
	}
	return name
}

// checkRow is a rule in the catalog with its last results.
type checkRow struct {
	ID         string          `json:"id"`
	Title      string          `json:"title"`
	Source     string          `json:"source"`
	Severity   domain.Severity `json:"severity"`
	State      string          `json:"state"`
	Frameworks []string        `json:"frameworks"`
	Kinds      []string        `json:"kinds"`
	Latest     int             `json:"latest_version,omitempty"`
	Active     int             `json:"active_version,omitempty"`
	// Result sums up the last scans of the chosen clusters.
	Result     string `json:"result"`
	Checked    int    `json:"checked"`
	Failed     int    `json:"failed"`
	Unassessed int    `json:"not_assessed"`

	ran, partial bool
}

func (row checkRow) Mark() string       { return string(row.Severity) }
func (row checkRow) URL() string        { return rulesPath + "/" + row.ID }
func (row checkRow) SourceText() string { return ruleSources[row.Source] }
func (row checkRow) StateText() string  { return ruleStates[row.State] }
func (row checkRow) ResultText() string { return ruleResultLabel(row.Result) }
func (row checkRow) Unpublished() bool {
	return row.Active != 0 && row.Active != row.Latest && row.runs()
}
func (row checkRow) FindingsURL() string {
	return "/findings?" + url.Values{"q": {ruleQuery(row.ID)}}.Encode()
}
func (row checkRow) runs() bool {
	return row.State == store.RuleOn || row.State == store.RuleMonitoring
}

func (row *checkRow) conclude() {
	switch {
	case !row.ran:
		row.Result = ruleNotRun
	case row.Failed > 0:
		row.Result = ruleFailing
	case row.partial || row.Unassessed > 0:
		row.Result = ruleUnassessed
	case row.Checked == 0:
		row.Result = ruleUnmatched
	default:
		row.Result = rulePassing
	}
}

// ruleRows lists every rule with the results of the chosen clusters.
func (visit *visit) ruleRows() ([]checkRow, error) {
	organization, err := visit.organizationRules()
	if err != nil {
		return nil, err
	}
	frameworks, err := visit.frameworks()
	if err != nil {
		return nil, err
	}
	uses := map[string][]string{}
	for _, framework := range frameworks {
		for _, section := range framework.Sections {
			for _, control := range section.Controls {
				for _, rule := range slices.Concat(control.Rules, control.Partial) {
					if !slices.Contains(uses[rule], framework.Name) {
						uses[rule] = append(uses[rule], framework.Name)
					}
				}
			}
		}
	}
	scans, err := visit.lastScans()
	if err != nil {
		return nil, err
	}
	chosen := map[string]bool{}
	builtin := map[string]*checkRow{}
	for id, facts := range visit.ruleFacts {
		builtin[id] = &checkRow{ID: id, Title: facts.Title, Source: sourceBuiltin, Severity: facts.DefaultSeverity, State: store.RuleOn, Kinds: facts.AffectedResourceTypes}
	}
	for _, scan := range scans {
		chosen[scan.ClusterID] = true
		checks, err := visit.database.Checks(visit.ctx(), scan.ID)
		if err != nil {
			return nil, err
		}
		failures, err := visit.database.Failures(visit.ctx(), scan.ClusterID)
		if err != nil {
			return nil, err
		}
		for id, check := range checks {
			if row := builtin[id]; row != nil {
				row.ran, row.partial = true, row.partial || check.Status != domain.CoverageEvaluated
				row.Checked += check.Checked
				row.Failed += failures[id].Failed
			}
		}
	}
	rows := make([]checkRow, 0, len(builtin)+len(organization))
	for _, row := range builtin {
		rows = append(rows, *row)
	}
	results, err := visit.database.RuleResults(visit.ctx(), "")
	if err != nil {
		return nil, err
	}
	for _, rule := range organization {
		row := checkRow{ID: rule.CustomRule.ID, Title: rule.Title, Source: sourceCustom, Severity: rule.Severity, State: rule.State, Kinds: rule.Match.Kinds, Latest: rule.Latest, Active: rule.Active}
		for _, result := range results {
			if result.Rule == row.ID && chosen[result.ClusterID] && rule.Runs() {
				row.ran, row.partial = true, row.partial || result.Status != string(domain.CoverageEvaluated)
				row.Checked, row.Failed, row.Unassessed = row.Checked+result.Checked, row.Failed+result.Failed, row.Unassessed+result.Unassessed
			}
		}
		rows = append(rows, row)
	}
	for index := range rows {
		rows[index].Frameworks = append([]string{}, uses[rows[index].ID]...)
		rows[index].Kinds = append([]string{}, rows[index].Kinds...)
		rows[index].conclude()
	}
	slices.SortFunc(rows, func(left, right checkRow) int { return cmp.Compare(left.ID, right.ID) })
	return rows, nil
}

type rulesPage struct {
	framed
	listing
	Rows                       []checkRow
	Results, Severities, Usage template.HTML
	Own                        int
	Write, Decide              bool
	Problems                   []importProblem
}

func (visit *visit) handleRules() error { return visit.showRules(http.StatusOK, nil) }

func (visit *visit) showRules(status int, problems []importProblem) error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	rows, err := visit.ruleRows()
	if err != nil {
		return err
	}
	address := parseQuery(rulesPath, visit.r.URL.Query(), "q", "source", "state", "severity", "result", "framework", "kind", "sort", "page", "cluster")
	view := &rulesPage{Write: visit.writesRules(), Decide: visit.who.Can(auth.Configure), Problems: problems}
	for _, row := range rows {
		if row.Source == sourceCustom {
			view.Own++
		}
	}
	byResult := func(left, right int) int {
		place := func(row int) int {
			return slices.IndexFunc(ruleResults, func(item struct{ name, label, color string }) bool { return item.name == rows[row].Result })
		}
		return cmp.Or(cmp.Compare(place(left), place(right)), cmp.Compare(rows[right].Severity.Rank(), rows[left].Severity.Rank()), cmp.Compare(rows[right].Failed, rows[left].Failed), cmp.Compare(rows[left].ID, rows[right].ID))
	}
	view.listing = newListing(address, len(rows), func(row int) string { return rows[row].ID + "\n" + rows[row].Title }, []dimension{
		{key: "source", name: "Written by", values: func(row int) []string { return []string{rows[row].Source} }, label: func(value string) string { return ruleSources[value] }},
		{key: "state", name: "State", values: func(row int) []string { return []string{rows[row].State} }, label: func(value string) string { return ruleStates[value] }},
		{key: "result", name: "Last result", values: func(row int) []string { return []string{rows[row].Result} }, label: ruleResultLabel},
		{key: "severity", name: "Severity", values: func(row int) []string { return []string{string(rows[row].Severity)} }, label: capitalize, rank: severityRank},
		{key: "framework", name: "Framework", values: func(row int) []string { return rows[row].Frameworks }},
		{key: "kind", name: "Kind", values: func(row int) []string { return rows[row].Kinds }},
	}, []column{
		{"result", "Last result", "", byResult},
		{"id", "Rule", "", func(left, right int) int { return cmp.Compare(rows[left].ID, rows[right].ID) }},
		{"severity", "Severity", "", func(left, right int) int {
			return cmp.Or(cmp.Compare(rows[right].Severity.Rank(), rows[left].Severity.Rank()), byResult(left, right))
		}},
		{"", "State", "", nil},
		{"failed", "Failing", "number", func(left, right int) int {
			return cmp.Or(cmp.Compare(rows[right].Failed, rows[left].Failed), byResult(left, right))
		}},
		{"checked", "Checked", "number", func(left, right int) int {
			return cmp.Or(cmp.Compare(rows[right].Checked, rows[left].Checked), byResult(left, right))
		}},
		{"", "Frameworks", "number", nil},
	})
	for _, index := range view.rows {
		view.Rows = append(view.Rows, rows[index])
	}
	visit.ruleCharts(view, rows)
	data := visit.shell(page{name: "rules", title: "Rules", description: "Everything that KubeHunt checks, and the rules that your organization wrote."})
	view.setFrame(data)
	data.Content = view
	visit.write(status, "index.html", data)
	return nil
}

// ruleCharts draws the rules that match the filters.
func (visit *visit) ruleCharts(view *rulesPage, rows []checkRow) {
	results, severities, sources := map[string]int{}, map[string]int{}, map[string]int{}
	for _, index := range view.all {
		results[rows[index].Result]++
		severities[string(rows[index].Severity)]++
		if rows[index].Source == sourceBuiltin {
			sources[sourceBuiltin]++
		} else {
			sources[rows[index].State]++
		}
	}
	if len(view.all) == 0 {
		return
	}
	width := visit.contentWidth() - cardWidth
	if visit.contentWidth() >= narrowWidth {
		width = (visit.contentWidth()-2*gridGap)/3 - cardWidth
	}
	var parts []chart.Part
	for _, item := range ruleResults {
		if count := results[item.name]; count > 0 {
			parts = append(parts, chart.Part{Name: item.label, Value: float64(count), Color: item.color, Link: view.Query.With("result", item.name)})
		}
	}
	view.Results = chart.Donut(width, catalogDonut, "Rules by last result", "rules", parts)
	parts = nil
	for _, severity := range []domain.Severity{domain.SeverityCritical, domain.SeverityHigh, domain.SeverityMedium, domain.SeverityLow, domain.SeverityInfo} {
		if count := severities[string(severity)]; count > 0 {
			parts = append(parts, chart.Part{Name: capitalize(string(severity)), Value: float64(count), Color: "color-" + string(severity), Link: view.Query.With("severity", string(severity))})
		}
	}
	view.Severities = chart.Donut(width, catalogDonut, "Rules by severity", "rules", parts)
	parts = nil
	if count := sources[sourceBuiltin]; count > 0 {
		parts = append(parts, chart.Part{Name: "KubeHunt", Value: float64(count), Color: "color-1", Link: view.Query.With("source", sourceBuiltin)})
	}
	for index, state := range []string{store.RuleOn, store.RuleMonitoring, store.RuleDraft, store.RuleOff} {
		if count := sources[state]; count > 0 {
			parts = append(parts, chart.Part{Name: "Own, " + strings.ToLower(ruleStates[state]), Value: float64(count), Color: []string{"color-2", "color-3", "color-4", "color-other"}[index], Link: view.Query.With("state", state)})
		}
	}
	view.Usage = chart.Donut(width, catalogDonut, "Rules by who wrote them", "rules", parts)
}

// writesRules reports whether the person can write drafts. A rule sees every
// namespace, so this takes the permission for all of them.
func (visit *visit) writesRules() bool {
	return visit.who.Access(auth.Triage).All && visit.access().All
}

func (visit *visit) needsRuleWriter() error {
	if visit.writesRules() {
		return nil
	}
	return refuse(http.StatusForbidden, "Rules see every namespace, so only people with access to all of them can write rules.")
}

type rulePage struct {
	framed
	checkRow
	// Facts describes a builtin rule, and Own a rule of the organization.
	Facts    *rules.Metadata
	Own      *organizationRule
	Versions []store.RuleVersion
	Results  []store.RuleResult
	Tests    []custom.TestResult
	// Blocked says why the newest version cannot be turned on.
	Blocked       string
	Unmapped      []string
	Write, Decide bool
	Clusters      []ruleCluster
}

// ruleCluster is the last result of a builtin rule in one cluster.
type ruleCluster struct {
	Cluster, Status, Reason string
	Checked, Failed         int
}

func (page rulePage) Compare() string {
	if len(page.Versions) < 2 {
		return ""
	}
	from := page.Versions[1].Number
	if page.Active != 0 && page.Active != page.Latest {
		from = page.Active
	}
	return fmt.Sprintf("%s/%s/compare?from=%d&to=%d", rulesPath, page.ID, from, page.Latest)
}

func (visit *visit) handleRulePage() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	id := visit.r.PathValue("id")
	rows, err := visit.ruleRows()
	if err != nil {
		return err
	}
	index := slices.IndexFunc(rows, func(row checkRow) bool { return row.ID == id })
	if index < 0 {
		return store.ErrNotFound
	}
	view := &rulePage{checkRow: rows[index], Write: visit.writesRules(), Decide: visit.who.Can(auth.Configure)}
	if facts, builtin := visit.ruleFacts[id]; builtin {
		view.Facts = &facts
		err = visit.builtinResults(view)
	} else {
		err = visit.ownResults(view)
	}
	if err != nil {
		return err
	}
	return visit.show(page{name: "rule-page", menu: "rules", title: view.Title, description: view.ID}, view)
}

func (visit *visit) builtinResults(view *rulePage) error {
	scans, err := visit.lastScans()
	if err != nil {
		return err
	}
	for _, scan := range scans {
		cluster, err := visit.clusterRules(scan, 1)
		if err != nil {
			return err
		}
		if check, ran := cluster.checks[view.ID]; ran {
			view.Clusters = append(view.Clusters, ruleCluster{scan.Cluster, string(check.Status), check.Reason, check.Checked, check.Failed})
		}
	}
	return nil
}

func (visit *visit) ownResults(view *rulePage) error {
	organization, err := visit.organizationRules()
	if err != nil {
		return err
	}
	index := slices.IndexFunc(organization, func(rule organizationRule) bool { return rule.CustomRule.ID == view.ID })
	if index < 0 {
		return store.ErrNotFound
	}
	view.Own = &organization[index]
	if view.Versions, err = visit.database.RuleVersions(visit.ctx(), view.ID); err != nil {
		return err
	}
	if view.Results, err = visit.database.RuleResults(visit.ctx(), view.ID); err != nil {
		return err
	}
	program, err := custom.Parse([]byte(view.Own.Definition))
	if err != nil {
		view.Blocked = "The rule is not valid any more. " + err.Error()
		return nil
	}
	view.Tests = program.RunTests(visit.ctx())
	view.Blocked = custom.Ready(view.Tests)
	frameworks, err := visit.frameworks()
	if err != nil {
		return err
	}
	for _, name := range view.Own.Frameworks {
		if !slices.ContainsFunc(frameworks, func(framework compliance.Framework) bool {
			return framework.Custom && slices.ContainsFunc(framework.Sections, func(section compliance.Section) bool {
				return slices.ContainsFunc(section.Controls, func(control compliance.Control) bool { return name == "custom:"+framework.ID+"/"+control.ID })
			})
		}) {
			view.Unmapped = append(view.Unmapped, strings.TrimPrefix(name, "custom:"))
		}
	}
	return nil
}

// objectText is an object with what a rule says about it.
type objectText struct{ Object, Message string }

type objectTexts struct {
	Title string
	Rows  []objectText
}

func ruleExamples(title string, items []domain.MonitoredObject) objectTexts {
	result := objectTexts{Title: title}
	for _, item := range items {
		result.Rows = append(result.Rows, objectText{store.ObjectName(item.Resource.Kind, item.Resource.Namespace, item.Resource.Name), item.Message})
	}
	return result
}

func ruleSkipped(items []domain.UnassessedObject) objectTexts {
	result := objectTexts{Title: "Reason"}
	for _, item := range items {
		result.Rows = append(result.Rows, objectText{store.ObjectName(item.Resource.Kind, item.Resource.Namespace, item.Resource.Name), item.Reason})
	}
	return result
}

type ruleEditor struct {
	framed
	ID         string
	Revision   int
	Definition string
	Note       string
	Problems   custom.Problems
	// Trial is set after a try.
	Trial  *ruleTrial
	Fields []custom.Field
	Kinds  []string
}

func (visit *visit) showRuleEditor(status int, form *ruleEditor) error {
	form.Fields, form.Kinds = custom.Fields(), custom.Kinds()
	title := "New rule"
	if form.ID != "" {
		title = "Edit " + form.ID
	}
	data := visit.shell(page{name: "rule-form", menu: "rules", title: title, description: "Nothing changes in your scans until an administrator turns the rule on."})
	form.setFrame(data)
	data.Content = form
	visit.write(status, "index.html", data)
	return nil
}

func (visit *visit) handleRuleForm() error {
	if err := visit.needsRuleWriter(); err != nil {
		return err
	}
	id := visit.r.PathValue("id")
	if id == "" {
		return visit.showRuleEditor(http.StatusOK, &ruleEditor{Definition: sampleRule})
	}
	item, err := visit.database.CustomRule(visit.ctx(), id)
	if err != nil {
		return err
	}
	return visit.showRuleEditor(http.StatusOK, &ruleEditor{ID: item.ID, Revision: item.Revision, Definition: item.Definition})
}

// clusterTrial is a rule tried on the last scan of a cluster.
type clusterTrial struct {
	ClusterID string `json:"cluster_id"`
	Cluster   string `json:"cluster"`
	Scan      int64  `json:"scan_id"`
	custom.Trial
}

type ruleTrial struct {
	Digest string              `json:"digest"`
	Tests  []custom.TestResult `json:"tests"`
	// Blocked says why the rule could not be turned on.
	Blocked  string         `json:"not_ready,omitempty"`
	Clusters []clusterTrial `json:"clusters"`
}

// try runs a rule on the last scans without storing anything.
func (visit *visit) try(program *custom.Program) (*ruleTrial, error) {
	select {
	case visit.trying <- struct{}{}:
		defer func() { <-visit.trying }()
	case <-visit.ctx().Done():
		return nil, visit.ctx().Err()
	}
	trial := &ruleTrial{Digest: program.Digest(), Tests: program.RunTests(visit.ctx()), Clusters: []clusterTrial{}}
	trial.Blocked = custom.Ready(trial.Tests)
	scans, err := visit.lastScans()
	if err != nil {
		return nil, err
	}
	for _, scan := range scans {
		state, err := visit.scannedState(scan)
		if errors.Is(err, store.ErrNotFound) {
			continue // Retention removed the details of the scan.
		} else if err != nil {
			return nil, err
		}
		trial.Clusters = append(trial.Clusters, clusterTrial{scan.ClusterID, scan.Cluster, scan.ID, program.Try(visit.ctx(), state)})
	}
	return trial, nil
}

// scannedState returns the objects of a scan, from memory if they are there.
func (visit *visit) scannedState(scan store.Scan) (domain.ClusterState, error) {
	for _, target := range visit.targets {
		if state := target.snapshot(); state.ScanID == scan.ID && state.Result != nil {
			return state.Result.State, nil
		}
	}
	result, err := visit.database.Snapshot(visit.ctx(), scan.ID)
	if err != nil {
		return domain.ClusterState{}, err
	}
	return result.State, nil
}

// sentRuleForm reads the form of the editor.
func (visit *visit) sentRuleForm() *ruleEditor {
	revision, _ := strconv.Atoi(visit.form("version"))
	return &ruleEditor{ID: visit.form("rule"), Revision: revision, Definition: strings.ReplaceAll(visit.r.PostForm.Get("definition"), "\r\n", "\n"), Note: visit.form("note")}
}

func (visit *visit) handleTryRule() error {
	if err := visit.needsRuleWriter(); err != nil {
		return err
	}
	form := visit.sentRuleForm()
	program, err := custom.Parse([]byte(form.Definition))
	status := http.StatusOK
	if errors.As(err, &form.Problems) {
		status = http.StatusUnprocessableEntity
	} else if err != nil {
		return err
	} else if form.Trial, err = visit.try(program); err != nil {
		return err
	}
	if visit.form("part") != "" {
		return visit.fragment("rule-result", form)
	}
	return visit.showRuleEditor(status, form)
}

// storeRule adds a rule, or a version to one. It reports whether something is
// new.
func (visit *visit) storeRule(id string, revision int, definition, note string) (string, bool, error) {
	if err := visit.needsRuleWriter(); err != nil {
		return "", false, err
	}
	program, err := custom.Parse([]byte(definition))
	if err != nil {
		return "", false, err
	}
	if len(note) > longestVersionNote {
		return "", false, refuse(http.StatusUnprocessableEntity, "The note is longer than %d characters.", longestVersionNote)
	}
	version := store.RuleVersion{Digest: program.Digest(), Definition: definition, Note: note, Author: visit.who.Actor.Name}
	changes := store.Changes{"title": set(program.Title), "severity": set(string(program.Severity)), "comment": set(note)}
	if id == "" {
		stored, err := visit.database.CustomRules(visit.ctx(), "")
		if err != nil {
			return "", false, err
		}
		if slices.ContainsFunc(stored, func(item store.CustomRule) bool { return item.ID == program.ID }) {
			return "", false, refuse(http.StatusConflict, "There is a rule with the id %s already. Choose another id, or edit that rule.", program.ID)
		}
		if len(stored) >= custom.MaxRules {
			return "", false, refuse(http.StatusConflict, "There are %d rules already. Delete one first.", custom.MaxRules)
		}
		return program.ID, true, visit.change("rule", program.ID, changes, func(tx *store.Tx) error { return tx.AddRule(program.ID, version) })
	}
	if program.ID != id {
		return "", false, refuse(http.StatusUnprocessableEntity, "The id of a rule stays the same, because its findings belong to it. This rule is %s.", id)
	}
	item, err := visit.database.CustomRule(visit.ctx(), id)
	if err != nil {
		return "", false, err
	}
	if item.Revision != revision {
		return "", false, store.ErrConflict
	}
	if item.Definition == definition {
		return id, false, nil
	}
	changes["version"] = changed(item.Latest, item.Latest+1)
	return id, true, visit.change("rule", id, changes, func(tx *store.Tx) error { return tx.ChangeRule(id, revision, version) })
}

func (visit *visit) handleSaveCustomRule() error {
	form := visit.sentRuleForm()
	form.ID = visit.r.PathValue("id")
	id, _, err := visit.storeRule(form.ID, form.Revision, form.Definition, form.Note)
	var problem *problem
	switch {
	case errors.As(err, &form.Problems):
		// The person keeps what they wrote.
		return visit.showRuleEditor(http.StatusUnprocessableEntity, form)
	case errors.As(err, &problem) && problem.status != http.StatusForbidden:
		form.Problems = custom.Problems{{Message: problem.message}}
		return visit.showRuleEditor(problem.status, form)
	case err != nil:
		return err
	}
	return visit.redirect(rulesPath+"/"+id, "saved")
}

// setRuleState changes what scans do with a rule. Nothing but a rule that is on
// has findings, so the ones of another state are closed.
func (visit *visit) setRuleState(id, state string, revision int) error {
	item, err := visit.database.CustomRule(visit.ctx(), id)
	if err != nil {
		return err
	}
	switch state {
	case store.RuleOn, store.RuleMonitoring:
		program, err := custom.Parse([]byte(item.Definition))
		if err != nil {
			return refuse(http.StatusUnprocessableEntity, "The rule is not valid. %s", err)
		}
		if reason := custom.Ready(program.RunTests(visit.ctx())); state == store.RuleOn && reason != "" {
			return refuse(http.StatusUnprocessableEntity, "%s Without that, the rule cannot be turned on.", reason)
		}
	case store.RuleOff:
		if !item.Runs() {
			return refuse(http.StatusConflict, "The rule is not running.")
		}
	default:
		return refuse(http.StatusBadRequest, "The state must be on, monitoring, or off.")
	}
	clusters, err := visit.database.Clusters(visit.ctx())
	if err != nil {
		return err
	}
	changes := store.Changes{"status": changed(item.State, state)}
	if state != store.RuleOff && item.Active != item.Latest {
		changes["version"] = changed(item.Active, item.Latest)
	}
	return visit.change("rule", id, changes, func(tx *store.Tx) error {
		if err := tx.SetRuleState(id, state, revision); err != nil {
			return err
		}
		if item.State != store.RuleOn || state == store.RuleOn {
			return nil
		}
		closed, err := tx.RetireRule(id, visit.who.Actor.Name)
		if err != nil || closed == 0 {
			return err
		}
		for _, cluster := range clusters {
			if err := entity.SaveScores(tx, cluster.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

func (visit *visit) handleRuleState() error {
	id, state := visit.r.PathValue("id"), visit.form("state")
	revision, _ := strconv.Atoi(visit.form("version"))
	if err := visit.setRuleState(id, state, revision); err != nil {
		return err
	}
	return visit.redirect(rulesPath+"/"+id, map[string]string{store.RuleOn: "rule_on", store.RuleMonitoring: "rule_monitoring", store.RuleOff: "rule_off"}[state])
}

func (visit *visit) ruleVersion(id string, number int) (store.RuleVersion, error) {
	versions, err := visit.database.RuleVersions(visit.ctx(), id)
	if err != nil {
		return store.RuleVersion{}, err
	}
	index := slices.IndexFunc(versions, func(item store.RuleVersion) bool { return item.Number == number })
	if index < 0 {
		return store.RuleVersion{}, store.ErrNotFound
	}
	return versions[index], nil
}

// handleRestoreRule saves an old text as the newest version. The versions
// between them stay.
func (visit *visit) handleRestoreRule() error {
	id := visit.r.PathValue("id")
	number, _ := strconv.Atoi(visit.form("number"))
	revision, _ := strconv.Atoi(visit.form("version"))
	old, err := visit.ruleVersion(id, number)
	if err != nil {
		return err
	}
	_, _, err = visit.storeRule(id, revision, old.Definition, fmt.Sprintf("Version %d again", number))
	var problems custom.Problems
	if errors.As(err, &problems) {
		return refuse(http.StatusUnprocessableEntity, "This version is not valid any more. %s", err)
	} else if err != nil {
		return err
	}
	return visit.redirect(rulesPath+"/"+id, "restored")
}

func (visit *visit) deleteCustomRule(id string, revision int) error {
	item, err := visit.database.CustomRule(visit.ctx(), id)
	if err != nil {
		return err
	}
	if item.Runs() {
		return refuse(http.StatusConflict, "Turn the rule off first. That closes its findings.")
	}
	stored, err := visit.database.Frameworks(visit.ctx(), "")
	if err != nil {
		return err
	}
	for _, framework := range stored {
		if strings.Contains(string(framework.Definition), `"`+id+`"`) {
			return refuse(http.StatusConflict, "The framework %q uses this rule. Remove the rule there first.", framework.ID)
		}
	}
	return visit.change("rule", id, nil, func(tx *store.Tx) error { return tx.DeleteRule(id, revision) })
}

func (visit *visit) handleDeleteCustomRule() error {
	revision, _ := strconv.Atoi(visit.form("version"))
	if err := visit.deleteCustomRule(visit.r.PathValue("id"), revision); err != nil {
		return err
	}
	return visit.redirect(rulesPath, "deleted")
}

// ruleLine is a line of two versions side by side. A number of zero means that
// the version does not have the line.
type ruleLine struct {
	Before, After         string
	BeforeLine, AfterLine int
	Changed               bool
}

type ruleComparison struct {
	framed
	ID               string
	Revision, Latest int
	From, To         store.RuleVersion
	Versions         []store.RuleVersion
	Lines            []ruleLine
	Write            bool
}

func (visit *visit) handleCompareRule() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	item, err := visit.database.CustomRule(visit.ctx(), visit.r.PathValue("id"))
	if err != nil {
		return err
	}
	view := &ruleComparison{ID: item.ID, Revision: item.Revision, Latest: item.Latest, Write: visit.writesRules()}
	if view.Versions, err = visit.database.RuleVersions(visit.ctx(), item.ID); err != nil {
		return err
	}
	pick := func(name string, usual int) (store.RuleVersion, error) {
		number := usual
		if text := visit.r.URL.Query().Get(name); text != "" {
			number, _ = strconv.Atoi(text)
		}
		return visit.ruleVersion(item.ID, number)
	}
	if view.From, err = pick("from", max(1, item.Latest-1)); err != nil {
		return err
	}
	if view.To, err = pick("to", item.Latest); err != nil {
		return err
	}
	view.Lines = sideBySide(view.From.Definition, view.To.Definition)
	return visit.show(page{name: "rule-compare", menu: "rules", title: "Compare versions of " + item.ID, description: "What changed between two versions of the rule."}, view)
}

// sideBySide aligns two texts by their longest common lines.
func sideBySide(before, after string) []ruleLine {
	left, right := strings.Split(strings.TrimRight(before, "\n"), "\n"), strings.Split(strings.TrimRight(after, "\n"), "\n")
	// The same start and end need no table.
	start := 0
	for start < len(left) && start < len(right) && left[start] == right[start] {
		start++
	}
	end := 0
	for end < len(left)-start && end < len(right)-start && left[len(left)-1-end] == right[len(right)-1-end] {
		end++
	}
	a, b := left[start:len(left)-end], right[start:len(right)-end]
	common := make([][]int, len(a)+1)
	for index := range common {
		common[index] = make([]int, len(b)+1)
	}
	for row := len(a) - 1; row >= 0; row-- {
		for column := len(b) - 1; column >= 0; column-- {
			if a[row] == b[column] {
				common[row][column] = common[row+1][column+1] + 1
			} else {
				common[row][column] = max(common[row+1][column], common[row][column+1])
			}
		}
	}
	var lines []ruleLine
	same := func(row, column int) {
		lines = append(lines, ruleLine{Before: left[row], After: right[column], BeforeLine: row + 1, AfterLine: column + 1})
	}
	for row := range start {
		same(row, row)
	}
	var removed, added []int
	flush := func() {
		for index := range max(len(removed), len(added)) {
			line := ruleLine{Changed: true}
			if index < len(removed) {
				line.Before, line.BeforeLine = left[removed[index]], removed[index]+1
			}
			if index < len(added) {
				line.After, line.AfterLine = right[added[index]], added[index]+1
			}
			lines = append(lines, line)
		}
		removed, added = nil, nil
	}
	row, column := 0, 0
	for row < len(a) || column < len(b) {
		switch {
		case row < len(a) && column < len(b) && a[row] == b[column]:
			flush()
			same(start+row, start+column)
			row, column = row+1, column+1
		case column == len(b) || row < len(a) && common[row+1][column] >= common[row][column+1]:
			removed = append(removed, start+row)
			row++
		default:
			added = append(added, start+column)
			column++
		}
	}
	flush()
	for index := end; index > 0; index-- {
		same(len(left)-index, len(right)-index)
	}
	return lines
}

func (visit *visit) handleRuleFile() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	item, err := visit.database.CustomRule(visit.ctx(), visit.r.PathValue("id"))
	if err != nil {
		return err
	}
	return visit.download(strings.ToLower(item.ID)+".yaml", contentYAML, []byte(item.Definition))
}

// exportRules writes the newest version of every rule into one YAML file.
func (visit *visit) handleExportRules() error {
	if visit.api() {
		if err := visit.known(); err != nil {
			return err
		}
	}
	if err := visit.needsEverything(); err != nil {
		return err
	}
	stored, err := visit.database.CustomRules(visit.ctx(), "")
	if err != nil {
		return err
	}
	parts := make([]string, len(stored))
	for index, item := range stored {
		parts[index] = strings.TrimRight(item.Definition, "\n") + "\n"
	}
	return visit.download("kubehunt-rules.yaml", contentYAML, []byte(strings.Join(parts, "---\n")))
}

type importProblem struct {
	// Number is the place of the rule in the file.
	Number   int             `json:"rule"`
	ID       string          `json:"id,omitempty"`
	Problems custom.Problems `json:"problems"`
}

type importedRule struct {
	ID string `json:"id"`
	// Result is created, changed, or unchanged.
	Result  string `json:"result"`
	Version int    `json:"version"`
	Digest  string `json:"digest"`
}

// importRules stores every rule of a YAML file, or none of them. It never turns
// a rule on.
func (visit *visit) importRules(content []byte) ([]importedRule, []importProblem, error) {
	if err := visit.needsRuleWriter(); err != nil {
		return nil, nil, err
	}
	if len(content) > largestImport {
		return nil, nil, refuse(http.StatusRequestEntityTooLarge, "The file is larger than %d MB.", largestImport>>20)
	}
	documents := custom.Split(content)
	if len(documents) == 0 {
		return nil, nil, refuse(http.StatusUnprocessableEntity, "The file has no rule.")
	}
	if len(documents) > custom.MaxRules {
		return nil, nil, refuse(http.StatusUnprocessableEntity, "The file has more than %d rules.", custom.MaxRules)
	}
	stored, err := visit.database.CustomRules(visit.ctx(), "")
	if err != nil {
		return nil, nil, err
	}
	known := map[string]store.CustomRule{}
	for _, item := range stored {
		known[item.ID] = item
	}
	var problems []importProblem
	var programs []*custom.Program
	seen := map[string]bool{}
	for index, document := range documents {
		program, err := custom.Parse(document)
		found := importProblem{Number: index + 1}
		if err != nil {
			errors.As(err, &found.Problems)
			problems = append(problems, found)
			continue
		}
		if seen[program.ID] {
			problems = append(problems, importProblem{index + 1, program.ID, custom.Problems{{Message: "The file has this id twice."}}})
		}
		seen[program.ID] = true
		programs = append(programs, program)
	}
	if len(problems) > 0 {
		return nil, problems, nil
	}
	results := make([]importedRule, len(programs))
	fresh := 0
	for index, program := range programs {
		item, exists := known[program.ID]
		results[index] = importedRule{program.ID, "changed", item.Latest + 1, program.Digest()}
		if !exists {
			fresh++
			results[index].Result = "created"
		} else if item.Digest == program.Digest() {
			results[index].Result, results[index].Version = "unchanged", item.Latest
		}
	}
	if len(stored)+fresh > custom.MaxRules {
		return nil, nil, refuse(http.StatusConflict, "With this file, there would be more than %d rules.", custom.MaxRules)
	}
	return results, nil, visit.change("rule", "import", store.Changes{"count": set(len(programs))}, func(tx *store.Tx) error {
		for index, program := range programs {
			version := store.RuleVersion{Digest: program.Digest(), Definition: string(documents[index]), Note: "Imported", Author: visit.who.Actor.Name}
			var err error
			switch results[index].Result {
			case "created":
				err = tx.AddRule(program.ID, version)
			case "changed":
				err = tx.ChangeRule(program.ID, known[program.ID].Revision, version)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func (visit *visit) handleImportRules() error {
	_, content, err := visit.upload("file", largestImport)
	if err != nil {
		return err
	}
	_, problems, err := visit.importRules(content)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return visit.showRules(http.StatusUnprocessableEntity, problems)
	}
	return visit.redirect(rulesPath+"?source="+sourceCustom, "rules_imported")
}
