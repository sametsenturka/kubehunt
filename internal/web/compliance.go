package web

import (
	"cmp"
	"encoding/csv"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/compliance"
	"github.com/sametsenturka/kubehunt/internal/custom"
	"github.com/sametsenturka/kubehunt/internal/dashboard"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
	rulecatalog "github.com/sametsenturka/kubehunt/internal/rules/catalog"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	complianceDays = 30
	// evidenceObjects is how many objects a report lists for each control.
	evidenceObjects = 25
)

var complianceRanges = []int{30, 90, 365}

// resultLabels and resultColors describe the results of controls.
var (
	resultLabels = map[string]string{compliance.Passed: "Passed", compliance.Failed: "Failed", compliance.Manual: "Needs a person", compliance.NotAssessed: "Not assessed", compliance.NotApplicable: "Not applicable"}
	resultColors = map[string]string{compliance.Passed: "color-good", compliance.Failed: "color-bad", compliance.Manual: "color-warning", compliance.NotAssessed: "color-other"}
)

// loadFrameworks prepares the frameworks that are part of the program.
func (console *console) loadFrameworks() error {
	var metadata []rules.Metadata
	console.ruleTitles, console.ruleFacts = map[string]string{}, map[string]rules.Metadata{}
	for _, rule := range rulecatalog.Rules() {
		item := rule.Metadata()
		metadata = append(metadata, item)
		console.ruleTitles[item.ID], console.ruleFacts[item.ID] = item.Title, item
	}
	console.knownRules = compliance.Known(metadata)
	var err error
	console.builtin, err = compliance.Builtin(metadata)
	return err
}

// frameworks returns the builtin frameworks and the added ones. One that is no
// longer valid, for example because a rule is gone, stays out of the pages.
func (visit *visit) frameworks() ([]compliance.Framework, error) {
	stored, err := visit.database.Frameworks(visit.ctx(), "")
	if err != nil {
		return nil, err
	}
	organization, err := visit.organizationRules()
	if err != nil {
		return nil, err
	}
	known := visit.withRules(organization)
	result := slices.Clone(visit.builtin)
	for _, item := range stored {
		framework, err := compliance.Parse(item.Definition, known)
		if err != nil {
			slog.Warn("a framework is not valid", "framework", item.ID, "error", err)
			continue
		}
		result = append(result, mapped(framework, organization))
	}
	return result, nil
}

// clusterRules is what the last scan of a cluster says about each rule.
type clusterRules struct {
	Scan   store.Scan
	checks map[string]store.Check
	past   []store.PastScan
}

// clusterRules reads the last scan. The numbers of failing objects are the ones
// of now, because people mute findings between two scans.
func (visit *visit) clusterRules(scan store.Scan, days int) (clusterRules, error) {
	result := clusterRules{Scan: scan}
	var err error
	if result.checks, err = visit.database.Checks(visit.ctx(), scan.ID); err != nil {
		return result, err
	}
	failures, err := visit.database.Failures(visit.ctx(), scan.ClusterID)
	if err != nil {
		return result, err
	}
	organization, err := visit.organizationRules()
	if err != nil {
		return result, err
	}
	for rule, check := range result.checks {
		// A rule that was turned off after the scan says nothing any more.
		if strings.HasPrefix(rule, custom.Prefix) && !slices.ContainsFunc(organization, func(item organizationRule) bool { return item.CustomRule.ID == rule && item.State == store.RuleOn }) {
			delete(result.checks, rule)
			continue
		}
		check.Failed, check.Excepted = failures[rule].Failed, failures[rule].Excepted
		result.checks[rule] = check
	}
	_, offset := visit.now.In(visit.zone).Zone()
	result.past, err = visit.database.CheckHistory(visit.ctx(), scan.ClusterID, visit.day(days-1), time.Duration(offset)*time.Second)
	return result, err
}

// day returns the start of a day before today.
func (visit *visit) day(before int) time.Time {
	year, month, day := visit.now.In(visit.zone).Date()
	return time.Date(year, month, day-before, 0, 0, 0, 0, visit.zone)
}

// frameworkState is a framework with its results for one cluster.
type frameworkState struct {
	compliance.Report
	Scan store.Scan
	// Note says why this version of a benchmark was chosen.
	Note string
	// Change is the difference to the first score of the last days.
	Change *int
	Since  time.Time

	days     []time.Time
	scores   []*float64
	coverage []*float64
}

func (visit *visit) frameworkState(framework compliance.Framework, note string, cluster clusterRules, days int) frameworkState {
	state := frameworkState{Report: framework.Evaluate(cluster.checks), Scan: cluster.Scan, Note: note}
	type point struct {
		scan  store.PastScan
		known bool
	}
	points := make(map[string]point, len(cluster.past))
	for _, scan := range cluster.past {
		points[scan.Ended.In(visit.zone).Format(time.DateOnly)] = point{scan, true}
	}
	var first *int
	for before := days - 1; before >= 0; before-- {
		day := visit.day(before)
		state.days = append(state.days, day)
		var score, coverage *float64
		if item := points[day.Format(time.DateOnly)]; item.known {
			report := framework.Evaluate(item.scan.Checks)
			if item.scan.ID == cluster.Scan.ID {
				report = state.Report
			}
			covered := float64(report.Coverage)
			coverage = &covered
			if report.Score != nil {
				value := float64(*report.Score)
				score = &value
				if first == nil {
					first, state.Since = report.Score, item.scan.Ended
				}
			}
		}
		state.scores, state.coverage = append(state.scores, score), append(state.coverage, coverage)
	}
	if first != nil && state.Score != nil && len(cluster.past) > 1 {
		change := *state.Score - *first
		state.Change = &change
	}
	return state
}

// ScoreText is a dash without a score.
func (state frameworkState) ScoreText() string { return scoreText(state.Score) }

// ExceptionsText is empty if muted findings change nothing.
func (state frameworkState) ExceptionsText() string {
	if state.Score == nil || *state.Score == *state.WithExceptions {
		return ""
	}
	return scoreText(state.WithExceptions)
}

func scoreText(score *int) string {
	if score == nil {
		return "–"
	}
	return strconv.Itoa(*score)
}

// ChangeText is the change with its sign.
func (state frameworkState) ChangeText() string {
	switch {
	case state.Change == nil:
		return ""
	case *state.Change == 0:
		return "No change"
	case *state.Change < 0:
		return "−" + strconv.Itoa(-*state.Change)
	}
	return "+" + strconv.Itoa(*state.Change)
}

func (state frameworkState) ChangeClass() string {
	switch {
	case state.Change == nil || *state.Change == 0:
		return ""
	case *state.Change < 0:
		return "delta-bad"
	}
	return "delta-good"
}

// Assessed is the number of controls that passed or failed.
func (state frameworkState) Assessed() int {
	return state.Counts[compliance.Passed] + state.Counts[compliance.Failed]
}

func (state frameworkState) donut(width, height int, link func(result string) string) template.HTML {
	var parts []chart.Part
	for _, result := range []string{compliance.Passed, compliance.Failed, compliance.Manual, compliance.NotAssessed} {
		if count := state.Counts[result]; count > 0 {
			part := chart.Part{Name: resultLabels[result], Value: float64(count), Color: resultColors[result]}
			if link != nil {
				part.Link = link(result)
			}
			parts = append(parts, part)
		}
	}
	return chart.Donut(width, height, "Results of the controls of "+state.Name, "controls", parts)
}

type complianceCard struct {
	frameworkState
	URL   string
	Donut template.HTML
	Spark template.HTML
	// Worst are the failed controls that matter most.
	Worst []compliance.Outcome
}

type complianceCell struct {
	Known bool
	Score string
	URL   string
	Width int
	State frameworkState
}

type matrixRow struct {
	Cluster string
	URL     string
	Scan    store.Scan
	Cells   []complianceCell
}

type compliancePage struct {
	framed
	Cards  []complianceCard
	Trend  template.HTML
	Table  dayTable
	Legend []legendItem
	// Columns and Rows compare the clusters.
	Columns []string
	Rows    []matrixRow
	// Sums has the results of all clusters together.
	Sums []complianceCard
	Scan store.Scan
	// Old marks a scan from before KubeHunt stored the results of rules.
	Old bool
}

func (visit *visit) handleCompliance() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	frameworks, err := visit.frameworks()
	if err != nil {
		return err
	}
	scans, err := visit.lastScans()
	if err != nil {
		return err
	}
	view := &compliancePage{}
	screen := page{name: "compliance", title: "Compliance", description: "What the last scans say about the controls of security frameworks."}
	if len(scans) == 0 {
		return visit.show(page{name: "no-scan", menu: screen.name, title: screen.title, description: screen.description}, nil)
	}
	if visit.cluster.All {
		if err := view.compare(visit, frameworks, scans); err != nil {
			return err
		}
		return visit.show(screen, view)
	}
	view.Scan = scans[0]
	cluster, err := visit.clusterRules(view.Scan, complianceDays)
	if err != nil {
		return err
	}
	view.Old = len(cluster.checks) == 0
	selected, notes := compliance.Select(frameworks, view.Scan.Kubernetes)
	width := visit.contentWidth()
	drawing := chart.Time{Width: width - cardWidth, Height: 220, Summary: "Score of each framework on each day", Display: "line", Maximum: 100}
	for index, framework := range selected {
		state := visit.frameworkState(framework, notes[framework.ID], cluster, complianceDays)
		card := complianceCard{frameworkState: state, URL: visit.link("/compliance/" + framework.ID), Spark: chart.Spark(state.scores, 240, 32), Worst: worst(state.Report, 3)}
		card.Donut = state.donut(cardChart(width), 150, func(result string) string {
			return visit.link("/compliance/"+framework.ID, "result", result)
		})
		view.Cards = append(view.Cards, card)
		drawing.Starts = state.days
		if index < 8 {
			color := "color-" + strconv.Itoa(index+1)
			drawing.Lines = append(drawing.Lines, chart.Line{Name: framework.Name, Color: color, Points: state.scores})
			view.Legend = append(view.Legend, legendItem{framework.Name, color})
		}
	}
	if len(cluster.past) > 1 {
		view.Trend, view.Table = chart.Timeline(drawing), newDayTable(drawing)
	}
	return visit.show(screen, view)
}

// cardChart is the space for a chart in one of the cards of the page.
func cardChart(width int) int {
	const card = 440
	columns := max(1, (width+gridGap)/(card+gridGap))
	return (width-(columns-1)*gridGap)/columns - cardWidth
}

// worst returns the failed controls, the most severe ones first.
func worst(report compliance.Report, most int) []compliance.Outcome {
	var failed []compliance.Outcome
	for _, section := range report.Results {
		for _, outcome := range section.Outcomes {
			if outcome.Result == compliance.Failed && !outcome.Excepted {
				failed = append(failed, outcome)
			}
		}
	}
	slices.SortStableFunc(failed, func(left, right compliance.Outcome) int {
		return cmp.Or(cmp.Compare(domain.Severity(right.Severity).Rank(), domain.Severity(left.Severity).Rank()), cmp.Compare(right.Failing, left.Failing))
	})
	return failed[:min(most, len(failed))]
}

// compare fills the table with a row for each cluster. The versions of one
// benchmark share a column, because each cluster has its own.
func (view *compliancePage) compare(visit *visit, frameworks []compliance.Framework, scans []store.Scan) error {
	key := func(framework compliance.Framework) string { return cmp.Or(framework.Family, framework.ID) }
	var keys []string
	for _, framework := range frameworks {
		if !slices.Contains(keys, key(framework)) {
			keys = append(keys, key(framework))
			view.Columns = append(view.Columns, framework.Name)
		}
	}
	sums := make([]frameworkState, len(keys))
	for _, scan := range scans {
		row := matrixRow{Cluster: scan.Cluster, Scan: scan, URL: "/compliance?cluster=" + url.QueryEscape(scan.ClusterID), Cells: make([]complianceCell, len(keys))}
		cluster, err := visit.clusterRules(scan, 1)
		if err != nil {
			return err
		}
		selected, notes := compliance.Select(frameworks, scan.Kubernetes)
		for _, framework := range selected {
			state := visit.frameworkState(framework, notes[framework.ID], cluster, 1)
			cell := complianceCell{Known: state.Score != nil, Score: state.ScoreText(), State: state, URL: "/compliance/" + framework.ID + "?cluster=" + url.QueryEscape(scan.ClusterID)}
			if cell.Known {
				cell.Width = *state.Score
			}
			index := slices.Index(keys, key(framework))
			row.Cells[index] = cell
			if sums[index].Counts == nil {
				sums[index].Framework, sums[index].Counts = framework, map[string]int{}
			}
			for result, count := range state.Counts {
				sums[index].Counts[result] += count
			}
		}
		view.Rows = append(view.Rows, row)
	}
	for _, sum := range sums {
		view.Sums = append(view.Sums, complianceCard{frameworkState: sum, Donut: sum.donut(cardChart(visit.contentWidth()), 170, nil)})
	}
	return nil
}

type controlRule struct {
	store.Check
	Short, Title, URL string
}

type controlRow struct {
	compliance.Outcome
	Used []controlRule
	// URL lists the findings of all rules of the control.
	URL string
}

type controlSection struct {
	compliance.SectionReport
	Rows []controlRow
	Open bool
	Bar  []barPart
}

// barPart is one piece of the bar of a section. The numbers are percentages.
type barPart struct {
	Color    string
	At, Wide float64
}

type frameworkPage struct {
	framed
	State    frameworkState
	Sections []controlSection
	Ranges   []sortLink
	Filters  []sortLink
	Donut    template.HTML
	Trend    template.HTML
	Table    dayTable
	Limits   []string
	CSV      string
	Report   string
	Old      bool
}

// dayTable has the numbers of a chart over days. The tooltip of the chart reads
// them, so it has a row for every day.
type dayTable struct {
	Columns []string
	Rows    []dayRow
}

type dayRow struct {
	Day    time.Time
	Values []string
}

func newDayTable(drawing chart.Time) dayTable {
	table := dayTable{Rows: make([]dayRow, len(drawing.Starts))}
	for _, line := range drawing.Lines {
		table.Columns = append(table.Columns, line.Name)
	}
	for index, day := range drawing.Starts {
		table.Rows[index].Day = day
		for _, line := range drawing.Lines {
			value := "–"
			if point := line.Points[index]; point != nil {
				value = strconv.Itoa(int(*point))
			}
			table.Rows[index].Values = append(table.Rows[index].Values, value)
		}
	}
	return table
}

// frameworkFor finds the framework and its results for the selected cluster.
func (visit *visit) frameworkFor(id string, days int) (frameworkState, clusterRules, error) {
	var none frameworkState
	if err := visit.needsEverything(); err != nil {
		return none, clusterRules{}, err
	}
	frameworks, err := visit.frameworks()
	if err != nil {
		return none, clusterRules{}, err
	}
	index := slices.IndexFunc(frameworks, func(item compliance.Framework) bool { return item.ID == id })
	if index < 0 {
		return none, clusterRules{}, store.ErrNotFound
	}
	if visit.cluster.All {
		return none, clusterRules{}, errNoCluster
	}
	scans, err := visit.lastScans()
	if err != nil {
		return none, clusterRules{}, err
	}
	if len(scans) == 0 {
		return none, clusterRules{}, errNoScan
	}
	cluster, err := visit.clusterRules(scans[0], days)
	if err != nil {
		return none, cluster, err
	}
	// The address may name another version of the benchmark than the one for
	// this cluster. That is fine, but the page says so.
	framework, note := frameworks[index], ""
	selected, notes := compliance.Select(frameworks, scans[0].Kubernetes)
	if slices.ContainsFunc(selected, func(item compliance.Framework) bool { return item.ID == id }) {
		note = notes[id]
	} else {
		note = "Another version of this benchmark fits the Kubernetes version of the cluster better."
	}
	return visit.frameworkState(framework, note, cluster, days), cluster, nil
}

var (
	errNoCluster = refuse(http.StatusBadRequest, "Choose one cluster. A framework is read for one cluster at a time.")
	errNoScan    = refuse(http.StatusNotFound, "The cluster has no completed scan yet.")
)

func (visit *visit) handleFramework() error {
	id := visit.r.PathValue("id")
	address := parseQuery("/compliance/"+id, visit.r.URL.Query(), "cluster", "days", "result")
	days, _ := strconv.Atoi(address.Get("days"))
	if !slices.Contains(complianceRanges, days) {
		days = complianceDays
	}
	state, cluster, err := visit.frameworkFor(id, days)
	switch {
	case errors.Is(err, errNoCluster):
		return visit.show(page{name: "choose", menu: "compliance", title: "Compliance", description: "A framework is read for one cluster at a time."}, visit.clusterChoices())
	case errors.Is(err, errNoScan):
		return visit.show(page{name: "no-scan", menu: "compliance", title: "Compliance"}, nil)
	case err != nil:
		return err
	}
	view := &frameworkPage{State: state, Old: len(cluster.checks) == 0, Limits: complianceLimits(state)}
	for _, item := range complianceRanges {
		view.Ranges = append(view.Ranges, sortLink{Label: plural(item, "day"), URL: address.With("days", strconv.Itoa(item)), Active: item == days})
	}
	wanted := address.Get("result")
	if resultLabels[wanted] == "" {
		wanted = ""
	}
	view.Filters = append(view.Filters, sortLink{Label: "All " + strconv.Itoa(state.Total+state.Counts[compliance.NotApplicable]), URL: address.With("result", "") + "#controls", Active: wanted == ""})
	for _, result := range compliance.Results {
		if count := state.Counts[result]; count > 0 {
			view.Filters = append(view.Filters, sortLink{Label: resultLabels[result] + " " + strconv.Itoa(count), URL: address.With("result", result) + "#controls", Active: wanted == result})
		}
	}
	for _, report := range state.Results {
		section := visit.controlSection(report, wanted)
		if len(section.Rows) > 0 {
			view.Sections = append(view.Sections, section)
		}
	}
	width := visit.contentWidth()
	side, wide := width-cardWidth, width-cardWidth
	if width >= narrowWidth {
		side = 380 - cardWidth
		wide = width - 380 - gridGap - cardWidth
	}
	view.Donut = state.donut(side, 220, func(result string) string { return address.With("result", result) + "#controls" })
	if len(cluster.past) > 1 {
		drawing := chart.Time{Width: wide, Height: 220, Summary: "Score and coverage on each day", Display: "line", Starts: state.days, Maximum: 100,
			Lines: []chart.Line{{Name: "Score", Color: "color-1", Points: state.scores}, {Name: "Coverage in %", Color: "color-other", Points: state.coverage}}}
		view.Trend, view.Table = chart.Timeline(drawing), newDayTable(drawing)
	}
	view.CSV, view.Report = visit.link("/compliance/"+id+"/controls.csv"), visit.link("/compliance/"+id+"/report")
	return visit.show(page{name: "framework", menu: "compliance", title: state.Name + " " + state.Version, description: state.Description}, view)
}

// complianceLimits lists what a reader must know before they use the score.
func complianceLimits(state frameworkState) []string {
	var limits []string
	if state.Thin() && state.Total > 0 {
		limits = append(limits, fmt.Sprintf("Only %d of %s could be assessed, so the score says little.", state.Assessed(), plural(state.Total, "control")))
	}
	if state.Note != "" {
		limits = append(limits, state.Note)
	}
	if len(state.Scan.Scope) > 0 {
		limits = append(limits, "The last scan covered only these namespaces: "+strings.Join(state.Scan.Scope, ", ")+".")
	}
	if state.Framework.Scope != "" {
		limits = append(limits, state.Framework.Scope)
	}
	return limits
}

func (visit *visit) controlSection(report compliance.SectionReport, wanted string) controlSection {
	section := controlSection{SectionReport: report, Open: wanted != "" || report.Counts[compliance.Failed] > 0}
	at := 0.0
	for _, result := range []string{compliance.Passed, compliance.Failed, compliance.Manual, compliance.NotAssessed} {
		if count := report.Counts[result]; count > 0 {
			wide := float64(count) * 100 / float64(len(report.Outcomes)-report.Counts[compliance.NotApplicable])
			section.Bar = append(section.Bar, barPart{resultColors[result], math.Round(at*100) / 100, math.Round(wide*100) / 100})
			at += wide
		}
	}
	for _, outcome := range report.Outcomes {
		if wanted != "" && outcome.Result != wanted {
			continue
		}
		row := controlRow{Outcome: outcome}
		var used []string
		for _, check := range outcome.Checks {
			row.Used = append(row.Used, controlRule{Check: check, Short: strings.TrimPrefix(check.Rule, "KSCAN-"), Title: visit.ruleTitle(check.Rule), URL: visit.link("/findings", "q", ruleQuery(check.Rule))})
			used = append(used, check.Rule)
		}
		if outcome.Failing > 0 {
			row.URL = visit.link("/findings", "q", ruleQuery(used...))
		}
		section.Rows = append(section.Rows, row)
	}
	return section
}

// ruleQuery finds the open findings of some rules, muted ones included.
func ruleQuery(ids ...string) string {
	return "state:open rule:(" + strings.Join(ids, " OR ") + ")"
}

func exportedFramework(state frameworkState, format string) store.Event {
	return store.Event{Action: "compliance.export", EntityType: "framework", EntityID: state.ID, Changes: store.Changes{"format": set(format), "title": set(state.Name), "clusters": set(state.Scan.ClusterID)}}
}

func (visit *visit) handleFrameworkCSV() error {
	state, _, err := visit.frameworkFor(visit.r.PathValue("id"), 1)
	if err != nil {
		return err
	}
	name := "kubehunt-" + state.ID + "-" + state.Scan.EndedAt.UTC().Format(time.DateOnly) + ".csv"
	return visit.stream(exportedFramework(state, formatCSV), name, contentTypes[formatCSV], func(output io.Writer) error {
		writer := csv.NewWriter(output)
		rows := [][]string{{"framework", "framework_version", "cluster", "kubernetes_version", "scan_id", "scan_ended_at", "section", "control", "title", "severity", "result", "exception", "objects_checked", "objects_failing", "objects_failing_muted", "reason", "rules"}}
		for _, section := range state.Results {
			for _, outcome := range section.Outcomes {
				excepted, used := 0, slices.Concat(outcome.Rules, outcome.Partial)
				for _, check := range outcome.Checks {
					excepted = max(excepted, check.Excepted)
				}
				rows = append(rows, []string{state.Name, state.Version, state.Scan.Cluster, state.Scan.Kubernetes, strconv.FormatInt(state.Scan.ID, 10), state.Scan.EndedAt.UTC().Format(time.RFC3339), section.ID, outcome.ID, outcome.Title, outcome.Severity, outcome.Result, strconv.FormatBool(outcome.Excepted), strconv.Itoa(outcome.Checked), strconv.Itoa(outcome.Failing), strconv.Itoa(excepted), outcome.Reason, strings.Join(used, " ")})
			}
		}
		for _, row := range rows {
			for index := range row {
				row[index] = dashboard.Plain(row[index])
			}
			if err := writer.Write(row); err != nil {
				return err
			}
		}
		writer.Flush()
		return writer.Error()
	})
}

// evidence is what a report shows about one control.
type evidence struct {
	compliance.Outcome
	Objects []store.Finding
	More    int
}

type evidenceSection struct {
	ID, Title string
	Controls  []evidence
}

// sheetFramework is the part of a report about a framework.
type sheetFramework struct {
	State    frameworkState
	Limits   []string
	Donut    template.HTML
	Sections []evidenceSection
}

func (visit *visit) handleFrameworkReport() error {
	id := visit.r.PathValue("id")
	state, _, err := visit.frameworkFor(id, complianceDays)
	if err != nil {
		return err
	}
	address := parseQuery("/compliance/"+id+"/report", visit.r.URL.Query(), "cluster")
	return visit.sheet(address, exportedFramework(state, formatHTML), "kubehunt-"+state.ID, func(paper string) (*document, error) {
		result, err := visit.document("Compliance", state.Name+" "+state.Version, paper)
		if err != nil {
			return nil, err
		}
		result.Description = state.Description
		result.Framework = &sheetFramework{State: state, Limits: complianceLimits(state), Donut: chart.Plain(state.donut(420, 170, nil))}
		for _, section := range state.Results {
			part := evidenceSection{ID: section.ID, Title: section.Title}
			for _, outcome := range section.Outcomes {
				item := evidence{Outcome: outcome}
				if outcome.Failing > 0 {
					if item.Objects, item.More, err = visit.failing(state.Scan.ClusterID, slices.Concat(outcome.Rules, outcome.Partial)); err != nil {
						return nil, err
					}
				}
				part.Controls = append(part.Controls, item)
			}
			result.Framework.Sections = append(result.Framework.Sections, part)
		}
		return result, result.finish()
	})
}

// failing returns some of the open findings of the rules, and how many more
// there are.
func (visit *visit) failing(cluster string, ids []string) ([]store.Finding, int, error) {
	selection := store.FindingQuery{Query: mustParse(ruleQuery(ids...)), Access: visit.access(), Cluster: cluster, Now: visit.now}
	items, _, err := visit.database.Findings(visit.ctx(), selection, store.Page{Limit: evidenceObjects})
	if err != nil || len(items) < evidenceObjects {
		return items, 0, err
	}
	total, err := visit.database.CountFindings(visit.ctx(), selection)
	return items, total - len(items), err
}
