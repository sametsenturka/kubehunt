package web

import (
	"cmp"
	"encoding/json"
	"html/template"
	"io"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/attack"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// The layers of the ATT&CK map.
const (
	layerExposure = "exposure"
	layerCoverage = "coverage"
)

// The states of a technique.
const (
	techniqueOpen    = "open"
	techniqueClear   = "clear"
	techniqueUnknown = "not_assessed"
	techniqueNoRule  = "no_rule"
)

const (
	// exploitTechnique also counts vulnerabilities that attackers are known to
	// use, because a vulnerable application is what it needs.
	exploitTechnique = "T1190"

	imageModule = "images"

	// attackPathLimit is how many attack paths a panel reads to find the related ones.
	attackPathLimit = 200
	attackListLimit = 8
	// attackFold is the width below which the columns start folded.
	attackFold = 900
)

var techniqueLabels = map[string]string{techniqueOpen: "Open findings", techniqueClear: "No open finding", techniqueUnknown: "Not assessed", techniqueNoRule: "No rule"}

// techniqueState is what the rules and the last scans say about a technique. A
// technique includes its sub-techniques.
type techniqueState struct {
	attack.Technique
	Rules []string
	State string
	// Count is the number of open findings, and Worst their highest severity.
	Count int
	Worst string
	// Exploited is set if known exploited vulnerabilities count too.
	Exploited bool
	// Missing says what could not be assessed.
	Missing []string
}

// attackMap is the matrix with the states for the selected clusters.
type attackMap struct {
	States    []techniqueState
	Scans     []store.Scan
	Namespace string
	counts    []store.RuleCount
	// missing lists by rule the clusters that could not assess it.
	missing map[string][]string
}

// exploitedRule stands for the search for vulnerable packages in images.
const exploitedRule = ""

func (visit *visit) attackMap(namespace string) (attackMap, error) {
	result := attackMap{Namespace: namespace, missing: map[string][]string{}}
	var err error
	if result.Scans, err = visit.lastScans(); err != nil {
		return result, err
	}
	for _, scan := range result.Scans {
		checks, err := visit.database.Checks(visit.ctx(), scan.ID)
		if err != nil {
			return result, err
		}
		for id := range visit.ruleFacts {
			switch check, found := checks[id]; {
			case !found:
				result.missing[id] = append(result.missing[id], scan.Cluster+": the last scan did not run this rule")
			case check.Status != domain.CoverageEvaluated:
				result.missing[id] = append(result.missing[id], scan.Cluster+": "+cmp.Or(check.Reason, "the scan could not read everything"))
			}
		}
		if !slices.Contains(scan.Modules, imageModule) {
			result.missing[exploitedRule] = append(result.missing[exploitedRule], scan.Cluster+": the last scan did not look into images")
		}
	}
	if result.counts, err = visit.database.RuleCounts(visit.ctx(), visit.attackFindings(namespace, query.Query{})); err != nil {
		return result, err
	}
	for _, technique := range attack.Containers.Techniques {
		result.States = append(result.States, result.state(visit.ruleFacts, technique))
	}
	return result, nil
}

// attackFindings selects the open findings of the map that also match a query.
func (visit *visit) attackFindings(namespace string, also query.Query) store.FindingQuery {
	return store.FindingQuery{Query: attackQuery(namespace).And(also), Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}
}

func attackQuery(namespace string) query.Query {
	if namespace == "" {
		return openFindings
	}
	return openFindings.Where("namespace", namespace)
}

// eases says if a rule belongs to a technique or to one of its sub-techniques.
func eases(rule rules.Metadata, technique string) bool {
	return slices.ContainsFunc(rule.Techniques, func(id string) bool { return id == technique || strings.HasPrefix(id, technique+".") })
}

func (state techniqueState) counts(item store.RuleCount) bool {
	return slices.Contains(state.Rules, item.Rule) || state.Exploited && item.Exploited
}

func (result attackMap) state(facts map[string]rules.Metadata, technique attack.Technique) techniqueState {
	state := techniqueState{Technique: technique, Exploited: technique.ID == exploitTechnique}
	for _, id := range slices.Sorted(maps.Keys(facts)) {
		if eases(facts[id], technique.ID) {
			state.Rules = append(state.Rules, id)
			for _, reason := range result.missing[id] {
				state.Missing = append(state.Missing, shortRule(id)+" in "+reason)
			}
		}
	}
	if state.Exploited {
		for _, reason := range result.missing[exploitedRule] {
			state.Missing = append(state.Missing, "Vulnerabilities in "+reason)
		}
	}
	for _, item := range result.counts {
		if state.counts(item) {
			state.Count += item.Count
			if item.Severity.Rank() > domain.Severity(state.Worst).Rank() {
				state.Worst = string(item.Severity)
			}
		}
	}
	switch {
	case len(state.Rules) == 0:
		state.State = techniqueNoRule
	case state.Count > 0:
		state.State = techniqueOpen
	case len(state.Missing) > 0 || len(result.Scans) == 0:
		state.State = techniqueUnknown
	default:
		state.State = techniqueClear
	}
	return state
}

func shortRule(id string) string { return strings.TrimPrefix(id, "KSCAN-") }

// Label is the state in words.
func (state techniqueState) Label() string { return techniqueLabels[state.State] }

// query finds exactly the findings that Count counts.
func (state techniqueState) query(namespace string) query.Query {
	text := "rule:(" + strings.Join(state.Rules, " OR ") + ")"
	if state.Exploited {
		text = "(" + text + " OR exploited:yes)"
	}
	return attackQuery(namespace).And(mustParse(text))
}

// techniqueBox is one box of the map.
type techniqueBox struct {
	techniqueState
	URL string
	// Heat is the step of the color for the number of rules.
	Heat int
	Open bool
	Sub  bool
}

// shownTechnique is a box on one of the layers.
type shownTechnique struct {
	Exposure bool
	Box      techniqueBox
}

type tacticColumn struct {
	attack.Tactic
	Boxes []techniqueBox
	// Covered is the number of techniques with a rule.
	Covered int
	// Count is the number of findings that ease any technique of the column.
	Count int
	Bar   []barPart
	Open  bool
}

type techniqueRow struct {
	techniqueBox
	Names []string
}

type attackPage struct {
	framed
	Layer      string
	Layers     []sortLink
	Version    string
	Columns    []tacticColumn
	Rows       []techniqueRow
	Donut      template.HTML
	Top        []techniqueBox
	Total      int
	Covered    int
	Namespace  string
	Namespaces []store.Count
	// Hidden are the parameters that the filter keeps.
	Hidden   []parameter
	Download string
	Clear    string
	License  string
	Scanned  bool
	Open     *techniqueDetail
}

type parameter struct{ Name, Value string }

func (page *attackPage) Exposure() bool { return page.Layer == layerExposure }

// CoveredShare is the percentage of the techniques with a rule.
func (page *attackPage) CoveredShare() int {
	return int(math.Round(float64(page.Covered) * 100 / float64(page.Total)))
}

func attackLayer(name string) string {
	if name == layerCoverage {
		return name
	}
	return layerExposure
}

func (visit *visit) handleAttack() error {
	address := parseQuery("/attack", visit.r.URL.Query(), "layer", "namespace", "open", "cluster")
	open := address.Get("open")
	part := visit.r.Header.Get("X-Kubehunt-Part") == "detail"
	if part && open == "" {
		// The person closed the panel.
		visit.w.WriteHeader(http.StatusOK)
		return nil
	}
	result, err := visit.attackMap(address.Get("namespace"))
	if err != nil {
		return err
	}
	var detail *techniqueDetail
	if open != "" {
		if detail, err = visit.techniqueDetail(result, open); err != nil {
			return err
		}
		detail.Close = address.With("open", "")
	}
	if part {
		return visit.fragment("technique-detail", detail)
	}
	view := &attackPage{Layer: attackLayer(address.Get("layer")), Version: attack.Containers.Major(), License: attack.License, Namespace: result.Namespace, Scanned: len(result.Scans) > 0, Open: detail, Total: len(result.States)}
	for _, item := range []sortLink{{Label: "Exposure", URL: layerExposure}, {Label: "Coverage", URL: layerCoverage}} {
		view.Layers = append(view.Layers, sortLink{Label: item.Label, Active: item.URL == view.Layer, URL: address.With("layer", item.URL)})
	}
	for _, name := range []string{"layer", "cluster"} {
		if value := address.Get(name); value != "" {
			view.Hidden = append(view.Hidden, parameter{name, value})
		}
	}
	view.Clear = address.With("namespace", "")
	if view.Namespaces, err = visit.database.FindingFacet(visit.ctx(), visit.attackFindings("", query.Query{}), "namespace"); err != nil {
		return err
	}
	view.Namespaces = slices.DeleteFunc(view.Namespaces, func(item store.Count) bool { return item.Value == "" })
	slices.SortFunc(view.Namespaces, func(left, right store.Count) int { return cmp.Compare(left.Value, right.Value) })
	if view.Namespace != "" && !slices.ContainsFunc(view.Namespaces, func(item store.Count) bool { return item.Value == view.Namespace }) {
		view.Namespaces = append(view.Namespaces, store.Count{Value: view.Namespace})
	}
	pairs := []string{"layer", view.Layer}
	if view.Namespace != "" {
		pairs = append(pairs, "namespace", view.Namespace)
	}
	view.Download = visit.link("/attack/layer.json", pairs...)

	most := 1
	for _, state := range result.States {
		most = max(most, len(state.Rules))
	}
	boxes := map[string]techniqueBox{}
	for _, state := range result.States {
		box := techniqueBox{techniqueState: state, URL: address.With("open", state.ID), Heat: (len(state.Rules)*9 + most - 1) / most, Open: state.ID == open, Sub: state.Parent() != ""}
		boxes[state.ID] = box
		if len(state.Rules) > 0 {
			view.Covered++
		}
	}
	width := visit.contentWidth()
	view.fill(result, boxes, width >= attackFold)
	view.Donut = view.donut(result, min(width, 420)-cardWidth)
	return visit.show(page{name: "attack", title: "ATT&CK map", description: "Which techniques of attackers the open findings ease, and which ones KubeHunt has rules for."}, view)
}

// fill puts the boxes into the columns and lists.
func (page *attackPage) fill(result attackMap, boxes map[string]techniqueBox, open bool) {
	names, largest := map[string]string{}, 0
	severities := make([]map[domain.Severity]int, len(attack.Containers.Tactics))
	for index, tactic := range attack.Containers.Tactics {
		names[tactic.Short] = tactic.Name
		column := tacticColumn{Tactic: tactic, Open: open}
		for _, technique := range attack.Containers.Techniques {
			if !slices.Contains(technique.Tactics, tactic.Short) {
				continue
			}
			box := boxes[technique.ID]
			column.Boxes = append(column.Boxes, box)
			if len(box.Rules) > 0 {
				column.Covered++
			}
		}
		// A finding that eases two techniques of a column counts once.
		severities[index] = map[domain.Severity]int{}
		for _, item := range result.counts {
			if slices.ContainsFunc(column.Boxes, func(box techniqueBox) bool { return box.counts(item) }) {
				column.Count += item.Count
				severities[index][item.Severity] += item.Count
			}
		}
		largest = max(largest, column.Count)
		page.Columns = append(page.Columns, column)
	}
	for index := range page.Columns {
		at := 0.0
		for _, severity := range attackSeverities {
			if count := severities[index][severity]; count > 0 {
				wide := float64(count) * 100 / float64(largest)
				page.Columns[index].Bar = append(page.Columns[index].Bar, barPart{"color-" + string(severity), at, wide})
				at += wide
			}
		}
	}
	for _, state := range result.States {
		box := boxes[state.ID]
		row := techniqueRow{techniqueBox: box}
		for _, short := range state.Tactics {
			row.Names = append(row.Names, names[short])
		}
		page.Rows = append(page.Rows, row)
		// A technique with sub-techniques would repeat them.
		if box.Count > 0 && !slices.ContainsFunc(result.States, func(other techniqueState) bool {
			return other.Parent() == state.ID && other.Count == state.Count
		}) {
			page.Top = append(page.Top, box)
		}
	}
	slices.SortStableFunc(page.Top, func(left, right techniqueBox) int {
		return cmp.Or(cmp.Compare(domain.Severity(right.Worst).Rank(), domain.Severity(left.Worst).Rank()), cmp.Compare(right.Count, left.Count))
	})
	page.Top = page.Top[:min(9, len(page.Top))]
}

func (page *attackPage) donut(result attackMap, width int) template.HTML {
	counts := map[string]int{}
	for _, state := range result.States {
		counts[state.State]++
	}
	parts := []chart.Part{{Name: "With a rule", Value: float64(page.Covered), Color: "color-1"}, {Name: "No rule", Value: float64(page.Total - page.Covered), Color: "color-other"}}
	if page.Exposure() {
		parts = nil
		names := map[string]string{techniqueOpen: "Open findings", techniqueClear: "None open", techniqueUnknown: "Not assessed", techniqueNoRule: "No rule"}
		colors := map[string]string{techniqueOpen: "color-high", techniqueClear: "color-good", techniqueUnknown: "color-info", techniqueNoRule: "color-other"}
		for _, name := range []string{techniqueOpen, techniqueClear, techniqueUnknown, techniqueNoRule} {
			if counts[name] > 0 {
				parts = append(parts, chart.Part{Name: names[name], Value: float64(counts[name]), Color: colors[name]})
			}
		}
	}
	height := 250
	if width < 340 {
		height = 170
	}
	return chart.Donut(width, height, "Techniques by state", "techniques", parts)
}

// techniqueRule is one rule in the panel of a technique.
type techniqueRule struct {
	rules.Metadata
	Short   string
	Count   int
	URL     string
	Missing []string
}

// techniqueDetail is the panel of a technique.
type techniqueDetail struct {
	techniqueState
	Tactics  []string
	Rules    []techniqueRule
	Findings []store.Finding
	// All lists every finding that the box counts.
	All string
	// Vulnerabilities is the number of known exploited ones.
	Vulnerabilities int
	Paths           []store.Finding
	MorePaths       int
	Close           string
	Namespace       string
	Scanned         bool
}

func (visit *visit) techniqueDetail(result attackMap, id string) (*techniqueDetail, error) {
	index := slices.IndexFunc(result.States, func(state techniqueState) bool { return state.ID == id })
	if index < 0 {
		return nil, store.ErrNotFound
	}
	detail := &techniqueDetail{techniqueState: result.States[index], Namespace: result.Namespace, Scanned: len(result.Scans) > 0}
	for _, tactic := range attack.Containers.Tactics {
		if slices.Contains(detail.Technique.Tactics, tactic.Short) {
			detail.Tactics = append(detail.Tactics, tactic.Name)
		}
	}
	if len(detail.techniqueState.Rules) == 0 {
		return detail, nil
	}
	for _, rule := range detail.techniqueState.Rules {
		item := techniqueRule{Metadata: visit.ruleFacts[rule], Short: shortRule(rule), Missing: result.missing[rule], URL: visit.link("/findings", "q", attackQuery(result.Namespace).Where("rule", rule).String())}
		for _, count := range result.counts {
			if count.Rule == rule {
				item.Count += count.Count
			}
		}
		detail.Rules = append(detail.Rules, item)
	}
	slices.SortStableFunc(detail.Rules, func(left, right techniqueRule) int { return cmp.Compare(right.Count, left.Count) })
	if detail.Exploited {
		for _, count := range result.counts {
			if count.Exploited {
				detail.Vulnerabilities += count.Count
			}
		}
	}
	selected := detail.query(result.Namespace)
	detail.All = visit.link("/findings", "q", selected.String())
	if detail.Count == 0 {
		return detail, nil
	}
	selection := visit.attackFindings(result.Namespace, query.Query{})
	selection.Query = selected
	var err error
	if detail.Findings, _, err = visit.database.Findings(visit.ctx(), selection, store.Page{Sort: "severity", Limit: attackListLimit}); err != nil {
		return nil, err
	}
	paths, _, err := visit.database.Findings(visit.ctx(), visit.attackFindings(result.Namespace, mustParse("source:path")), store.Page{Sort: "severity", Limit: attackPathLimit, Details: true})
	if err != nil {
		return nil, err
	}
	for _, path := range paths {
		var full domain.Finding
		if err := json.Unmarshal(path.Payload, &full); err != nil {
			return nil, err
		}
		if slices.ContainsFunc(full.SupportingFindings, func(item domain.SupportingFinding) bool {
			return slices.Contains(detail.techniqueState.Rules, item.RuleID)
		}) {
			detail.Paths = append(detail.Paths, path)
		}
	}
	detail.MorePaths = max(0, len(detail.Paths)-attackListLimit)
	detail.Paths = detail.Paths[:len(detail.Paths)-detail.MorePaths]
	return detail, nil
}

// attackSeverities lists the severities, the worst first.
var attackSeverities = []domain.Severity{domain.SeverityCritical, domain.SeverityHigh, domain.SeverityMedium, domain.SeverityLow, domain.SeverityInfo}

// severityHex has the colors of severities on a white page, for the Navigator.
var severityHex = map[domain.Severity]string{domain.SeverityCritical: "#e892ab", domain.SeverityHigh: "#f5b08f", domain.SeverityMedium: "#f2d58a", domain.SeverityLow: "#a9c6ea", domain.SeverityInfo: "#d3d7df"}

func (visit *visit) handleAttackLayer() error {
	address := parseQuery("/attack/layer.json", visit.r.URL.Query(), "layer", "namespace", "cluster")
	result, err := visit.attackMap(address.Get("namespace"))
	if err != nil {
		return err
	}
	layer := result.layer(attackLayer(address.Get("layer")), visit.now)
	event := store.Event{Action: "attack.export", EntityType: "attack_layer", Changes: store.Changes{"format": set("json"), "title": set(layer.Name)}}
	return visit.stream(event, "kubehunt-attack-"+attackLayer(address.Get("layer"))+".json", contentTypes[formatJSON], func(output io.Writer) error {
		encoder := json.NewEncoder(output)
		encoder.SetIndent("", "  ")
		return encoder.Encode(layer)
	})
}

func (result attackMap) layer(name string, now time.Time) attack.Layer {
	var techniques []attack.LayerTechnique
	for _, state := range result.States {
		item := attack.LayerTechnique{ID: state.ID, Enabled: true, Comment: state.Label(), Metadata: []attack.LayerFact{{Name: "Rules", Value: strconv.Itoa(len(state.Rules))}}}
		switch {
		case state.State == techniqueNoRule:
		case name == layerCoverage:
			score := len(state.Rules)
			item.Score, item.Comment = &score, strings.Join(state.Rules, ", ")
		case state.State != techniqueUnknown:
			score := state.Count
			item.Score, item.Color, item.Comment = &score, severityHex[domain.Severity(state.Worst)], plural(state.Count, "open finding")
		}
		if name == layerExposure && len(state.Missing) > 0 {
			item.Metadata = append(item.Metadata, attack.LayerFact{Name: "Not assessed", Value: strings.Join(state.Missing, "; ")})
		}
		techniques = append(techniques, item)
	}
	title, description := "KubeHunt exposure", "The number of open findings that ease each technique. It does not mean that anyone used them."
	if name == layerCoverage {
		title, description = "KubeHunt coverage", "The number of KubeHunt rules for each technique."
	}
	layer := attack.Containers.Layer(title, description, techniques)
	if name == layerExposure {
		for _, severity := range attackSeverities {
			layer.Legend = append(layer.Legend, attack.LayerLegend{Label: "Highest severity: " + string(severity), Color: severityHex[severity]})
		}
	}
	var clusters []string
	for _, scan := range result.Scans {
		clusters = append(clusters, scan.Cluster)
	}
	layer.Metadata = append(layer.Metadata, attack.LayerFact{Name: "Made", Value: now.UTC().Format(time.RFC3339)}, attack.LayerFact{Name: "Clusters", Value: cmp.Or(strings.Join(clusters, ", "), "none")}, attack.LayerFact{Name: "Namespace", Value: cmp.Or(result.Namespace, "all")})
	return layer
}

// techniqueLink leads from a finding to the map.
type techniqueLink struct{ ID, Name, URL string }

// techniques returns the techniques that a finding eases.
func (visit *visit) techniques(item store.Finding) []techniqueLink {
	ids := visit.ruleFacts[item.Rule].Techniques
	if item.KnownExploited {
		ids = []string{exploitTechnique}
	}
	var links []techniqueLink
	for _, id := range ids {
		if technique, found := attack.Containers.Technique(id); found {
			links = append(links, techniqueLink{id, technique.Name, visit.link("/attack", "open", id)})
		}
	}
	return links
}

// attackRoutes are the addresses for the ATT&CK map.
var attackRoutes = []route{
	{http.MethodGet, "attack", auth.View, "", (*visit).apiAttack},
}

// techniqueResult is a technique for programs.
type techniqueResult struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Parent   string   `json:"parent,omitempty"`
	Tactics  []string `json:"tactics"`
	URL      string   `json:"url"`
	Rules    []string `json:"rules"`
	State    string   `json:"state"`
	Open     int      `json:"open_findings"`
	Severity string   `json:"highest_severity,omitempty"`
	Missing  []string `json:"not_assessed"`
	Query    string   `json:"query,omitempty"`
}

func (visit *visit) apiAttack() error {
	if err := visit.known("namespace"); err != nil {
		return err
	}
	result, err := visit.attackMap(visit.r.URL.Query().Get("namespace"))
	if err != nil {
		return err
	}
	answer := struct {
		Version    string            `json:"attack_version"`
		Techniques []techniqueResult `json:"techniques"`
	}{Version: attack.Containers.Version}
	for _, state := range result.States {
		item := techniqueResult{ID: state.ID, Name: state.Name, Parent: state.Parent(), Tactics: state.Tactics, URL: state.Technique.URL(), Rules: append([]string{}, state.Rules...), State: state.State, Open: state.Count, Severity: state.Worst, Missing: append([]string{}, state.Missing...)}
		if len(state.Rules) > 0 {
			item.Query = state.query(result.Namespace).String()
		}
		answer.Techniques = append(answer.Techniques, item)
	}
	return visit.json(http.StatusOK, answer)
}
