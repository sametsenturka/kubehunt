package web

import (
	"cmp"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/reach"
)

// resultPage is a screen that shows the latest complete scan of one cluster.
type resultPage struct {
	page
	// whole pages cannot be limited to a namespace.
	whole bool
	view  func(*domain.ScanResult, url.Values) any
}

var resultPages = map[string]resultPage{
	"/attack-paths":    {page: page{name: "paths", title: "Attack paths", description: "Chains of configuration that lead from an entry point to a sensitive permission."}},
	"/coverage":        {page: page{name: "coverage", title: "Coverage", description: "What this scan assessed, and what it could not see."}, view: coveragePage},
	"/network":         {page: page{name: "network", title: "Network map", description: "Connections that NetworkPolicy permits. This is policy intent, not observed traffic."}, view: networkPage},
	"/vulnerabilities": {page: page{name: "vulnerabilities", title: "Images and packages", description: "Known vulnerabilities in the images that workloads run."}, view: vulnerabilitiesPage},
	"/code":            {page: page{name: "code", title: "Code security", description: "Issues in source code, Dockerfiles, and Kubernetes manifests."}, whole: true, view: codePage},
	"/insights":        {page: page{name: "insights", title: "Unusual settings", description: "Configuration that is unusual within this cluster. Insights never change findings."}, view: insightsPage},
	"/inventory":       {page: page{name: "inventory", title: "Inventory", description: "Objects collected during this scan."}, whole: true, view: inventoryPage},
	"/terminal":        {page: page{name: "terminal", title: "Terminal output", description: "The same result that kubehunt scan cluster prints."}, whole: true},
}

// handleResult shows a screen from the latest complete scan.
func (visit *visit) handleResult() error {
	screen := resultPages[visit.r.URL.Path]
	if screen.whole {
		if err := visit.needsEverything(); err != nil {
			return err
		}
	}
	if visit.cluster.All {
		return visit.show(page{name: "choose", menu: screen.name, title: screen.title, description: screen.description}, visit.clusterChoices())
	}
	result, err := visit.result()
	if err != nil {
		return err
	}
	if result == nil {
		return visit.show(page{name: "no-scan", menu: screen.name, title: screen.title, description: screen.description}, nil)
	}
	data := visit.shell(screen.page)
	if screen.view != nil {
		data.Content = screen.view(result, visit.r.URL.Query())
	} else {
		data.AttackPaths = attackPathViews(visit.cluster.ID, result.Findings)
		data.AttackPathCount = len(data.AttackPaths)
		if visit.cluster.target == nil && screen.name == "terminal" {
			if data.TerminalOutput, err = terminalText(*result); err != nil {
				return err
			}
		}
		if !visit.access().All {
			// The numbers of these results count all paths, not the visible ones.
			data.PathVerifications = nil
		}
		data.Content = data
	}
	visit.write(http.StatusOK, "index.html", data)
	return nil
}

// clusterChoices links the same page for each cluster.
func (visit *visit) clusterChoices() []clusterLink {
	links := make([]clusterLink, len(visit.cluster.options))
	for index, item := range visit.cluster.options {
		links[index] = clusterLink{Name: item.Name, URL: visit.r.URL.Path + "?" + url.Values{"cluster": {item.Key}}.Encode()}
	}
	return links
}

// bar is one row of a horizontal bar chart. Width is a percentage.
type bar struct {
	Label string
	URL   string
	Class string
	Count int
	Width int
}

func bars(items []bar) []bar {
	highest := 0
	for _, item := range items {
		highest = max(highest, item.Count)
	}
	for index := range items {
		if highest > 0 && items[index].Count > 0 {
			items[index].Width = max(1, items[index].Count*100/highest)
		}
	}
	return items
}

type tile struct {
	Label string
	Value string
	Note  string
	URL   string
	Class string
}

type fixGroup struct {
	RuleID      string
	Title       string
	Severity    domain.Severity
	Remediation string
	Resources   int
	Risk        int
	URL         string
}

type overviewView struct {
	Tiles      []tile
	Severities []bar
	Categories []bar
	Namespaces []bar
	Fixes      []fixGroup
	Workloads  []workloadRow
	Modules    []moduleNote
	Partial    bool
}

type workloadRow struct {
	domain.WorkloadRisk
	FindingsURL string
	NetworkURL  string
}

type moduleNote struct{ Name, Text, Command string }

func overviewPage(result *domain.ScanResult) *overviewView {
	view := &overviewView{Partial: len(result.State.Gaps) > 0}
	severities, categories, namespaces := map[domain.Severity]int{}, map[string]int{}, map[string]int{}
	paths := 0
	groups := map[string]*fixGroup{}
	resources := map[string]map[string]struct{}{}
	for _, finding := range result.Findings {
		severities[finding.Severity]++
		categories[finding.PrimaryOWASP.ID]++
		namespaces[namespaceValue(finding.Resource.Namespace)]++
		if len(finding.AttackPath) > 0 {
			paths++
			continue
		}
		group := groups[finding.RuleID]
		if group == nil {
			group = &fixGroup{RuleID: finding.RuleID, Title: finding.Title, Remediation: finding.Remediation, URL: findingsURL("rule", finding.RuleID)}
			groups[finding.RuleID], resources[finding.RuleID] = group, map[string]struct{}{}
		}
		resources[finding.RuleID][reach.NodeID(finding.Resource)] = struct{}{}
		if finding.Severity.Rank() > group.Severity.Rank() {
			group.Severity = finding.Severity
		}
		if finding.RiskScore != nil {
			group.Risk = max(group.Risk, finding.RiskScore.Score)
		}
	}
	for id, group := range groups {
		group.Resources = len(resources[id])
		view.Fixes = append(view.Fixes, *group)
	}
	slices.SortFunc(view.Fixes, func(left, right fixGroup) int {
		return cmp.Or(cmp.Compare(right.Risk, left.Risk), cmp.Compare(right.Severity.Rank(), left.Severity.Rank()), cmp.Compare(right.Resources, left.Resources), cmp.Compare(left.RuleID, right.RuleID))
	})
	view.Fixes = view.Fixes[:min(8, len(view.Fixes))]

	for _, severity := range []domain.Severity{domain.SeverityCritical, domain.SeverityHigh, domain.SeverityMedium, domain.SeverityLow, domain.SeverityInfo} {
		view.Severities = append(view.Severities, bar{Label: capitalize(string(severity)), URL: findingsURL("severity", string(severity)), Class: string(severity), Count: severities[severity]})
	}
	for id, count := range categories {
		title := id
		for _, item := range result.Coverage {
			if item.Category.ID == id {
				title = id + " " + item.Category.Title
			}
		}
		view.Categories = append(view.Categories, bar{Label: title, URL: findingsURL("category", id), Count: count})
	}
	slices.SortFunc(view.Categories, func(left, right bar) int { return cmp.Compare(left.Label, right.Label) })
	for name, count := range namespaces {
		view.Namespaces = append(view.Namespaces, bar{Label: name, URL: findingsURL("namespace", name), Count: count})
	}
	slices.SortFunc(view.Namespaces, func(left, right bar) int {
		return cmp.Or(cmp.Compare(right.Count, left.Count), cmp.Compare(left.Label, right.Label))
	})
	view.Namespaces = view.Namespaces[:min(8, len(view.Namespaces))]
	view.Severities, view.Categories, view.Namespaces = bars(view.Severities), bars(view.Categories), bars(view.Namespaces)

	view.Tiles = append(view.Tiles, tile{"Attack paths", strconv.Itoa(paths), "from correlated findings", "/attack-paths", ""})
	switch {
	case result.Network == nil:
	case result.Network.NotAssessed != "":
		view.Tiles = append(view.Tiles, tile{"Exposed workloads", "Not assessed", "NetworkPolicies were not collected", "/network", ""})
	default:
		view.Tiles = append(view.Tiles, tile{"Exposed workloads", strconv.Itoa(result.Network.ExposedCount), "of " + strconv.Itoa(result.Network.WorkloadsCount) + " have an external entry point", "/network?exposure=external", ""})
	}
	if result.Images == nil {
		view.Modules = append(view.Modules, moduleNote{"Vulnerabilities", "Images were not scanned.", "kubehunt serve --images"})
	}
	if result.Code == nil {
		view.Modules = append(view.Modules, moduleNote{"Code security", "Source code was not scanned.", "kubehunt serve --code PATH"})
	}
	if len(result.Coverage) > 0 {
		assessed, partial := 0, 0
		for _, item := range result.Coverage {
			if item.Status == domain.CoveragePartial {
				partial++
			}
			if item.Status != domain.CoverageNotAssessed {
				assessed++
			}
		}
		view.Tiles = append(view.Tiles, tile{"Categories assessed", fmt.Sprintf("%d of %d", assessed, len(result.Coverage)), fmt.Sprintf("%d of them in part", partial), "/coverage", ""})
	}
	for _, item := range result.Workloads {
		if len(view.Workloads) == 8 || item.Score == 0 {
			break
		}
		view.Workloads = append(view.Workloads, workloadRow{item, objectURL(item.Resource), networkURL(item.Resource)})
	}
	return view
}

func networkURL(resource domain.ResourceReference) string {
	return "/network?" + url.Values{"focus": {reach.NodeID(resource)}}.Encode()
}

type coverageView struct {
	Categories []domain.CategoryCoverage
	Gaps       []domain.CollectionGap
}

func coveragePage(result *domain.ScanResult, _ url.Values) any {
	return coverageView{result.Coverage, result.State.Gaps}
}

type inventoryRow struct {
	Kind  string
	Count int
	Gap   string
}

func inventoryPage(result *domain.ScanResult, _ url.Values) any {
	gaps := map[domain.ResourceKind]string{}
	for _, gap := range result.State.Gaps {
		gaps[gap.Kind] = gap.Reason
	}
	rows := make([]inventoryRow, 0, len(domain.InventoryKinds))
	for _, kind := range domain.InventoryKinds {
		rows = append(rows, inventoryRow{string(kind), result.State.Count(kind), gaps[kind]})
	}
	return rows
}

func insightsPage(result *domain.ScanResult, _ url.Values) any { return result.Insights }

type vulnerabilityRow struct {
	domain.Vulnerability
	Image     string
	Workloads []domain.ResourceReference
	URL       string
	Open      bool
}

type imageRow struct {
	domain.ImageReport
	Counts []bar
	URL    string
}

type vulnerabilitiesView struct {
	listing
	Scan   *domain.ImageScan
	Images []imageRow
	Rows   []vulnerabilityRow
	Open   *vulnerabilityRow
	Close  string
}

var vulnerabilitySeverities = []domain.Severity{domain.SeverityCritical, domain.SeverityHigh, domain.SeverityMedium, domain.SeverityLow, domain.SeverityUnknown}

func vulnerabilitiesPage(result *domain.ScanResult, raw url.Values) any {
	view := vulnerabilitiesView{Scan: result.Images}
	if result.Images == nil {
		return view
	}
	query := parseQuery("/vulnerabilities", raw, "q", "severity", "exploited", "fix", "ecosystem", "image", "sort", "page", "open")
	var rows []vulnerabilityRow
	for _, image := range result.Images.Images {
		counts := map[domain.Severity]int{}
		for _, item := range image.Vulnerabilities {
			counts[item.Severity]++
			rows = append(rows, vulnerabilityRow{Vulnerability: item, Image: image.Reference, Workloads: image.Workloads})
		}
		entry := imageRow{ImageReport: image, URL: pageQuery{path: "/vulnerabilities", values: url.Values{"image": {image.Reference}}}.String()}
		for _, severity := range vulnerabilitySeverities {
			entry.Counts = append(entry.Counts, bar{Label: capitalize(string(severity)), Class: string(severity), Count: counts[severity]})
		}
		view.Images = append(view.Images, entry)
	}
	slices.SortStableFunc(view.Images, func(left, right imageRow) int {
		for index := range left.Counts {
			if order := cmp.Compare(right.Counts[index].Count, left.Counts[index].Count); order != 0 {
				return order
			}
		}
		return cmp.Compare(left.Reference, right.Reference)
	})
	yesNo := func(value bool) []string {
		if value {
			return []string{"yes"}
		}
		return []string{"no"}
	}
	byPriority := func(left, right int) int {
		return cmp.Or(cmp.Compare(rows[right].Priority, rows[left].Priority), cmp.Compare(rows[right].CVSS, rows[left].CVSS), cmp.Compare(rows[left].ID, rows[right].ID), cmp.Compare(rows[left].Image, rows[right].Image))
	}
	view.listing = newListing(query, len(rows), func(row int) string {
		item := rows[row]
		return strings.Join([]string{item.ID, strings.Join(item.Aliases, " "), item.Package, item.Summary, item.Image}, "\n")
	}, []dimension{
		{key: "severity", name: "Severity", values: func(row int) []string { return []string{string(rows[row].Severity)} }, label: capitalize, rank: severityRank},
		{key: "exploited", name: "Known exploited", values: func(row int) []string { return yesNo(rows[row].KnownExploited) }, label: capitalize},
		{key: "fix", name: "Fix available", values: func(row int) []string { return yesNo(rows[row].FixedVersion != "") }, label: capitalize},
		{key: "ecosystem", name: "Package type", values: func(row int) []string { return []string{rows[row].Ecosystem} }},
		{key: "image", name: "Image", values: func(row int) []string { return []string{rows[row].Image} }},
	}, []column{
		{"priority", "Severity", "", byPriority},
		{"cvss", "CVSS", "number", func(left, right int) int {
			return cmp.Or(cmp.Compare(rows[right].CVSS, rows[left].CVSS), byPriority(left, right))
		}},
		{"id", "Vulnerability", "", func(left, right int) int { return cmp.Compare(rows[left].ID, rows[right].ID) }},
		{"package", "Package", "", func(left, right int) int {
			return cmp.Or(cmp.Compare(rows[left].Package, rows[right].Package), byPriority(left, right))
		}},
		{"", "Installed", "", nil},
		{"", "Fixed in", "", nil},
		{"epss", "Exploitation", "", func(left, right int) int {
			exploited := func(row int) int {
				if rows[row].KnownExploited {
					return 1
				}
				return 0
			}
			return cmp.Or(cmp.Compare(exploited(right), exploited(left)), cmp.Compare(rows[right].EPSS, rows[left].EPSS), byPriority(left, right))
		}},
		{"image", "Image", "", func(left, right int) int {
			return cmp.Or(cmp.Compare(rows[left].Image, rows[right].Image), byPriority(left, right))
		}},
	})
	open := query.Get("open")
	for index := range rows {
		id := strings.Join([]string{rows[index].ID, rows[index].Image, rows[index].Package, rows[index].Path}, "|")
		if len(id) > maxQueryValue {
			id = "row-" + strconv.Itoa(index)
		}
		rows[index].URL, rows[index].Open = query.With("open", id), id == open
		if rows[index].Open {
			view.Open = &rows[index]
		}
	}
	for _, index := range view.rows {
		view.Rows = append(view.Rows, rows[index])
	}
	view.Close = query.With("open", "")
	return view
}

type codeRow struct {
	domain.CodeFinding
	URL  string
	Open bool
}

type codeView struct {
	listing
	Scan  *domain.CodeScan
	Rows  []codeRow
	Open  *codeRow
	Close string
}

func codePage(result *domain.ScanResult, raw url.Values) any {
	view := codeView{Scan: result.Code}
	if result.Code == nil {
		return view
	}
	findings := result.Code.Findings
	query := parseQuery("/code", raw, "q", "severity", "confidence", "language", "rule", "sort", "page", "open")
	byPath := func(left, right int) int {
		return cmp.Or(cmp.Compare(findings[left].Path, findings[right].Path), cmp.Compare(findings[left].Line, findings[right].Line))
	}
	view.listing = newListing(query, len(findings), func(row int) string {
		item := findings[row]
		return strings.Join([]string{item.Title, item.RuleID, item.CWE, item.Path, item.Message, item.Snippet}, "\n")
	}, []dimension{
		{key: "severity", name: "Severity", values: func(row int) []string { return []string{string(findings[row].Severity)} }, label: capitalize, rank: severityRank},
		{key: "confidence", name: "Confidence", values: func(row int) []string { return []string{findings[row].Confidence} }, label: capitalize, rank: severityRank},
		{key: "language", name: "Language", values: func(row int) []string { return []string{findings[row].Language} }},
		{key: "rule", name: "Rule", values: func(row int) []string { return []string{findings[row].RuleID} }},
	}, []column{
		{"severity", "Severity", "", func(left, right int) int {
			return cmp.Or(cmp.Compare(findings[right].Severity.Rank(), findings[left].Severity.Rank()), byPath(left, right))
		}},
		{"rule", "Issue", "", func(left, right int) int {
			return cmp.Or(cmp.Compare(findings[left].RuleID, findings[right].RuleID), byPath(left, right))
		}},
		{"path", "Location", "", byPath},
		{"", "Confidence", "", nil},
		{"", "CWE", "", nil},
	})
	open := query.Get("open")
	row := func(item domain.CodeFinding) codeRow {
		return codeRow{item, query.With("open", item.Fingerprint), item.Fingerprint == open}
	}
	for _, index := range view.rows {
		view.Rows = append(view.Rows, row(findings[index]))
	}
	for _, item := range findings {
		if open != "" && item.Fingerprint == open {
			selected := row(item)
			view.Open = &selected
		}
	}
	view.Close = query.With("open", "")
	return view
}
