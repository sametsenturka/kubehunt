package web

import (
	"cmp"
	"errors"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/compliance"
	"github.com/sametsenturka/kubehunt/internal/entity"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

const (
	// neighborLimit is how many relations each side of the diagram shows.
	neighborLimit  = 8
	assetFindings  = 10
	controlLimit   = 12
	catalogDonut   = 170
	catalogTreemap = 460
	longestTeam    = 128
)

// catalogGroups are the tabs of the catalog.
var catalogGroups = []struct{ name, label string }{
	{everyGroup, "Everything"}, {entity.GroupWorkloads, "Workloads"}, {entity.GroupServices, "Services"}, {entity.GroupEntries, "Entry points"}, {entity.GroupNamespaces, "Namespaces"}, {entity.GroupIdentities, "Identities"}, {entity.GroupRoles, "Roles"}, {entity.GroupImages, "Images"}, {entity.GroupNodes, "Nodes"}, {entity.GroupClusters, "Clusters"},
}

// groupings are the fields that the treemap can use.
var groupings = []string{"team", "namespace", "kind", "environment", "cluster"}

var assetStates = map[string]string{store.AssetPresent: "Present", store.AssetNotObserved: "Not observed", store.AssetGone: "Gone"}

var ownerSources = map[string]string{
	string(ownership.SourceManual): "Chosen here", string(ownership.SourceWorkload): "Own label", string(ownership.SourceNamespace): "Its namespace", string(ownership.SourceNamespaceOwner): "Owner of its namespace",
	string(ownership.SourceUser): "Its workload", string(ownership.SourceTable): "Table", string(ownership.SourceNone): "Nobody",
}

func parseAssets(text string) query.Query {
	parsed, err := query.Parse(store.AssetSchema, text)
	if err != nil {
		panic(err)
	}
	return parsed
}

var existingAssets = parseAssets("-state:gone")

func assetLabel(field, value string) string {
	switch field {
	case "state":
		return assetStates[value]
	case "owner_source":
		return cmp.Or(ownerSources[value], value)
	case "environment":
		return cmp.Or(value, "Not known")
	}
	return valueLabel(field, value)
}

// assetList reads the filters of the asset list from the address.
type assetList struct {
	*visit
	address pageQuery
	query   query.Query
	problem *query.Error
	group   string
	assets  map[int64]riskyAsset
	scores  map[int64]store.AssetScore
}

func (visit *visit) catalog() (*assetList, error) {
	raw := visit.r.URL.Query()
	result := &assetList{visit: visit, address: parseQuery("/catalog", raw, "group", "as", "by", "sort", "dir", "page", "cluster"), query: existingAssets, assets: map[int64]riskyAsset{}, scores: map[int64]store.AssetScore{}}
	if raw.Has("q") {
		result.address.values["q"] = []string{raw.Get("q")}
		parsed, err := query.Parse(store.AssetSchema, raw.Get("q"))
		if !errors.As(err, &result.problem) {
			result.query = parsed
		}
	}
	result.group = cmp.Or(result.address.Get("group"), everyGroup)
	if result.group != everyGroup && entity.KindsOf(result.group) == nil {
		return nil, store.ErrNotFound
	}
	return result, result.load()
}

// load calculates the scores from the findings that the person can see.
func (catalog *assetList) load() error {
	assets, err := catalog.riskyAssets(catalog.entityFilter())
	if err != nil {
		return err
	}
	for _, asset := range assets {
		catalog.assets[asset.ID] = asset
		if asset.Score.Findings > 0 || asset.Score.Value > 0 {
			catalog.scores[asset.ID] = store.AssetScore{Score: asset.Score.Value, Findings: asset.Score.Findings}
		}
	}
	return nil
}

func (catalog *assetList) selection() store.AssetQuery {
	return store.AssetQuery{Query: catalog.query, Access: catalog.access(), Cluster: catalog.cluster.filter(), Kinds: entity.KindsOf(catalog.group), Scores: catalog.scores, Now: catalog.now}
}

func (catalog *assetList) with(changed query.Query) string {
	return catalog.address.withQuery(changed.String())
}

type catalogRow struct {
	riskyAsset
	URL string
}

// TeamText names the owner or says that nobody is one.
func (row catalogRow) SourceText() string { return ownerSources[row.TeamSource] }

func (row catalogRow) StateText() string { return assetStates[row.State] }

type catalogView struct {
	framed
	queryBox
	Known      bool
	Groups     []riskGroup
	Everything string
	Clear      string
	Usual      bool
	Facets     []facetView
	Displays   []sortLink
	Display    string
	By         string
	Choices    []analyticsChoice
	Hidden     []hiddenField
	Total      int
	Columns    []sortLink
	Rows       []catalogRow
	From, To   int
	Previous,
	Next string

	Owned   *ownedShare
	Sources template.HTML
	Teams   template.HTML
	Treemap template.HTML
	Parts   []store.AssetGroup
	Unread  []string
}

// ownedShare says how much of the catalog has an owner.
type ownedShare struct {
	Total, Unowned int
	Percent        string
	Gauge          template.HTML
	URL            string
}

func (share ownedShare) Owned() int { return share.Total - share.Unowned }

// ownedShare counts the assets that should have an owner. It does not follow the
// filters, because it is a number about the whole catalog.
func (catalog *assetList) ownedShare(width, height int) (*ownedShare, error) {
	selection := catalog.selection()
	selection.Query, selection.Kinds = existingAssets, entity.OwnedKinds()
	counts, err := catalog.database.AssetGroups(catalog.ctx(), selection, "team")
	if err != nil {
		return nil, err
	}
	result := &ownedShare{URL: catalog.link("/catalog", "q", existingAssets.And(ownable).Where("team", "").String())}
	for _, item := range counts {
		result.Total += item.Assets
		result.Unowned += item.Unowned
	}
	if result.Total == 0 {
		return result, nil
	}
	rate := float64(result.Owned()) / float64(result.Total)
	state := "good"
	if rate < 0.8 {
		state = "bad"
	} else if rate < 0.95 {
		state = "warning"
	}
	result.Percent = share(rate*100, true)
	result.Gauge = chart.Gauge(width, height, "Assets with an owner: "+result.Percent, result.Percent, rate, nil, state)
	return result, nil
}

// ownable selects the kinds that should have an owner.
var ownable = func() query.Query { return parseAssets("kind:(" + strings.Join(entity.OwnedKinds(), " OR ") + ")") }()

func (visit *visit) handleCatalog() error {
	catalog, err := visit.catalog()
	if err != nil {
		return err
	}
	view := &catalogView{queryBox: newQueryBox(store.AssetSchema, catalog.address, catalog.query, catalog.problem), Known: len(catalog.assets) > 0}
	view.Example = "team:none exposed:yes"
	view.Everything, view.Clear = catalog.with(parseAssets("")), catalog.with(existingAssets)
	view.Usual = catalog.query.String() == existingAssets.String()
	screen := page{name: "catalog", title: "Assets", description: "Everything that the scans found, who owns it, and how risky it is."}
	if catalog.problem != nil {
		return visit.show(screen, view)
	}
	if err := errors.Join(catalog.tabs(view), catalog.facets(view), catalog.charts(view), catalog.unread(view)); err != nil {
		return err
	}
	view.Display = "list"
	if catalog.address.Get("as") == "treemap" {
		view.Display = "treemap"
	}
	for _, item := range []struct{ name, label string }{{"list", "List"}, {"treemap", "Treemap"}} {
		next := catalog.address.clone()
		next.values.Del("page")
		view.Displays = append(view.Displays, sortLink{Label: item.label, URL: next.With("as", map[string]string{"treemap": "treemap"}[item.name]), Active: item.name == view.Display})
	}
	if view.Display == "treemap" {
		err = catalog.treemap(view)
	} else {
		err = catalog.list(view)
	}
	if err != nil {
		return err
	}
	return visit.show(screen, view)
}

func (catalog *assetList) tabs(view *catalogView) error {
	selection := catalog.selection()
	selection.Kinds = nil
	kinds, err := catalog.database.AssetFacet(catalog.ctx(), selection, "kind")
	if err != nil {
		return err
	}
	counts := map[string]int{}
	for _, item := range kinds {
		counts[entity.GroupOf(item.Value)] += item.Count
		counts[everyGroup] += item.Count
	}
	view.Total = counts[catalog.group]
	for _, item := range catalogGroups {
		next := catalog.address.clone()
		next.values.Del("page")
		target := next.With("group", map[bool]string{false: item.name}[item.name == everyGroup])
		view.Groups = append(view.Groups, riskGroup{sortLink{Label: item.label, URL: target, Active: item.name == catalog.group}, counts[item.name]})
	}
	return nil
}

func (catalog *assetList) facets(view *catalogView) error {
	for _, field := range store.AssetSchema.Facets() {
		if field.Name == "cluster" && !catalog.cluster.All {
			continue
		}
		selection := catalog.selection()
		selection.Query = catalog.query.Without(field.Name)
		counts, err := catalog.database.AssetFacet(catalog.ctx(), selection, field.Name)
		if err != nil {
			return err
		}
		facet, active := facetView{Field: field.Name, Label: field.Label, Help: field.Help}, 0
		for _, item := range counts {
			choice := facetChoice{
				Label: assetLabel(field.Name, item.Value), Value: item.Value, Count: item.Count, Active: catalog.query.Selected(field.Name, item.Value),
				URL: catalog.with(catalog.query.Toggle(field.Name, item.Value)), Only: catalog.with(catalog.query.Only(field.Name, item.Value)), Exclude: catalog.with(catalog.query.Without(field.Name).Exclude(field.Name, item.Value)),
			}
			if choice.Active {
				active++
			}
			if len(facet.Values) >= facetLimit && !choice.Active {
				facet.Hidden++
				continue
			}
			facet.Values = append(facet.Values, choice)
		}
		if len(counts) > 1 || active > 0 {
			view.Facets = append(view.Facets, facet)
		}
	}
	return nil
}

// sourceColors keep their color, whatever the filters leave over.
var sourceColors = map[string]string{
	string(ownership.SourceManual): "color-1", string(ownership.SourceWorkload): "color-2", string(ownership.SourceNamespace): "color-3", string(ownership.SourceNamespaceOwner): "color-4", string(ownership.SourceUser): "color-5", string(ownership.SourceTable): "color-7", string(ownership.SourceNone): "color-other",
}

func (catalog *assetList) charts(view *catalogView) error {
	width := catalog.contentWidth()
	third := width - cardWidth
	if width >= narrowWidth {
		third = (width-2*gridGap)/3 - cardWidth
	}
	var err error
	if view.Owned, err = catalog.ownedShare(third, catalogDonut); err != nil {
		return err
	}
	sources, err := catalog.database.AssetFacet(catalog.ctx(), catalog.selection(), "owner_source")
	if err != nil {
		return err
	}
	var parts []chart.Part
	for _, item := range sources {
		parts = append(parts, chart.Part{Name: assetLabel("owner_source", item.Value), Value: float64(item.Count), Color: sourceColors[item.Value], Link: catalog.with(catalog.query.Only("owner_source", item.Value))})
	}
	if len(parts) > 0 {
		view.Sources = chart.Donut(third, catalogDonut, "Assets by what decided the owner", "assets", parts)
	}
	teams, err := catalog.database.AssetGroups(catalog.ctx(), catalog.selection(), "team")
	if err != nil {
		return err
	}
	if len(teams) > 0 {
		view.Teams = catalog.teamDonut(teams, third)
	}
	return nil
}

func (catalog *assetList) teamDonut(teams []store.AssetGroup, width int) template.HTML {
	const most = 6
	var parts []chart.Part
	rest, unowned := 0, 0
	for _, item := range teams {
		switch {
		case item.Name == "":
			unowned = item.Assets
		case len(parts) < most:
			parts = append(parts, chart.Part{Name: item.Name, Value: float64(item.Assets), Color: "color-" + strconv.Itoa(len(parts)+1), Link: catalog.with(catalog.query.Only("team", item.Name))})
		default:
			rest += item.Assets
		}
	}
	if rest > 0 {
		parts = append(parts, chart.Part{Name: analytics.Other, Value: float64(rest), Color: "color-7"})
	}
	if unowned > 0 {
		parts = append(parts, chart.Part{Name: "No team", Value: float64(unowned), Color: "color-other", Link: catalog.with(catalog.query.Only("team", ""))})
	}
	return chart.Donut(width, catalogDonut, "Assets by team", "assets", parts)
}

// unread names the kinds that no scan of a selected cluster could read, because
// an empty list would claim that there are none.
func (catalog *assetList) unread(view *catalogView) error {
	for _, item := range catalog.cluster.options {
		if item.ID == "" || !catalog.cluster.All && item.Key != catalog.cluster.Key {
			continue
		}
		observed, err := catalog.database.ObservedKinds(catalog.ctx(), item.ID)
		if err != nil {
			return err
		}
		var missing []string
		for _, kind := range []string{"Namespace", "Deployment", "StatefulSet", "DaemonSet", "CronJob", "Pod", "Service", "Ingress", "ServiceAccount", "Role", "ClusterRole"} {
			if (catalog.group == everyGroup || entity.GroupOf(kind) == catalog.group) && len(observed[kind]) == 0 {
				missing = append(missing, kind)
			}
		}
		if len(missing) > 0 {
			view.Unread = append(view.Unread, item.Name+": "+strings.Join(missing, ", "))
		}
	}
	return nil
}

func (catalog *assetList) list(view *catalogView) error {
	page := store.Page{Sort: catalog.address.Get("sort"), Ascending: catalog.address.Get("dir") == "up", Limit: rowsPerPage}
	if field := store.AssetSchema.Field(page.Sort); field == nil || !field.Sort {
		page.Sort = "risk"
	}
	number, _ := strconv.Atoi(catalog.address.Get("page"))
	number = min(max(number, 1), max(1, (view.Total+rowsPerPage-1)/rowsPerPage))
	page.Offset = (number - 1) * rowsPerPage
	items, err := catalog.database.Assets(catalog.ctx(), catalog.selection(), page)
	if err != nil {
		return err
	}
	for _, item := range []struct{ name, label, class string }{{"risk", "Risk", ""}, {"object", "Asset", ""}, {"cluster", "Cluster", ""}, {"team", "Team", ""}, {"environment", "Environment", ""}, {"findings", "Open findings", "number"}, {"last_seen", "Last seen", ""}} {
		if item.name == "cluster" && !catalog.cluster.All {
			continue
		}
		next := catalog.address.clone()
		next.values.Del("page")
		next.values.Set("sort", item.name)
		next.values.Del("dir")
		link := sortLink{Label: item.label, Class: item.class, Active: item.name == page.Sort}
		if link.Active && !page.Ascending {
			next.values.Set("dir", "up")
		}
		link.URL, link.Rising = next.String(), link.Active && page.Ascending
		view.Columns = append(view.Columns, link)
	}
	for _, item := range items {
		view.Rows = append(view.Rows, catalogRow{catalog.risky(item), catalog.assetURL(item.ID)})
	}
	if len(items) > 0 {
		view.From, view.To = page.Offset+1, page.Offset+len(items)
	}
	if number > 1 {
		view.Previous = catalog.address.With("page", strconv.Itoa(number-1))
	}
	if view.To < view.Total {
		view.Next = catalog.address.With("page", strconv.Itoa(number+1))
	}
	return nil
}

func (catalog *assetList) risky(item store.Entity) riskyAsset {
	return riskyAsset{Entity: item, Score: catalog.assets[item.ID].Score}
}

func (visit *visit) assetURL(id int64) string {
	return visit.link("/catalog/" + strconv.FormatInt(id, 10))
}

func (catalog *assetList) treemap(view *catalogView) error {
	view.By = catalog.address.Get("by")
	if !slices.Contains(groupings, view.By) {
		view.By = "team"
	}
	for _, name := range groupings {
		view.Choices = append(view.Choices, analyticsChoice{name, store.AssetSchema.Field(name).Label, name == view.By})
	}
	for key, values := range catalog.address.values {
		if key != "by" && key != "page" {
			for _, value := range values {
				view.Hidden = append(view.Hidden, hiddenField{key, value})
			}
		}
	}
	groups, err := catalog.database.AssetGroups(catalog.ctx(), catalog.selection(), view.By)
	if err != nil {
		return err
	}
	parts := make([]chart.Part, len(groups))
	for index, item := range groups {
		groups[index].Name = assetLabel(view.By, item.Name)
		color := "color-other"
		if item.Findings > 0 {
			color = "color-" + entity.BandOf(int(math.Round(item.Average))).Name
		}
		parts[index] = chart.Part{Name: groups[index].Name, Value: float64(item.Assets), Color: color, Link: catalog.with(catalog.query.Only(view.By, item.Name))}
	}
	view.Parts = groups
	view.Treemap = chart.Treemap(catalog.listWidth(), catalogTreemap, "Assets by "+strings.ToLower(store.AssetSchema.Field(view.By).Label), parts)
	return nil
}

func (visit *visit) handleAssetSuggest() error {
	field := store.AssetSchema.Field(visit.r.URL.Query().Get("field"))
	if field == nil {
		return store.ErrNotFound
	}
	values := field.Values
	if len(values) == 0 && field.Facet {
		counts, err := visit.database.AssetFacet(visit.ctx(), store.AssetQuery{Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}, field.Name)
		if err != nil {
			return err
		}
		for _, item := range counts {
			values = append(values, item.Value)
		}
	}
	return visit.json(http.StatusOK, suggested(values))
}

// neighbor is an asset that is directly connected.
type neighbor struct {
	store.RelatedAsset
	Text string
	URL  string
}

// relationTexts say what a relation means when read from its start, and from its
// end.
var relationTexts = map[string][2]string{
	store.RelationRunsAs:  {"Runs as", "Gives its identity to"},
	store.RelationUses:    {"Runs the image", "Is run by"},
	store.RelationRunsOn:  {"Runs on", "Hosts"},
	store.RelationServes:  {"Sends traffic to", "Gets traffic from"},
	store.RelationRoutes:  {"Routes to", "Is reached through"},
	store.RelationGranted: {"Has the role", "Is granted to"},
}

type assetControl struct{ Framework, ID, Title, Severity, URL string }

type labelRow struct {
	Name, Value string
	Hidden      bool
}

func labelRows(values map[string]string) []labelRow {
	rows := make([]labelRow, 0, len(values))
	for name, value := range values {
		rows = append(rows, labelRow{name, value, value == entity.Redacted})
	}
	slices.SortFunc(rows, func(left, right labelRow) int { return cmp.Compare(left.Name, right.Name) })
	return rows
}

type assetPage struct {
	framed
	*assetRiskDetail
	Neighbors   []neighbor
	Diagram     template.HTML
	More        int
	Findings    []store.Finding
	Count       int
	Severities  template.HTML
	Exploitable []store.Finding
	Known       int
	KnownURL    string
	Controls    []assetControl
	// Whole is set if the person can open the compliance pages.
	Whole       bool
	Settings    []labelRow
	LabelRows   []labelRow
	Annotations []labelRow
	Suggestion  string
	Reason      string
	Teams       []string
	// Contained leads to what is in a namespace or cluster.
	Contained string
	History   string
}

func (page assetPage) SourceText() string { return ownerSources[page.TeamSource] }

func (page assetPage) StateText() string { return assetStates[page.State] }

func (page assetPage) CriticalityText() string {
	if page.CriticalitySource == string(ownership.SourceTable) {
		return "from the ownership table"
	}
	return "from its label"
}

func (visit *visit) handleAsset() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	detail, err := visit.assetRiskDetail(id)
	if err != nil {
		return err
	}
	detail.Return = visit.assetURL(id)
	view := &assetPage{assetRiskDetail: detail, Whole: visit.access().All, LabelRows: labelRows(detail.Labels), Annotations: labelRows(detail.riskyAsset.Annotations)}
	settings, err := visit.database.Resource(visit.ctx(), detail.ClusterID, detail.Object)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	view.Settings = labelRows(settings)
	switch detail.Kind {
	case entity.KindNamespace:
		view.Contained = "/catalog?" + url.Values{"q": {existingAssets.Where("namespace", detail.Name).String()}, "cluster": {detail.ClusterID}}.Encode()
	case entity.KindCluster:
		view.Contained = "/catalog?" + url.Values{"cluster": {detail.ClusterID}}.Encode()
	}
	view.History = "/changes?" + url.Values{"object": {detail.Object}, "cluster": {detail.ClusterID}, "range": {"1y"}}.Encode()
	if err := errors.Join(visit.neighbors(view), visit.assetFindings(view), visit.assetControls(view)); err != nil {
		return err
	}
	if visit.who.Can(auth.Triage) {
		if view.Teams, err = visit.teamNames(); err != nil {
			return err
		}
		if detail.Team == "" {
			advice, err := visit.ownerAdvice(detail.ClusterID)
			if err != nil {
				return err
			}
			view.Suggestion, view.Reason = advice.suggest(detail.Entity)
		}
	}
	return visit.show(page{name: "asset", menu: "catalog", title: detail.Name, description: detail.Kind + map[bool]string{true: " in the namespace " + detail.Namespace}[detail.Namespace != ""] + " of the cluster " + detail.Cluster + "."}, view)
}

func (visit *visit) neighbors(view *assetPage) error {
	items, err := visit.database.RelatedAssets(visit.ctx(), view.ID, visit.access())
	if err != nil {
		return err
	}
	var before, after []chart.Node
	for _, item := range items {
		text := relationTexts[item.Relation][1]
		if item.Outgoing {
			text = relationTexts[item.Relation][0]
		}
		entry := neighbor{item, text, visit.assetURL(item.ID)}
		view.Neighbors = append(view.Neighbors, entry)
		_, name, _ := strings.Cut(item.Object, "/")
		node := chart.Node{Name: name, Kind: item.Kind, Link: entry.URL}
		switch {
		case item.Outgoing && len(after) < neighborLimit:
			after = append(after, node)
		case !item.Outgoing && len(before) < neighborLimit:
			before = append(before, node)
		default:
			view.More++
		}
	}
	if len(items) > 0 {
		_, name, _ := strings.Cut(view.Object, "/")
		view.Diagram = chart.Relations(max(visit.contentWidth()-cardWidth, 620), "What is connected to "+view.Object, chart.Node{Name: name, Kind: view.Kind}, before, after)
	}
	return nil
}

func (visit *visit) assetFindings(view *assetPage) error {
	selected := store.FindingQuery{Query: openFindings.Where("asset", view.Object), Access: visit.access(), Cluster: view.ClusterID, Now: visit.now}
	var err error
	if view.Findings, _, err = visit.database.Findings(visit.ctx(), selected, store.Page{Sort: "severity", Limit: assetFindings}); err != nil {
		return err
	}
	counts, err := visit.database.FindingFacet(visit.ctx(), selected, "severity")
	if err != nil {
		return err
	}
	var parts []chart.Part
	list := func(narrowed query.Query) string {
		return "/findings?" + url.Values{"q": {narrowed.String()}, "cluster": {view.ClusterID}}.Encode()
	}
	for _, item := range counts {
		view.Count += item.Count
		parts = append(parts, chart.Part{Name: capitalize(item.Value), Value: float64(item.Count), Color: "color-" + item.Value, Link: list(selected.Query.Where("severity", item.Value))})
	}
	if len(parts) > 0 {
		width := visit.contentWidth() - cardWidth
		if visit.contentWidth() >= narrowWidth {
			width = 380 - cardWidth
		}
		view.Severities = chart.Donut(width, 200, "Open findings by severity", "findings", parts)
	}
	selected.Query = selected.Query.Where("source", store.SourceVulnerability)
	view.KnownURL = list(selected.Query)
	if view.Known, err = visit.database.CountFindings(visit.ctx(), selected); err != nil || view.Known == 0 {
		return err
	}
	view.Exploitable, _, err = visit.database.Findings(visit.ctx(), selected, store.Page{Sort: "risk", Limit: assetFindings})
	return err
}

// assetControls lists the controls that fail because of this asset, among other
// ones.
func (visit *visit) assetControls(view *assetPage) error {
	if !visit.access().All {
		return nil
	}
	rules, err := visit.database.RuleCounts(visit.ctx(), store.FindingQuery{Query: openFindings.Where("asset", view.Object).Where("source", store.SourcePosture), Access: visit.access(), Cluster: view.ClusterID, Now: visit.now})
	if err != nil || len(rules) == 0 {
		return err
	}
	broken := map[string]bool{}
	for _, item := range rules {
		broken[item.Rule] = true
	}
	frameworks, err := visit.frameworks()
	if err != nil {
		return err
	}
	scans, err := visit.database.Scans(visit.ctx(), store.ScanFilter{Clusters: []string{view.ClusterID}, Statuses: []string{store.ScanSucceeded}, Limit: 1})
	if err != nil || len(scans) == 0 {
		return err
	}
	selected, _ := compliance.Select(frameworks, scans[0].Kubernetes)
	for _, framework := range selected {
		for _, section := range framework.Sections {
			for _, control := range section.Controls {
				if !slices.ContainsFunc(slices.Concat(control.Rules, control.Partial), func(rule string) bool { return broken[rule] }) {
					continue
				}
				view.Controls = append(view.Controls, assetControl{Framework: framework.Name, ID: control.ID, Title: control.Title, Severity: control.Severity,
					URL: "/compliance/" + framework.ID + "?" + url.Values{"cluster": {view.ClusterID}, "result": {compliance.Failed}}.Encode() + "#controls"})
			}
		}
	}
	return nil
}

// ShownControls keeps the page short. The rest is in a closed part.
func (page assetPage) ShownControls() []assetControl {
	return page.Controls[:min(len(page.Controls), controlLimit)]
}

func (page assetPage) OtherControls() []assetControl {
	return page.Controls[min(len(page.Controls), controlLimit):]
}

// teamNames lists every team that the person can see, for the owner field.
func (visit *visit) teamNames() ([]string, error) {
	groups, err := visit.database.AssetGroups(visit.ctx(), store.AssetQuery{Query: existingAssets, Access: visit.access(), Now: visit.now}, "team")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, item := range groups {
		if item.Name != "" {
			names = append(names, item.Name)
		}
	}
	if visit.access().All {
		teams, err := visit.database.Teams(visit.ctx())
		if err != nil {
			return nil, err
		}
		for _, item := range teams {
			names = append(names, item.Name)
		}
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

// setOwner stores who owns an asset, and what follows from it.
func (visit *visit) setOwner(id int64, version int, team, note string) error {
	switch {
	case len(team) > longestTeam:
		return refuse(http.StatusBadRequest, "The team can have at most %d characters.", longestTeam)
	case len(note) > longestNote:
		return refuse(http.StatusBadRequest, "The note can have at most %d characters.", longestNote)
	case strings.ContainsFunc(team, func(character rune) bool { return character < ' ' }):
		return refuse(http.StatusBadRequest, "The team must be one line of text.")
	}
	asset, err := visit.database.Asset(visit.ctx(), id, visit.who.Access(auth.Triage))
	if err != nil {
		return err
	}
	changes := store.Changes{"resource": set(asset.Object), "clusters": set([]string{asset.Cluster}), "teams": changed(asset.Owner, team)}
	return visit.change("asset", strconv.FormatInt(id, 10), changes, func(tx *store.Tx) error {
		if err := tx.SetOwner(id, version, team, note, visit.who.Actor.Name); err != nil {
			return err
		}
		if err := entity.Assign(tx, asset.ClusterID); err != nil {
			return err
		}
		// Automation rules can use the team.
		return work.Refresh(tx)
	})
}

func (visit *visit) handleSetOwner() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, err := strconv.Atoi(visit.form("version"))
	if err != nil {
		return refuse(http.StatusBadRequest, "The version is missing.")
	}
	if err := visit.setOwner(id, version, visit.form("team"), visit.form("note")); err != nil {
		return err
	}
	return visit.back("/catalog", "changed", 0)
}

// catalogRoutes are the addresses of the catalog for programs.
var catalogRoutes = []route{
	{http.MethodGet, "assets", auth.View, "", (*visit).apiAssets},
	{http.MethodGet, "assets/{id}", auth.View, "", (*visit).apiAsset},
	{http.MethodPut, "assets/{id}/owner", auth.Triage, "asset.own", (*visit).apiSetOwner},
	{http.MethodGet, "ownership", auth.Administer, "", (*visit).apiOwnership},
	{http.MethodPut, "ownership/labels", auth.Administer, "ownership.labels", (*visit).apiOwnerLabels},
	{http.MethodPost, "ownership/table/preview", auth.Administer, "", (*visit).apiPreviewTable},
	{http.MethodPut, "ownership/table", auth.Administer, "ownership.apply", (*visit).apiReplaceTable},
	{http.MethodDelete, "ownership/table", auth.Administer, "ownership.remove", (*visit).apiRemoveTable},
}

// assetResult is an asset for programs.
type assetResult struct {
	riskResult
	// The rest is only in the answer for one asset.
	Labels      map[string]string    `json:"labels,omitempty"`
	Annotations map[string]string    `json:"annotations,omitempty"`
	Settings    map[string]string    `json:"settings,omitempty"`
	Related     []store.RelatedAsset `json:"related,omitempty"`
}

func (visit *visit) apiAssets() error {
	if err := visit.known("q", "sort", "order", "group", "limit", "cursor"); err != nil {
		return err
	}
	values := visit.r.URL.Query()
	if field := store.AssetSchema.Field(values.Get("sort")); values.Get("sort") != "" && (field == nil || !field.Sort) {
		return refuse(http.StatusBadRequest, "The assets cannot be sorted by %q.", values.Get("sort"))
	}
	if !slices.Contains([]string{"", "asc", "desc"}, values.Get("order")) {
		return refuse(http.StatusBadRequest, "The order is asc or desc.")
	}
	size, err := visit.pageSize()
	if err != nil {
		return err
	}
	offset, err := visit.numberCursor()
	if err != nil {
		return err
	}
	catalog, err := visit.catalog()
	if errors.Is(err, store.ErrNotFound) {
		return refuse(http.StatusBadRequest, "The group %q does not exist.", values.Get("group"))
	}
	if err != nil {
		return err
	}
	if catalog.problem != nil {
		return catalog.problem
	}
	items, err := visit.database.Assets(visit.ctx(), catalog.selection(), store.Page{Sort: values.Get("sort"), Ascending: values.Get("order") == "asc", Limit: size + 1, Offset: int(offset)})
	if err != nil {
		return err
	}
	next := ""
	if len(items) > size {
		items, next = items[:size], strconv.FormatInt(offset+int64(size), 10)
	}
	results := make([]assetResult, len(items))
	for index, item := range items {
		results[index] = assetResult{riskResult: catalog.risky(item).result()}
	}
	return visit.json(http.StatusOK, list{Data: results, Next: next})
}

func (visit *visit) apiAsset() error {
	if err := visit.known(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	return visit.sendAsset(id)
}

func (visit *visit) sendAsset(id int64) error {
	asset, err := visit.riskyAsset(id, visit.access())
	if err != nil {
		return err
	}
	result := assetResult{riskResult: asset.result(), Labels: asset.Labels, Annotations: asset.Annotations}
	if result.Related, err = visit.database.RelatedAssets(visit.ctx(), id, visit.access()); err != nil {
		return err
	}
	if result.Settings, err = visit.database.Resource(visit.ctx(), asset.ClusterID, asset.Object); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	visit.w.Header().Set("ETag", etag(asset.Version))
	return visit.json(http.StatusOK, result)
}

func (visit *visit) apiSetOwner() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	var sent struct {
		Team *string `json:"team"`
		Note string  `json:"note"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	if sent.Team == nil {
		return refuse(http.StatusBadRequest, "The field team is missing. An empty text leaves the decision to the labels.")
	}
	if err := visit.setOwner(id, version, strings.TrimSpace(*sent.Team), strings.TrimSpace(sent.Note)); err != nil {
		return err
	}
	asset, err := visit.database.Asset(visit.ctx(), id, visit.access())
	if errors.Is(err, store.ErrNotFound) {
		// The new team is outside of what this person can see.
		visit.w.WriteHeader(http.StatusNoContent)
		return nil
	}
	if err != nil {
		return err
	}
	return visit.sendAsset(asset.ID)
}

// advice suggests owners from the neighbors of an asset.
type advice struct {
	namespaces map[string]map[string]int
	totals     map[string]int
}

// ownerAdvice counts the teams of the visible workloads in each namespace.
func (visit *visit) ownerAdvice(cluster string) (advice, error) {
	result := advice{map[string]map[string]int{}, map[string]int{}}
	items, err := visit.database.Entities(visit.ctx(), store.EntityFilter{Access: visit.access(), Cluster: cluster})
	if err != nil {
		return result, err
	}
	result.add(items)
	return result, nil
}

func (advice advice) add(items []store.Entity) {
	for _, item := range items {
		if entity.GroupOf(item.Kind) != entity.GroupWorkloads || item.Team == "" {
			continue
		}
		key := item.ClusterID + "/" + item.Namespace
		if advice.namespaces[key] == nil {
			advice.namespaces[key] = map[string]int{}
		}
		advice.namespaces[key][item.Team]++
		advice.totals[key]++
	}
}

// suggest names the team that owns most of the namespace. Without a majority it
// stays silent.
func (advice advice) suggest(item store.Entity) (team, reason string) {
	key := item.ClusterID + "/" + item.Namespace
	for name, count := range advice.namespaces[key] {
		if 2*count > advice.totals[key] {
			return name, fmt.Sprintf("%d of %s with an owner in %s belong to %s.", count, plural(advice.totals[key], "workload"), item.Namespace, name)
		}
	}
	return "", ""
}
