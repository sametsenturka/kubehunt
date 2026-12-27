package web

import (
	"cmp"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/entity"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

const (
	riskDays = 30
	// riskDots is how many assets the scatter chart shows. More would only
	// cover each other.
	riskDots = 200
	// suggestionLimit is how many suggestions the page shows at once.
	suggestionLimit = 3
	reasonLimit     = 20
	pathLimit       = 5
	longestNote     = 500
)

// The importance of an asset, for the filter.
const (
	assetCritical  = "critical"
	assetSuggested = "suggested"
	assetOther     = "other"
)

// everyGroup shows all kinds in one list.
const everyGroup = "all"

var riskGroups = []struct{ name, label string }{
	{entity.GroupWorkloads, "Workloads"}, {entity.GroupIdentities, "Identities"}, {entity.GroupNamespaces, "Namespaces"}, {entity.GroupImages, "Images"}, {entity.GroupNodes, "Nodes"}, {everyGroup, "All"},
}

func inRiskGroups(kind string) bool {
	return slices.ContainsFunc(riskGroups, func(item struct{ name, label string }) bool { return item.name == entity.GroupOf(kind) })
}

var assetLabels = map[string]string{assetCritical: "Critical asset", assetSuggested: "Suggested", assetOther: "Not marked"}

// riskyAsset is an entity with its score.
type riskyAsset struct {
	store.Entity
	Score entity.Score
	URL   string
	Open  bool
	Spark template.HTML
	// Change is the difference to the score 30 days ago.
	Change *int
}

func (asset riskyAsset) Band() entity.Band { return entity.BandOf(asset.Score.Value) }

// Partial says that the real score can be higher.
func (asset riskyAsset) Partial() bool { return len(asset.Missing) > 0 }

func (asset riskyAsset) Suggested() bool { return entity.Candidate(asset.Entity) }

func (asset riskyAsset) importance() string {
	switch {
	case asset.Critical():
		return assetCritical
	case asset.Suggested():
		return assetSuggested
	}
	return assetOther
}

// Words is the score as people read it.
func (asset riskyAsset) Words() string {
	if asset.Partial() {
		return "at least " + strconv.Itoa(asset.Score.Value)
	}
	return strconv.Itoa(asset.Score.Value)
}

// riskyAssets returns the entities that the person can see, the riskiest first.
func (visit *visit) riskyAssets(filter store.EntityFilter) ([]riskyAsset, error) {
	items, err := visit.database.Entities(visit.ctx(), filter)
	if err != nil {
		return nil, err
	}
	findings, err := visit.database.EntityFindings(visit.ctx(), filter)
	if err != nil {
		return nil, err
	}
	assets := make([]riskyAsset, len(items))
	for index, item := range items {
		assets[index] = riskyAsset{Entity: item, Score: entity.Calculate(findings[item.ID], item.Critical())}
	}
	slices.SortStableFunc(assets, func(left, right riskyAsset) int {
		return cmp.Or(cmp.Compare(right.Score.Value, left.Score.Value), cmp.Compare(right.Score.Findings, left.Score.Findings), cmp.Compare(left.Object, right.Object), cmp.Compare(left.Cluster, right.Cluster))
	})
	return assets, nil
}

func (visit *visit) entityFilter() store.EntityFilter {
	return store.EntityFilter{Access: visit.access(), Cluster: visit.cluster.filter()}
}

// riskyAsset returns one asset with its labels, or not found if the person cannot
// see it. It can also be one that is gone.
func (visit *visit) riskyAsset(id int64, access store.Access) (riskyAsset, error) {
	item, err := visit.database.Asset(visit.ctx(), id, access)
	if err != nil {
		return riskyAsset{}, err
	}
	findings, err := visit.database.EntityFindings(visit.ctx(), store.EntityFilter{Access: access, ID: id})
	if err != nil {
		return riskyAsset{}, err
	}
	return riskyAsset{Entity: item, Score: entity.Calculate(findings[id], item.Critical())}, nil
}

// riskTrend is the score of an asset on each of the last days.
type riskTrend struct {
	Days   []time.Time
	Points []*float64
	Notes  []string
	Known  int
}

func newRiskTrend(scores []store.EntityScore, now time.Time) riskTrend {
	today := now.UTC().Truncate(24 * time.Hour)
	var trend riskTrend
	next, model := 0, ""
	var last *float64
	for step := range riskDays {
		day := today.AddDate(0, 0, step+1-riskDays)
		note := ""
		for ; next < len(scores) && !scores[next].Day.After(day); next++ {
			value := float64(scores[next].Score)
			last = &value
			if model != "" && model != scores[next].Model {
				note = "New score model " + scores[next].Model
			}
			model = scores[next].Model
		}
		if last != nil {
			trend.Known++
		}
		trend.Days, trend.Points, trend.Notes = append(trend.Days, day), append(trend.Points, last), append(trend.Notes, note)
	}
	return trend
}

// change is the difference between the two ends, if both are known.
func (trend riskTrend) change() *int {
	first, last := trend.Points[0], trend.Points[len(trend.Points)-1]
	if first == nil || last == nil {
		return nil
	}
	change := int(*last - *first)
	return &change
}

func (visit *visit) riskTrends(ids []int64) (map[int64]riskTrend, error) {
	scores, err := visit.database.EntityScores(visit.ctx(), ids, visit.now.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1-riskDays))
	if err != nil {
		return nil, err
	}
	trends := map[int64]riskTrend{}
	for id, items := range scores {
		trends[id] = newRiskTrend(items, visit.now)
	}
	return trends, nil
}

type assetRiskPage struct {
	framed
	listing
	Rows        []riskyAsset
	Donut       template.HTML
	Scatter     template.HTML
	Dots        int
	Suggestions []riskyAsset
	// More is the number of suggestions that are not shown.
	More         int
	AllSuggested string
	Critical     int
	AllCritical  string
	Unassessed   []string
	Model        string
	Trends       bool
	Detail       *assetRiskDetail
	// Return is where a decision leads back to.
	Return string
	Groups []riskGroup
	// Known is false before the first scan, and Workloads if the list has none.
	Known, Workloads bool
}

type riskGroup struct {
	sortLink
	Count int
}

func (visit *visit) handleAssetRisk() error {
	address := parseQuery("/asset-risk", visit.r.URL.Query(), "group", "q", "band", "kind", "namespace", "team", "importance", "sort", "page", "open", "cluster")
	open := address.Get("open")
	part := visit.r.Header.Get("X-Kubehunt-Part") == "detail"
	if part && open == "" {
		// The person closed the panel.
		visit.w.WriteHeader(http.StatusOK)
		return nil
	}
	var detail *assetRiskDetail
	if open != "" {
		id, err := strconv.ParseInt(open, 10, 64)
		if err != nil {
			return store.ErrNotFound
		}
		if detail, err = visit.assetRiskDetail(id); err != nil {
			return err
		}
		detail.Close, detail.Return = address.With("open", ""), address.String()
	}
	if part {
		return visit.fragment("asset-risk-detail", detail)
	}
	assets, err := visit.riskyAssets(visit.entityFilter())
	if err != nil {
		return err
	}
	// The catalog has more kinds than this page.
	assets = slices.DeleteFunc(assets, func(asset riskyAsset) bool { return !inRiskGroups(asset.Kind) })
	group := cmp.Or(address.Get("group"), entity.GroupWorkloads)
	view := &assetRiskPage{Known: len(assets) > 0, Workloads: group == entity.GroupWorkloads || group == everyGroup, Detail: detail, Model: entity.Model, Trends: visit.access().All, Return: address.With("open", ""), AllSuggested: visit.link("/asset-risk", "group", everyGroup, "importance", assetSuggested), AllCritical: visit.link("/asset-risk", "group", everyGroup, "importance", assetCritical)}
	counts := map[string]int{}
	for index := range assets {
		assets[index].URL, assets[index].Open = address.With("open", strconv.FormatInt(assets[index].ID, 10)), detail != nil && detail.ID == assets[index].ID
		counts[entity.GroupOf(assets[index].Kind)]++
		counts[everyGroup]++
		switch assets[index].importance() {
		case assetCritical:
			view.Critical++
		case assetSuggested:
			if len(view.Suggestions) < suggestionLimit {
				view.Suggestions = append(view.Suggestions, assets[index])
			} else {
				view.More++
			}
		}
	}
	for _, item := range riskGroups {
		// The other filters often match nothing in another group.
		target := visit.link("/asset-risk", "group", item.name)
		view.Groups = append(view.Groups, riskGroup{sortLink{Label: item.label, URL: target, Active: item.name == group}, counts[item.name]})
	}
	if group != everyGroup {
		assets = slices.DeleteFunc(assets, func(asset riskyAsset) bool { return entity.GroupOf(asset.Kind) != group })
	}
	view.listing = riskListing(address, assets, visit.cluster.All, view.Workloads)
	if view.Rows, err = visit.riskRows(assets, view.rows, view.Trends); err != nil {
		return err
	}
	scans, err := visit.lastScans()
	if err != nil {
		return err
	}
	for _, scan := range scans {
		if !slices.Contains(scan.Modules, imageModule) {
			view.Unassessed = append(view.Unassessed, scan.Cluster)
		}
	}
	shown := make([]riskyAsset, len(view.all))
	for index, row := range view.all {
		shown[index] = assets[row]
	}
	view.draw(address, shown, visit.contentWidth())
	return visit.show(page{name: "asset-risk", title: "Asset risk", description: "Where open findings add up: workloads, identities, namespaces, images, and nodes."}, view)
}

func riskListing(address pageQuery, assets []riskyAsset, clusters, workloads bool) listing {
	byScore := func(left, right int) int { return cmp.Compare(left, right) }
	reachable := func(row int) int {
		if value := assets[row].Reachable; value != nil {
			return *value
		}
		return -1
	}
	columns := []column{
		{"score", "Score", "", byScore},
		{"name", "Asset", "", func(left, right int) int {
			return cmp.Or(cmp.Compare(assets[left].Object, assets[right].Object), byScore(left, right))
		}},
	}
	if clusters {
		columns = append(columns, column{"", "Cluster", "", nil})
	}
	columns = append(columns,
		column{"", "Last 30 days", "", nil},
		column{"findings", "Open findings", "number", func(left, right int) int {
			return cmp.Or(cmp.Compare(assets[right].Score.Findings, assets[left].Score.Findings), byScore(left, right))
		}},
	)
	if workloads {
		columns = append(columns, column{"reach", "Can reach", "number", func(left, right int) int {
			return cmp.Or(cmp.Compare(reachable(right), reachable(left)), byScore(left, right))
		}})
	}
	columns = append(columns,
		column{"team", "Team", "", func(left, right int) int {
			return cmp.Or(cmp.Compare(assets[left].Team, assets[right].Team), byScore(left, right))
		}},
	)
	return newListing(address, len(assets), func(row int) string {
		return assets[row].Object + "\n" + assets[row].Team
	}, []dimension{
		{key: "band", name: "Score", values: func(row int) []string { return []string{assets[row].Band().Name} }, label: capitalize, rank: severityRank},
		{key: "importance", name: "Importance", values: func(row int) []string { return []string{assets[row].importance()} }, label: func(value string) string { return cmp.Or(assetLabels[value], value) }},
		{key: "kind", name: "Kind", values: func(row int) []string { return []string{assets[row].Kind} }},
		{key: "namespace", name: "Namespace", values: func(row int) []string { return []string{namespaceValue(assets[row].Namespace)} }},
		{key: "team", name: "Team", values: func(row int) []string { return []string{cmp.Or(assets[row].Team, "No team")} }},
	}, columns)
}

// riskRows adds the trends to the rows of a page.
func (visit *visit) riskRows(assets []riskyAsset, rows []int, trends bool) ([]riskyAsset, error) {
	result := make([]riskyAsset, len(rows))
	ids := make([]int64, len(rows))
	for index, row := range rows {
		result[index], ids[index] = assets[row], assets[row].ID
	}
	if !trends {
		return result, nil
	}
	known, err := visit.riskTrends(ids)
	if err != nil {
		return nil, err
	}
	for index := range result {
		if trend, found := known[result[index].ID]; found {
			result[index].Spark, result[index].Change = chart.Spark(trend.Points, 120, 28), trend.change()
		}
	}
	return result, nil
}

func (page *assetRiskPage) draw(address pageQuery, assets []riskyAsset, width int) {
	bands, clear := map[string]int{}, 0
	var dots []chart.Dot
	for _, asset := range assets {
		if asset.Score.Value == 0 {
			clear++
		} else {
			bands[asset.Band().Name]++
		}
		if asset.Reachable != nil && asset.Score.Value > 0 && len(dots) < riskDots {
			dots = append(dots, chart.Dot{Name: asset.Object, X: float64(*asset.Reachable), Y: float64(asset.Score.Value), Link: asset.URL})
		}
	}
	var parts []chart.Part
	for _, band := range entity.Bands {
		if count := bands[band.Name]; count > 0 {
			parts = append(parts, chart.Part{Name: band.Label, Value: float64(count), Color: "color-" + band.Name, Link: address.With("band", band.Name)})
		}
	}
	if clear > 0 {
		parts = append(parts, chart.Part{Name: "Score 0", Value: float64(clear), Color: "color-other"})
	}
	side, wide := width-cardWidth, width-cardWidth
	if width >= narrowWidth {
		side, wide = 380-cardWidth, width-380-gridGap-cardWidth
	}
	height := 240
	if side < 340 {
		height = 170
	}
	if len(parts) > 0 {
		page.Donut = chart.Donut(side, height, "Assets by score", "assets", parts)
	}
	if page.Dots = len(dots); page.Dots > 0 {
		page.Scatter = chart.Scatter(wide, 260, "Score and reachable workloads of each workload", "Reachable workloads", "Score", dots)
	}
}

// riskReason is a root cause in the panel of an asset.
type riskReason struct {
	entity.Contribution
	URL string
}

type assetRiskDetail struct {
	riskyAsset
	Reasons []riskReason
	// More is the number of causes that are not listed, and Rest their points.
	More    int
	Rest    float64
	Paths   []riskReason
	Trend   template.HTML
	Table   dayTable
	Trends  bool
	Changes []changeRow
	Cases   []store.Case
	// All lists every open finding on the asset.
	All       string
	Close     string
	Return    string
	Decide    bool
	CSRFToken string
	// Notes says on which days the score model changed.
	Notes []string
}

func (visit *visit) assetRiskDetail(id int64) (*assetRiskDetail, error) {
	asset, err := visit.riskyAsset(id, visit.access())
	if err != nil {
		return nil, err
	}
	detail := &assetRiskDetail{riskyAsset: asset, Trends: visit.access().All, Decide: visit.who.Can(auth.Triage), CSRFToken: visit.who.CSRF,
		All: "/findings?" + url.Values{"q": {openFindings.Where("asset", asset.Object).String()}, "cluster": {asset.ClusterID}}.Encode()}
	for _, item := range asset.Score.Contributions {
		reason := riskReason{item, "/findings?" + url.Values{"open": {item.ID}, "cluster": {asset.ClusterID}}.Encode()}
		if len(detail.Reasons) < reasonLimit {
			detail.Reasons = append(detail.Reasons, reason)
		} else {
			detail.More++
			detail.Rest += item.Points
		}
		if item.Source == store.SourcePath && len(detail.Paths) < pathLimit {
			detail.Paths = append(detail.Paths, reason)
		}
	}
	if detail.Trends {
		trends, err := visit.riskTrends([]int64{id})
		if err != nil {
			return nil, err
		}
		if trend := trends[id]; trend.Known > 1 {
			drawing := chart.Time{Width: min(visit.contentWidth(), 560) - 48, Height: 150, Summary: "Score on each day", Display: "line", Starts: trend.Days, Maximum: 100, Notes: trend.Notes, Lines: []chart.Line{{Name: "Score", Color: "color-1", Points: trend.Points}}}
			for step, note := range trend.Notes {
				if note != "" {
					detail.Notes = append(detail.Notes, note+" since "+trend.Days[step].Format("2 Jan 2006"))
				}
			}
			detail.Trend, detail.Table = chart.Timeline(drawing), newDayTable(drawing)
		}
	}
	changes, err := visit.database.ResourceChanges(visit.ctx(), store.ChangeFilter{Access: visit.access(), Cluster: asset.ClusterID, Object: asset.Object, Limit: relatedLimit})
	if err != nil {
		return nil, err
	}
	detail.Changes = visit.changeRows(changes)
	detail.Cases, err = visit.database.Cases(visit.ctx(), store.CaseFilter{Access: visit.caseAccess(auth.View), Entity: id, Limit: relatedLimit})
	return detail, err
}

// decideAsset stores what a person says about the importance of an asset.
func (visit *visit) decideAsset(id int64, version int, decision, note string) error {
	if !slices.Contains([]string{store.MarkCritical, store.MarkRejected, ""}, decision) {
		return refuse(http.StatusBadRequest, "The decision is critical, rejected, or empty.")
	}
	if len(note) > longestNote {
		return refuse(http.StatusBadRequest, "The note can have at most %d characters.", longestNote)
	}
	asset, err := visit.riskyAsset(id, visit.who.Access(auth.Triage))
	if err != nil {
		return err
	}
	changes := store.Changes{"resource": set(asset.Object), "clusters": set([]string{asset.Cluster}), "status": changed(asset.Mark, decision)}
	return visit.change("asset", strconv.FormatInt(id, 10), changes, func(tx *store.Tx) error {
		if err := tx.MarkEntity(id, version, decision, note, visit.who.Actor.Name); err != nil {
			return err
		}
		if err := tx.RefreshCriticalAssets(asset.ClusterID); err != nil {
			return err
		}
		// Automation rules can use the mark.
		return work.Refresh(tx)
	})
}

func (visit *visit) handleDecideAsset() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, err := strconv.Atoi(visit.form("version"))
	if err != nil {
		return refuse(http.StatusBadRequest, "The version is missing.")
	}
	if err := visit.decideAsset(id, version, visit.form("decision"), visit.form("note")); err != nil {
		return err
	}
	return visit.back("/asset-risk", "changed", 0)
}

// assetRiskRoutes are the addresses for the risk of assets.
var assetRiskRoutes = []route{
	{http.MethodGet, "asset-risk", auth.View, "", (*visit).apiAssetRisks},
	{http.MethodGet, "asset-risk/{id}", auth.View, "", (*visit).apiAssetRisk},
	{http.MethodPut, "asset-risk/{id}/decision", auth.Triage, "asset.decide", (*visit).apiDecideAsset},
}

// riskResult is an asset for programs.
type riskResult struct {
	store.Entity
	Critical  bool   `json:"critical_asset"`
	Suggested bool   `json:"suggested_critical"`
	Score     int    `json:"score"`
	Partial   bool   `json:"score_is_minimum"`
	Unmuted   int    `json:"score_if_not_muted"`
	Band      string `json:"band"`
	Model     string `json:"model"`
	Findings  int    `json:"open_findings"`
	Muted     int    `json:"muted_findings"`
	// Reasons are only in the answer for one asset.
	Reasons []riskPart `json:"contributions,omitempty"`
	Bonus   *float64   `json:"critical_asset_points,omitempty"`
}

type riskPart struct {
	Finding  string  `json:"finding_id"`
	Source   string  `json:"source"`
	Rule     string  `json:"rule"`
	Title    string  `json:"title"`
	Severity string  `json:"severity"`
	Count    int     `json:"findings"`
	Points   float64 `json:"points"`
}

func (asset riskyAsset) result() riskResult {
	return riskResult{Entity: asset.Entity, Critical: asset.Critical(), Suggested: asset.Suggested(), Score: asset.Score.Value, Partial: asset.Partial(), Unmuted: asset.Score.Unmuted, Band: asset.Band().Name, Model: entity.Model, Findings: asset.Score.Findings, Muted: asset.Score.Muted}
}

func (visit *visit) apiAssetRisks() error {
	if err := visit.known("band", "kind", "namespace", "importance", "limit", "cursor"); err != nil {
		return err
	}
	size, err := visit.pageSize()
	if err != nil {
		return err
	}
	offset, err := visit.numberCursor()
	if err != nil {
		return err
	}
	values := visit.r.URL.Query()
	for name, allowed := range map[string][]string{
		"band":       {string(domain.SeverityCritical), string(domain.SeverityHigh), string(domain.SeverityMedium), string(domain.SeverityLow)},
		"kind":       entity.Kinds(),
		"importance": {assetCritical, assetSuggested, assetOther},
	} {
		for _, value := range values[name] {
			if !slices.Contains(allowed, value) {
				return refuse(http.StatusBadRequest, "The parameter %q can be %s.", name, strings.Join(allowed, ", "))
			}
		}
	}
	assets, err := visit.riskyAssets(visit.entityFilter())
	if err != nil {
		return err
	}
	matches := func(name, value string) bool { return len(values[name]) == 0 || slices.Contains(values[name], value) }
	assets = slices.DeleteFunc(assets, func(asset riskyAsset) bool {
		return !matches("band", asset.Band().Name) || !matches("kind", asset.Kind) || !matches("namespace", asset.Namespace) || !matches("importance", asset.importance())
	})
	start := min(int(offset), len(assets))
	end := min(start+size, len(assets))
	results := []riskResult{}
	for _, asset := range assets[start:end] {
		results = append(results, asset.result())
	}
	answer := list{Data: results}
	if end < len(assets) {
		answer.Next = strconv.Itoa(end)
	}
	return visit.json(http.StatusOK, answer)
}

func (visit *visit) apiAssetRisk() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.known(); err != nil {
		return err
	}
	return visit.sendAssetRisk(id)
}

func (visit *visit) sendAssetRisk(id int64) error {
	asset, err := visit.riskyAsset(id, visit.access())
	if err != nil {
		return err
	}
	result := asset.result()
	bonus := hundredth(asset.Score.Bonus)
	result.Bonus = &bonus
	for _, item := range asset.Score.Contributions {
		result.Reasons = append(result.Reasons, riskPart{item.ID, item.Source, item.Rule, item.Title, item.Severity, item.Count, hundredth(item.Points)})
	}
	visit.w.Header().Set("ETag", etag(asset.Version))
	return visit.json(http.StatusOK, result)
}

func (visit *visit) apiDecideAsset() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	var sent struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	if err := visit.decideAsset(id, version, sent.Decision, strings.TrimSpace(sent.Note)); err != nil {
		return err
	}
	return visit.sendAssetRisk(id)
}

// points writes a contribution.
func points(value float64) string {
	if value > 0 && value < 0.05 {
		return "< 0.1"
	}
	return fmt.Sprintf("+%.1f", value)
}

func hundredth(value float64) float64 { return math.Round(value*100) / 100 }

func signed(value int) string {
	if value == 0 {
		return "0"
	}
	return fmt.Sprintf("%+d", value)
}
