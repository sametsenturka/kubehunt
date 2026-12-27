package web

import (
	"cmp"
	"errors"
	"html/template"
	"math"
	"slices"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/dashboard"
	"github.com/sametsenturka/kubehunt/internal/entity"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

const (
	targetDays     = 30
	candidateLimit = 15
)

// teamCharts is on the teams page. The share of assets without an owner is a
// number about a whole cluster.
var teamCharts = dashboard.Definition{Title: "Teams", Range: "30d", Widgets: []dashboard.Widget{
	{ID: "unowned", Type: dashboard.TypeTime, Title: "Assets without an owner", Metrics: []string{"unowned"}, Display: "line", Width: 4, Height: 4},
}}

type teamRow struct {
	Name, URL        string
	Assets, Critical int
	CriticalURL      string
	Highest          entity.Band
	Score            int
	Open             int
	OpenURL          string
	Bar              []severityPart
	OnTime           string
	Members          int
}

type severityPart struct {
	Severity string
	Count    int
	At, Wide float64
}

// ownerCandidate is a workload that nobody owns, with an advice.
type ownerCandidate struct {
	catalogRow
	Suggestion, Reason string
}

type teamsView struct {
	framed
	Known      bool
	Teams      []teamRow
	Unowned    teamRow
	Owned      *ownedShare
	Donut      template.HTML
	Trend      *boardWidget
	Candidates []ownerCandidate
	More       int
	AllUnowned string
	Names      []string
	Whole      bool
}

func (visit *visit) handleTeamsWidget() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	return visit.sendWidget(teamCharts, "/teams")
}

func (visit *visit) handleTeams() error {
	assets, err := visit.catalog()
	if err != nil {
		return err
	}
	assets.address, assets.query, assets.problem, assets.group = parseQuery("/catalog", nil), existingAssets, nil, everyGroup
	view := &teamsView{Known: len(assets.assets) > 0, Whole: visit.access().All}
	screen := page{name: "teams", title: "Teams", description: "What each team owns, and what it has to fix."}
	if !view.Known {
		return visit.show(screen, view)
	}
	third := visit.contentWidth() - cardWidth
	if visit.contentWidth() >= narrowWidth {
		third = (visit.contentWidth()-2*gridGap)/3 - cardWidth
	}
	if view.Owned, err = assets.ownedShare(third, catalogDonut); err != nil {
		return err
	}
	if err := errors.Join(visit.teamRows(assets, view, third), visit.ownerCandidates(assets, view)); err != nil {
		return err
	}
	if view.Whole {
		renderer, err := visit.renderer(analytics.NewSpan(teamCharts.Range, visit.now), false, query.Query{})
		if err != nil {
			return err
		}
		trend := visit.boardWidget(renderer, teamCharts.Widgets[0], boardFrame{address: pageQuery{path: "/teams"}, span: renderer.Span}, visit.contentWidth())
		view.Trend = &trend
	}
	if visit.who.Can(auth.Triage) {
		if view.Names, err = visit.teamNames(); err != nil {
			return err
		}
	}
	return visit.show(screen, view)
}

func percentage(part, whole int) float64 {
	return math.Round(float64(part)*10000/float64(whole)) / 100
}

func (visit *visit) teamRows(assets *assetList, view *teamsView, width int) error {
	groups, err := visit.database.AssetGroups(visit.ctx(), assets.selection(), "team")
	if err != nil {
		return err
	}
	rows := map[string]*teamRow{}
	row := func(team string) *teamRow {
		if rows[team] == nil {
			rows[team] = &teamRow{Name: team, URL: assets.with(existingAssets.Where("team", team)), OnTime: "–", OpenURL: visit.link("/findings", "q", openFindings.Where("team", team).String()),
				CriticalURL: assets.with(existingAssets.Where("team", team).Where("critical_asset", "yes"))}
		}
		return rows[team]
	}
	for _, item := range groups {
		team := row(item.Name)
		team.Assets, team.Score, team.Highest = item.Assets, item.Highest, entity.BandOf(item.Highest)
	}
	for _, item := range assets.assets {
		if item.Critical() {
			row(item.Team).Critical++
		}
	}
	engine := &analytics.Engine{Store: visit.database, Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}
	counts, err := engine.Breakdown(visit.ctx(), analytics.Request{Metric: analytics.FindMetric("open"), Groups: []string{"team", "severity"}, Span: analytics.NewSpan("24h", visit.now)})
	if err != nil {
		return err
	}
	severities := map[string]map[string]int{}
	for _, item := range counts {
		team := item.Keys[0]
		if team == query.None {
			team = ""
		}
		if severities[team] == nil {
			severities[team] = map[string]int{}
		}
		severities[team][item.Keys[1]] += int(item.Value.Number)
	}
	for name, numbers := range severities {
		team := row(name)
		for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
			if count := numbers[severity]; count > 0 {
				team.Open += count
				team.Bar = append(team.Bar, severityPart{Severity: severity, Count: count})
			}
		}
		at := 0
		for index := range team.Bar {
			part := &team.Bar[index]
			part.At, part.Wide = percentage(at, team.Open), percentage(part.Count, team.Open)
			at += part.Count
		}
	}
	facts, err := visit.facts(query.Query{}, visit.now.AddDate(0, 0, -targetDays))
	if err != nil {
		return err
	}
	byTeam := map[string][]store.TargetFact{}
	for _, fact := range facts {
		byTeam[fact.Team] = append(byTeam[fact.Team], fact)
	}
	for name, facts := range byTeam {
		if rows[name] != nil {
			rate, known := work.Measure(facts, visit.now.AddDate(0, 0, -targetDays), visit.now).Rate()
			rows[name].OnTime = share(rate, known)
		}
	}
	if view.Whole {
		teams, err := visit.database.Teams(visit.ctx())
		if err != nil {
			return err
		}
		for _, item := range teams {
			row(item.Name).Members = len(item.Members)
		}
	}
	for name, item := range rows {
		if name == "" {
			view.Unowned = *item
			continue
		}
		view.Teams = append(view.Teams, *item)
	}
	slices.SortFunc(view.Teams, func(left, right teamRow) int {
		return cmp.Or(cmp.Compare(right.Score, left.Score), cmp.Compare(right.Open, left.Open), cmp.Compare(left.Name, right.Name))
	})
	var parts []chart.Part
	rest := 0
	for _, item := range view.Teams {
		if item.Open == 0 {
			continue
		}
		parts = append(parts, chart.Part{Name: item.Name, Value: float64(item.Open), Link: item.OpenURL})
	}
	slices.SortStableFunc(parts, func(left, right chart.Part) int { return cmp.Compare(right.Value, left.Value) })
	for index := range parts {
		if index >= 6 {
			rest += int(parts[index].Value)
			continue
		}
		parts[index].Color = "color-" + string(rune('1'+index))
	}
	parts = parts[:min(len(parts), 6)]
	if rest > 0 {
		parts = append(parts, chart.Part{Name: analytics.Other, Value: float64(rest), Color: "color-7"})
	}
	if view.Unowned.Open > 0 {
		parts = append(parts, chart.Part{Name: "No team", Value: float64(view.Unowned.Open), Color: "color-other", Link: view.Unowned.OpenURL})
	}
	if len(parts) > 0 {
		view.Donut = chart.Donut(width, catalogDonut, "Open findings by team", "findings", parts)
	}
	return nil
}

// ownerCandidates lists the riskiest workloads that nobody owns.
func (visit *visit) ownerCandidates(assets *assetList, view *teamsView) error {
	advice := advice{map[string]map[string]int{}, map[string]int{}}
	var known []store.Entity
	for _, item := range assets.assets {
		known = append(known, item.Entity)
	}
	advice.add(known)
	assets.group = entity.GroupWorkloads
	defer func() { assets.group = everyGroup }()
	selection := assets.selection()
	selection.Query = existingAssets.Where("team", "")
	items, err := visit.database.Assets(visit.ctx(), selection, store.Page{Sort: "risk", Limit: candidateLimit})
	if err != nil {
		return err
	}
	for _, item := range items {
		row := ownerCandidate{catalogRow: catalogRow{assets.risky(item), visit.assetURL(item.ID)}}
		row.Suggestion, row.Reason = advice.suggest(item)
		view.Candidates = append(view.Candidates, row)
	}
	counts, err := visit.database.AssetFacet(visit.ctx(), selection, "state")
	if err != nil {
		return err
	}
	for _, item := range counts {
		view.More += item.Count
	}
	view.More -= len(items)
	view.AllUnowned = visit.link("/catalog", "group", entity.GroupWorkloads, "q", selection.Query.String())
	return nil
}
