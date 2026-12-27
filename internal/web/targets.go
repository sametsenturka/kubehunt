package web

import (
	"cmp"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

const (
	calendarDays = 14
	lateRows     = 10
	emptyRows    = 3
)

// share is a percentage as a text. An unknown one is never 100%.
func share(value float64, known bool) string {
	if !known {
		return "–"
	}
	if value > 99.9 && value < 100 {
		value = 99.9 // Rounding must not hide the last failure.
	}
	return strconv.FormatFloat(value, 'f', 1, 64) + "%"
}

type complianceRow struct {
	Name, URL string
	Severity  bool
	work.Compliance
	Share string
	Bar   float64
	Known bool
}

func newCompliance(name string, compliance work.Compliance) complianceRow {
	rate, known := compliance.Rate()
	return complianceRow{Name: name, Compliance: compliance, Share: share(rate, known), Bar: rate, Known: known}
}

// complianceTable is one breakdown of the rate.
type complianceTable struct {
	Name string
	Rows []complianceRow
}

type goalRow struct {
	store.Goal
	work.Budget
	Percent, BudgetLeft, BurnRate string
	// State is "good", "warning", "bad", or empty when nothing was due.
	State, Text string
}

func newGoal(goal store.Goal, budget work.Budget) goalRow {
	row := goalRow{Goal: goal, Budget: budget, Percent: share(budget.Status, budget.Known), BudgetLeft: "–", BurnRate: "–", Text: "Nothing was due"}
	if !budget.Known {
		return row
	}
	row.BudgetLeft = strconv.Itoa(int(budget.Left)) + "%"
	if !budget.Strict {
		row.BurnRate = strconv.FormatFloat(budget.Burn, 'f', 1, 64) + "×"
	}
	switch {
	case budget.Status < goal.Goal:
		row.State, row.Text = "bad", "Missed"
	case budget.Burn > 1 || budget.Left < 20 && !budget.Strict:
		row.State, row.Text = "warning", "At risk"
	default:
		row.State, row.Text = "good", "Met"
	}
	return row
}

type calendarDay struct {
	Day   time.Time
	Count int
	URL   string
	Worst string
	Today bool
}

type targetsView struct {
	framed
	Ranges             []sortLink
	Tiles              []tile
	Severities, Teams  []complianceRow
	Goals              []goalRow
	Calendar           []calendarDay
	Late               []store.Finding
	LateURL            string
	LateCount, Waiting int
	WaitingURL         string
	CanChange          bool
	Goal               store.Goal
}

func (visit *visit) facts(selected query.Query, start time.Time) ([]store.TargetFact, error) {
	return visit.database.TargetFacts(visit.ctx(), store.FindingQuery{Query: selected, Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}, start)
}

func (visit *visit) handleTargets() error {
	address := parseQuery("/targets", visit.r.URL.Query(), "days", "cluster")
	days, _ := strconv.Atoi(address.Get("days"))
	if !slices.Contains([]int{7, 30, 90}, days) {
		days = 30
	}
	view := &targetsView{CanChange: visit.who.Can(auth.Configure), Goal: store.Goal{Goal: 95, Days: 30}}
	for _, item := range []int{7, 30, 90} {
		view.Ranges = append(view.Ranges, sortLink{Label: plural(item, "day"), URL: address.With("days", strconv.Itoa(item)), Active: item == days})
	}
	facts, err := visit.facts(query.Query{}, visit.now.AddDate(0, 0, -2*days))
	if err != nil {
		return err
	}
	from := visit.now.AddDate(0, 0, -days)
	list := func(filter string) (string, int, error) {
		selected := openFindings.And(mustParse(filter))
		count, err := visit.count(selected)
		return visit.link("/findings", "q", selected.String()), count, err
	}
	all := newCompliance("", work.Measure(facts, from, visit.now))
	before, known := work.Measure(facts, visit.now.AddDate(0, 0, -2*days), from).Rate()
	note := "Nothing was due in the " + plural(days, "day") + " before"
	if known {
		note = share(before, true) + " in the " + plural(days, "day") + " before"
	}
	view.Tiles = []tile{{Label: "Fixed on time", Value: all.Share, Note: note, URL: address.String()}}
	for _, item := range []struct{ label, filter, note, class string }{
		{"Past target", "target:late", "Open and overdue", "critical"},
		{"Due soon", "target:soon", "In the last fifth of the time", "medium"},
		{"On time", "target:on_time", "Open with time left", ""},
		{"Waiting for a fix", "target:waiting", "No fixed version is published", ""},
	} {
		link, count, err := list(item.filter)
		if err != nil {
			return err
		}
		view.Tiles = append(view.Tiles, tile{Label: item.label, Value: chart.Exact(float64(count)), Note: item.note, URL: link, Class: item.class})
		if item.label == "Past target" {
			view.LateURL, view.LateCount = link, count
		}
	}
	groups := func(key func(store.TargetFact) string) map[string][]store.TargetFact {
		result := map[string][]store.TargetFact{}
		for _, fact := range facts {
			result[key(fact)] = append(result[key(fact)], fact)
		}
		return result
	}
	bySeverity := groups(func(fact store.TargetFact) string { return fact.Severity })
	for _, severity := range []string{"critical", "high", "medium", "low", "info"} {
		if items := bySeverity[severity]; items != nil {
			row := newCompliance(severity, work.Measure(items, from, visit.now))
			row.Severity, row.URL = true, visit.link("/findings", "q", "-state:resolved -muted:yes target:late severity:"+severity)
			view.Severities = append(view.Severities, row)
		}
	}
	for team, items := range groups(func(fact store.TargetFact) string { return fact.Team }) {
		row := newCompliance(valueLabel("team", team), work.Measure(items, from, visit.now))
		row.URL = visit.link("/findings", "q", mustParse("-state:resolved -muted:yes target:late").Where("team", team).String())
		if row.Total() > 0 {
			view.Teams = append(view.Teams, row)
		}
	}
	slices.SortFunc(view.Teams, func(left, right complianceRow) int {
		return cmp.Or(cmp.Compare(right.Overdue, left.Overdue), cmp.Compare(left.Bar, right.Bar), cmp.Compare(left.Name, right.Name))
	})
	goals, err := visit.database.Goals(visit.ctx())
	if err != nil {
		return err
	}
	for _, goal := range goals {
		row, err := visit.judge(goal)
		if err != nil {
			return err
		}
		view.Goals = append(view.Goals, row)
	}
	if err := visit.calendar(view); err != nil {
		return err
	}
	late := store.FindingQuery{Query: mustParse("-state:resolved -muted:yes target:late"), Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}
	if view.Late, _, err = visit.database.Findings(visit.ctx(), late, store.Page{Sort: "due", Limit: lateRows}); err != nil {
		return err
	}
	return visit.show(page{name: "targets", title: "Targets", description: "Whether problems are fixed in the agreed time. Muted findings do not count while they are muted."}, view)
}

func (visit *visit) judge(goal store.Goal) (goalRow, error) {
	parsed, err := query.Parse(store.FindingSchema, goal.Query)
	if err != nil {
		return goalRow{}, err
	}
	facts, err := visit.facts(parsed, visit.now.AddDate(0, 0, -goal.Days))
	return newGoal(goal, work.Judge(facts, goal.Goal, goal.Days, visit.now)), err
}

// calendar shows what is due in the next two weeks, by day in the time zone of
// the console.
func (visit *visit) calendar(view *targetsView) error {
	local := visit.now.In(visit.zone)
	first := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, visit.zone)
	stamp := func(at time.Time) string { return at.UTC().Format(time.RFC3339) }
	for index := range calendarDays {
		day := first.AddDate(0, 0, index)
		selected := openFindings.And(mustParse(`due:>="` + stamp(day) + `" due:<"` + stamp(day.AddDate(0, 0, 1)) + `"`))
		selection := store.FindingQuery{Query: selected, Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}
		counts, err := visit.database.FindingFacet(visit.ctx(), selection, "severity")
		if err != nil {
			return err
		}
		item := calendarDay{Day: day, Today: index == 0, URL: visit.link("/findings", "q", selected.String())}
		for _, severity := range []string{"info", "low", "medium", "high", "critical"} {
			for _, count := range counts {
				if count.Value == severity && count.Count > 0 {
					item.Worst = severity
					item.Count += count.Count
				}
			}
		}
		view.Calendar = append(view.Calendar, item)
	}
	return nil
}

type policyView struct {
	framed
	Rows      []work.Target
	CanChange bool
	Starts    []sortLink
}

func (visit *visit) handlePolicy() error {
	policy, err := work.Policy(visit.ctx(), visit.database)
	if err != nil {
		return err
	}
	view := &policyView{Rows: slices.Clone(policy), CanChange: visit.who.Can(auth.Configure)}
	if view.CanChange {
		for range emptyRows {
			view.Rows = append(view.Rows, work.Target{Start: work.StartSeen})
		}
	}
	return visit.show(page{name: "policy", menu: "targets", title: "Target policy", description: "How many days people have to fix a finding. The first row that matches decides, so put the special cases first."}, view)
}

func policyText(policy []work.Target) string {
	parts := make([]string, len(policy))
	for index, row := range policy {
		parts[index] = strings.TrimSpace(row.Severity+" "+row.Query) + ": " + plural(row.Days, "day")
	}
	return strings.Join(parts, "; ")
}

func (visit *visit) handleSavePolicy() error {
	if err := visit.r.ParseForm(); err != nil {
		return err
	}
	form := visit.r.PostForm
	columns := [][]string{form["severity"], form["query"], form["days"], form["start"]}
	policy := []work.Target{}
	for index := range columns[0] {
		if slices.ContainsFunc(columns, func(column []string) bool { return len(column) != len(columns[0]) }) {
			return refuse(http.StatusBadRequest, "Every row needs a severity, a condition, a number of days, and a start.")
		}
		row := work.Target{Severity: columns[0][index], Query: strings.TrimSpace(columns[1][index]), Start: columns[3][index]}
		if row.Severity == "" {
			continue // The person cleared this row.
		}
		row.Days, _ = strconv.Atoi(strings.TrimSpace(columns[2][index]))
		policy = append(policy, row)
	}
	if err := visit.savePolicy(policy); err != nil {
		return err
	}
	return visit.redirect("/targets/policy", "saved")
}

func (visit *visit) savePolicy(policy []work.Target) error {
	before, err := work.Policy(visit.ctx(), visit.database)
	if err != nil {
		return err
	}
	return visit.change("target", "policy", store.Changes{"target": changed(policyText(before), policyText(policy))}, func(tx *store.Tx) error { return work.SetPolicy(tx, policy) })
}

type goalDay struct {
	Day time.Time
	goalRow
	work.Compliance
}

type goalView struct {
	framed
	Row       goalRow
	Chart     template.HTML
	Days      []goalDay
	Findings  string
	CanChange bool
}

func (visit *visit) handleGoal() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	goal, err := visit.database.Goal(visit.ctx(), id)
	if err != nil {
		return err
	}
	parsed, err := query.Parse(store.FindingSchema, goal.Query)
	if err != nil {
		return err
	}
	facts, err := visit.facts(parsed, visit.now.AddDate(0, 0, -2*goal.Days))
	if err != nil {
		return err
	}
	view := &goalView{CanChange: visit.who.Can(auth.Configure), Findings: visit.link("/findings", "q", mustParse("-state:resolved -muted:yes target:late").And(parsed).String())}
	view.Row = newGoal(goal, work.Judge(facts, goal.Goal, goal.Days, visit.now))
	drawing := chart.Time{Width: visit.contentWidth() - cardWidth, Height: 220, Summary: "Share of findings fixed on time on each day, and the goal", Display: "line", Suffix: "%", Maximum: 100}
	status := chart.Line{Name: "Fixed on time", Color: "color-1"}
	wanted := chart.Line{Name: "Goal", Color: "color-other"}
	for index := goal.Days - 1; index >= 0; index-- {
		at := visit.now.AddDate(0, 0, -index)
		budget := work.Judge(facts, goal.Goal, goal.Days, at)
		day := goalDay{Day: at, goalRow: newGoal(goal, budget), Compliance: work.Measure(facts, at.AddDate(0, 0, -goal.Days), at)}
		view.Days = append(view.Days, day)
		drawing.Starts = append(drawing.Starts, at)
		var point *float64
		if budget.Known {
			point = &budget.Status
		}
		status.Points = append(status.Points, point)
		wanted.Points = append(wanted.Points, &goal.Goal)
	}
	slices.Reverse(view.Days)
	drawing.Lines = []chart.Line{status, wanted}
	if view.Row.Known {
		view.Chart = chart.Timeline(drawing)
	}
	return visit.show(page{name: "goal", menu: "targets", title: goal.Name, description: "At least " + strconv.FormatFloat(goal.Goal, 'f', -1, 64) + "% fixed on time over " + plural(goal.Days, "day") + "."}, view)
}

func (visit *visit) goalForm() (store.Goal, error) {
	goal := store.Goal{Name: visit.form("name"), Query: visit.form("q"), CreatedBy: visit.who.Actor.Name}
	goal.Goal, _ = strconv.ParseFloat(strings.TrimSuffix(visit.form("goal"), "%"), 64)
	goal.Days, _ = strconv.Atoi(visit.form("days"))
	goal.Version, _ = strconv.Atoi(visit.form("version"))
	return goal, work.CheckGoal(goal)
}

func goalChanges(goal store.Goal) store.Changes {
	return store.Changes{"name": set(goal.Name), "query": set(goal.Query), "goal": set(goal.Goal), "days": set(goal.Days)}
}

func (visit *visit) handleSaveGoal() error {
	goal, err := visit.goalForm()
	if err != nil {
		return err
	}
	if visit.r.PathValue("id") != "" {
		if goal.ID, err = visit.pathID("id"); err != nil {
			return err
		}
	}
	if err := visit.saveGoal(&goal); err != nil {
		return err
	}
	return visit.redirect("/targets/goals/"+strconv.FormatInt(goal.ID, 10), "saved")
}

func (visit *visit) saveGoal(goal *store.Goal) error {
	return visit.changeNamed("target", func() string { return strconv.FormatInt(goal.ID, 10) }, goalChanges(*goal), func(tx *store.Tx) (err error) {
		if goal.ID != 0 {
			return tx.UpdateGoal(*goal)
		}
		goal.ID, err = tx.CreateGoal(*goal)
		return err
	})
}

// deleteGoal expects a version, or 0 for any.
func (visit *visit) deleteGoal(id int64, version int) error {
	goal, err := visit.database.Goal(visit.ctx(), id)
	if err != nil {
		return err
	}
	if version != 0 && version != goal.Version {
		return store.ErrConflict
	}
	return visit.change("target", strconv.FormatInt(id, 10), store.Changes{"name": store.Change{Before: goal.Name}}, func(tx *store.Tx) error { return tx.DeleteGoal(id) })
}

func (visit *visit) handleDeleteGoal() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.deleteGoal(id, 0); err != nil {
		return err
	}
	return visit.redirect("/targets", "deleted")
}
