package analytics

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

var now = time.Date(2026, 3, 31, 15, 30, 0, 0, time.UTC)

type world struct {
	testing.TB
	store *store.Store
	at    time.Time
	rules int
}

func newWorld(t testing.TB) *world {
	t.Helper()
	database, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	world := &world{TB: t, store: database, rules: 50}
	database.Now = func() time.Time { return world.at }
	return world
}

// day runs one scan that opens and resolves findings.
func (world *world) day(at time.Time, score int, open []store.Finding, resolve []string) {
	world.Helper()
	world.at = at
	if err := world.store.Write(world.Context(), func(tx *store.Tx) error {
		id, err := tx.StartScan(store.Scan{Target: "prod", Trigger: "manual", Actor: "test", Version: "1"})
		if err != nil {
			return err
		}
		cluster, err := tx.SaveCluster("prod", "", domain.ClusterMetadata{Name: "prod"})
		if err != nil {
			return err
		}
		scanned, err := tx.Scanned(cluster)
		if err != nil {
			return err
		}
		for _, item := range open {
			item.ClusterID, item.Key, item.State, item.LastSeen, item.Payload = cluster, item.ID, store.StateOpen, at, []byte("{}")
			item.SeverityRank = domain.Severity(item.Severity).Rank()
			if item.FirstSeen.IsZero() {
				item.FirstSeen = at
			}
			if err := tx.SaveFinding(item); err != nil {
				return err
			}
			if err := tx.OpenPeriod(item.ID, !scanned); err != nil {
				return err
			}
		}
		for _, item := range resolve {
			if err := tx.SetFindingState(item, store.StateResolved, at); err != nil {
				return err
			}
			if err := tx.ClosePeriod(item); err != nil {
				return err
			}
		}
		return tx.CompleteScan(store.Scan{ID: id, ClusterID: cluster, Score: &score, Rules: world.rules})
	}); err != nil {
		world.Fatal(err)
	}
}

func parse(t testing.TB, input string) query.Query {
	t.Helper()
	parsed, err := query.Parse(store.FindingSchema, input)
	if err != nil {
		t.Fatalf("%q: %v", input, err)
	}
	return parsed
}

func (world *world) engine() *Engine {
	return &Engine{Store: world.store, Access: store.Everything, Now: now}
}

func (world *world) count(input string) int {
	world.Helper()
	count, err := world.store.CountFindings(world.Context(), store.FindingQuery{Query: parse(world, input), Access: store.Everything, Now: now})
	if err != nil {
		world.Fatal(err)
	}
	return count
}

func finding(id, severity string, risk int) store.Finding {
	return store.Finding{ID: id, Severity: severity, Source: store.SourcePosture, Rule: "R1", Namespace: "shop", Object: "Deployment/shop/" + id, Risk: risk}
}

// The expected values in this test were worked out by hand.
func TestEveryMetricFollowsItsDefinition(t *testing.T) {
	world := newWorld(t)
	day := func(day int) time.Time { return time.Date(2026, 3, day, 9, 0, 0, 0, time.UTC) }
	world.day(day(1), 50, []store.Finding{finding("a", "critical", 90), finding("b", "high", 60), finding("c", "low", 10)}, nil)
	world.day(day(21), 60, []store.Finding{finding("d", "high", 40)}, []string{"a"})
	back := finding("a", "critical", 90)
	back.FirstSeen, back.Reopened = day(1), 1
	world.day(day(27), 70, []store.Finding{back, finding("e", "high", 20)}, []string{"b", "c"})
	world.day(day(31), 80, nil, []string{"d"})

	for name, want := range map[string][2]float64{
		"open": {2, 3}, "opened": {2, 1}, "resolved": {3, 1}, "came_back": {1, 0}, "objects": {2, 3}, "risk": {110, 110}, "risk_removed": {110, 90},
		"time_to_resolve": {26, 20}, "score": {80, 60}, "scans": {2, 1}, "scans_failed": {0, 0},
	} {
		row, err := world.engine().Total(t.Context(), Request{Metric: FindMetric(name), Span: NewSpan("7d", now), Compare: true})
		if err != nil {
			t.Fatal(err)
		}
		if !row.Value.Known || row.Value.Number != want[0] || !row.Before.Known || row.Before.Number != want[1] {
			t.Errorf("%s = %+v, want %v and %v before", name, row, want[0], want[1])
		}
	}
	row, err := world.engine().Total(t.Context(), Request{Metric: FindMetric("opened"), Span: NewSpan("30d", now), Compare: true})
	if err != nil || row.Value.Number != 3 || row.Before.Known {
		t.Errorf("a range before the first scan = %+v, %v", row, err)
	}
	rows, err := world.engine().Breakdown(t.Context(), Request{Metric: FindMetric("open"), Groups: []string{"severity"}, Span: NewSpan("7d", now), Compare: true})
	if err != nil || len(rows) != 3 || rows[0].Keys[0] != "critical" || rows[0].Value.Number != 1 || rows[1].Before.Number != 2 || rows[2].Value.Number != 0 {
		t.Errorf("severities = %+v, %v", rows, err)
	}
}

func TestNewInstallationHasNoNumbers(t *testing.T) {
	world := newWorld(t)
	for index := range Metrics {
		request := Request{Metric: &Metrics[index], Span: NewSpan("30d", now), Compare: true}
		row, err := world.engine().Total(t.Context(), request)
		if err != nil || row.Value.Known || row.Before.Known {
			t.Errorf("%s = %+v, %v", request.Metric.Name, row, err)
		}
		if _, err := world.engine().Timeline(t.Context(), request); err != nil {
			t.Errorf("%s over time: %v", request.Metric.Name, err)
		}
	}
}

// random writes a history in which findings open, close, and come back.
func random(t testing.TB, days, findings int) *world {
	world, source := newWorld(t), rand.New(rand.NewPCG(3, 4))
	severities := []string{"critical", "high", "medium", "low"}
	items := make([]store.Finding, findings)
	open := make([]bool, findings)
	for index := range items {
		items[index] = finding(fmt.Sprintf("f%d", index), severities[source.IntN(4)], source.IntN(100))
		items[index].Namespace = fmt.Sprintf("ns-%d", source.IntN(12))
		items[index].Exposed = source.IntN(5) == 0
	}
	for day := days - 1; day >= 0; day-- {
		if source.IntN(6) == 0 && day > 0 {
			continue // Nobody scanned on this day.
		}
		at := now.AddDate(0, 0, -day).Add(-time.Duration(source.IntN(600)) * time.Minute)
		var opened []store.Finding
		var resolved []string
		for index := range items {
			switch {
			case open[index] && source.IntN(20) == 0:
				open[index], resolved = false, append(resolved, items[index].ID)
			case !open[index] && source.IntN(15) == 0:
				if items[index].FirstSeen.IsZero() {
					items[index].FirstSeen = at
				} else {
					items[index].Reopened++
				}
				open[index], opened = true, append(opened, items[index])
			}
		}
		world.day(at, 50, opened, resolved)
	}
	return world
}

// Every number leads to a list, and the list must have the same length.
func TestNumbersAgreeWithTheirLists(t *testing.T) {
	world := random(t, 70, 300)
	checked := 0
	check := func(name string, value Value, list string) {
		if !value.Known || list == "" {
			return
		}
		checked++
		if got := world.count(list); float64(got) != value.Number {
			t.Errorf("%s shows %v but %q has %d", name, value.Number, list, got)
		}
	}
	for _, name := range []string{"open", "opened", "resolved", "came_back"} {
		for _, preset := range []string{"7d", "30d", "1y"} {
			engine := world.engine()
			engine.Filter = parse(t, "-severity:low")
			request := Request{Metric: FindMetric(name), Query: parse(t, "risk:>20"), Span: NewSpan(preset, now), Limit: 5, Groups: []string{"namespace"}}
			series, err := engine.Timeline(t.Context(), request)
			if err != nil || len(series) != 5 || series[4].Name != Other {
				t.Fatalf("%d series, %v", len(series), err)
			}
			for _, item := range series {
				for index := 0; index < len(item.Points); index += 1 + len(item.Points)/6 {
					check(name+" "+preset+" "+item.Name, item.Points[index], item.Lists[index])
				}
			}
			for _, groups := range [][]string{nil, {"namespace"}, {"severity", "exposed"}} {
				request.Groups = groups
				rows, err := engine.Breakdown(t.Context(), request)
				if err != nil {
					t.Fatal(err)
				}
				for _, row := range rows {
					check(name+" "+preset+" "+strings.Join(row.Keys, "/"), row.Value, row.List)
				}
			}
		}
	}
	if checked < 200 {
		t.Errorf("only %d values were checked", checked)
	}
}

func TestSpans(t *testing.T) {
	istanbul, err := time.LoadLocation("Europe/Istanbul")
	if err != nil {
		t.Fatal(err)
	}
	local := now.In(istanbul)
	for name, want := range map[string]int{"24h": 24, "7d": 7, "30d": 30, "90d": 90, "1y": 52} {
		span := NewSpan(name, local)
		if len(span.Buckets) != want || !span.Buckets[want-1].Partial || !span.Buckets[want-1].To.Equal(local) {
			t.Errorf("%s has %d steps: %+v", name, len(span.Buckets), span.Buckets[len(span.Buckets)-1])
		}
		if from, to := span.before(); !to.Equal(span.From) || name == "7d" && from.Format(time.DateTime) != "2026-03-18 00:00:00" {
			t.Errorf("before %s = %s to %s", name, from, to)
		}
	}
	if span, err := CustomSpan("2026-02-01", "2026-02-28", local); err != nil || len(span.Buckets) != 28 || span.Buckets[27].Partial {
		t.Errorf("February = %+v, %v", span, err)
	}
	for _, input := range [][2]string{{"x", "2026-01-01"}, {"2026-03-02", "2026-03-01"}, {"2027-01-01", "2027-02-01"}, {"2001-01-01", "2026-01-01"}} {
		if _, err := CustomSpan(input[0], input[1], local); err == nil {
			t.Errorf("%v was accepted", input)
		}
	}
}
