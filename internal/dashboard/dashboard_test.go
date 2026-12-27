package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

func TestDefinitionsAreChecked(t *testing.T) {
	widget := `{"schema":1,"title":"Mine","widgets":[%s]}`
	for input, problem := range map[string]string{
		`{}`:                                                                   "schema",
		`{"schema":1,"title":" ","widgets":[]}`:                                "title",
		`{"schema":1,"title":"a","widget":[]}`:                                 "unknown field",
		`{"schema":1,"title":"a","widgets":[]} x`:                              "after",
		`{"schema":1,"title":"a","widgets":[],"range":"9d"}`:                   "time range",
		`{"schema":1,"title":"a","widgets":[],"variables":["title"]}`:          "cannot group",
		fmt.Sprintf(widget, `{"type":"pie","x":0,"y":0,"width":1,"height":1}`): "no widget type",
		fmt.Sprintf(widget, `{"type":"value","x":10,"y":0,"width":3,"height":1,"metrics":["open"]}`):                               "12 columns",
		fmt.Sprintf(widget, `{"type":"value","x":0,"y":0,"width":3,"height":1}`):                                                   "number of metrics",
		fmt.Sprintf(widget, `{"type":"value","x":0,"y":0,"width":3,"height":1,"metrics":["x"]}`):                                   "no metric",
		fmt.Sprintf(widget, `{"type":"value","x":0,"y":0,"width":3,"height":1,"metrics":["open"],"query":"sevrity:high"}`):         "severity",
		fmt.Sprintf(widget, `{"type":"treemap","x":0,"y":0,"width":3,"height":1,"metrics":["age_median"],"groups":["namespace"]}`): "no parts",
		fmt.Sprintf(widget, `{"type":"donut","x":0,"y":0,"width":3,"height":1,"metrics":["objects"],"groups":["namespace"]}`):      "no parts",
		fmt.Sprintf(widget, `{"type":"timeseries","x":0,"y":0,"width":3,"height":1,"metrics":["score"],"groups":["namespace"]}`):   "cannot be grouped",
		fmt.Sprintf(widget, `{"id":"A b","type":"note","x":0,"y":0,"width":3,"height":1}`):                                         "ID",
		fmt.Sprintf(widget, strings.TrimSuffix(strings.Repeat(`{"type":"note","x":0,"y":0,"width":3,"height":1},`, 51), ",")):      "50 widgets",
	} {
		if _, err := Parse([]byte(input)); err == nil || !strings.Contains(err.Error(), problem) {
			t.Errorf("%.90s: %v, want a message with %q", input, err, problem)
		}
	}
	for _, ready := range ReadyDashboards {
		again, err := Parse(ready.JSON())
		if err != nil || len(again.Widgets) != len(ready.Widgets) {
			t.Errorf("%s does not survive an export: %v", ready.Slug, err)
		}
		row := 0
		for _, widget := range ready.Widgets {
			if widget.Type == TypeValue && widget.Y == 0 {
				row++
			}
		}
		if row > 5 {
			t.Errorf("%s starts with %d numbers", ready.Slug, row)
		}
	}
}

var now = time.Date(2026, 3, 31, 15, 0, 0, 0, time.UTC)

func history(t testing.TB, days, perDay int) *store.Store {
	t.Helper()
	database, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	at := now
	database.Now = func() time.Time { return at }
	for day := days - 1; day >= 0; day-- {
		at = now.AddDate(0, 0, -day)
		if err := database.Write(t.Context(), func(tx *store.Tx) error {
			id, err := tx.StartScan(store.Scan{Target: "prod", Trigger: "manual", Actor: "test"})
			if err != nil {
				return err
			}
			cluster, err := tx.SaveCluster("prod", "", domain.ClusterMetadata{Name: "prod"})
			if err != nil {
				return err
			}
			for index := range perDay {
				severity := []domain.Severity{"critical", "high", "medium", "low", "info"}[(day+index)%5]
				source := []string{store.SourcePosture, store.SourceVulnerability, store.SourcePath}[index%3]
				item := store.Finding{
					ID: fmt.Sprintf("%d-%d", day, index), Key: fmt.Sprintf("%d-%d", day, index), ClusterID: cluster, Source: source, Rule: fmt.Sprintf("R%d", index%13), Title: "<script>alert(1)</script>", Severity: string(severity), SeverityRank: severity.Rank(),
					Category: fmt.Sprintf("K0%d", index%9+1), Kind: "Deployment", Namespace: fmt.Sprintf("ns-%d", (day*3+index)%14), Name: "web", Object: fmt.Sprintf("Deployment/ns/web-%d", index), Team: []string{"", "shop", "bank"}[index%3],
					Risk: (index*7 + day) % 101, Exposed: index%4 == 0, EPSS: float64(index%10) / 10, State: store.StateOpen, FirstSeen: at, LastSeen: at, Payload: []byte("{}"),
				}
				if err := tx.SaveFinding(item); err != nil {
					return err
				}
				if err := tx.OpenPeriod(item.ID, day == days-1); err != nil {
					return err
				}
				if old := day + 5; index%2 == 0 && old < days {
					if err := tx.SetFindingState(fmt.Sprintf("%d-%d", old, index), store.StateResolved, at); err != nil {
						return err
					}
					if err := tx.ClosePeriod(fmt.Sprintf("%d-%d", old, index)); err != nil {
						return err
					}
				}
			}
			score := 60 + day%20
			return tx.CompleteScan(store.Scan{ID: id, ClusterID: cluster, Score: &score, Rules: 50, Modules: []string{"images"}})
		}); err != nil {
			t.Fatal(err)
		}
	}
	return database
}

func renderer(database *store.Store, access store.Access, span string) *Renderer {
	return &Renderer{
		Engine: &analytics.Engine{Store: database, Access: access, Now: now}, Span: analytics.NewSpan(span, now), Compare: true,
		Findings: func(query string) string { return "q:" + query }, Scans: "/scans",
		Gaps:     func(context.Context) ([]Gap, error) { return nil, nil },
		Assessed: func(context.Context, string) (bool, error) { return true, nil },
	}
}

// Every link in every ready-made dashboard must lead to a list of the length
// that the widget shows.
func TestReadyDashboardsAgreeWithTheirLists(t *testing.T) {
	database := history(t, 45, 12)
	checked := 0
	for _, ready := range ReadyDashboards {
		page := renderer(database, store.Everything, ready.Range)
		for _, widget := range ready.Widgets {
			view := page.Render(t.Context(), widget, 500, 260)
			if view.State == Failed {
				t.Errorf("%s/%s failed: %s", ready.Slug, widget.ID, view.Message)
			}
			if strings.Contains(string(view.Chart), "<script") {
				t.Errorf("%s/%s runs a title as code", ready.Slug, widget.ID)
			}
			if len(widget.Metrics) == 0 {
				continue
			}
			for row, cells := range view.Table.Rows {
				for column, cell := range cells {
					list, isList := strings.CutPrefix(cell.Link, "q:")
					metric := widget.Metrics[0]
					if widget.Type == TypeTable {
						metric = widget.Metrics[max(column-len(widget.Groups), 0)]
					}
					if !isList || metric != "open" && metric != "opened" && metric != "resolved" && metric != "came_back" || (row+column)%7 != 0 && len(view.Table.Rows) > 20 {
						continue
					}
					parsed, err := query.Parse(store.FindingSchema, list)
					if err != nil {
						t.Fatalf("%q: %v", list, err)
					}
					count, err := database.CountFindings(t.Context(), store.FindingQuery{Query: parsed, Access: store.Everything, Now: now})
					if err != nil {
						t.Fatal(err)
					}
					if checked++; fmt.Sprint(count) != strings.ReplaceAll(cell.Text, ",", "") {
						t.Errorf("%s/%s shows %s but %q has %d", ready.Slug, widget.ID, cell.Text, list, count)
					}
				}
			}
		}
	}
	if checked < 150 {
		t.Errorf("only %d numbers were checked", checked)
	}
}

// No widget may show zero or a broken chart when there is no data.
func TestWidgetsExplainMissingData(t *testing.T) {
	for name, database := range map[string]*store.Store{"no scan": history(t, 0, 0), "one scan": history(t, 1, 6)} {
		for _, ready := range ReadyDashboards {
			for _, access := range []store.Access{store.Everything, {Grants: []store.Grant{{Namespaces: []string{"ns-1"}}}}} {
				page := renderer(database, access, ready.Range)
				for _, widget := range ready.Widgets {
					view := page.Render(t.Context(), widget, 300, 200)
					if view.State == Failed || view.State != Shown && view.Message == "" {
						t.Errorf("%s, %s/%s: %q %q", name, ready.Slug, widget.ID, view.State, view.Message)
					}
					if name == "no scan" && view.State != NoScan {
						t.Errorf("%s/%s shows %+v without a scan", ready.Slug, widget.ID, view.Number)
					}
				}
			}
		}
	}
}

func TestEveryWidgetTypeWorks(t *testing.T) {
	database := history(t, 30, 9)
	page := renderer(database, store.Everything, "30d")
	page.Engine.Filter, _ = query.Parse(store.FindingSchema, "namespace:ns-1*")
	for _, kind := range Kinds {
		widget := Widget{ID: "x", Type: kind.Type, Width: 6, Height: 5}
		widget.Metrics = []string{"open", "risk", "age_median", "opened", "resolved", "objects"}[:kind.Metrics]
		widget.Groups = []string{"namespace", "severity"}[:min(kind.Groups[1], 2)]
		switch kind.Type {
		case TypeGauge:
			widget.Metrics = []string{"score"}
		case TypeDistribution:
			widget.Groups = []string{"risk"}
		}
		if err := widget.check(); err != nil {
			t.Fatalf("%s: %v", kind.Type, err)
		}
		view := page.Render(t.Context(), widget, 600, 300)
		if view.State == Failed {
			t.Errorf("%s: %s", kind.Type, view.Message)
		}
		if kind.Type == TypeFindings && (len(view.Table.Rows) == 0 || !view.Visible) {
			t.Error("the list of findings is hidden")
		}
		if _, err := json.Marshal(view.Table); err != nil {
			t.Error(err)
		}
	}
}

// raceDetector is set in race_test.go.
var raceDetector bool

func TestLargeDashboardIsFast(t *testing.T) {
	if testing.Short() || raceDetector {
		t.Skip("a measurement")
	}
	database := history(t, 90, 110)
	page := renderer(database, store.Everything, "90d")
	started := time.Now()
	widgets := 0
	for _, ready := range ReadyDashboards[:3] {
		for _, widget := range ready.Widgets {
			page.Render(t.Context(), widget, 500, 260)
			widgets++
		}
	}
	elapsed := time.Since(started)
	t.Logf("%d widgets over 10,000 findings in %s", widgets, elapsed)
	if elapsed > 10*time.Second {
		t.Errorf("%d widgets took %s", widgets, elapsed)
	}
}

func TestSpreadsheetsRunNoFormula(t *testing.T) {
	for input, want := range map[string]string{"=1+1": "'=1+1", "@cmd": "'@cmd", "-5": "-5", "+x": "'+x", "plain": "plain", "": ""} {
		if got := Plain(input); got != want {
			t.Errorf("Plain(%q) = %q", input, got)
		}
	}
}
