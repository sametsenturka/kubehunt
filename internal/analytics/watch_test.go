package analytics

import (
	"fmt"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/store"
)

// quiet writes 30 daily scans. The last one opens many findings of one rule.
func quiet(t *testing.T, extra int) *world {
	world := newWorld(t)
	for day := 30; day >= 0; day-- {
		var open []store.Finding
		if day == 30 {
			for index := range 20 {
				open = append(open, finding(fmt.Sprint("old", index), "high", 50))
			}
		}
		if day == 0 {
			for index := range extra {
				item := finding(fmt.Sprint("new", index), "critical", 50)
				item.Rule = fmt.Sprintf("R%d", index%2)
				open = append(open, item)
			}
		}
		world.day(now.AddDate(0, 0, -day), 50, open, nil)
	}
	return world
}

func watch(t *testing.T, world *world) map[string]Unusual {
	t.Helper()
	result, err := world.engine().Watch(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if result.Missing != 0 {
		t.Errorf("%d days are missing", result.Missing)
	}
	found := map[string]Unusual{}
	for _, item := range result.Unusual {
		found[item.Series] = item
		if got := world.count(item.List); float64(got) != item.Value {
			t.Errorf("%s shows %v but %q has %d", item.Series, item.Value, item.List, got)
		}
	}
	return found
}

func TestUnusualIncreaseIsExplained(t *testing.T) {
	found := watch(t, quiet(t, 30))
	item, exists := found["open:severity:critical"]
	if !exists || item.Value != 30 || item.CoverageNew || len(item.Rules) != 2 || item.Rules[0].Value.Number != 15 {
		t.Errorf("critical = %+v", item)
	}
	if _, exists := found["open:severity:high"]; exists {
		t.Error("the unchanged severity is unusual")
	}
	if len(watch(t, quiet(t, 2))) != 0 {
		t.Error("two more findings are unusual")
	}
}

func TestExpectedDayBecomesTheNewLevel(t *testing.T) {
	world := quiet(t, 30)
	if err := world.store.Write(t.Context(), func(tx *store.Tx) error {
		for _, series := range []string{"open", "open:severity:critical", "open:source:posture", "opened", "opened:namespace:shop"} {
			if err := tx.MarkExpected(series, now.Format("2006-01-02"), "samet"); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if found := watch(t, world); len(found) != 0 {
		t.Errorf("still unusual: %v", found)
	}
}

func TestNewRulesAreNotAnAlarm(t *testing.T) {
	world := newWorld(t)
	for day := 30; day >= 0; day-- {
		var open []store.Finding
		if day == 0 {
			world.rules = 80
			for index := range 30 {
				open = append(open, finding(fmt.Sprint("new", index), "high", 50))
			}
		}
		world.day(now.AddDate(0, 0, -day), 50, open, nil)
	}
	found := watch(t, world)
	if len(found) == 0 {
		t.Error("the change is hidden")
	}
	for name, item := range found {
		if !item.CoverageNew {
			t.Errorf("%s does not mention the new rules", name)
		}
	}
}

func TestForecastNeedsAFallingSeries(t *testing.T) {
	world := newWorld(t)
	var open []store.Finding
	for index := range 60 {
		open = append(open, finding(fmt.Sprint(index), "critical", 50))
	}
	world.day(now.AddDate(0, 0, -40), 50, open, nil)
	for day := 39; day >= 0; day-- {
		world.day(now.AddDate(0, 0, -day), 50, nil, []string{fmt.Sprint(day)})
	}
	goal, err := world.engine().Forecast(t.Context(), parse(t, "severity:critical"))
	if err != nil || !goal.Known || goal.Current != 20 || !goal.Arrival.Falling || goal.Arrival.Middle != 20 || goal.Arrival.Beyond {
		t.Errorf("goal = %+v, %v", goal, err)
	}
	if goal, err := world.engine().Forecast(t.Context(), parse(t, "severity:low")); err != nil || goal.Arrival.Falling {
		t.Errorf("no findings = %+v, %v", goal, err)
	}
	if goal, err := (&Engine{Store: newWorld(t).store, Access: store.Everything, Now: now}).Forecast(t.Context(), everything); err != nil || goal.Known || goal.Forecast.Ready() {
		t.Errorf("empty = %+v, %v", goal, err)
	}
}
