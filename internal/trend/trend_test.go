package trend

import (
	"math"
	"math/rand/v2"
	"testing"
)

func series(days int, value func(int) float64) []float64 {
	result := make([]float64, days)
	for day := range result {
		result[day] = value(day)
	}
	return result
}

func TestUnusualDays(t *testing.T) {
	flat := func(int) float64 { return 20 }
	rising := func(day int) float64 { return float64(100 + day) }
	weekend := func(day int) float64 {
		if day%7 >= 5 {
			return 200
		}
		return 20
	}
	for _, test := range []struct {
		name    string
		history []float64
		value   float64
		want    bool
	}{
		{"flat", series(28, flat), 20, false},
		{"one more on a flat line", series(28, flat), 21, false},
		{"jump", series(28, flat), 40, true},
		{"drop", series(28, flat), 2, true},
		{"steady growth", series(28, rising), 128, false},
		{"earlier jump does not hide a new one", append(series(27, flat), 500), 60, true},
		{"weekend is high as always", series(33, weekend), 200, false},
		{"weekday as high as a weekend", series(28, weekend), 200, true},
	} {
		if expected := Expect(test.history); expected.Unusual(test.value) != test.want {
			t.Errorf("%s: %+v, unusual = %v", test.name, expected, !test.want)
		}
	}
	if expected := Expect(series(10, flat)); expected.Missing != 4 || expected.Unusual(1000) {
		t.Errorf("short history = %+v", expected)
	}
}

// The rate is written in the README, so this test measures it.
func TestFalseAlarmRate(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	const runs = 10000
	alarms := 0
	for range runs {
		history := series(28, func(int) float64 { return math.Round(100 + 10*random.NormFloat64()) })
		if Expect(history).Unusual(math.Round(100 + 10*random.NormFloat64())) {
			alarms++
		}
	}
	rate := float64(alarms) / runs
	t.Logf("false alarms: %.2f%% of days", rate*100)
	if rate > 0.02 {
		t.Errorf("false alarm rate = %.3f", rate)
	}
}

func points(days int, value func(int) float64) []Point {
	result := make([]Point, days)
	for day := range result {
		result[day] = Point{day, value(day)}
	}
	return result
}

func TestForecast(t *testing.T) {
	falling := Project(points(40, func(day int) float64 { return float64(60 - day + day%3 - 1) }))
	if arrival := falling.Reach(0); !arrival.Falling || arrival.Beyond || arrival.Middle < 19 || arrival.Middle > 23 || arrival.Early > arrival.Middle || arrival.Late < arrival.Middle {
		t.Errorf("falling = %+v", arrival)
	}
	if middle, low, high := falling.At(10); low > middle || high < middle || math.Abs(middle-11) > 2 {
		t.Errorf("in ten days = %v, %v, %v", middle, low, high)
	}
	if arrival := Project(points(30, func(day int) float64 { return float64(60 + day) })).Reach(0); arrival.Falling {
		t.Errorf("rising = %+v", arrival)
	}
	if arrival := Project(points(30, func(day int) float64 { return 1000 - float64(day) })).Reach(0); !arrival.Beyond {
		t.Errorf("slow = %+v", arrival)
	}
	outlier := points(30, func(day int) float64 { return float64(60 - day) })
	outlier[12].Value = 900
	if arrival := Project(outlier).Reach(0); arrival.Middle != 31 {
		t.Errorf("with an outlier = %+v", arrival)
	}
	if short := Project(points(5, func(int) float64 { return 1 })); short.Ready() || short.MissingDays != 9 || short.MissingMeasured != 3 {
		t.Errorf("short = %+v", short)
	}
	if Project(nil).Ready() {
		t.Error("no points give a forecast")
	}
}
