// Package trend finds unusual days in a series of daily measurements, and
// estimates when a falling series reaches a goal. The methods use medians, so
// one extreme day does not distort them, and every result can be explained in
// one sentence. The same input always gives the same result.
package trend

import (
	"math"
	"slices"
)

const (
	// Threshold is the deviation, in robust standard deviations, that is unusual.
	Threshold = 3.0
	// MinimumDays is the history that a result needs.
	MinimumDays = 14
	// MinimumMeasured is the number of different days that a forecast needs.
	MinimumMeasured = 8
	// MaximumForecast is the longest forecast in days.
	MaximumForecast = 90

	week       = 7
	windowDays = 4 * week
	// smallestScale is one finding. It keeps a flat series from dividing by zero.
	smallestScale = 1.0
	// normal makes the MAD of normal data equal to its standard deviation.
	normal = 1.4826
)

// Expectation is the range that the past days suggest for a day.
type Expectation struct {
	Middle, Low, High float64
	// Weekly is set when the same weekday explains the past better.
	Weekly bool
	// Missing is the number of days until there is enough history. The other
	// fields are zero until then.
	Missing int
}

// Unusual reports whether a value lies outside the range.
func (expected Expectation) Unusual(value float64) bool {
	return expected.Missing == 0 && (value < expected.Low || value > expected.High)
}

// Expect looks at the days before a day, oldest first.
func Expect(history []float64) Expectation {
	if missing := MinimumDays - len(history); missing > 0 {
		return Expectation{Missing: missing}
	}
	history = history[max(0, len(history)-windowDays):]
	middle := Median(history)
	level := func(int) float64 { return middle }
	scale := deviation(history, level)
	result := Expectation{Middle: middle}
	if len(history) == windowDays {
		var weekdays [week]float64
		for day := range weekdays {
			same := make([]float64, 0, windowDays/week)
			for index := day; index < len(history); index += week {
				same = append(same, history[index])
			}
			weekdays[day] = Median(same)
		}
		cycle := func(index int) float64 { return weekdays[index%week] }
		// Medians of four values fit noise too, so the cycle must be clear.
		if distance(history, cycle) < distance(history, level)/3 {
			scale = deviation(history, cycle)
			result.Middle, result.Weekly = weekdays[0], true
		}
	}
	scale = max(scale, smallestScale)
	result.Low, result.High = max(0, result.Middle-Threshold*scale), result.Middle+Threshold*scale
	return result
}

func deviation(values []float64, center func(int) float64) float64 {
	distances := make([]float64, len(values))
	for index, value := range values {
		distances[index] = math.Abs(value - center(index))
	}
	return Median(distances) * normal
}

func distance(values []float64, center func(int) float64) float64 {
	total := 0.0
	for index, value := range values {
		total += math.Abs(value - center(index))
	}
	return total
}

// Median returns 0 for no values.
func Median(values []float64) float64 { return Quantile(values, 0.5) }

// Quantile interpolates between the two closest values.
func Quantile(values []float64, share float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := slices.Sorted(slices.Values(values))
	position := share * float64(len(sorted)-1)
	low := int(position)
	if low+1 >= len(sorted) {
		return sorted[len(sorted)-1]
	}
	return sorted[low] + (position-float64(low))*(sorted[low+1]-sorted[low])
}

// Point is a measurement on a day. Days without a scan have no point.
type Point struct {
	Day   int
	Value float64
}

// Forecast is a straight line through the measurements, with a band that holds
// the middle 80 percent of the past deviations.
type Forecast struct {
	slope, start    float64
	below, above    float64
	last            int
	Horizon         int
	MissingDays     int
	MissingMeasured int
}

// Ready reports whether there was enough history.
func (forecast Forecast) Ready() bool {
	return forecast.MissingDays == 0 && forecast.MissingMeasured == 0
}

// Project estimates the line with the Theil-Sen method: the median of the
// slopes between all pairs of points.
func Project(points []Point) Forecast {
	if len(points) == 0 {
		return Forecast{MissingDays: MinimumDays, MissingMeasured: MinimumMeasured}
	}
	first, last := points[0].Day, points[len(points)-1].Day
	forecast := Forecast{last: last, MissingDays: max(0, MinimumDays-(last-first+1)), MissingMeasured: max(0, MinimumMeasured-len(points))}
	if !forecast.Ready() {
		return forecast
	}
	forecast.Horizon = min(last-first+1, MaximumForecast)
	slopes := make([]float64, 0, len(points)*(len(points)-1)/2)
	for index, left := range points {
		for _, right := range points[index+1:] {
			if right.Day != left.Day {
				slopes = append(slopes, (right.Value-left.Value)/float64(right.Day-left.Day))
			}
		}
	}
	forecast.slope = Median(slopes)
	rest := make([]float64, len(points))
	for index, point := range points {
		rest[index] = point.Value - forecast.slope*float64(point.Day)
	}
	forecast.start = Median(rest)
	for index := range rest {
		rest[index] -= forecast.start
	}
	forecast.below, forecast.above = Quantile(rest, 0.1), Quantile(rest, 0.9)
	return forecast
}

// At returns the line and its band some days after the last measurement.
func (forecast Forecast) At(days int) (middle, low, high float64) {
	middle = forecast.start + forecast.slope*float64(forecast.last+days)
	return max(0, middle), max(0, middle+forecast.below), max(0, middle+forecast.above)
}

// Arrival is the time until a goal, in days after the last measurement.
type Arrival struct {
	// Falling is false when the series does not move toward the goal.
	Falling             bool
	Early, Middle, Late int
	// Beyond is set when the middle of the estimate lies after the horizon.
	Beyond bool
}

// Reach estimates when the series falls to a goal.
func (forecast Forecast) Reach(goal float64) Arrival {
	if !forecast.Ready() || forecast.slope >= 0 {
		return Arrival{}
	}
	days := func(offset float64) int {
		return max(0, int(math.Ceil((goal-offset-forecast.start)/forecast.slope))-forecast.last)
	}
	arrival := Arrival{Falling: true, Early: days(forecast.below), Middle: days(0), Late: days(forecast.above)}
	arrival.Beyond = arrival.Middle > forecast.Horizon
	return arrival
}
