// Package schedule repeats scans at an interval or at fixed times.
package schedule

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // Windows and minimal containers have no time zone files.
)

// Minimum is the shortest time between two scans of a cluster.
const Minimum = 5 * time.Minute

// Expression says when to scan. It is an interval or five cron fields.
type Expression struct {
	interval time.Duration
	fields   [5]uint64 // Bit sets for minute, hour, day, month, and weekday.
	anyDay   bool
	anyWeek  bool
	anyHour  bool
	location *time.Location
}

var fieldRanges = [5]struct {
	name     string
	low, top int
	names    []string
}{
	{"minute", 0, 59, nil},
	{"hour", 0, 23, nil},
	{"day", 1, 31, nil},
	{"month", 1, 12, []string{"", "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"}},
	{"weekday", 0, 7, []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}},
}

// Parse reads "15m", "24h", or "0 2 * * 1-5". The timezone applies to cron
// fields.
func Parse(text, timezone string) (Expression, error) {
	location, err := time.LoadLocation(timezone)
	if err != nil {
		return Expression{}, fmt.Errorf("unknown time zone %q", timezone)
	}
	fields := strings.Fields(text)
	if len(fields) == 1 {
		interval, err := time.ParseDuration(fields[0])
		if err != nil {
			return Expression{}, fmt.Errorf("%q is not an interval such as 1h, and not a cron expression with five fields", text)
		}
		if interval < Minimum {
			return Expression{}, fmt.Errorf("the shortest interval is %s", shortDuration(Minimum))
		}
		return Expression{interval: interval, location: location}, nil
	}
	if len(fields) != len(fieldRanges) {
		return Expression{}, errors.New("a cron expression has five fields: minute, hour, day, month, weekday")
	}
	expression := Expression{location: location, anyDay: strings.HasPrefix(fields[2], "*"), anyWeek: strings.HasPrefix(fields[4], "*"), anyHour: fields[1] == "*"}
	for index, field := range fields {
		if expression.fields[index], err = parseField(field, index); err != nil {
			return Expression{}, err
		}
	}
	if expression.fields[4]&(1<<7) != 0 {
		expression.fields[4] |= 1 // Both 0 and 7 are Sunday.
	}
	now := time.Now()
	first := expression.Next(now)
	if first.IsZero() {
		return Expression{}, errors.New("the cron expression never matches a date")
	}
	for range 60 {
		second := expression.Next(first)
		if second.Sub(first) < Minimum {
			return Expression{}, fmt.Errorf("the shortest interval is %s", shortDuration(Minimum))
		}
		first = second
	}
	return expression, nil
}

// Location is the zone in which the fields count.
func (expression Expression) Location() *time.Location { return expression.location }

func shortDuration(value time.Duration) string {
	return strings.TrimSuffix(strings.TrimSuffix(value.String(), "0s"), "0m")
}

func parseField(text string, index int) (uint64, error) {
	limits := fieldRanges[index]
	number := func(value string) (int, error) {
		for position, name := range limits.names {
			if name != "" && strings.EqualFold(name, value) {
				return position, nil
			}
		}
		result, err := strconv.Atoi(value)
		if err != nil || result < limits.low || result > limits.top {
			return 0, fmt.Errorf("%q is not a valid %s", value, limits.name)
		}
		return result, nil
	}
	var set uint64
	for part := range strings.SplitSeq(text, ",") {
		span, stepText, stepped := strings.Cut(part, "/")
		step := 1
		if stepped {
			var err error
			if step, err = strconv.Atoi(stepText); err != nil || step < 1 || step > limits.top {
				return 0, fmt.Errorf("%q is not a valid step for the %s", stepText, limits.name)
			}
		}
		low, top := limits.low, limits.top
		if span != "*" {
			from, to, ranged := strings.Cut(span, "-")
			var err error
			if low, err = number(from); err != nil {
				return 0, err
			}
			if !stepped {
				top = low
			}
			if ranged {
				if top, err = number(to); err != nil {
					return 0, err
				}
			}
			if top < low {
				return 0, fmt.Errorf("%q is not a valid range for the %s", span, limits.name)
			}
		}
		for value := low; value <= top; value += step {
			set |= 1 << value
		}
	}
	return set, nil
}

func (expression Expression) has(field, value int) bool {
	return expression.fields[field]&(1<<value) != 0
}

func (expression Expression) day(date time.Time) bool {
	if !expression.has(3, int(date.Month())) {
		return false
	}
	day, week := expression.has(2, date.Day()), expression.has(4, int(date.Weekday()))
	// Cron runs on either match when both fields are restricted.
	if !expression.anyDay && !expression.anyWeek {
		return day || week
	}
	return day && week
}

// Next returns the first time after the given one, or the zero time if there is
// none in the next eight years. A daily scan runs once on a day when the clock
// changes: a skipped time moves forward, and a repeated time counts once.
func (expression Expression) Next(after time.Time) time.Time {
	if expression.interval > 0 {
		return after.Add(expression.interval)
	}
	local := after.In(expression.location)
	if expression.anyHour {
		// Every hour also means every repeated hour.
		candidate := after.Truncate(time.Minute).Add(time.Minute)
		for range 60 * 48 {
			at := candidate.In(expression.location)
			if expression.day(at) && expression.has(0, at.Minute()) {
				return candidate
			}
			candidate = candidate.Add(time.Minute)
		}
	}
	// Work with the wall clock, and convert to an instant only at the end.
	wall := time.Date(local.Year(), local.Month(), local.Day(), local.Hour(), local.Minute(), 0, 0, time.UTC)
	date := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, time.UTC)
	for range 366 * 8 {
		if expression.day(date) {
			for minute := range 24 * 60 {
				if !expression.has(1, minute/60) || !expression.has(0, minute%60) {
					continue
				}
				candidate := date.Add(time.Duration(minute) * time.Minute)
				if !candidate.After(wall) {
					continue
				}
				instant := time.Date(candidate.Year(), candidate.Month(), candidate.Day(), minute/60, minute%60, 0, 0, expression.location)
				// Date can return either of two repeated times. Take the first.
				if earlier := instant.Add(-time.Hour); earlier.Hour() == instant.Hour() {
					instant = earlier
				}
				if instant.After(after) {
					return instant
				}
			}
		}
		date = date.AddDate(0, 0, 1)
	}
	return time.Time{}
}

// Period is the usual time between two runs around the given time.
func (expression Expression) Period(around time.Time) time.Duration {
	if expression.interval > 0 {
		return expression.interval
	}
	first := expression.Next(around)
	return expression.Next(first).Sub(first)
}
