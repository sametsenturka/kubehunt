package analytics

import (
	"errors"
	"time"
)

// Bucket is one step on a time axis. To is not part of it.
type Bucket struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
	// Partial is set for the current step, which has not ended yet.
	Partial bool `json:"partial,omitempty"`
}

// Span is the time range of a dashboard.
type Span struct {
	Name    string    `json:"name"`
	From    time.Time `json:"from"`
	To      time.Time `json:"to"`
	Step    string    `json:"step"`
	Buckets []Bucket  `json:"-"`
}

// Preset is a range that ends now.
type Preset struct {
	Name, Label string
	days        int
}

// Presets lists the ranges of the time picker.
var Presets = []Preset{{"24h", "Past 24 hours", 1}, {"7d", "Past 7 days", 7}, {"30d", "Past 30 days", 30}, {"90d", "Past 90 days", 90}, {"1y", "Past year", 364}}

// DefaultPreset is used when nobody chose a range.
const DefaultPreset = "30d"

const (
	hourly = "hour"
	daily  = "day"
	weekly = "week"

	maxSpan = 5 * 366 * 24 * time.Hour
)

// NewSpan returns the range of a preset. Unknown names give the default.
func NewSpan(name string, now time.Time) Span {
	for _, preset := range Presets {
		if preset.Name != name {
			continue
		}
		start := midnight(now).AddDate(0, 0, 1-preset.days)
		if preset.days == 1 {
			start = now.Truncate(time.Hour).Add(-23 * time.Hour)
		}
		span := newSpan(start, now, now)
		span.Name = name
		return span
	}
	return NewSpan(DefaultPreset, now)
}

// CustomSpan returns the range from one day to another, both included.
func CustomSpan(from, to string, now time.Time) (Span, error) {
	start, startErr := parseMoment(from, now)
	end, endErr := parseMoment(to, now)
	if len(to) == len(time.DateOnly) {
		end = end.AddDate(0, 0, 1)
	}
	if err := errors.Join(startErr, endErr); err != nil {
		return Span{}, errors.New("use dates such as 2026-01-31")
	}
	if end.After(now) {
		end = now
	}
	if !start.Before(end) {
		return Span{}, errors.New("the start must be before the end")
	}
	if end.Sub(start) > maxSpan {
		return Span{}, errors.New("a range can be at most five years")
	}
	return newSpan(start, end, now), nil
}

func parseMoment(input string, now time.Time) (time.Time, error) {
	if at, err := time.Parse(time.RFC3339, input); err == nil {
		return at.In(now.Location()), nil
	}
	return time.ParseInLocation(time.DateOnly, input, now.Location())
}

func midnight(at time.Time) time.Time {
	return time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, at.Location())
}

func newSpan(from, to, now time.Time) Span {
	span := Span{Name: "custom", From: from, To: to, Step: daily}
	switch length := to.Sub(from); {
	case length <= 48*time.Hour:
		span.Step = hourly
	case length > 100*24*time.Hour:
		span.Step = weekly
	}
	for start := from; start.Before(to); {
		var end time.Time
		switch span.Step {
		case hourly:
			end = start.Truncate(time.Hour).Add(time.Hour)
		case weekly:
			end = midnight(start).AddDate(0, 0, 7)
		default:
			end = midnight(start).AddDate(0, 0, 1)
		}
		partial := end.After(now)
		if end.After(to) {
			end = to
		}
		span.Buckets = append(span.Buckets, Bucket{From: start, To: end, Partial: partial})
		start = end
	}
	return span
}

// before returns the range of the same length that ends where the span starts.
func (span Span) before() (from, to time.Time) {
	if span.Step == hourly {
		return span.From.Add(-span.To.Sub(span.From)), span.From
	}
	days := int(midnight(span.To).Sub(midnight(span.From)).Hours()/24+0.5) + 1
	if span.To.Equal(midnight(span.To)) {
		days--
	}
	return span.From.AddDate(0, 0, -max(days, 1)), span.From
}
