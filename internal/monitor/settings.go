// Package monitor watches measurements and findings, and tells people when a
// state changes. It only reads what scans and people decided.
package monitor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

// The kinds of monitor.
const (
	New       = "new"
	Threshold = "threshold"
	Change    = "change"
	Anomaly   = "anomaly"
	Target    = "target"
	Scan      = "scan"
	Signal    = "signal"
)

// Kinds lists the kinds in the order of the form.
var Kinds = []string{New, Threshold, Change, Anomaly, Target, Scan, Signal}

// What a monitor of scans looks at.
const (
	CheckFailed   = "failed"
	CheckLate     = "late"
	CheckCoverage = "coverage"
)

// Checks lists what a monitor of scans can look at.
var Checks = []string{CheckFailed, CheckLate, CheckCoverage}

var (
	// Levels are the metrics that a threshold can use, and Moves those of a change.
	Levels = []string{"open", "objects", "risk", "age_p90", "score"}
	Moves  = []string{"open", "opened", "risk", "score"}
)

const (
	defaultAge  = 7
	maxAge      = 90
	maxRepeat   = 24 * 30
	longestName = 100
	longestNote = 2000
)

// Settings are the details of a monitor. Which fields count depends on the kind.
type Settings struct {
	// Cluster limits the monitor to one cluster, by its ID. For a monitor of
	// scans it is the name of a configured cluster.
	Cluster string `json:"cluster,omitempty"`
	Metric  string `json:"metric,omitempty"`
	// Below turns the comparison around: the alarm starts at or below the value.
	Below   bool     `json:"below,omitempty"`
	Alarm   *float64 `json:"alarm,omitempty"`
	Warning *float64 `json:"warning,omitempty"`
	// Recover ends an alarm, and WarningRecover a warning. Without them, the
	// state ends at the value where it started.
	Recover        *float64 `json:"alarm_recovery,omitempty"`
	WarningRecover *float64 `json:"warning_recovery,omitempty"`
	// Days is the length of the period that a change compares: 1, 7, or 30.
	Days int `json:"days,omitempty"`
	// Percent compares with the share of the period before.
	Percent bool `json:"percent,omitempty"`
	// Soon adds a warning for findings that are due soon.
	Soon   bool     `json:"soon,omitempty"`
	Checks []string `json:"checks,omitempty"`
	// RepeatHours sends a reminder while a state lasts. 0 sends none.
	RepeatHours int `json:"repeat_hours,omitempty"`
	// SilentNoData hides missing data from the channels. The page shows it.
	SilentNoData bool `json:"silent_no_data,omitempty"`
	// MaxAge is the age in days of the last complete scan from which on the
	// monitor has no data.
	MaxAge int `json:"max_scan_age_days,omitempty"`
}

// ParseSettings reads stored or sent settings, and refuses unknown fields.
func ParseSettings(data []byte) (Settings, error) {
	var settings Settings
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&settings); err != nil {
		return settings, invalid("The settings of the monitor cannot be read.")
	}
	return settings, nil
}

func invalid(format string, values ...any) error {
	return &work.Problem{Status: http.StatusBadRequest, Message: fmt.Sprintf(format, values...)}
}

// open is what every monitor of findings looks at. Muted findings are no news.
var open = mustParse("-state:resolved -muted:yes")

var unmuted = mustParse("-muted:yes")

func mustParse(text string) query.Query {
	parsed, err := query.Parse(store.FindingSchema, text)
	if err != nil {
		panic(err)
	}
	return parsed
}

// Schema lists the fields that the condition of a kind can use.
func Schema(kind string) *query.Schema {
	if kind == Signal {
		return store.SignalSchema
	}
	return store.FindingSchema
}

// Check explains what is wrong with a monitor, and removes the settings that its
// kind does not use.
func Check(item *store.Monitor) error {
	item.Name = strings.TrimSpace(item.Name)
	if item.Name == "" || utf8.RuneCountInString(item.Name) > longestName {
		return invalid("Give the monitor a name with up to %d characters.", longestName)
	}
	if utf8.RuneCountInString(item.Message) > longestNote {
		return invalid("The note can have at most %d characters.", longestNote)
	}
	if !slices.Contains(Kinds, item.Kind) {
		return invalid("A monitor is one of: %s.", strings.Join(Kinds, ", "))
	}
	sent, err := ParseSettings(item.Config)
	if err != nil {
		return err
	}
	if _, err := query.Parse(Schema(item.Kind), item.Query); err != nil {
		return err
	}
	if sent.RepeatHours < 0 || sent.RepeatHours > maxRepeat {
		return invalid("A reminder can come every 1 to %d hours.", maxRepeat)
	}
	kept := Settings{Cluster: sent.Cluster, RepeatHours: sent.RepeatHours, SilentNoData: sent.SilentNoData, MaxAge: sent.MaxAge}
	if kept.MaxAge == 0 {
		kept.MaxAge = defaultAge
	}
	if kept.MaxAge < 1 || kept.MaxAge > maxAge {
		return invalid("The age of the last scan must be 1 to %d days.", maxAge)
	}
	switch item.Kind {
	case Signal:
		kept.MaxAge = 0 // An audit log is late after minutes, whatever the scans do.
	case Threshold, Change:
		metrics := Levels
		if item.Kind == Change {
			metrics = Moves
			kept.Days, kept.Percent = sent.Days, sent.Percent
			if !slices.Contains([]int{1, 7, 30}, kept.Days) {
				return invalid("A change compares periods of 1, 7, or 30 days.")
			}
		}
		if !slices.Contains(metrics, sent.Metric) {
			return invalid("The measurement must be one of: %s.", strings.Join(metrics, ", "))
		}
		if !analytics.FindMetric(sent.Metric).Filtered() && item.Query != "" {
			return invalid("The posture score belongs to a whole cluster, so it cannot follow a condition.")
		}
		kept.Metric, kept.Below, kept.Alarm, kept.Warning, kept.Recover, kept.WarningRecover = sent.Metric, sent.Below, sent.Alarm, sent.Warning, sent.Recover, sent.WarningRecover
		if err := kept.checkLevels(); err != nil {
			return err
		}
	case Target:
		kept.Soon = sent.Soon
	case Scan:
		if item.Query != "" {
			return invalid("A monitor of scans has no condition.")
		}
		for _, name := range Checks {
			if slices.Contains(sent.Checks, name) {
				kept.Checks = append(kept.Checks, name)
			}
		}
		if len(kept.Checks) == 0 || len(kept.Checks) != len(sent.Checks) {
			return invalid("Choose what to look at: %s.", strings.Join(Checks, ", "))
		}
	}
	item.Config, err = json.Marshal(kept)
	return err
}

// checkLevels makes sure that the values are in the only order that makes sense.
func (settings Settings) checkLevels() error {
	if settings.Alarm == nil {
		return invalid("Write the value at which the alarm starts.")
	}
	for _, value := range []*float64{settings.Alarm, settings.Warning, settings.Recover, settings.WarningRecover} {
		if value != nil && (math.IsNaN(*value) || math.Abs(*value) > 1e9) {
			return invalid("A value is too large.")
		}
	}
	// worse compares two values in the direction of the alarm.
	worse := func(left, right float64) bool { return left > right != settings.Below && left != right }
	switch {
	case settings.Warning != nil && !worse(*settings.Alarm, *settings.Warning):
		return invalid("The warning must start before the alarm.")
	case settings.Recover != nil && !worse(*settings.Alarm, *settings.Recover):
		return invalid("The alarm must end at a better value than the one where it starts.")
	case settings.WarningRecover != nil && (settings.Warning == nil || !worse(*settings.Warning, *settings.WarningRecover)):
		return invalid("The warning must end at a better value than the one where it starts.")
	}
	return nil
}

// judge returns the state for a value. A state ends only when the value passes
// its own recovery value, so a value that moves around the limit does not cause
// message after message.
func (settings Settings) judge(before string, value float64) string {
	reached := func(limit *float64) bool {
		return limit != nil && (settings.Below && value <= *limit || !settings.Below && value >= *limit)
	}
	// holds reports whether a state that started goes on.
	holds := func(end *float64) bool {
		return end != nil && (settings.Below && value < *end || !settings.Below && value > *end)
	}
	switch {
	case reached(settings.Alarm) || before == store.MonitorAlarm && holds(settings.Recover):
		return store.MonitorAlarm
	case reached(settings.Warning) || before != store.MonitorNormal && before != "" && before != store.MonitorNoData && holds(settings.WarningRecover):
		return store.MonitorWarning
	}
	return store.MonitorNormal
}

// Name is the name of a value for a person.
func (settings Settings) Name() string {
	if metric := analytics.FindMetric(settings.Metric); metric != nil {
		return metric.Label
	}
	return ""
}

// progress is what a monitor remembers between two checks.
type progress struct {
	// Event is the last event of a finding that the monitor saw.
	Event int64 `json:"event,omitempty"`
	// Scans opened findings that are still open.
	Scans []int64 `json:"scans,omitempty"`
	// Fresh are the scans or problems that no message named yet.
	Fresh []int64 `json:"fresh,omitempty"`
	// At is the time up to which passed due dates are known.
	At time.Time `json:"at,omitzero"`
	// Seen names the problems of the last check.
	Seen []string `json:"seen,omitempty"`
	// Pending is set while something new waits for a message.
	Pending bool `json:"pending,omitempty"`
	// Keys are the problems that other systems keep open.
	Keys []string `json:"keys,omitempty"`
}
