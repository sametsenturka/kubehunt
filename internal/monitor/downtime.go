package monitor

import (
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// The scopes of a downtime.
const (
	ScopeAll       = "all"
	ScopeMonitor   = "monitor"
	ScopeCluster   = "cluster"
	ScopeNamespace = "namespace"
	ScopeTeam      = "team"
)

// Scopes lists them in the order of the form.
var Scopes = []string{ScopeMonitor, ScopeTeam, ScopeNamespace, ScopeCluster, ScopeAll}

const longestDowntime = 90 * 24 * time.Hour

func step(item store.Downtime) int {
	switch item.Repeat {
	case "daily":
		return 1
	case "weekly":
		return 7
	}
	return 0
}

// CheckDowntime explains what is wrong with a downtime.
func CheckDowntime(item *store.Downtime, now time.Time) error {
	item.Name, item.Target = strings.TrimSpace(item.Name), strings.TrimSpace(item.Target)
	if item.Name == "" || len(item.Name) > longestName {
		return invalid("Give the downtime a name with up to %d characters, so that others understand it.", longestName)
	}
	known := false
	for _, scope := range Scopes {
		known = known || scope == item.Scope
	}
	if !known {
		return invalid("A downtime is for one of: %s.", strings.Join(Scopes, ", "))
	}
	if item.Scope == ScopeAll {
		item.Target = ""
	} else if item.Target == "" || len(item.Target) > 253 {
		return invalid("Choose what the downtime is for.")
	}
	zone, err := time.LoadLocation(item.Timezone)
	if err != nil || item.Timezone == "" {
		return invalid("The time zone is not known.")
	}
	item.Starts, item.Ends = item.Starts.In(zone), item.Ends.In(zone)
	length := item.Ends.Sub(item.Starts)
	if item.Starts.IsZero() || length <= 0 || length > longestDowntime {
		return invalid("The end must be after the start, and at most 90 days later.")
	}
	switch item.Repeat {
	case "":
		item.Until = time.Time{}
		if !item.Ends.After(now) {
			return invalid("The downtime is already over.")
		}
	case "daily", "weekly":
		if item.Ends.After(item.Starts.AddDate(0, 0, step(*item))) {
			return invalid("A downtime must end before it repeats.")
		}
		if !item.Until.IsZero() && item.Until.Before(item.Starts) {
			return invalid("The repetition must end after the first start.")
		}
	default:
		return invalid("A downtime repeats daily, weekly, or not at all.")
	}
	return nil
}

// Occurrence returns the time of a downtime that goes on now, or of the next
// one. It is false if there is none. A repeated downtime starts at the same time
// of day, also after the clocks change.
func Occurrence(item store.Downtime, now time.Time) (start, end time.Time, found bool) {
	zone, err := time.LoadLocation(item.Timezone)
	if err != nil {
		zone = time.UTC
	}
	first, last := item.Starts.In(zone), item.Ends.In(zone)
	days := step(item)
	if days == 0 {
		return first, last, last.After(now)
	}
	index := max(0, int(now.Sub(first).Hours()/24)/days-1)
	for ; ; index++ {
		start, end = first.AddDate(0, 0, index*days), last.AddDate(0, 0, index*days)
		if !item.Until.IsZero() && start.After(item.Until) {
			return start, end, false
		}
		if end.After(now) {
			return start, end, true
		}
	}
}

// Active reports whether a downtime goes on now.
func Active(item store.Downtime, now time.Time) bool {
	start, _, found := Occurrence(item, now)
	return found && !start.After(now)
}

// quiet is what the active downtimes of one moment hold back.
type quiet struct {
	all        bool
	monitors   map[string]bool
	clusters   map[string]bool
	namespaces []string
	teams      []string
}

func silence(downtimes []store.Downtime, now time.Time) quiet {
	result := quiet{monitors: map[string]bool{}, clusters: map[string]bool{}}
	for _, item := range downtimes {
		if !Active(item, now) {
			continue
		}
		switch item.Scope {
		case ScopeAll:
			result.all = true
		case ScopeMonitor:
			result.monitors[item.Target] = true
		case ScopeCluster:
			result.clusters[item.Target] = true
		case ScopeNamespace:
			result.namespaces = append(result.namespaces, item.Target)
		case ScopeTeam:
			result.teams = append(result.teams, item.Target)
		}
	}
	return result
}

// loud removes the findings in a downtime from a selection. The clusters need
// their names, because a query uses names.
func (quiet quiet) loud(selected query.Query, clusters map[string]string) query.Query {
	exclude := func(field, value string) {
		selected = selected.And(mustParse("-" + field + ":" + query.Quote(value)))
	}
	for id := range quiet.clusters {
		if name := clusters[id]; name != "" {
			exclude("cluster", name)
		}
	}
	for _, name := range quiet.namespaces {
		exclude("namespace", name)
	}
	for _, name := range quiet.teams {
		exclude("team", name)
	}
	return selected
}

func (quiet quiet) partial() bool {
	return len(quiet.clusters)+len(quiet.namespaces)+len(quiet.teams) > 0
}
