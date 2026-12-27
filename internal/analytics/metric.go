package analytics

import (
	"slices"
	"time"

	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/trend"
)

// Units of metrics.
const (
	UnitCount   = "count"
	UnitPoints  = "points"
	UnitDays    = "days"
	UnitPercent = "percent"
	UnitSeconds = "seconds"
)

// kind says which periods or scans a metric counts.
type kind int

const (
	openAt     kind = iota // Findings that are open at the end.
	openedIn               // Findings that a period starts for.
	closedIn               // Findings that a period ends for.
	returnedIn             // Findings that come back.
	fromScans              // Values of the scans themselves.
	fromChanges
)

// Metric is one measurement with a fixed definition.
type Metric struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	// Help is the definition that the interface shows next to every number.
	Help string `json:"help"`
	Unit string `json:"unit"`
	// Falling is set when a lower value is better.
	Falling bool `json:"lower_is_better"`
	kind    kind
	// sum combines the matching periods at a point in time.
	sum func(facts []*store.Fact, at time.Time) (float64, bool)
	// scan combines the successful scans, oldest first.
	scan func(scans []store.Scan) (float64, bool)
	// failed includes scans that did not succeed.
	failed bool
}

// Stock reports whether the metric describes a point in time. Other metrics
// count what happened during a period.
func (metric *Metric) Stock() bool {
	return metric.kind == openAt || metric.Name == "score" || metric.Name == "unowned"
}

// Additive reports whether the values of all groups add up to the total. An
// object can have findings in several groups, so objects do not.
func (metric *Metric) Additive() bool {
	return metric.Filtered() && metric.Name != "objects" && (metric.Unit == UnitCount || metric.Unit == UnitPoints)
}

// Filtered reports whether a query on findings can narrow the metric.
func (metric *Metric) Filtered() bool { return metric.kind < fromScans }

func total(value func(*store.Fact) float64) func([]*store.Fact, time.Time) (float64, bool) {
	return func(facts []*store.Fact, _ time.Time) (float64, bool) {
		sum := 0.0
		for _, fact := range facts {
			sum += value(fact)
		}
		return sum, true
	}
}

func share(quantile float64, value func(*store.Fact, time.Time) int64) func([]*store.Fact, time.Time) (float64, bool) {
	return func(facts []*store.Fact, at time.Time) (float64, bool) {
		if len(facts) == 0 {
			return 0, false
		}
		days := make([]float64, len(facts))
		for index, fact := range facts {
			days[index] = float64(value(fact, at)) / float64(24*time.Hour/time.Millisecond)
		}
		return trend.Quantile(days, quantile), true
	}
}

var (
	one  = total(func(*store.Fact) float64 { return 1 })
	risk = total(func(fact *store.Fact) float64 { return float64(fact.Risk) })
	age  = func(fact *store.Fact, at time.Time) int64 { return at.UnixMilli() - fact.FirstSeen }
	fix  = func(fact *store.Fact, _ time.Time) int64 { return fact.Closed - fact.FirstSeen }
)

func objects(facts []*store.Fact, _ time.Time) (float64, bool) {
	seen := map[string]bool{}
	for _, fact := range facts {
		seen[fact.Object] = true
	}
	return float64(len(seen)), true
}

// score averages the last score of every cluster.
func score(scans []store.Scan) (float64, bool) {
	latest := map[string]int{}
	for _, scan := range scans {
		if scan.Score != nil {
			latest[scan.ClusterID] = *scan.Score
		}
	}
	sum := 0
	for _, value := range latest {
		sum += value
	}
	return float64(sum) / float64(max(len(latest), 1)), len(latest) > 0
}

// unowned is the share of assets without an owner in the last scan of every
// cluster. Scans of older versions did not count them.
func unowned(scans []store.Scan) (float64, bool) {
	latest := map[string]store.Scan{}
	for _, scan := range scans {
		if scan.Assets != nil && scan.Unowned != nil {
			latest[scan.ClusterID] = scan
		}
	}
	total, without := 0, 0
	for _, scan := range latest {
		total, without = total+*scan.Assets, without+*scan.Unowned
	}
	return 100 * float64(without) / float64(max(total, 1)), total > 0
}

func duration(scans []store.Scan) (float64, bool) {
	seconds := make([]float64, 0, len(scans))
	for _, scan := range scans {
		seconds = append(seconds, scan.Duration().Seconds())
	}
	return trend.Median(seconds), len(seconds) > 0
}

// Metrics lists every measurement that a chart can show.
var Metrics = []Metric{
	{Name: "open", Label: "Open findings", Help: "Findings that the last successful scan still saw or could not check again.", Unit: UnitCount, Falling: true, kind: openAt, sum: one},
	{Name: "opened", Label: "New findings", Help: "Findings that a scan opened or reopened during the period. What the first scan of a cluster found does not count as new.", Unit: UnitCount, Falling: true, kind: openedIn, sum: one},
	{Name: "resolved", Label: "Resolved findings", Help: "Findings that a complete scan proved gone during the period.", Unit: UnitCount, kind: closedIn, sum: one},
	{Name: "came_back", Label: "Findings that came back", Help: "Findings that were resolved before and returned during the period.", Unit: UnitCount, Falling: true, kind: returnedIn, sum: one},
	{Name: "objects", Label: "Affected objects", Help: "Different cluster objects with at least one open finding.", Unit: UnitCount, Falling: true, kind: openAt, sum: objects},
	{Name: "risk", Label: "Total risk", Help: "The sum of the risk scores of all open findings.", Unit: UnitPoints, Falling: true, kind: openAt, sum: risk},
	{Name: "risk_removed", Label: "Risk removed", Help: "The sum of the risk scores of the findings that were resolved during the period.", Unit: UnitPoints, kind: closedIn, sum: risk},
	{Name: "age_median", Label: "Median age", Help: "Half of the open findings are older than this. The age starts when KubeHunt first saw the finding.", Unit: UnitDays, Falling: true, kind: openAt, sum: share(0.5, age)},
	{Name: "age_p90", Label: "Age, slowest tenth", Help: "One in ten open findings is older than this.", Unit: UnitDays, Falling: true, kind: openAt, sum: share(0.9, age)},
	{Name: "time_to_resolve", Label: "Median time to resolve", Help: "Half of the findings that were resolved during the period took longer than this, from the first time KubeHunt saw them.", Unit: UnitDays, Falling: true, kind: closedIn, sum: share(0.5, fix)},
	{Name: "time_to_resolve_p90", Label: "Time to resolve, slowest tenth", Help: "One in ten findings that were resolved during the period took longer than this.", Unit: UnitDays, Falling: true, kind: closedIn, sum: share(0.9, fix)},
	{Name: "score", Label: "Posture score", Help: "The share of assessed rules without an open finding, weighted by severity: critical 10, high 5, medium 2, low 1. Several clusters count equally.", Unit: UnitPercent, kind: fromScans, scan: score},
	{Name: "unowned", Label: "Assets without an owner", Help: "The share of workloads, namespaces, services, entry points, service accounts, and images that no team claims.", Unit: UnitPercent, Falling: true, kind: fromScans, scan: unowned},
	{Name: "scans", Label: "Successful scans", Help: "Scans that ended with a complete result during the period.", Unit: UnitCount, kind: fromScans, scan: func(scans []store.Scan) (float64, bool) { return float64(len(scans)), true }},
	{Name: "scans_failed", Label: "Failed scans", Help: "Scans that failed or were interrupted during the period.", Unit: UnitCount, Falling: true, kind: fromScans, failed: true, scan: func(scans []store.Scan) (float64, bool) { return float64(len(scans)), true }},
	{Name: "scan_time", Label: "Median scan time", Help: "Half of the successful scans during the period took longer than this.", Unit: UnitSeconds, Falling: true, kind: fromScans, scan: duration},
	{Name: "changes", Label: "Cluster changes", Help: "Added, removed, and changed objects with security-relevant settings.", Unit: UnitCount, kind: fromChanges},
}

// FindMetric returns nil for an unknown name.
func FindMetric(name string) *Metric {
	index := slices.IndexFunc(Metrics, func(metric Metric) bool { return metric.Name == name })
	if index < 0 {
		return nil
	}
	return &Metrics[index]
}

// includes reports whether a period counts between two points in time. Metrics
// about a point in time use the last instant.
func (metric *Metric) includes(fact *store.Fact, from, to int64) bool {
	switch metric.kind {
	case openAt:
		return fact.Opened < to && (fact.Closed == 0 || fact.Closed >= to)
	case openedIn:
		return !fact.Baseline && fact.Opened >= from && fact.Opened < to
	case closedIn:
		return fact.Closed >= from && fact.Closed < to && fact.Closed != 0
	case returnedIn:
		return fact.Opened > fact.FirstSeen && fact.Opened >= from && fact.Opened < to
	}
	return false
}

// list returns the query for exactly the findings that a value counts.
func (metric *Metric) list(selection query.Query, from, to, now time.Time) string {
	until := time.UnixMilli(end(to, now))
	switch metric.kind {
	case openAt:
		if !to.Before(now) {
			return selection.And(notResolved).String()
		}
		return selection.At("open_at", to.Add(-time.Millisecond)).String()
	case openedIn:
		return selection.During("opened", from, until).String()
	case closedIn:
		return selection.During("closed", from, until).String()
	case returnedIn:
		return selection.During("came_back", from, until).String()
	}
	return ""
}

var (
	everything  = mustParse("")
	notResolved = mustParse("-state:resolved")
)

func mustParse(input string) query.Query {
	parsed, err := query.Parse(store.FindingSchema, input)
	if err != nil {
		panic(err)
	}
	return parsed
}
