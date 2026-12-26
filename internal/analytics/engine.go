// Package analytics turns scan history into the numbers of charts. A value and
// the list behind it always come from the same rows, so their counts agree.
package analytics

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// Other is the group that collects the small values of a breakdown.
const Other = "Other"

// Value is a number that can be unknown. Unknown is never shown as zero.
type Value struct {
	Number float64
	Known  bool
}

func (value Value) MarshalJSON() ([]byte, error) {
	if !value.Known {
		return []byte("null"), nil
	}
	return json.Marshal(value.Number)
}

// Row is one group of a breakdown.
type Row struct {
	Keys   []string `json:"keys"`
	Value  Value    `json:"value"`
	Before Value    `json:"before"`
	// List is the query for the findings behind the value.
	List string `json:"query,omitempty"`
}

// Series is one group over time.
type Series struct {
	Name   string  `json:"name"`
	Points []Value `json:"points"`
	// Lists holds the query behind every point.
	Lists []string `json:"queries,omitempty"`
}

// Engine answers the questions of one page. It is not safe for concurrent use.
type Engine struct {
	Store   *store.Store
	Access  store.Access
	Cluster string
	// Now carries the time zone for days and weeks.
	Now time.Time
	// Filter is the choice at the top of a dashboard. Every metric about
	// findings follows it.
	Filter query.Query

	facts map[string]loaded
	scans []store.Scan
	since time.Time
	first time.Time
	marks map[[2]string]bool
}

// loaded holds the periods of one selection with the fields that were read.
type loaded struct {
	fields []string
	facts  []store.Fact
}

// usual are the groups that a page often shows next to each other. Reading them
// together takes one query instead of one for each chart.
var usual = []string{"severity", "namespace", "team", "category", "cluster"}

// load reads every period, so one query serves every range on a page.
func (engine *Engine) load(ctx context.Context, selection query.Query, groups []string) ([]store.Fact, error) {
	key := selection.String()
	full, found := engine.facts[key]
	missing := slices.ContainsFunc(groups, func(name string) bool { return !slices.Contains(full.fields, name) })
	if !found || missing {
		full = loaded{fields: slices.Clone(usual)}
		for _, name := range groups {
			if !slices.Contains(full.fields, name) {
				full.fields = append(full.fields, name)
			}
		}
		var err error
		if full.facts, err = engine.Store.FindingFacts(ctx, store.FindingQuery{Query: selection, Access: engine.Access, Cluster: engine.Cluster, Now: engine.Now}, full.fields, time.Time{}); err != nil {
			return nil, err
		}
		if engine.facts == nil {
			engine.facts = map[string]loaded{}
		}
		engine.facts[key] = full
	}
	positions := make([]int, len(groups))
	for index, name := range groups {
		positions[index] = slices.Index(full.fields, name)
	}
	facts, names := slices.Clone(full.facts), make([]string, len(groups)*len(full.facts))
	for index := range facts {
		own := names[index*len(groups) : (index+1)*len(groups) : (index+1)*len(groups)]
		for position, field := range positions {
			own[position] = facts[index].Groups[field]
		}
		facts[index].Groups = own
	}
	return facts, nil
}

// history returns the scans from a point in time on, oldest first.
func (engine *Engine) history(ctx context.Context, from time.Time) ([]store.Scan, error) {
	if engine.scans != nil && !from.Before(engine.since) {
		return engine.scans, nil
	}
	filter := store.ScanFilter{Since: from, Limit: 100000}
	if engine.Cluster != "" {
		filter.Clusters = []string{engine.Cluster}
	}
	scans, err := engine.Store.Scans(ctx, filter)
	if err != nil {
		return nil, err
	}
	slices.Reverse(scans)
	engine.scans, engine.since = append([]store.Scan{}, scans...), from
	return engine.scans, nil
}

// FirstScan returns when the history starts, or a zero time if there is none.
func (engine *Engine) FirstScan(ctx context.Context) (time.Time, error) {
	if engine.first.IsZero() {
		first, err := engine.Store.FirstScan(ctx, engine.Cluster)
		if err != nil {
			return first, err
		}
		engine.first = first
	}
	return engine.first, nil
}

// Scanned reports for every step whether a scan succeeded in it.
func (engine *Engine) Scanned(ctx context.Context, span Span) ([]bool, error) {
	scans, err := engine.history(ctx, span.From)
	if err != nil {
		return nil, err
	}
	result := make([]bool, len(span.Buckets))
	for _, scan := range scans {
		if index := span.index(scan.EndedAt); index >= 0 && scan.Status == store.ScanSucceeded {
			result[index] = true
		}
	}
	return result, nil
}

func (span Span) index(at time.Time) int {
	index, found := slices.BinarySearchFunc(span.Buckets, at, func(bucket Bucket, at time.Time) int { return bucket.From.Compare(at) })
	if !found {
		index--
	}
	if index < 0 || !at.Before(span.Buckets[index].To) && index < len(span.Buckets)-1 {
		return -1
	}
	return index
}

// Request asks for one metric.
type Request struct {
	Metric *Metric
	Query  query.Query
	Groups []string
	Span   Span
	// Limit is the number of groups before the rest becomes "Other".
	Limit int
	// Compare adds the value of the period before.
	Compare bool
}

func (engine *Engine) selection(request Request) query.Query {
	return everything.And(request.Query).And(engine.Filter)
}

// Total returns a single value. The value before is unknown if the history does
// not cover the whole period before.
func (engine *Engine) Total(ctx context.Context, request Request) (Row, error) {
	request.Groups = nil
	rows, err := engine.Breakdown(ctx, request)
	if err != nil || len(rows) == 0 {
		return Row{}, err
	}
	return rows[0], nil
}

// Breakdown returns one row for each group, the largest first. Fields with a
// natural order, such as severity, keep it.
func (engine *Engine) Breakdown(ctx context.Context, request Request) ([]Row, error) {
	metric, span := request.Metric, request.Span
	first, err := engine.FirstScan(ctx)
	if err != nil {
		return nil, err
	}
	beforeFrom, beforeTo := span.before()
	known := !first.IsZero() && first.Before(span.To)
	comparable := request.Compare && known && !first.After(beforeFrom)
	if metric.Stock() {
		comparable = request.Compare && known && first.Before(span.From)
	}
	if !metric.Filtered() {
		row := Row{}
		if row.Value, err = engine.own(ctx, metric, span.From, span.To, known); err == nil && comparable {
			row.Before, err = engine.own(ctx, metric, beforeFrom, beforeTo, true)
		}
		return []Row{row}, err
	}
	selection := engine.selection(request)
	facts, err := engine.load(ctx, selection, request.Groups)
	if err != nil {
		return nil, err
	}
	groups := map[string]*group{}
	var order []*group
	for index := range facts {
		fact := &facts[index]
		now := metric.includes(fact, span.From.UnixMilli(), end(span.To, engine.Now))
		before := comparable && metric.includes(fact, beforeFrom.UnixMilli(), beforeTo.UnixMilli())
		if !now && !before {
			continue
		}
		key := strings.Join(fact.Groups, "\x00")
		if groups[key] == nil {
			groups[key] = &group{keys: fact.Groups}
			order = append(order, groups[key])
		}
		if now {
			groups[key].now = append(groups[key].now, fact)
		}
		if before {
			groups[key].before = append(groups[key].before, fact)
		}
	}
	if len(request.Groups) == 0 && len(order) == 0 {
		order = append(order, &group{})
	}
	value := func(facts []*store.Fact, at time.Time, known bool) Value {
		if !known {
			return Value{}
		}
		number, known := metric.sum(distinct(facts), at)
		return Value{number, known}
	}
	for _, item := range order {
		item.size = value(item.now, span.To, true).Number
	}
	arrange(order, request.Groups)
	limit := request.Limit
	if limit > 0 && len(order) > limit {
		rest := &group{keys: slices.Repeat([]string{Other}, len(request.Groups)), rest: true}
		for _, item := range order[limit-1:] {
			rest.now, rest.before = append(rest.now, item.now...), append(rest.before, item.before...)
		}
		order = append(order[:limit-1:limit-1], rest)
	}
	rows := make([]Row, len(order))
	for index, item := range order {
		rows[index] = Row{Keys: item.keys, Value: value(item.now, span.To, known), Before: value(item.before, beforeTo, comparable)}
		narrowed := selection
		if !item.rest {
			for position, field := range request.Groups {
				narrowed = narrowed.Where(field, item.keys[position])
			}
		} else if len(request.Groups) == 1 {
			for _, named := range order[:index] {
				narrowed = narrowed.Exclude(request.Groups[0], named.keys[0])
			}
		} else {
			continue // No single query describes the rest of several fields.
		}
		rows[index].List = metric.list(narrowed, span.From, span.To, engine.Now)
	}
	return rows, nil
}

type group struct {
	keys        []string
	now, before []*store.Fact
	size        float64
	rest        bool
}

// end includes a period that starts at this very moment.
func end(to, now time.Time) int64 {
	if !to.Before(now) {
		return now.UnixMilli() + 1
	}
	return to.UnixMilli()
}

// distinct keeps one period for each finding, as a list does.
func distinct(facts []*store.Fact) []*store.Fact {
	highest := -1
	for _, fact := range facts {
		highest = max(highest, fact.Number)
	}
	seen := make([]bool, highest+1)
	result := make([]*store.Fact, 0, len(facts))
	for _, fact := range facts {
		if !seen[fact.Number] {
			seen[fact.Number] = true
			result = append(result, fact)
		}
	}
	return result
}

func arrange(groups []*group, fields []string) {
	slices.SortStableFunc(groups, func(left, right *group) int {
		for index, name := range fields {
			if values := store.FindingSchema.Field(name).Values; len(values) > 0 {
				if order := slices.Index(values, left.keys[index]) - slices.Index(values, right.keys[index]); order != 0 {
					return order
				}
			}
		}
		return cmp.Or(cmp.Compare(right.size, left.size), slices.Compare(left.keys, right.keys))
	})
}

// own calculates a metric about scans or changes.
func (engine *Engine) own(ctx context.Context, metric *Metric, from, to time.Time, known bool) (Value, error) {
	if !known {
		return Value{}, nil
	}
	if metric.kind == fromChanges {
		times, err := engine.Changes(ctx, from, to)
		return Value{float64(len(times)), true}, err
	}
	if !engine.Access.All {
		return Value{}, nil
	}
	start := from
	if metric.Stock() {
		start = time.UnixMilli(0) // The last scan can be older than the period.
	}
	scans, err := engine.history(ctx, start)
	if err != nil {
		return Value{}, err
	}
	number, known := metric.scan(matching(scans, metric, start, to))
	return Value{number, known}, nil
}

func matching(scans []store.Scan, metric *Metric, from, to time.Time) []store.Scan {
	var result []store.Scan
	for _, scan := range scans {
		failed := scan.Status == store.ScanFailed || scan.Status == store.ScanInterrupted
		if (metric.failed && failed || !metric.failed && scan.Status == store.ScanSucceeded) && !scan.StartedAt.Before(from) && scan.StartedAt.Before(to) {
			result = append(result, scan)
		}
	}
	return result
}

// Changes returns the times of the cluster changes in a period.
func (engine *Engine) Changes(ctx context.Context, from, to time.Time) ([]time.Time, error) {
	return engine.Store.ChangeTimes(ctx, store.ChangeFilter{Access: engine.Access, Cluster: engine.Cluster, Since: from, Until: time.UnixMilli(end(to, engine.Now))})
}

// Timeline returns the groups of a metric over time. The groups are chosen by
// their total over the whole range, so a color never changes its meaning.
func (engine *Engine) Timeline(ctx context.Context, request Request) ([]Series, error) {
	metric, span := request.Metric, request.Span
	first, err := engine.FirstScan(ctx)
	if err != nil {
		return nil, err
	}
	known := func(bucket Bucket) bool { return !first.IsZero() && first.Before(bucket.To) }
	if !metric.Filtered() {
		series := Series{Name: metric.Label, Points: make([]Value, len(span.Buckets))}
		for index, bucket := range span.Buckets {
			if series.Points[index], err = engine.own(ctx, metric, bucket.From, bucket.To, known(bucket)); err != nil {
				return nil, err
			}
		}
		return []Series{series}, nil
	}
	if len(request.Groups) > 1 {
		return nil, fmt.Errorf("a chart over time can have one group")
	}
	selection := engine.selection(request)
	facts, err := engine.load(ctx, selection, request.Groups)
	if err != nil {
		return nil, err
	}
	limits := make([][2]int64, len(span.Buckets))
	for position, bucket := range span.Buckets {
		limits[position] = [2]int64{bucket.From.UnixMilli(), end(bucket.To, engine.Now)}
	}
	buckets := map[string][][]*store.Fact{}
	var order []*group
	for index := range facts {
		fact := &facts[index]
		key := strings.Join(fact.Groups, "\x00")
		for position, limit := range limits {
			if !metric.includes(fact, limit[0], limit[1]) {
				continue
			}
			if buckets[key] == nil {
				buckets[key] = make([][]*store.Fact, len(span.Buckets))
				order = append(order, &group{keys: fact.Groups})
			}
			buckets[key][position] = append(buckets[key][position], fact)
		}
	}
	for _, item := range order {
		for _, facts := range buckets[strings.Join(item.keys, "\x00")] {
			item.size += float64(len(facts))
		}
	}
	if len(order) == 0 {
		if len(request.Groups) > 0 {
			return nil, nil
		}
		order = append(order, &group{})
	}
	arrange(order, request.Groups)
	names := make([]string, 0, len(order))
	for index, item := range order {
		if request.Limit > 0 && len(order) > request.Limit && index == request.Limit-1 {
			break
		}
		names = append(names, strings.Join(item.keys, "\x00"))
	}
	rest := order[len(names):]
	result := make([]Series, 0, len(names)+1)
	build := func(name string, narrowed query.Query, at func(position int) []*store.Fact) {
		series := Series{Name: name, Points: make([]Value, len(span.Buckets)), Lists: make([]string, len(span.Buckets))}
		for position, bucket := range span.Buckets {
			if !known(bucket) {
				continue
			}
			number, exists := metric.sum(distinct(at(position)), bucket.To)
			series.Points[position] = Value{number, exists}
			series.Lists[position] = metric.list(narrowed, bucket.From, bucket.To, engine.Now)
		}
		result = append(result, series)
	}
	others := selection
	for _, name := range names {
		narrowed, label := selection, metric.Label
		if len(request.Groups) > 0 {
			narrowed, label = selection.Where(request.Groups[0], name), name
			others = others.Exclude(request.Groups[0], name)
		}
		build(label, narrowed, func(position int) []*store.Fact {
			if buckets[name] == nil {
				return nil
			}
			return buckets[name][position]
		})
	}
	if len(rest) > 0 {
		build(Other, others, func(position int) []*store.Fact {
			var facts []*store.Fact
			for _, item := range rest {
				facts = append(facts, buckets[strings.Join(item.keys, "\x00")][position]...)
			}
			return facts
		})
	}
	return result, nil
}
