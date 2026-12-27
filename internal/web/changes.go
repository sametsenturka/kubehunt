package web

import (
	"html/template"
	"slices"
	"strconv"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/store"
)

var changeTypes = []struct{ name, label, color string }{
	{store.ChangeAdded, "Added", "color-3"}, {store.ChangeModified, "Changed", "color-1"}, {store.ChangeRemoved, "Removed", "color-other"}, {store.ChangeRecreated, "Created again", "color-5"},
}

func changeLabel(kind string) string {
	for _, item := range changeTypes {
		if item.name == kind {
			return item.label
		}
	}
	return capitalize(kind)
}

type changeRow struct {
	store.ResourceChange
	FindingsURL string
}

type changeDay struct {
	Day  time.Time
	Rows []changeRow
}

type legendItem struct{ Label, Color string }

type changesView struct {
	framed
	Ranges   []sortLink
	Facets   []facet
	Filters  []facetValue
	Object   string
	Clear    string
	Chart    template.HTML
	Legend   []legendItem
	Days     []changeDay
	Total    int
	From, To int
	Previous,
	Next string
}

func (visit *visit) handleChanges() error {
	address := parseQuery("/changes", visit.r.URL.Query(), "cluster", "range", "type", "area", "namespace", "object", "page")
	span := analytics.NewSpan(address.Get("range"), visit.now)
	filter := store.ChangeFilter{Access: visit.access(), Cluster: visit.cluster.filter(), Object: address.Get("object"), Types: address.values["type"], Areas: address.values["area"], Since: span.From, Until: span.To}
	for _, name := range address.values["namespace"] {
		if name == clusterScoped {
			name = ""
		}
		filter.Namespaces = append(filter.Namespaces, name)
	}
	view := &changesView{Object: filter.Object, Clear: visit.link("/changes", "range", span.Name)}
	for _, preset := range analytics.Presets {
		next := address.clone()
		next.values.Del("page")
		view.Ranges = append(view.Ranges, sortLink{Label: preset.Label, URL: next.With("range", preset.Name), Active: preset.Name == span.Name})
	}
	if filter.Object != "" {
		view.Filters = append(view.Filters, facetValue{Label: "Object: " + filter.Object, URL: address.With("object", "")})
	}
	for _, item := range []struct {
		key, name string
		clear     func(*store.ChangeFilter)
		label     func(string) string
	}{
		{"type", "Type", func(filter *store.ChangeFilter) { filter.Types = nil }, changeLabel},
		{"area", "Area", func(filter *store.ChangeFilter) { filter.Areas = nil }, capitalize},
		{"namespace", "Namespace", func(filter *store.ChangeFilter) { filter.Namespaces = nil }, namespaceValue},
	} {
		others := filter
		item.clear(&others)
		counts, err := visit.database.ChangeFacet(visit.ctx(), others, item.key)
		if err != nil {
			return err
		}
		if item.key == "type" {
			for _, count := range counts {
				if len(filter.Types) == 0 || slices.Contains(filter.Types, count.Value) {
					view.Total += count.Count
				}
			}
		}
		group := facet{Name: item.name}
		for _, count := range counts {
			value := namespaceValue(count.Value)
			entry := facetValue{Label: item.label(count.Value), URL: address.toggle(item.key, value), Count: count.Count, Active: address.has(item.key, value)}
			if entry.Active {
				view.Filters = append(view.Filters, facetValue{Label: item.name + ": " + entry.Label, URL: entry.URL})
			}
			if len(group.Values) >= facetValues && !entry.Active {
				group.Hidden++
				continue
			}
			group.Values = append(group.Values, entry)
		}
		if len(group.Values) > 0 {
			view.Facets = append(view.Facets, group)
		}
	}
	if err := visit.changeChart(view, filter, span); err != nil {
		return err
	}
	number, _ := strconv.Atoi(address.Get("page"))
	number = min(max(number, 1), max(1, (view.Total+rowsPerPage-1)/rowsPerPage))
	filter.Limit, filter.Offset = rowsPerPage, (number-1)*rowsPerPage
	items, err := visit.database.ResourceChanges(visit.ctx(), filter)
	if err != nil {
		return err
	}
	view.Days = visit.byDay(items)
	if len(items) > 0 {
		view.From, view.To = filter.Offset+1, filter.Offset+len(items)
	}
	if number > 1 {
		view.Previous = address.With("page", strconv.Itoa(number-1))
	}
	if view.To < view.Total {
		view.Next = address.With("page", strconv.Itoa(number+1))
	}
	return visit.show(page{name: "changes", title: "Changes", description: "What changed in the cluster between two scans, with the findings that opened or closed on the same object. They are related, but KubeHunt does not claim a cause."}, view)
}

func (visit *visit) changeRows(items []store.ResourceChange) []changeRow {
	rows := make([]changeRow, len(items))
	for index, item := range items {
		rows[index] = changeRow{item, visit.link("/findings", "q", mustParse("").Where("object", item.Object).String())}
	}
	return rows
}

func (visit *visit) byDay(items []store.ResourceChange) []changeDay {
	var days []changeDay
	for _, row := range visit.changeRows(items) {
		year, month, day := row.At.In(visit.zone).Date()
		date := time.Date(year, month, day, 0, 0, 0, 0, visit.zone)
		if len(days) == 0 || !days[len(days)-1].Day.Equal(date) {
			days = append(days, changeDay{Day: date})
		}
		days[len(days)-1].Rows = append(days[len(days)-1].Rows, row)
	}
	return days
}

// bucketed counts times in the steps of a range.
func bucketed(times []time.Time, span analytics.Span) []*float64 {
	points := make([]*float64, len(span.Buckets))
	for index := range points {
		points[index] = new(float64)
	}
	for _, at := range times {
		index, found := slices.BinarySearchFunc(span.Buckets, at, func(bucket analytics.Bucket, at time.Time) int { return bucket.From.Compare(at) })
		if !found {
			index--
		}
		if index >= 0 && index < len(points) && at.Before(span.Buckets[index].To) {
			*points[index]++
		}
	}
	return points
}

func starts(span analytics.Span) []time.Time {
	result := make([]time.Time, len(span.Buckets))
	for index, bucket := range span.Buckets {
		result[index] = bucket.From
	}
	return result
}

func (visit *visit) changeChart(view *changesView, filter store.ChangeFilter, span analytics.Span) error {
	drawing := chart.Time{Width: visit.listWidth(), Height: 140, Summary: "Changes over time by type", Display: "bars", Starts: starts(span), Hourly: span.Step == "hour", Whole: true, Partial: true}
	for _, item := range changeTypes {
		if len(filter.Types) > 0 && !slices.Contains(filter.Types, item.name) {
			continue
		}
		selected := filter
		selected.Types = []string{item.name}
		times, err := visit.database.ChangeTimes(visit.ctx(), selected)
		if err != nil {
			return err
		}
		drawing.Lines = append(drawing.Lines, chart.Line{Name: item.label, Color: item.color, Points: bucketed(times, span)})
		view.Legend = append(view.Legend, legendItem{item.label, item.color})
	}
	if view.Total > 0 {
		view.Chart = chart.Timeline(drawing)
	}
	return nil
}
