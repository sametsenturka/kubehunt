package web

import (
	"cmp"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const (
	rowsPerPage   = 50
	facetValues   = 12
	maxQueryValue = 512
	clusterScoped = "(cluster)"
)

// pageQuery holds the filters of a list page. They stay in the address, so a
// view can be shared and the back button works.
type pageQuery struct {
	path   string
	values url.Values
}

// parseQuery keeps only the parameters a page declares.
func parseQuery(path string, raw url.Values, keys ...string) pageQuery {
	query := pageQuery{path: path, values: url.Values{}}
	for _, key := range keys {
		for _, value := range raw[key] {
			if value != "" && len(value) <= maxQueryValue && !slices.Contains(query.values[key], value) {
				query.values.Add(key, value)
			}
		}
	}
	return query
}

// Path returns the page address without filters.
func (query pageQuery) Path() string { return query.path }

func (query pageQuery) Get(key string) string { return query.values.Get(key) }

func (query pageQuery) has(key, value string) bool {
	return slices.Contains(query.values[key], value)
}

func (query pageQuery) clone() pageQuery {
	values := url.Values{}
	for key, items := range query.values {
		values[key] = slices.Clone(items)
	}
	return pageQuery{path: query.path, values: values}
}

func (query pageQuery) String() string {
	if len(query.values) == 0 {
		return query.path
	}
	return query.path + "?" + query.values.Encode()
}

// With replaces a parameter. An empty value removes it.
func (query pageQuery) With(key, value string) string {
	result := query.clone()
	if value == "" {
		result.values.Del(key)
	} else {
		result.values.Set(key, value)
	}
	return result.String()
}

// toggle adds or removes one filter value and returns to the first page.
func (query pageQuery) toggle(key, value string) string {
	result := query.clone()
	result.values.Del("page")
	result.values.Del("open")
	if index := slices.Index(result.values[key], value); index >= 0 {
		result.values[key] = slices.Delete(result.values[key], index, index+1)
		if len(result.values[key]) == 0 {
			result.values.Del(key)
		}
	} else {
		result.values.Add(key, value)
	}
	return result.String()
}

type facetValue struct {
	Label  string
	URL    string
	Count  int
	Active bool
}

type facet struct {
	Name   string
	Values []facetValue
	// Hidden counts values that are left out. Search still finds them.
	Hidden int
}

// dimension is one filterable property of a list.
type dimension struct {
	key, name string
	values    func(row int) []string
	label     func(string) string
	// rank orders values that have a natural order, such as severities.
	rank func(string) int
}

type hiddenField struct{ Name, Value string }

type sortLink struct {
	Label  string
	URL    string
	Active bool
	Class  string
	// Rising marks an ascending order. The default is descending.
	Rising bool
}

// listing is a filtered, sorted, and paged view of rows.
type listing struct {
	Query    pageQuery
	Facets   []facet
	Filters  []facetValue
	Search   string
	Hidden   []hiddenField
	Reset    string
	Total    int
	Matched  int
	Page     int
	Pages    int
	Previous string
	Next     string
	From, To int
	Columns  []sortLink
	rows     []int
	all      []int
}

type column struct {
	key, label, class string
	compare           func(left, right int) int
}

func newListing(query pageQuery, count int, text func(int) string, dimensions []dimension, columns []column) listing {
	result := listing{Query: query, Search: query.Get("q"), Total: count, Reset: query.path}
	needle := strings.ToLower(result.Search)
	found := make([]bool, count)
	for row := range count {
		found[row] = needle == "" || strings.Contains(strings.ToLower(text(row)), needle)
	}
	matches := func(row, except int) bool {
		if !found[row] {
			return false
		}
		for index, item := range dimensions {
			if index == except || len(query.values[item.key]) == 0 {
				continue
			}
			if !slices.ContainsFunc(item.values(row), func(value string) bool { return query.has(item.key, value) }) {
				return false
			}
		}
		return true
	}
	for row := range count {
		if matches(row, -1) {
			result.all = append(result.all, row)
		}
	}
	for index, item := range dimensions {
		result.addFacet(query, index, item, count, matches)
	}
	for key, values := range query.values {
		if key == "q" || key == "page" || key == "open" {
			continue
		}
		for _, value := range values {
			result.Hidden = append(result.Hidden, hiddenField{key, value})
		}
	}
	slices.SortFunc(result.Hidden, func(left, right hiddenField) int {
		return cmp.Or(cmp.Compare(left.Name, right.Name), cmp.Compare(left.Value, right.Value))
	})

	active := query.Get("sort")
	if !slices.ContainsFunc(columns, func(item column) bool { return item.compare != nil && item.key == active }) {
		active = ""
	}
	for _, item := range columns {
		link := sortLink{Label: item.label, Class: item.class}
		if item.compare != nil {
			link.Active = item.key == active || (active == "" && !slices.ContainsFunc(result.Columns, func(other sortLink) bool { return other.Active }))
			link.URL = query.With("sort", item.key)
			if link.Active {
				slices.SortStableFunc(result.all, item.compare)
			}
		}
		result.Columns = append(result.Columns, link)
	}

	result.Matched = len(result.all)
	result.Pages = max(1, (result.Matched+rowsPerPage-1)/rowsPerPage)
	result.Page, _ = strconv.Atoi(query.Get("page"))
	result.Page = min(max(result.Page, 1), result.Pages)
	start := (result.Page - 1) * rowsPerPage
	end := min(start+rowsPerPage, result.Matched)
	result.rows = result.all[start:end]
	if result.Matched > 0 {
		result.From, result.To = start+1, end
	}
	if result.Page > 1 {
		result.Previous = query.With("page", strconv.Itoa(result.Page-1))
	}
	if result.Page < result.Pages {
		result.Next = query.With("page", strconv.Itoa(result.Page+1))
	}
	return result
}

func (list *listing) addFacet(query pageQuery, index int, item dimension, count int, matches func(row, except int) bool) {
	counts := map[string]int{}
	for row := range count {
		if matches(row, index) {
			for _, value := range item.values(row) {
				counts[value]++
			}
		}
	}
	for _, value := range query.values[item.key] {
		if _, known := counts[value]; !known {
			counts[value] = 0
		}
	}
	values := make([]string, 0, len(counts))
	for value := range counts {
		values = append(values, value)
	}
	slices.SortFunc(values, func(left, right string) int {
		if item.rank != nil {
			return cmp.Or(cmp.Compare(item.rank(right), item.rank(left)), cmp.Compare(left, right))
		}
		return cmp.Or(cmp.Compare(counts[right], counts[left]), cmp.Compare(left, right))
	})
	result := facet{Name: item.name}
	for _, value := range values {
		entry := facetValue{Label: value, URL: query.toggle(item.key, value), Count: counts[value], Active: query.has(item.key, value)}
		if item.label != nil {
			entry.Label = item.label(value)
		}
		if entry.Active {
			list.Filters = append(list.Filters, facetValue{Label: item.name + ": " + entry.Label, URL: entry.URL})
		}
		if len(result.Values) >= facetValues && !entry.Active {
			result.Hidden++
			continue
		}
		result.Values = append(result.Values, entry)
	}
	if len(result.Values) > 1 || len(query.values[item.key]) > 0 {
		list.Facets = append(list.Facets, result)
	}
}

func severityRank(value string) int { return domain.Severity(value).Rank() }

func namespaceValue(namespace string) string {
	if namespace == "" {
		return clusterScoped
	}
	return namespace
}

func capitalize(value string) string {
	if value == "" {
		return value
	}
	return strings.ToUpper(value[:1]) + value[1:]
}
