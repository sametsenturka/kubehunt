package query

import (
	"slices"
	"strings"
	"time"
)

// Condition is one removable part of a query, for display as a chip.
type Condition struct {
	Text    string
	Without string
}

// Conditions splits a query at its top level.
func (query Query) Conditions() []Condition {
	result := make([]Condition, 0, len(query.root))
	for index, part := range query.root {
		var output strings.Builder
		part.render(&output, len(query.root) > 1)
		rest := Query{schema: query.schema, root: slices.Delete(slices.Clone(query.root), index, index+1)}
		result = append(result, Condition{output.String(), rest.String()})
	}
	return result
}

func plain(input string) value {
	if input == "" {
		return value{text: None}
	}
	if quoted := quote(input); quoted[0] == '"' {
		return value{text: input, quoted: true}
	}
	return value{text: input}
}

func (item value) is(input string) bool {
	if input == "" {
		return item.none()
	}
	return item.operator == equal && !item.none() && strings.EqualFold(item.plain(), input)
}

// selection finds the top-level condition that a facet edits.
func (query Query) selection(field string) int {
	return slices.IndexFunc(query.root, func(part node) bool {
		item, isTerm := part.(term)
		return isTerm && item.field.Name == field && !slices.ContainsFunc(item.values, func(part value) bool { return part.operator != equal })
	})
}

// Selected reports whether the facet of a field has this value checked.
func (query Query) Selected(field, input string) bool {
	index := query.selection(field)
	return index >= 0 && slices.ContainsFunc(query.root[index].(term).values, func(item value) bool { return item.is(input) })
}

// Toggle checks or clears one facet value.
func (query Query) Toggle(field, input string) Query {
	known := query.schema.Field(field)
	if known == nil {
		return query
	}
	root := slices.Clone(query.root)
	index := query.selection(field)
	if index < 0 {
		return Query{query.schema, append(root, term{known, []value{plain(input)}})}
	}
	values := slices.Clone(root[index].(term).values)
	if position := slices.IndexFunc(values, func(item value) bool { return item.is(input) }); position >= 0 {
		values = slices.Delete(values, position, position+1)
	} else {
		values = append(values, plain(input))
	}
	if len(values) == 0 {
		return Query{query.schema, slices.Delete(root, index, index+1)}
	}
	root[index] = term{known, values}
	return Query{query.schema, root}
}

// Only replaces the conditions on a field with one value.
func (query Query) Only(field, input string) Query {
	return query.Without(field).Toggle(field, input)
}

// Exclude hides the records with a value.
func (query Query) Exclude(field, input string) Query {
	known := query.schema.Field(field)
	if known == nil {
		return query
	}
	return Query{query.schema, append(slices.Clone(query.root), not{term{known, []value{plain(input)}}})}
}

// Where adds a condition that a record must meet as well.
func (query Query) Where(field, input string) Query {
	known := query.schema.Field(field)
	if known == nil {
		return query
	}
	return Query{query.schema, append(slices.Clone(query.root), term{known, []value{plain(input)}})}
}

// During keeps the records with a time from start up to, but not including, end.
func (query Query) During(field string, start, end time.Time) Query {
	known := query.schema.Field(field)
	if known == nil {
		return query
	}
	return Query{query.schema, append(slices.Clone(query.root), term{known, []value{{operator: between, text: stamp(start), upper: stamp(end)}}})}
}

// At keeps the records whose period covers a point in time.
func (query Query) At(field string, at time.Time) Query {
	known := query.schema.Field(field)
	if known == nil {
		return query
	}
	return Query{query.schema, append(slices.Clone(query.root), term{known, []value{{text: stamp(at)}}})}
}

func stamp(at time.Time) string { return at.UTC().Format("2006-01-02T15:04:05.999Z") }

// Without removes the facet selection of a field. A facet uses it, so that its
// counts show what each other choice would give.
func (query Query) Without(field string) Query {
	index := query.selection(field)
	if index < 0 {
		return query
	}
	return Query{query.schema, slices.Delete(slices.Clone(query.root), index, index+1)}
}

// Drop removes every condition that uses a field.
func (query Query) Drop(field string) Query {
	return Query{query.schema, slices.DeleteFunc(slices.Clone(query.root), func(part node) bool { return mentions(part, field) })}
}

// And joins two queries on the same kind of record.
func (query Query) And(other Query) Query {
	if query.schema == nil {
		return other
	}
	return Query{query.schema, append(slices.Clone(query.root), other.root...)}
}

// Mentions reports whether any part of the query uses a field.
func (query Query) Mentions(field string) bool { return mentions(query.root, field) }

func mentions(item node, field string) bool {
	check := func(part node) bool { return mentions(part, field) }
	switch item := item.(type) {
	case all:
		return slices.ContainsFunc(item, check)
	case any1:
		return slices.ContainsFunc(item, check)
	case not:
		return mentions(item.inner, field)
	case term:
		return item.field.Name == field
	}
	return false
}

// Contains keeps the records with a text in one of the text fields.
func (query Query) Contains(words string) Query {
	return Query{query.schema, append(slices.Clone(query.root), text{words})}
}
