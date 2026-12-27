// Package query reads the search language that lists, dashboards, monitors,
// automation, and the API share. A query becomes a syntax tree, and the tree
// becomes SQL with bound arguments. Text from a person never enters the SQL.
package query

import (
	"slices"
	"strings"
)

// Type decides which comparisons a field allows.
type Type int

const (
	Keyword Type = iota
	Number
	Time
	Bool
	// Severity is a keyword with an order, so severity:>=high works.
	Severity
	// Moment finds the records whose period covers a point in time.
	Moment
)

func (kind Type) String() string {
	return [...]string{"text", "number", "time", "yes or no", "severity", "point in time"}[kind]
}

// Field is one searchable property. Column and RankColumn are constants of the
// program and never come from outside.
type Field struct {
	Name string
	// Alias is another name that a query can use.
	Alias string
	Label string
	Help  string
	Type  Type
	// Column is the SQL expression with the value.
	Column     string
	RankColumn string
	// EndColumn is the end of the period of a Moment. NULL means that it goes on.
	EndColumn string
	// Within puts the condition into a subquery. It contains one %s.
	Within string
	Facet  bool
	// Group allows a breakdown by a field that is no facet, because it has too
	// many values for a list of filters.
	Group bool
	Sort  bool
	// SortColumn orders the records when the plain column is not enough.
	SortColumn string
	// Values lists the known values, in their natural order.
	Values []string
	// Nullable time columns use NULL for "none". Other fields use an empty text.
	Nullable bool
	// Hidden fields work in a query, but help and suggestions leave them out.
	Hidden bool
	// Decision fields hold what people and automation rules decided. A rule
	// cannot use them, because its result would change its own condition.
	Decision bool
}

// Schema is the single list of fields of one kind of record.
type Schema struct {
	Name   string
	Fields []Field
	// Text lists the columns that free text searches.
	Text []string
}

// Field returns a field by name.
func (schema *Schema) Field(name string) *Field {
	for index := range schema.Fields {
		if field := schema.Fields[index]; field.Name == name || field.Alias == name && name != "" {
			return &schema.Fields[index]
		}
	}
	return nil
}

// Facets returns the fields that a list shows as filters.
func (schema *Schema) Facets() []Field {
	return slices.DeleteFunc(slices.Clone(schema.Fields), func(field Field) bool { return !field.Facet })
}

// Groupable reports whether a breakdown can use the field.
func (field *Field) Groupable() bool { return field != nil && (field.Facet || field.Group) }

// nearest returns the most similar field name, for an error message.
func (schema *Schema) nearest(name string) string {
	best, distance := "", 3
	for _, field := range schema.Fields {
		if strings.HasPrefix(field.Name, name) && len(name) >= 3 {
			return field.Name
		}
		if found := edits(name, field.Name); found < distance {
			best, distance = field.Name, found
		}
	}
	return best
}

// edits is the Levenshtein distance between two short names.
func edits(left, right string) int {
	row := make([]int, len(right)+1)
	for index := range row {
		row[index] = index
	}
	for i := range len(left) {
		previous := row[0]
		row[0] = i + 1
		for j := range len(right) {
			cost := previous
			if left[i] != right[j] {
				cost++
			}
			previous = row[j+1]
			row[j+1] = min(cost, row[j]+1, row[j+1]+1)
		}
	}
	return row[len(right)]
}
