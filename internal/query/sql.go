package query

import (
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

// SQL returns a condition and its arguments. Relative times count from now.
func (query Query) SQL(now time.Time) (string, []any) {
	if query.Empty() {
		return "1", nil
	}
	compiler := compiler{schema: query.schema, now: now}
	return compiler.compile(query.root), compiler.arguments
}

type compiler struct {
	schema    *Schema
	now       time.Time
	arguments []any
}

func (compiler *compiler) bind(expression string, arguments ...any) string {
	compiler.arguments = append(compiler.arguments, arguments...)
	return expression
}

func (compiler *compiler) list(parts []node, separator string) string {
	compiled := make([]string, len(parts))
	for index, part := range parts {
		compiled[index] = compiler.compile(part)
	}
	return "(" + strings.Join(compiled, separator) + ")"
}

func (compiler *compiler) compile(item node) string {
	switch item := item.(type) {
	case all:
		return compiler.list(item, " AND ")
	case any1:
		return compiler.list(item, " OR ")
	case not:
		return "NOT " + compiler.compile(item.inner)
	case text:
		parts := make([]string, len(compiler.schema.Text))
		for index, column := range compiler.schema.Text {
			parts[index] = compiler.bind(column+` LIKE ? ESCAPE '\'`, "%"+escapeLike(item.value)+"%")
		}
		return "(" + strings.Join(parts, " OR ") + ")"
	case term:
		parts := make([]string, len(item.values))
		for index, part := range item.values {
			parts[index] = compiler.value(item.field, part)
		}
		return "(" + strings.Join(parts, " OR ") + ")"
	}
	return "0"
}

func escapeLike(input string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(input)
}

var symbols = map[operator]string{equal: " = ?", greater: " > ?", greaterEqual: " >= ?", less: " < ?", lessEqual: " <= ?"}

func (compiler *compiler) value(field *Field, item value) string {
	if field.Within != "" && item.none() {
		return "NOT " + strings.Replace(field.Within, "%s", "1", 1)
	}
	condition := compiler.compare(field, item)
	if field.Within != "" {
		return strings.Replace(field.Within, "%s", condition, 1)
	}
	return condition
}

func (compiler *compiler) compare(field *Field, item value) string {
	column := field.Column
	if item.none() {
		if field.Nullable {
			return column + " IS NULL"
		}
		if field.Type == Keyword {
			return column + " = ''"
		}
	}
	switch field.Type {
	case Number:
		low, _ := strconv.ParseFloat(item.text, 64)
		if item.operator == between {
			high, _ := strconv.ParseFloat(item.upper, 64)
			return compiler.bind(column+" BETWEEN ? AND ?", low, high)
		}
		return compiler.bind(column+symbols[item.operator], low)
	case Bool:
		yes, _ := truth(item.text)
		if yes {
			return column + " = 1"
		}
		return column + " = 0"
	case Time:
		return compiler.time(field, item)
	case Moment:
		return compiler.moment(field, item)
	case Severity:
		if item.operator != equal {
			low := domain.Severity(strings.ToLower(item.text)).Rank()
			if item.operator == between {
				return compiler.bind(field.RankColumn+" BETWEEN ? AND ?", low, domain.Severity(strings.ToLower(item.upper)).Rank())
			}
			return compiler.bind(field.RankColumn+symbols[item.operator], low)
		}
	}
	if item.quoted {
		return compiler.bind(column+" = ? COLLATE NOCASE", item.text)
	}
	if pattern, wildcard := pattern(item.text); wildcard {
		return compiler.bind(column+` LIKE ? ESCAPE '\'`, pattern)
	}
	return compiler.bind(column+" = ? COLLATE NOCASE", unescape(item.text))
}

func (compiler *compiler) time(field *Field, item value) string {
	start, end, _ := parseTime(item.text, compiler.now)
	low, high := start.UnixMilli(), end.UnixMilli()
	condition := ""
	switch item.operator {
	case equal:
		condition = compiler.bind(field.Column+" >= ? AND "+field.Column+" < ?", low, max(high, low+1))
	case between:
		_, end, _ := parseTime(item.upper, compiler.now)
		condition = compiler.bind(field.Column+" >= ? AND "+field.Column+" < ?", low, end.UnixMilli())
	case greater:
		// After a date means after the whole day.
		condition = compiler.bind(field.Column+" >= ?", high)
	case greaterEqual:
		condition = compiler.bind(field.Column+" >= ?", low)
	case less:
		condition = compiler.bind(field.Column+" < ?", low)
	case lessEqual:
		condition = compiler.bind(field.Column+" < ?", max(high, low+1))
	}
	// Without this, NOT would drop the records that have no time.
	return "(" + field.Column + " IS NOT NULL AND " + condition + ")"
}

// moment uses the end of a day when only a date is given.
func (compiler *compiler) moment(field *Field, item value) string {
	start, end, _ := parseTime(item.text, compiler.now)
	at := max(start.UnixMilli(), end.UnixMilli()-1)
	return "(" + compiler.bind(field.Column+" <= ? AND ("+field.EndColumn+" IS NULL OR "+field.EndColumn+" > ?)", at, at) + ")"
}

// pattern turns * and ? into the wildcards of LIKE.
func pattern(input string) (string, bool) {
	var output strings.Builder
	wildcard := false
	for index := 0; index < len(input); index++ {
		character := input[index]
		switch {
		case character == '\\' && index+1 < len(input):
			index++
			output.WriteString(escapeLike(input[index : index+1]))
		case character == '*':
			wildcard = true
			output.WriteByte('%')
		case character == '?':
			wildcard = true
			output.WriteByte('_')
		default:
			output.WriteString(escapeLike(input[index : index+1]))
		}
	}
	return output.String(), wildcard
}
