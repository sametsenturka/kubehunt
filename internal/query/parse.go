package query

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const (
	MaxLength = 2000
	maxTerms  = 50
	maxDepth  = 10
)

// Error explains a query that cannot run, and marks the part that is wrong.
type Error struct {
	Message    string `json:"message"`
	Start      int    `json:"start"`
	End        int    `json:"end"`
	Suggestion string `json:"suggestion,omitempty"`
}

func (err *Error) Error() string {
	if err.Suggestion != "" {
		return err.Message + " Did you mean " + err.Suggestion + "?"
	}
	return err.Message
}

type operator int

const (
	equal operator = iota
	greater
	greaterEqual
	less
	lessEqual
	between
)

// value is one accepted value of a term.
type value struct {
	operator operator
	text     string
	upper    string
	quoted   bool
}

type node interface {
	render(output *strings.Builder, inside bool)
}

type (
	all  []node
	any1 []node
	not  struct{ inner node }
	term struct {
		field  *Field
		values []value
	}
	text struct{ value string }
)

// Query is a parsed query. The zero value matches everything.
type Query struct {
	schema *Schema
	root   all
}

// None is the value for records without a value, as in team:none.
const None = "none"

type parser struct {
	schema *Schema
	input  string
	at     int
	terms  int
}

// Parse reads a query. The error is always an *Error.
func Parse(schema *Schema, input string) (Query, error) {
	result := Query{schema: schema}
	if len(input) > MaxLength {
		return result, &Error{Message: fmt.Sprintf("A query can have at most %d characters.", MaxLength), End: len(input)}
	}
	if !utf8.ValidString(input) || strings.ContainsRune(input, 0) {
		return result, &Error{Message: "The query contains characters that cannot be read.", End: len(input)}
	}
	parser := &parser{schema: schema, input: input}
	parser.space()
	if parser.done() {
		return result, nil
	}
	root, err := parser.either(0)
	if err != nil {
		return result, err
	}
	if !parser.done() {
		return result, parser.fail(parser.at, parser.at+1, "This closing parenthesis has no opening one.")
	}
	if group, isAll := root.(all); isAll {
		result.root = group
	} else {
		result.root = all{root}
	}
	return result, nil
}

func (parser *parser) fail(start, end int, format string, values ...any) *Error {
	return &Error{Message: fmt.Sprintf(format, values...), Start: start, End: min(max(end, start), len(parser.input))}
}

func (parser *parser) done() bool { return parser.at >= len(parser.input) }

func (parser *parser) space() {
	for !parser.done() && strings.IndexByte(" \t\r\n", parser.input[parser.at]) >= 0 {
		parser.at++
	}
}

func (parser *parser) next(expected byte) bool {
	if !parser.done() && parser.input[parser.at] == expected {
		parser.at++
		return true
	}
	return false
}

// word reads a connector such as OR, which must stand alone.
func (parser *parser) word(expected string) bool {
	rest := parser.input[parser.at:]
	if !strings.HasPrefix(rest, expected) || (len(rest) > len(expected) && strings.IndexByte(" \t\r\n()", rest[len(expected)]) < 0) {
		return false
	}
	parser.at += len(expected)
	parser.space()
	return true
}

func (parser *parser) either(depth int) (node, error) {
	if depth > maxDepth {
		return nil, parser.fail(parser.at, parser.at+1, "A query can have at most %d levels of parentheses.", maxDepth)
	}
	var options any1
	for {
		option, err := parser.both(depth)
		if err != nil {
			return nil, err
		}
		options = append(options, option)
		if !parser.word("OR") {
			break
		}
	}
	if len(options) == 1 {
		return options[0], nil
	}
	return options, nil
}

func (parser *parser) both(depth int) (node, error) {
	var parts all
	for !parser.done() && parser.input[parser.at] != ')' {
		start := parser.at
		if parser.word("OR") {
			parser.at = start
			break
		}
		if parser.word("AND") {
			if len(parts) == 0 || parser.done() {
				return nil, parser.fail(start, start+3, "AND needs a condition on both sides.")
			}
			continue
		}
		part, err := parser.unary(depth)
		if err != nil {
			return nil, err
		}
		parts = append(parts, part)
		parser.space()
	}
	switch len(parts) {
	case 0:
		return nil, parser.fail(parser.at, parser.at+1, "A condition is missing here.")
	case 1:
		return parts[0], nil
	}
	return parts, nil
}

func (parser *parser) unary(depth int) (node, error) {
	start := parser.at
	negative := parser.next('-') || parser.word("NOT")
	if negative {
		if parser.done() || strings.IndexByte(" -)", parser.input[parser.at]) >= 0 {
			return nil, parser.fail(start, parser.at+1, "Name what to exclude directly after the minus sign.")
		}
	}
	var part node
	var err error
	if parser.next('(') {
		parser.space()
		if part, err = parser.either(depth + 1); err != nil {
			return nil, err
		}
		if !parser.next(')') {
			return nil, parser.fail(start, parser.at, "This parenthesis is not closed.")
		}
	} else if part, err = parser.condition(); err != nil {
		return nil, err
	}
	if negative {
		return not{part}, nil
	}
	return part, nil
}

// scalar reads a quoted or plain value up to one of the stop characters.
func (parser *parser) scalar(stops string) (string, bool, error) {
	start := parser.at
	var output strings.Builder
	if parser.next('"') {
		for !parser.done() {
			character := parser.input[parser.at]
			parser.at++
			switch character {
			case '"':
				return output.String(), true, nil
			case '\\':
				if parser.done() {
					continue
				}
				character = parser.input[parser.at]
				parser.at++
			}
			output.WriteByte(character)
		}
		return "", false, parser.fail(start, parser.at, "This quotation mark is not closed.")
	}
	for !parser.done() && strings.IndexByte(" \t\r\n"+stops, parser.input[parser.at]) < 0 {
		if parser.input[parser.at] == '\\' && parser.at+1 < len(parser.input) {
			// Keep the escape, so that a wildcard stays a plain character.
			output.WriteByte('\\')
			parser.at++
		}
		output.WriteByte(parser.input[parser.at])
		parser.at++
	}
	return output.String(), false, nil
}

func (parser *parser) condition() (node, error) {
	parser.terms++
	start := parser.at
	if parser.terms > maxTerms {
		return nil, parser.fail(start, start+1, "A query can have at most %d conditions.", maxTerms)
	}
	name := parser.at
	for name < len(parser.input) && (isLetter(parser.input[name]) || parser.input[name] == '_') {
		name++
	}
	if name > parser.at && name < len(parser.input) && parser.input[name] == ':' {
		field := parser.schema.Field(strings.ToLower(parser.input[parser.at:name]))
		if field == nil {
			err := parser.fail(start, name, "There is no field named %q.", parser.input[parser.at:name])
			err.Suggestion = parser.schema.nearest(strings.ToLower(parser.input[parser.at:name]))
			return nil, err
		}
		parser.at = name + 1
		return parser.values(field, start)
	}
	content, quoted, err := parser.scalar("()")
	if err != nil {
		return nil, err
	}
	if content == "" {
		return nil, parser.fail(start, start+1, "A search text is missing here.")
	}
	if !quoted {
		content = unescape(content)
	}
	return text{content}, nil
}

func isLetter(character byte) bool {
	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
}

func (parser *parser) values(field *Field, start int) (node, error) {
	result := term{field: field}
	if !parser.next('(') {
		item, err := parser.value(field, start)
		if err != nil {
			return nil, err
		}
		result.values = append(result.values, item)
		return result, nil
	}
	for {
		parser.space()
		item, err := parser.value(field, start)
		if err != nil {
			return nil, err
		}
		result.values = append(result.values, item)
		parser.terms++
		if parser.terms > maxTerms {
			return nil, parser.fail(start, parser.at, "A query can have at most %d conditions.", maxTerms)
		}
		parser.space()
		if parser.next(')') {
			return result, nil
		}
		if !parser.word("OR") {
			return nil, parser.fail(start, parser.at, "Separate the values in parentheses with OR.")
		}
	}
}

func (parser *parser) value(field *Field, start int) (value, error) {
	var item value
	if parser.next('[') {
		var err error
		if item.text, _, err = parser.scalar("]"); err != nil {
			return item, err
		}
		parser.space()
		if !parser.word("TO") {
			return item, parser.fail(start, parser.at, "Write a range as [low TO high].")
		}
		if item.upper, _, err = parser.scalar("]"); err != nil {
			return item, err
		}
		parser.space()
		if !parser.next(']') {
			return item, parser.fail(start, parser.at, "Write a range as [low TO high].")
		}
		item.operator = between
	} else {
		for _, symbol := range []struct {
			text     string
			operator operator
		}{{">=", greaterEqual}, {"<=", lessEqual}, {">", greater}, {"<", less}} {
			if strings.HasPrefix(parser.input[parser.at:], symbol.text) {
				item.operator = symbol.operator
				parser.at += len(symbol.text)
				break
			}
		}
		var err error
		if item.text, item.quoted, err = parser.scalar("()"); err != nil {
			return item, err
		}
	}
	if item.text == "" && !item.quoted || item.operator == between && item.upper == "" {
		return item, parser.fail(start, parser.at, "The field %s needs a value.", field.Name)
	}
	if message := field.check(item); message != "" {
		return item, parser.fail(start, parser.at, "%s", message)
	}
	return item, nil
}

// plain returns the value without escapes.
func (item value) plain() string {
	if item.quoted {
		return item.text
	}
	return unescape(item.text)
}

func (item value) none() bool {
	return item.operator == equal && !item.quoted && strings.EqualFold(item.text, None)
}

// check explains why a value does not fit the type of the field.
func (field *Field) check(item value) string {
	if item.none() {
		return ""
	}
	parts := []string{item.text}
	if item.operator == between {
		parts = append(parts, item.upper)
	}
	switch field.Type {
	case Keyword:
		if item.operator != equal {
			return fmt.Sprintf("The field %s holds text, so it cannot be compared.", field.Name)
		}
	case Number:
		for _, part := range parts {
			if _, err := strconv.ParseFloat(part, 64); err != nil {
				return fmt.Sprintf("The field %s needs a number, and %q is not one.", field.Name, part)
			}
		}
	case Time, Moment:
		if field.Type == Moment && item.operator != equal {
			return fmt.Sprintf("The field %s needs one point in time.", field.Name)
		}
		for _, part := range parts {
			if _, _, err := parseTime(part, time.Time{}); err != nil {
				return fmt.Sprintf("%q is not a time. Use -7d, or a date such as 2026-01-31.", part)
			}
		}
	case Bool:
		if _, known := truth(item.text); !known || item.operator != equal {
			return fmt.Sprintf("The field %s is yes or no.", field.Name)
		}
	case Severity:
		if item.operator != equal {
			for _, part := range parts {
				if domain.Severity(strings.ToLower(part)).Rank() == 0 {
					return fmt.Sprintf("%q is not a severity. Use critical, high, medium, low, or info.", part)
				}
			}
		}
	}
	return ""
}

func truth(value string) (result, known bool) {
	switch strings.ToLower(value) {
	case "yes", "true", "1":
		return true, true
	case "no", "false", "0":
		return false, true
	}
	return false, false
}

// parseTime reads "now", "-7d", "+7d", a date, or a full time. A date covers the whole
// day in the time zone of now, so its end differs from its start.
func parseTime(input string, now time.Time) (start, end time.Time, err error) {
	if strings.EqualFold(input, "now") {
		return now, now, nil
	}
	if len(input) > 2 && (input[0] == '-' || input[0] == '+') {
		units := map[byte]time.Duration{'m': time.Minute, 'h': time.Hour, 'd': 24 * time.Hour, 'w': 7 * 24 * time.Hour}
		count, err := strconv.Atoi(input[1 : len(input)-1])
		if unit := units[input[len(input)-1]]; err == nil && unit > 0 && count >= 0 && count <= 100000 {
			distance := time.Duration(count) * unit
			if input[0] == '-' {
				distance = -distance
			}
			at := now.Add(distance)
			return at, at, nil
		}
	}
	if day, err := time.ParseInLocation(time.DateOnly, input, now.Location()); err == nil {
		return day, day.AddDate(0, 0, 1), nil
	}
	if instant, err := time.Parse(time.RFC3339, input); err == nil {
		return instant, instant, nil
	}
	return now, now, fmt.Errorf("%q is not a time", input)
}

func unescape(input string) string {
	if !strings.Contains(input, `\`) {
		return input
	}
	var output strings.Builder
	for index := 0; index < len(input); index++ {
		if input[index] == '\\' && index+1 < len(input) {
			index++
		}
		output.WriteByte(input[index])
	}
	return output.String()
}

// quote writes a value so that it reads back as the same plain value.
func quote(input string) string {
	plain := input != "" && !strings.EqualFold(input, None) && !strings.ContainsAny(input, " \t\r\n\"()[]\\*?") && strings.IndexByte("<>-", input[0]) < 0
	if plain && !slices.Contains([]string{"AND", "OR", "NOT", "TO"}, input) {
		return input
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(input) + `"`
}

func (item value) String() string {
	switch item.operator {
	case between:
		return "[" + item.text + " TO " + item.upper + "]"
	case greater:
		return ">" + item.text
	case greaterEqual:
		return ">=" + item.text
	case less:
		return "<" + item.text
	case lessEqual:
		return "<=" + item.text
	}
	if item.quoted {
		return quoteAlways(item.text)
	}
	return item.text
}

// Quote writes any text as one value of a query.
func Quote(input string) string { return quoteAlways(input) }

func quoteAlways(input string) string {
	if quoted := quote(input); quoted[0] == '"' {
		return quoted
	}
	return `"` + input + `"`
}

func (parts all) render(output *strings.Builder, inside bool) {
	join(output, parts, " ", inside && len(parts) > 1)
}

func (parts any1) render(output *strings.Builder, inside bool) {
	join(output, parts, " OR ", inside)
}

func join(output *strings.Builder, parts []node, separator string, group bool) {
	if group {
		output.WriteByte('(')
	}
	for index, part := range parts {
		if index > 0 {
			output.WriteString(separator)
		}
		part.render(output, true)
	}
	if group {
		output.WriteByte(')')
	}
}

func (item not) render(output *strings.Builder, _ bool) {
	output.WriteByte('-')
	if _, nested := item.inner.(not); nested {
		output.WriteByte('(')
		item.inner.render(output, false)
		output.WriteByte(')')
		return
	}
	item.inner.render(output, true)
}

func (item term) render(output *strings.Builder, _ bool) {
	output.WriteString(item.field.Name)
	output.WriteByte(':')
	if len(item.values) == 1 {
		output.WriteString(item.values[0].String())
		return
	}
	output.WriteByte('(')
	for index, part := range item.values {
		if index > 0 {
			output.WriteString(" OR ")
		}
		output.WriteString(part.String())
	}
	output.WriteByte(')')
}

func (item text) render(output *strings.Builder, _ bool) {
	quoted := quote(item.value)
	if strings.Contains(quoted, ":") {
		quoted = quoteAlways(item.value)
	}
	output.WriteString(quoted)
}

// String returns the query in its normal form.
func (query Query) String() string {
	var output strings.Builder
	query.root.render(&output, false)
	return output.String()
}

// Empty reports whether the query matches everything.
func (query Query) Empty() bool { return len(query.root) == 0 }
