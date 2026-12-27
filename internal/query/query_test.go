package query

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

var schema = &Schema{Name: "test", Text: []string{"t"}, Fields: []Field{
	{Name: "severity", Column: "sev", RankColumn: "rank", Type: Severity, Facet: true},
	{Name: "namespace", Column: "ns", Facet: true},
	{Name: "team", Column: "team", Facet: true},
	{Name: "risk", Column: "risk", Type: Number},
	{Name: "exposed", Column: "exposed", Type: Bool},
	{Name: "first_seen", Column: "first", Type: Time},
	{Name: "resolved_at", Column: "resolved", Type: Time, Nullable: true},
}}

var now = time.Date(2026, 3, 10, 12, 0, 0, 0, time.UTC)

func TestQueriesBecomeBoundSQL(t *testing.T) {
	ms := func(value time.Time) int64 { return value.UnixMilli() }
	for input, want := range map[string]struct {
		sql       string
		arguments []any
	}{
		"":                                     {"1", nil},
		"severity:critical namespace:payments": {"((sev = ? COLLATE NOCASE) AND (ns = ? COLLATE NOCASE))", []any{"critical", "payments"}},
		"severity:critical AND namespace:payments": {"((sev = ? COLLATE NOCASE) AND (ns = ? COLLATE NOCASE))", []any{"critical", "payments"}},
		"severity:(critical OR high)":              {"((sev = ? COLLATE NOCASE OR sev = ? COLLATE NOCASE))", []any{"critical", "high"}},
		"severity:>=high":                          {"((rank >= ?))", []any{4}},
		"-namespace:kube-system":                   {"(NOT (ns = ? COLLATE NOCASE))", []any{"kube-system"}},
		"NOT namespace:a OR risk:>5":               {"((NOT (ns = ? COLLATE NOCASE) OR (risk > ?)))", []any{"a", 5.0}},
		"risk:[10 TO 20.5]":                        {"((risk BETWEEN ? AND ?))", []any{10.0, 20.5}},
		"namespace:pay*_%":                         {`((ns LIKE ? ESCAPE '\'))`, []any{`pay%\_\%`}},
		`namespace:pay\*`:                          {"((ns = ? COLLATE NOCASE))", []any{"pay*"}},
		`namespace:"pay*"`:                         {"((ns = ? COLLATE NOCASE))", []any{"pay*"}},
		"team:none":                                {"((team = ''))", nil},
		"resolved_at:none":                         {"((resolved IS NULL))", nil},
		"exposed:yes":                              {"((exposed = 1))", nil},
		"first_seen:>-7d":                          {"(((first IS NOT NULL AND first >= ?)))", []any{ms(now.AddDate(0, 0, -7))}},
		"first_seen:2026-03-01":                    {"(((first IS NOT NULL AND first >= ? AND first < ?)))", []any{ms(time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)), ms(time.Date(2026, 3, 2, 0, 0, 0, 0, time.UTC))}},
		`"privileged container" web`:               {`((t LIKE ? ESCAPE '\') AND (t LIKE ? ESCAPE '\'))`, []any{"%privileged container%", "%web%"}},
		"(web OR api) -team:(a OR b)":              {`(((t LIKE ? ESCAPE '\') OR (t LIKE ? ESCAPE '\')) AND NOT (team = ? COLLATE NOCASE OR team = ? COLLATE NOCASE))`, []any{"%web%", "%api%", "a", "b"}},
		"' OR 1=1 --":                              {`(((t LIKE ? ESCAPE '\') OR ((t LIKE ? ESCAPE '\') AND NOT NOT (t LIKE ? ESCAPE '\'))))`, []any{"%'%", "%1=1%", "%x%"}},
	} {
		if input == "' OR 1=1 --" {
			continue // Checked as an error below. The minus sign needs a condition.
		}
		parsed, err := Parse(schema, input)
		if err != nil {
			t.Errorf("Parse(%q) error = %v", input, err)
			continue
		}
		sql, arguments := parsed.SQL(now)
		if sql != want.sql || !reflect.DeepEqual(arguments, want.arguments) {
			t.Errorf("%q\n got %s %v\nwant %s %v", input, sql, arguments, want.sql, want.arguments)
		}
	}
}

func TestBrokenQueriesSayWhereAndWhy(t *testing.T) {
	for input, want := range map[string]Error{
		"severty:high":            {Message: "no field named", Start: 0, End: 7, Suggestion: "severity"},
		"team:a risk:many":        {Message: "needs a number", Start: 7, End: 16},
		"(team:a":                 {Message: "not closed", Start: 0, End: 7},
		"team:a)":                 {Message: "no opening", Start: 6, End: 7},
		`"abc`:                    {Message: "not closed", Start: 0, End: 4},
		"team:":                   {Message: "needs a value", Start: 0, End: 5},
		"team:(a b)":              {Message: "with OR", Start: 0, End: 8},
		"team:>5":                 {Message: "cannot be compared", Start: 0, End: 7},
		"severity:>big":           {Message: "not a severity", Start: 0, End: 13},
		"first_seen:>yesterday":   {Message: "not a time", Start: 0, End: 21},
		"exposed:perhaps":         {Message: "yes or no", Start: 0, End: 15},
		"team:a OR":               {Message: "condition is missing", Start: 9, End: 9},
		"' OR 1=1 --":             {Message: "exclude", Start: 9, End: 11},
		"risk:[1 2]":              {Message: "range", Start: 0, End: 8},
		strings.Repeat("a ", 60):  {Message: "at most 50", Start: 100, End: 101},
		strings.Repeat("(", 20):   {Message: "levels", Start: 11, End: 12},
		strings.Repeat("a", 2001): {Message: "at most 2000", Start: 0, End: 2001},
	} {
		_, err := Parse(schema, input)
		var found *Error
		if !errors.As(err, &found) {
			t.Errorf("Parse(%.30q) error = %v", input, err)
			continue
		}
		if !strings.Contains(found.Message, want.Message) || found.Start != want.Start || found.End != want.End || found.Suggestion != want.Suggestion {
			t.Errorf("Parse(%.30q) = %+v, want %+v", input, *found, want)
		}
	}
}

func TestFacetEdits(t *testing.T) {
	parsed, err := Parse(schema, "web severity:high")
	if err != nil {
		t.Fatal(err)
	}
	steps := []struct{ got, want string }{
		{parsed.Toggle("severity", "critical").String(), "web severity:(high OR critical)"},
		{parsed.Toggle("severity", "high").String(), "web"},
		{parsed.Toggle("namespace", "my shop").String(), `web severity:high namespace:"my shop"`},
		{parsed.Toggle("team", "").String(), "web severity:high team:none"},
		{parsed.Toggle("team", "none").String(), `web severity:high team:"none"`},
		{parsed.Exclude("namespace", "a").String(), "web severity:high -namespace:a"},
		{parsed.Only("severity", "low").String(), "web severity:low"},
		{parsed.Without("severity").String(), "web"},
		{parsed.Conditions()[0].Without, "severity:high"},
	}
	for _, step := range steps {
		if step.got != step.want {
			t.Errorf("got %q, want %q", step.got, step.want)
		}
		if _, err := Parse(schema, step.got); err != nil {
			t.Errorf("%q does not parse: %v", step.got, err)
		}
	}
	if !parsed.Selected("severity", "HIGH") || parsed.Selected("severity", "low") {
		t.Error("the selection is wrong")
	}
}

func FuzzParse(f *testing.F) {
	for _, seed := range []string{"severity:(critical OR high) -namespace:kube-*", `"a \" b" risk:[1 TO 2]`, "-(a OR -b) first_seen:<=-3w", `team:"none" x:y:z`, "((a) (b OR c)) NOT d"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		parsed, err := Parse(schema, input)
		if err != nil {
			var problem *Error
			if !errors.As(err, &problem) || problem.Start < 0 || problem.End < problem.Start || problem.End > len(input) {
				t.Fatalf("Parse(%q) error = %#v", input, err)
			}
			return
		}
		sql, arguments := parsed.SQL(now)
		if strings.Count(sql, "?") != len(arguments) {
			t.Fatalf("%q: %d placeholders and %d arguments in %s", input, strings.Count(sql, "?"), len(arguments), sql)
		}
		if rest := strings.Trim(sql, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_ ()?<>='\\01"); rest != "" {
			t.Fatalf("%q put its own text into the SQL: %s", input, sql)
		}
		// The normal form has to mean the same as the input.
		again, err := Parse(schema, parsed.String())
		if err != nil {
			if len(parsed.String()) > MaxLength || strings.Contains(err.Error(), "levels") {
				return
			}
			t.Fatalf("%q became %q, which does not parse: %v", input, parsed.String(), err)
		}
		if repeated, values := again.SQL(now); fmt.Sprint(repeated, values) != fmt.Sprint(sql, arguments) {
			t.Fatalf("%q became %q\n%s %v\n%s %v", input, parsed.String(), sql, arguments, repeated, values)
		}
	})
}
