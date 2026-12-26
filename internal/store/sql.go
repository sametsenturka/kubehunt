package store

import (
	"context"
	"database/sql"
	"strings"
)

const (
	defaultLimit = 100
	maxLimit     = 100000
)

func limit(value int) int {
	if value <= 0 {
		return defaultLimit
	}
	return min(value, maxLimit)
}

// Count is a value and how many records have it.
type Count struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

func (store *Store) counts(ctx context.Context, statement string, arguments ...any) ([]Count, error) {
	var counts []Count
	err := store.query(ctx, func(rows *sql.Rows) error {
		var item Count
		if err := rows.Scan(&item.Value, &item.Count); err != nil {
			return err
		}
		counts = append(counts, item)
		return nil
	}, statement, arguments...)
	return counts, err
}

// conditions builds a WHERE clause. Expressions are constants in this package,
// and every value from outside is a bound argument.
type conditions struct {
	expressions []string
	arguments   []any
}

func (conditions *conditions) add(expression string, arguments ...any) {
	conditions.expressions = append(conditions.expressions, expression)
	conditions.arguments = append(conditions.arguments, arguments...)
}

func (conditions *conditions) in(column string, values []string) {
	if len(values) == 0 {
		return
	}
	arguments := make([]any, len(values))
	for index, value := range values {
		arguments[index] = value
	}
	conditions.add(column+" IN ("+placeholders(len(values))+")", arguments...)
}

func (conditions *conditions) where() (string, []any) {
	if len(conditions.expressions) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conditions.expressions, " AND "), conditions.arguments
}

func placeholders(count int) string {
	return strings.TrimSuffix(strings.Repeat("?, ", count), ", ")
}

// likePattern matches value anywhere and treats % and _ as plain characters.
func likePattern(value string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(value) + "%"
}

// conditionsPart is a group of conditions inside parentheses.
type conditionsPart struct{ conditions }

func (part *conditionsPart) all() string {
	return "(" + strings.Join(part.expressions, " AND ") + ")"
}

func either(alternatives []string) string {
	return "(" + strings.Join(alternatives, " OR ") + ")"
}
