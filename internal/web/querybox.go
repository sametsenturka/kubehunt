package web

import (
	"github.com/sametsenturka/kubehunt/internal/query"
)

// queryBox is the search field of a list that understands the query language.
type queryBox struct {
	// Action is the address of the list, and Suggest the one for values.
	Action, Suggest, Example string
	Query                    string
	Problem                  *query.Error
	Before, Wrong, Rest      string
	Suggested                string
	Fields                   []fieldHelp
	Chips                    []chip
}

// withQuery returns an address with another query, starting at the first page.
func (address pageQuery) withQuery(text string) string {
	next := address.clone()
	next.values.Del("page")
	next.values.Del("open")
	next.values["q"] = []string{text}
	return next.String()
}

func newQueryBox(schema *query.Schema, address pageQuery, selected query.Query, problem *query.Error) queryBox {
	box := queryBox{Action: address.path, Suggest: address.path + "/suggest", Query: address.Get("q"), Problem: problem}
	if !address.values.Has("q") {
		box.Query = selected.String()
	}
	for _, field := range schema.Fields {
		if !field.Hidden {
			box.Fields = append(box.Fields, fieldHelp{field.Name, field.Label, field.Help, field.Type.String(), field.Values})
		}
	}
	if problem != nil {
		start, end := min(problem.Start, len(box.Query)), min(max(problem.End, problem.Start), len(box.Query))
		box.Before, box.Wrong, box.Rest = box.Query[:start], box.Query[start:end], box.Query[end:]
		if problem.Suggestion != "" {
			next := address.clone()
			next.values["q"] = []string{box.Before + problem.Suggestion + box.Rest}
			box.Suggested = next.String()
		}
		return box
	}
	for _, part := range selected.Conditions() {
		box.Chips = append(box.Chips, chip{part.Text, address.withQuery(part.Without)})
	}
	return box
}
