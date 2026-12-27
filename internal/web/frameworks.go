package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/compliance"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const maxFrameworks = 50

// sampleFramework is what a new framework starts with.
const sampleFramework = `{
  "id": "house-rules",
  "name": "House rules",
  "version": "1",
  "description": "What we ask of every cluster.",
  "sections": [
    {
      "id": "1",
      "title": "Workloads",
      "controls": [
        {
          "id": "1.1",
          "title": "No privileged containers",
          "severity": "critical",
          "rules": ["KSCAN-K01-001"]
        },
        {
          "id": "1.2",
          "title": "Containers do not start as root",
          "partial": ["KSCAN-K01-002"],
          "note": "An image can start as root without saying so. Look at the image too."
        },
        {
          "id": "1.3",
          "title": "Every team has someone on call",
          "note": "Ask the team for its plan."
        }
      ]
    }
  ]
}
`

type frameworkRow struct {
	compliance.Framework
	Controls int
	// Stored is set for an added framework, and Problem if it is not valid.
	Stored  *store.Framework
	Problem string
}

type frameworksPage struct {
	framed
	Added, Builtin []frameworkRow
}

func newFrameworkRow(framework compliance.Framework) frameworkRow {
	row := frameworkRow{Framework: framework}
	for _, section := range framework.Sections {
		row.Controls += len(section.Controls)
	}
	return row
}

func (visit *visit) handleFrameworks() error {
	stored, err := visit.database.Frameworks(visit.ctx(), "")
	if err != nil {
		return err
	}
	organization, err := visit.organizationRules()
	if err != nil {
		return err
	}
	view, known := &frameworksPage{}, visit.withRules(organization)
	for _, framework := range visit.builtin {
		view.Builtin = append(view.Builtin, newFrameworkRow(framework))
	}
	for _, item := range stored {
		framework, err := compliance.Parse(item.Definition, known)
		row := newFrameworkRow(framework)
		row.Stored = &item
		if err != nil {
			row.Problem = capitalize(err.Error()) + "."
		}
		view.Added = append(view.Added, row)
	}
	return visit.show(page{name: "frameworks", title: "Frameworks", description: "The lists of controls that the compliance pages use."}, view)
}

type frameworkForm struct {
	framed
	Item       store.Framework
	Definition string
	Problem    string
	Rules      []ruleTitle
}

type ruleTitle struct{ ID, Title string }

func (visit *visit) framework(id string) (store.Framework, error) {
	items, err := visit.database.Frameworks(visit.ctx(), id)
	if err != nil {
		return store.Framework{}, err
	}
	if id == "" || len(items) == 0 {
		return store.Framework{}, store.ErrNotFound
	}
	return items[0], nil
}

func (visit *visit) handleFrameworkForm() error {
	view := &frameworkForm{Definition: sampleFramework}
	if id := visit.r.PathValue("id"); id != "" {
		item, err := visit.framework(id)
		if err != nil {
			return err
		}
		view.Item, view.Definition = item, string(item.Definition)
	} else if from := visit.r.URL.Query().Get("from"); from != "" {
		index := slices.IndexFunc(visit.builtin, func(item compliance.Framework) bool { return item.ID == from })
		if index < 0 {
			return store.ErrNotFound
		}
		source := visit.builtin[index]
		source.ID, source.Name = "my-"+source.ID, "My "+source.Name
		text, err := indented(source)
		if err != nil {
			return err
		}
		view.Definition = text
	}
	return visit.showFramework(http.StatusOK, view)
}

func indented(value any) (string, error) {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	err := encoder.Encode(value)
	return output.String(), err
}

func (visit *visit) showFramework(status int, view *frameworkForm) error {
	for id, title := range visit.ruleTitles {
		view.Rules = append(view.Rules, ruleTitle{id, title})
	}
	organization, err := visit.organizationRules()
	if err != nil {
		return err
	}
	for _, rule := range organization {
		view.Rules = append(view.Rules, ruleTitle{rule.CustomRule.ID, rule.Title})
	}
	slices.SortFunc(view.Rules, func(left, right ruleTitle) int { return strings.Compare(left.ID, right.ID) })
	title := "New framework"
	if view.Item.ID != "" {
		title = "Framework: " + view.Item.ID
	}
	data := visit.shell(page{name: "framework-form", menu: "frameworks", title: title, description: "A list of controls, and the rules that check them."})
	view.setFrame(data)
	data.Content = view
	visit.write(status, "index.html", data)
	return nil
}

func (visit *visit) handleSaveFramework() error {
	version, _ := strconv.Atoi(visit.form("version"))
	item := store.Framework{ID: visit.r.PathValue("id"), Version: version}
	text := visit.r.PostForm.Get("definition")
	err := visit.saveFramework(&item, []byte(text))
	var problem *problem
	if errors.As(err, &problem) {
		// The person keeps what they wrote.
		return visit.showFramework(problem.status, &frameworkForm{Item: store.Framework{ID: visit.r.PathValue("id"), Version: version}, Definition: text, Problem: problem.message})
	}
	if err != nil {
		return err
	}
	return visit.redirect("/settings/frameworks", "saved")
}

// saveFramework checks a definition and stores it. An item without an ID is a
// new one.
func (visit *visit) saveFramework(item *store.Framework, definition []byte) error {
	organization, err := visit.organizationRules()
	if err != nil {
		return err
	}
	framework, err := compliance.Parse(definition, visit.withRules(organization))
	if err != nil {
		return refuse(http.StatusUnprocessableEntity, "%s.", capitalize(err.Error()))
	}
	created := item.ID == ""
	switch {
	case slices.ContainsFunc(visit.builtin, func(other compliance.Framework) bool { return other.ID == framework.ID }) || framework.ID == "new":
		return refuse(http.StatusUnprocessableEntity, "KubeHunt uses the id %q itself. Choose another one.", framework.ID)
	case !created && item.ID != framework.ID:
		return refuse(http.StatusUnprocessableEntity, "The id of a framework stays the same. Add a new framework for another id.")
	}
	if created {
		stored, err := visit.database.Frameworks(visit.ctx(), "")
		if err != nil {
			return err
		}
		if slices.ContainsFunc(stored, func(other store.Framework) bool { return other.ID == framework.ID }) {
			return refuse(http.StatusConflict, "There is a framework with the id %q already.", framework.ID)
		}
		if len(stored) >= maxFrameworks {
			return refuse(http.StatusConflict, "There are %d frameworks already. Delete one first.", maxFrameworks)
		}
		item.Version = 0
	} else if item.Version < 1 {
		return store.ErrConflict
	}
	item.ID, item.Definition, item.Author = framework.ID, definition, visit.who.Actor.Name
	return visit.change("framework", item.ID, store.Changes{"name": set(framework.Name), "version": set(framework.Version)}, func(tx *store.Tx) error { return tx.SaveFramework(*item) })
}

func (visit *visit) handleDeleteFramework() error {
	if err := visit.deleteFramework(visit.r.PathValue("id"), 0); err != nil {
		return err
	}
	return visit.redirect("/settings/frameworks", "deleted")
}

func (visit *visit) deleteFramework(id string, version int) error {
	if _, err := visit.framework(id); err != nil {
		return err
	}
	return visit.change("framework", id, nil, func(tx *store.Tx) error { return tx.DeleteFramework(id, version) })
}
