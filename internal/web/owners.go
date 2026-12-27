package web

import (
	"cmp"
	"errors"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/entity"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

const (
	ownersPath   = "/settings/ownership"
	previewRows  = 20
	mostLabels   = 10
	longestLabel = 317
	longestFile  = 100
	memoryUpload = 1 << 20
)

type ownersPage struct {
	framed
	Labels  string
	Usual   string
	Active  *store.OwnershipTable
	Older   []store.OwnershipTable
	Columns []string
	Kinds   []string
	File    string
	Problem string
	Invalid *ownership.InvalidError
}

func (page ownersPage) MoreProblems() int { return page.Invalid.Total - len(page.Invalid.Problems) }

func (visit *visit) ownersPage() (*ownersPage, error) {
	view := &ownersPage{Usual: strings.Join(ownership.Labels, "\n"), Columns: ownership.Columns, Kinds: ownership.Kinds}
	labels, err := visit.database.OwnerLabels(visit.ctx())
	if err != nil {
		return nil, err
	}
	view.Labels = strings.Join(labels, "\n")
	if labels == nil {
		view.Labels = view.Usual
	}
	tables, err := visit.database.OwnershipTables(visit.ctx())
	if err != nil {
		return nil, err
	}
	for _, item := range tables {
		if item.Status == store.TableActive {
			view.Active = &item
		} else {
			view.Older = append(view.Older, item)
		}
	}
	return view, nil
}

func (visit *visit) showOwners(status int, view *ownersPage) error {
	data := visit.shell(page{name: "ownership", title: "Ownership", description: "How KubeHunt finds out which team owns an asset."})
	view.setFrame(data)
	data.Content = view
	visit.write(status, "index.html", data)
	return nil
}

func (visit *visit) handleOwners() error {
	view, err := visit.ownersPage()
	if err != nil {
		return err
	}
	return visit.showOwners(http.StatusOK, view)
}

// ownerLabels checks label names. An empty list means the usual names.
func ownerLabels(names []string) ([]string, error) {
	var labels []string
	for _, name := range names {
		name = strings.TrimSpace(name)
		switch {
		case name == "" || slices.Contains(labels, name):
			continue
		case len(name) > longestLabel || strings.ContainsFunc(name, func(character rune) bool {
			return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./", character)
		}):
			return nil, refuse(http.StatusBadRequest, "%q is not the name of a label.", name)
		}
		labels = append(labels, name)
	}
	if len(labels) > mostLabels {
		return nil, refuse(http.StatusBadRequest, "At most %d label names are possible.", mostLabels)
	}
	if slices.Equal(labels, ownership.Labels) {
		return nil, nil
	}
	return labels, nil
}

func (visit *visit) saveOwnerLabels(names []string) error {
	labels, err := ownerLabels(names)
	if err != nil {
		return err
	}
	before, err := visit.database.OwnerLabels(visit.ctx())
	if err != nil {
		return err
	}
	shown := func(labels []string) []string {
		if labels == nil {
			return ownership.Labels
		}
		return labels
	}
	return visit.change("ownership", "labels", store.Changes{"name": changed(shown(before), shown(labels))}, func(tx *store.Tx) error { return tx.SetOwnerLabels(labels) })
}

func (visit *visit) handleOwnerLabels() error {
	if err := visit.saveOwnerLabels(strings.Split(visit.form("labels"), "\n")); err != nil {
		return err
	}
	return visit.redirect(ownersPath, "labels")
}

// upload reads the file of a form.
func (visit *visit) upload(field string, limit int64) (name string, content []byte, err error) {
	if visit.r.MultipartForm == nil || len(visit.r.MultipartForm.File[field]) == 0 {
		return "", nil, refuse(http.StatusBadRequest, "Choose a file first.")
	}
	header := visit.r.MultipartForm.File[field][0]
	file, err := header.Open()
	if err != nil {
		return "", nil, err
	}
	defer file.Close()
	content, err = io.ReadAll(io.LimitReader(file, limit+1))
	return fileName(header.Filename), content, err
}

// fileName keeps what is safe to show again.
func fileName(name string) string {
	name = strings.Map(func(character rune) rune {
		if character < ' ' || character == utf8.RuneError {
			return -1
		}
		return character
	}, filepath.Base(strings.ReplaceAll(name, `\`, "/")))
	for len(name) > longestFile {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	return cmp.Or(name, "ownership.csv")
}

func (visit *visit) handleUploadOwners() error {
	name, content, err := visit.upload("file", ownership.LargestTable)
	if err != nil {
		return err
	}
	table, err := ownership.Parse(content)
	if err != nil {
		view, failed := visit.ownersPage()
		if failed != nil {
			return failed
		}
		view.File = name
		if !errors.As(err, &view.Invalid) {
			view.Problem = capitalize(err.Error()) + "."
		}
		return visit.showOwners(http.StatusUnprocessableEntity, view)
	}
	var id int64
	err = visit.changeNamed("ownership", func() string { return strconv.FormatInt(id, 10) }, store.Changes{"name": set(name), "count": set(len(table.Rows))}, func(tx *store.Tx) error {
		id, err = tx.DraftOwnership(store.OwnershipTable{Name: name, Content: content, Rows: len(table.Rows), Actor: visit.who.Actor.Name})
		return err
	})
	if err != nil {
		return err
	}
	return visit.redirect(ownersPath+"/"+strconv.FormatInt(id, 10), "")
}

// ownerChange is an asset that a table gives to another team.
type ownerChange struct {
	ID      int64  `json:"id"`
	Cluster string `json:"cluster"`
	Object  string `json:"object"`
	Before  string `json:"before"`
	After   string `json:"after"`
}

// tableEffect says what a table would change.
type tableEffect struct {
	Rows int `json:"rows"`
	// Unused counts the rows that fit no asset.
	Unused        int           `json:"unused_rows"`
	Changes       int           `json:"changed_owners"`
	Total         int           `json:"assets"`
	UnownedBefore int           `json:"without_owner_before"`
	UnownedAfter  int           `json:"without_owner_after"`
	UnusedRows    []unusedRow   `json:"first_unused_rows"`
	Examples      []ownerChange `json:"first_changes"`
}

type unusedRow struct {
	Line int    `json:"line"`
	Text string `json:"text"`
}

func newUnusedRow(row ownership.Row) unusedRow {
	var parts []string
	for index, value := range []string{row.Cluster, row.Namespace, row.Kind, row.Name} {
		if value != "" {
			parts = append(parts, ownership.Columns[index]+" "+value)
		}
	}
	return unusedRow{row.Line, strings.Join(parts, ", ")}
}

// effect compares the owners of everything with those that a table would give.
// Nil stands for no table.
func (visit *visit) effect(table *ownership.Table) (*tableEffect, error) {
	result := &tableEffect{UnusedRows: []unusedRow{}, Examples: []ownerChange{}}
	clusters, err := visit.database.Clusters(visit.ctx())
	if err != nil {
		return nil, err
	}
	owned := entity.OwnedKinds()
	type object struct {
		cluster  string
		resource domain.ResourceReference
	}
	var objects []object
	for _, cluster := range clusters {
		entities, err := visit.database.Entities(visit.ctx(), store.EntityFilter{Access: store.Everything, Cluster: cluster.ID})
		if err != nil {
			return nil, err
		}
		images, err := visit.database.ImageUsers(visit.ctx(), cluster.ID)
		if err != nil {
			return nil, err
		}
		settings, err := visit.ownership(cluster.ID)
		if err != nil {
			return nil, err
		}
		settings.Table = table
		_, decided := entity.Decide(entities, images, settings)
		for index, after := range decided {
			before := entities[index]
			objects = append(objects, object{settings.Cluster, entity.Reference(after)})
			if slices.Contains(owned, after.Kind) {
				result.Total++
				if before.Team == "" {
					result.UnownedBefore++
				}
				if after.Team == "" {
					result.UnownedAfter++
				}
			}
			if before.Team == after.Team {
				continue
			}
			result.Changes++
			if len(result.Examples) < previewRows {
				result.Examples = append(result.Examples, ownerChange{after.ID, after.Cluster, after.Object, before.Team, after.Team})
			}
		}
	}
	if table == nil {
		return result, nil
	}
	result.Rows = len(table.Rows)
	unused := table.Unused(func(yield func(string, domain.ResourceReference) bool) {
		for _, item := range objects {
			if !yield(item.cluster, item.resource) {
				return
			}
		}
	})
	result.Unused = len(unused)
	for _, row := range unused[:min(len(unused), previewRows)] {
		result.UnusedRows = append(result.UnusedRows, newUnusedRow(row))
	}
	return result, nil
}

type ownersPreview struct {
	framed
	Table store.OwnershipTable
	*tableEffect
}

// Restored is set for a table that was active before.
func (preview ownersPreview) Restored() bool { return preview.Table.Status == store.TableReplaced }

func (visit *visit) pathTable() (store.OwnershipTable, error) {
	id, err := visit.pathID("id")
	if err != nil {
		return store.OwnershipTable{}, err
	}
	return visit.database.OwnershipTable(visit.ctx(), id)
}

func (visit *visit) handlePreviewOwners() error {
	item, err := visit.pathTable()
	if err != nil {
		return err
	}
	if item.Status == store.TableActive {
		return visit.redirect(ownersPath, "")
	}
	table, err := ownership.Parse(item.Content)
	if err != nil {
		return err
	}
	effect, err := visit.effect(table)
	if err != nil {
		return err
	}
	return visit.show(page{name: "ownership-preview", menu: "ownership", title: "Check the ownership table", description: "Nothing has changed yet."}, &ownersPreview{Table: item, tableEffect: effect})
}

func (visit *visit) handleOwnersFile() error {
	item, err := visit.pathTable()
	if err != nil {
		return err
	}
	return visit.download("kubehunt-ownership-"+strconv.FormatInt(item.ID, 10)+".csv", contentTypes[formatCSV], item.Content)
}

// reassign decides the owners in every cluster again.
func reassign(tx *store.Tx, clusters []store.Cluster) error {
	for _, cluster := range clusters {
		if err := entity.Assign(tx, cluster.ID); err != nil {
			return err
		}
	}
	return work.Refresh(tx)
}

func (visit *visit) handleApplyOwners() error {
	item, err := visit.pathTable()
	if err != nil {
		return err
	}
	clusters, err := visit.database.Clusters(visit.ctx())
	if err != nil {
		return err
	}
	err = visit.change("ownership", strconv.FormatInt(item.ID, 10), store.Changes{"name": set(item.Name), "count": set(item.Rows)}, func(tx *store.Tx) error {
		if err := tx.ApplyOwnership(item.ID); err != nil {
			return err
		}
		return reassign(tx, clusters)
	})
	if err != nil {
		return err
	}
	return visit.redirect(ownersPath, "owners")
}

func (visit *visit) removeOwners() error {
	tables, err := visit.database.OwnershipTables(visit.ctx())
	if err != nil {
		return err
	}
	index := slices.IndexFunc(tables, func(item store.OwnershipTable) bool { return item.Status == store.TableActive })
	if index < 0 {
		return store.ErrNotFound
	}
	clusters, err := visit.database.Clusters(visit.ctx())
	if err != nil {
		return err
	}
	return visit.change("ownership", strconv.FormatInt(tables[index].ID, 10), store.Changes{"name": {Before: tables[index].Name}}, func(tx *store.Tx) error {
		if err := tx.ApplyOwnership(0); err != nil {
			return err
		}
		return reassign(tx, clusters)
	})
}

func (visit *visit) handleRemoveOwners() error {
	if err := visit.removeOwners(); err != nil {
		return err
	}
	return visit.redirect(ownersPath, "owners")
}

func (visit *visit) apiOwnership() error {
	if err := visit.known(); err != nil {
		return err
	}
	labels, err := visit.database.OwnerLabels(visit.ctx())
	if err != nil {
		return err
	}
	if labels == nil {
		labels = ownership.Labels
	}
	tables, err := visit.database.OwnershipTables(visit.ctx())
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, struct {
		Labels []string               `json:"labels"`
		Tables []store.OwnershipTable `json:"tables"`
	}{labels, append([]store.OwnershipTable{}, tables...)})
}

func (visit *visit) apiOwnerLabels() error {
	var sent struct {
		Labels []string `json:"labels"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	if err := visit.saveOwnerLabels(sent.Labels); err != nil {
		return err
	}
	return visit.apiOwnership()
}

// sentTable reads a CSV body.
func (visit *visit) sentTable() (*ownership.Table, []byte, error) {
	if kind, _, _ := mime.ParseMediaType(visit.r.Header.Get("Content-Type")); kind != "text/csv" {
		return nil, nil, refuse(http.StatusUnsupportedMediaType, "Send the table as text/csv.")
	}
	content, err := io.ReadAll(visit.r.Body)
	if err != nil {
		return nil, nil, err
	}
	table, err := ownership.Parse(content)
	var invalid *ownership.InvalidError
	if errors.As(err, &invalid) {
		return nil, nil, refuse(http.StatusUnprocessableEntity, "The table has %s, and nothing was changed. The first is on line %d: %s.", plural(invalid.Total, "problem"), invalid.Problems[0].Line, invalid.Problems[0].Text)
	}
	if err != nil {
		return nil, nil, refuse(http.StatusUnprocessableEntity, "The table was not used: %v.", err)
	}
	return table, content, nil
}

func (visit *visit) apiPreviewTable() error {
	table, _, err := visit.sentTable()
	if err != nil {
		return err
	}
	effect, err := visit.effect(table)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, effect)
}

func (visit *visit) apiReplaceTable() error {
	table, content, err := visit.sentTable()
	if err != nil {
		return err
	}
	effect, err := visit.effect(table)
	if err != nil {
		return err
	}
	clusters, err := visit.database.Clusters(visit.ctx())
	if err != nil {
		return err
	}
	var id int64
	err = visit.changeNamed("ownership", func() string { return strconv.FormatInt(id, 10) }, store.Changes{"count": set(len(table.Rows))}, func(tx *store.Tx) error {
		var err error
		if id, err = tx.DraftOwnership(store.OwnershipTable{Name: "Sent through the API", Content: content, Rows: len(table.Rows), Actor: visit.who.Actor.Name}); err != nil {
			return err
		}
		if err := tx.ApplyOwnership(id); err != nil {
			return err
		}
		return reassign(tx, clusters)
	})
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, effect)
}

func (visit *visit) apiRemoveTable() error {
	if err := visit.removeOwners(); err != nil {
		return err
	}
	visit.w.WriteHeader(http.StatusNoContent)
	return nil
}
