package web

import (
	"net/http"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/dashboard"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	searchLimit  = 6
	searchLength = 100
)

type searchHit struct {
	Label  string `json:"label"`
	Detail string `json:"detail,omitempty"`
	URL    string `json:"url"`
}

type searchGroup struct {
	Name string      `json:"name"`
	Hits []searchHit `json:"hits"`
}

// handleSearch answers the command palette: pages, dashboards, objects, and
// findings that contain the text.
func (visit *visit) handleSearch() error {
	text := strings.TrimSpace(visit.r.URL.Query().Get("q"))
	if len(text) > searchLength {
		return refuse(http.StatusBadRequest, "The search text is too long.")
	}
	needle := strings.ToLower(text)
	matches := func(label string) bool { return strings.Contains(strings.ToLower(label), needle) }
	groups := []searchGroup{}
	add := func(name string, hits []searchHit) {
		if len(hits) > 0 {
			groups = append(groups, searchGroup{name, hits[:min(len(hits), searchLimit)]})
		}
	}
	var pages []searchHit
	for _, group := range visit.navigation("", nil) {
		for _, link := range group.Links {
			if matches(link.Label) || matches(group.Name) {
				pages = append(pages, searchHit{link.Label, group.Name, link.URL})
			}
		}
	}
	add("Pages", pages)
	var boards []searchHit
	for _, ready := range dashboard.ReadyDashboards {
		if matches(ready.Definition.Title) {
			boards = append(boards, searchHit{ready.Definition.Title, "Ready dashboard", "/dashboards/" + ready.Slug})
		}
	}
	items, err := visit.database.Dashboards(visit.ctx(), visit.who.UserID)
	if err != nil {
		return err
	}
	for _, item := range items {
		if matches(item.Title) {
			stored, err := visit.stored(item)
			if err != nil {
				return err
			}
			boards = append(boards, searchHit{item.Title, "Dashboard", "/dashboards/" + stored.Key})
		}
	}
	add("Dashboards", boards)
	if len(needle) >= 2 {
		selection := store.FindingQuery{Query: openFindings.Contains(text), Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}
		counts, err := visit.database.FindingFacet(visit.ctx(), selection, "object")
		if err != nil {
			return err
		}
		var objects []searchHit
		for _, count := range counts {
			if matches(count.Value) {
				objects = append(objects, searchHit{count.Value, plural(count.Count, "open finding"), visit.link("/findings", "q", openFindings.Where("object", count.Value).String())})
			}
		}
		add("Objects", objects)
		found, _, err := visit.database.Findings(visit.ctx(), selection, store.Page{Sort: "severity", Limit: searchLimit})
		if err != nil {
			return err
		}
		var findings []searchHit
		for _, item := range found {
			findings = append(findings, searchHit{item.Title, capitalize(item.Severity) + ", " + item.Object, "/findings?open=" + item.ID + "&cluster=" + item.ClusterID})
		}
		add("Findings", findings)
	}
	return visit.json(http.StatusOK, groups)
}
