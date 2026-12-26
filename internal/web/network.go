package web

import (
	"cmp"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

type networkRow struct {
	domain.NetworkNode
	Inbound, Outbound int
	URL               string
	Open              bool
	Status            string
}

type connection struct {
	Name, URL, Ports, Reason string
	External                 bool
}

// mapNode is one box in the focus map. Coordinates are SVG units.
type mapNode struct {
	X, Y, LineY int
	Kind, Name  string
	Full        string
	URL         string
	Ports       string
	Class       string
}

type networkMap struct {
	Height, CenterY int
	Left, Right     []mapNode
	LeftMore        int
	RightMore       int
}

type networkView struct {
	listing
	Graph    *domain.NetworkGraph
	Rows     []networkRow
	Focus    *networkRow
	Inbound  []connection
	Outbound []connection
	Map      networkMap
	Close    string
}

const (
	mapRows   = 10
	mapStep   = 52
	mapLabel  = 30
	mapBottom = 24
)

func networkPage(result *domain.ScanResult, raw url.Values) any {
	view := networkView{Graph: result.Network}
	if result.Network == nil || result.Network.NotAssessed != "" {
		return view
	}
	graph := result.Network
	query := parseQuery("/network", raw, "q", "namespace", "exposure", "ingress", "egress", "sort", "page", "focus")
	inbound, outbound := map[string]int{}, map[string]int{}
	for _, edge := range graph.Edges {
		outbound[edge.From]++
		inbound[edge.To]++
	}
	rows := make([]networkRow, len(graph.Nodes))
	for index, node := range graph.Nodes {
		rows[index] = networkRow{NetworkNode: node, Inbound: inbound[node.ID], Outbound: outbound[node.ID], URL: query.With("focus", node.ID), Open: node.ID == query.Get("focus"), Status: exposureStatus(node)}
	}
	isolation := func(isolated bool) []string {
		if isolated {
			return []string{"isolated"}
		}
		return []string{"open"}
	}
	byName := func(left, right int) int { return cmp.Compare(rows[left].ID, rows[right].ID) }
	exposureRank := map[string]int{"external": 3, "blocked": 2, "internal": 1}
	view.listing = newListing(query, len(rows), func(row int) string { return resourceLabel(rows[row].Resource) }, []dimension{
		{key: "exposure", name: "Entry point", values: func(row int) []string { return []string{rows[row].Status} }, label: capitalize, rank: func(value string) int { return exposureRank[value] }},
		{key: "ingress", name: "Ingress policy", values: func(row int) []string { return isolation(rows[row].IngressIsolated) }, label: capitalize},
		{key: "egress", name: "Egress policy", values: func(row int) []string { return isolation(rows[row].EgressIsolated) }, label: capitalize},
		{key: "namespace", name: "Namespace", values: func(row int) []string { return []string{rows[row].Resource.Namespace} }},
	}, []column{
		{"exposure", "Entry point", "", func(left, right int) int {
			return cmp.Or(cmp.Compare(exposureRank[rows[right].Status], exposureRank[rows[left].Status]), cmp.Compare(rows[right].Inbound, rows[left].Inbound), byName(left, right))
		}},
		{"workload", "Workload", "", byName},
		{"", "Ingress policy", "", nil},
		{"", "Egress policy", "", nil},
		{"inbound", "Reached by", "number", func(left, right int) int {
			return cmp.Or(cmp.Compare(rows[right].Inbound, rows[left].Inbound), byName(left, right))
		}},
		{"outbound", "Can reach", "number", func(left, right int) int {
			return cmp.Or(cmp.Compare(rows[right].Outbound, rows[left].Outbound), byName(left, right))
		}},
	})
	for _, index := range view.rows {
		view.Rows = append(view.Rows, rows[index])
	}
	view.Close = query.With("focus", "")
	for index := range rows {
		if rows[index].Open {
			view.Focus = &rows[index]
		}
	}
	if view.Focus == nil {
		if query.Get("focus") != "" || len(view.all) == 0 {
			return view
		}
		// The map starts at the first row, which is an exposed workload if one exists.
		view.Focus = &rows[view.all[0]]
	}

	names := make(map[string]domain.ResourceReference, len(graph.Nodes))
	for _, node := range graph.Nodes {
		names[node.ID] = node.Resource
	}
	for _, exposure := range view.Focus.Exposures {
		view.Inbound = append(view.Inbound, connection{Name: exposure.Via, Ports: exposure.Ports, Reason: capitalize(string(exposure.Status)) + ". " + exposure.Message, External: true})
	}
	for _, edge := range graph.Edges {
		item := connection{Ports: edge.Ports, Reason: edge.Reason}
		switch view.Focus.ID {
		case edge.To:
			item.Name, item.URL = resourceLabel(names[edge.From]), query.With("focus", edge.From)
			view.Inbound = append(view.Inbound, item)
		case edge.From:
			item.Name, item.URL = resourceLabel(names[edge.To]), query.With("focus", edge.To)
			view.Outbound = append(view.Outbound, item)
		}
	}
	if view.Focus.InternetEgress {
		view.Outbound = slices.Insert(view.Outbound, 0, connection{Name: "Addresses outside the cluster", Ports: "", Reason: "Egress policy permits public addresses.", External: true})
	}
	view.Map = drawMap(view.Inbound, view.Outbound)
	return view
}

func exposureStatus(node domain.NetworkNode) string {
	status := "none"
	for _, exposure := range node.Exposures {
		switch {
		case exposure.Public():
			return "external"
		case exposure.Status == domain.ExposureBlocked:
			status = "blocked"
		case status == "none":
			status = "internal"
		}
	}
	return status
}

func drawMap(inbound, outbound []connection) networkMap {
	result := networkMap{LeftMore: max(0, len(inbound)-mapRows), RightMore: max(0, len(outbound)-mapRows)}
	left, right := inbound[:min(mapRows, len(inbound))], outbound[:min(mapRows, len(outbound))]
	rows := max(1, len(left), len(right))
	result.Height = rows*mapStep + mapBottom
	result.CenterY = rows * mapStep / 2
	place := func(items []connection, x int) []mapNode {
		offset := (rows - len(items)) * mapStep / 2
		nodes := make([]mapNode, 0, len(items))
		for index, item := range items {
			node := mapNode{X: x, Y: offset + index*mapStep + 4, URL: item.URL, Ports: item.Ports, Full: item.Name, Kind: "Workload", Name: item.Name}
			node.LineY = node.Y + 20
			if kind, name, found := cutFirst(item.Name); found {
				node.Kind, node.Name = kind, name
			}
			if item.External {
				node.Class = "external"
				if !strings.Contains(item.Name, "/") {
					node.Kind = "External"
				}
			}
			if runes := []rune(node.Name); len(runes) > mapLabel {
				node.Name = string(runes[:mapLabel-1]) + "…"
			}
			nodes = append(nodes, node)
		}
		return nodes
	}
	result.Left, result.Right = place(left, 0), place(right, 700)
	return result
}

func cutFirst(value string) (string, string, bool) {
	index := slices.Index([]byte(value), '/')
	if index < 0 {
		return "", value, false
	}
	return value[:index], value[index+1:], true
}

// networkCounts summarizes the graph for the page heading.
func networkCounts(graph *domain.NetworkGraph) []tile {
	return []tile{
		{"External entry point", strconv.Itoa(graph.ExposedCount), "of " + strconv.Itoa(graph.WorkloadsCount) + " workloads", "/network?exposure=external", ""},
		{"Ingress isolated", strconv.Itoa(graph.IsolatedCount), "of " + strconv.Itoa(graph.WorkloadsCount) + " workloads", "/network?ingress=isolated", ""},
		{"Permitted connections", strconv.Itoa(graph.TotalEdges), "between workloads", "/network", ""},
	}
}
