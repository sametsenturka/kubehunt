package web

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/dashboard"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// Sizes of the interface in pixels. The style sheet uses the same values, and a
// test compares both.
const (
	widthCookie  = "kubehunt-width"
	defaultWidth = 1160
	gridRow      = 56
	gridGap      = 16
	narrowWidth  = 852 // The page switches to one column below it.
	// cardWidth and cardHeight are what the frame of a widget takes away.
	cardWidth   = 34
	cardHeight  = 58
	legendLine  = 24
	listSidebar = 224 + gridGap + cardWidth
)

// contentWidth is the space for content that the browser reported last. Charts
// are drawn for it, so the first view needs no second request.
func (visit *visit) contentWidth() int {
	if cookie, err := visit.r.Cookie(widthCookie); err == nil {
		if width, err := strconv.Atoi(cookie.Value); err == nil && width >= 280 && width <= 3000 {
			return width
		}
	}
	return defaultWidth
}

// listWidth is the space for a chart next to the filters of a list.
func (visit *visit) listWidth() int {
	width := visit.contentWidth()
	if width < narrowWidth {
		return width - cardWidth
	}
	return width - listSidebar
}

// widgetSize returns the space for the chart of a widget.
func widgetSize(widget dashboard.Widget, content int) (int, int) {
	width := content
	if content >= narrowWidth {
		column := (content - (dashboard.Columns-1)*gridGap) / dashboard.Columns
		width = widget.Width*column + (widget.Width-1)*gridGap
	}
	height := widget.Height*gridRow + (widget.Height-1)*gridGap - cardHeight
	if len(widget.Groups) > 0 && widget.Type == dashboard.TypeTime {
		height -= legendLine
	}
	return width - cardWidth, height
}

var categoryTitles = map[string]string{
	"K01": "Insecure Workload Configurations", "K02": "Overly Permissive Authorization Configurations", "K03": "Secrets Management Failures", "K04": "Lack Of Cluster Level Policy Enforcement", "K05": "Missing Network Segmentation Controls",
	"K06": "Overly Exposed Kubernetes Components", "K07": "Misconfigured And Vulnerable Cluster Components", "K08": "Cluster to Cloud Lateral Movement", "K09": "Broken Authentication Mechanisms", "K10": "Inadequate Logging And Monitoring",
}

func categoryLabel(id string) string {
	if title := categoryTitles[id]; title != "" {
		return id + " " + title
	}
	return id
}

// valueLabel is how the interface writes a stored value.
func valueLabel(field, value string) string {
	switch field {
	case "category":
		return categoryLabel(value)
	case "state":
		return stateLabel(value)
	case "source":
		return map[string]string{store.SourcePosture: "Configuration", store.SourceVulnerability: "Vulnerability", store.SourceCode: "Code", store.SourcePath: "Attack path"}[value]
	case "status", "disposition", "mute_reason", "case_status", "resolution":
		return capitalize(strings.ReplaceAll(value, "_", " "))
	case "target":
		return map[string]string{store.DueLate: "Past target", store.DueSoon: "Due soon", store.DueOnTime: "On time", store.DuePaused: "Paused by a mute", store.DueWaiting: "Waiting for a fix", store.DueNone: "No target"}[value]
	case "severity", "exposed", "exploited", "fix", "working_severity", "muted", "critical_asset":
		return capitalize(value)
	case "namespace", "team", "image", "package", "assignee", "assigned_team":
		if value == query.None || value == "" {
			return map[string]string{"namespace": "Whole cluster", "team": "No team", "assignee": "Nobody", "assigned_team": "No team"}[field] + map[string]string{"image": "No image", "package": "No package"}[field]
		}
	}
	return value
}

// label also knows the titles of the rules.
func (visit *visit) label(field, value string) string {
	if field != "rule" {
		return valueLabel(field, value)
	}
	if visit.titles == nil {
		titles, err := visit.database.RuleTitles(visit.ctx())
		if err != nil {
			slog.Error("cannot read the rule titles", "request_id", visit.id, "error", err)
			titles = map[string]string{}
		}
		visit.titles = titles
	}
	if title := visit.titles[value]; title != "" {
		return title
	}
	return value
}

// renderer calculates widgets for the selected clusters and this person.
func (visit *visit) renderer(span analytics.Span, compare bool, filter query.Query) (*dashboard.Renderer, error) {
	scans, err := visit.lastScans()
	if err != nil {
		return nil, err
	}
	return &dashboard.Renderer{
		Engine:   &analytics.Engine{Store: visit.database, Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now, Filter: filter},
		Span:     span,
		Compare:  compare,
		Findings: func(list string) string { return visit.link("/findings", "q", list) },
		Scans:    visit.link("/scans"),
		Label:    visit.label,
		Gaps:     func(ctx context.Context) ([]dashboard.Gap, error) { return visit.gaps(ctx, scans) },
		Assessed: func(_ context.Context, source string) (bool, error) {
			module := map[string]string{store.SourceVulnerability: "images", store.SourceCode: "code"}[source]
			return slices.ContainsFunc(scans, func(scan store.Scan) bool { return slices.Contains(scan.Modules, module) }), nil
		},
	}, nil
}

// gaps lists what the last scans could not check.
func (visit *visit) gaps(ctx context.Context, scans []store.Scan) ([]dashboard.Gap, error) {
	var gaps []dashboard.Gap
	for _, scan := range scans {
		result, err := visit.scanResult(ctx, scan)
		if errors.Is(err, store.ErrNotFound) {
			continue
		} else if err != nil {
			return nil, err
		}
		address := "/coverage?cluster=" + scan.ClusterID
		for _, gap := range result.State.Gaps {
			gaps = append(gaps, dashboard.Gap{Cluster: scan.Cluster, Area: string(gap.Kind), Reason: gap.Reason, Link: address})
		}
		for _, item := range result.Coverage {
			if item.Status == domain.CoverageNotAssessed {
				reason := "No rule of this category could run."
				if len(item.Limitations) > 0 {
					reason = item.Limitations[0]
				}
				gaps = append(gaps, dashboard.Gap{Cluster: scan.Cluster, Area: categoryLabel(item.Category.ID), Reason: reason, Link: address})
			}
		}
		if !slices.Contains(scan.Modules, "images") {
			gaps = append(gaps, dashboard.Gap{Cluster: scan.Cluster, Area: "Images", Reason: "Images were not scanned. Start KubeHunt with --images.", Link: visit.link("/vulnerabilities")})
		}
	}
	slices.SortStableFunc(gaps, func(left, right dashboard.Gap) int { return cmp.Compare(left.Cluster, right.Cluster) })
	return gaps, nil
}

// scanResult returns the complete result of a scan. The latest one of each
// configured cluster is already in memory.
func (visit *visit) scanResult(ctx context.Context, scan store.Scan) (*domain.ScanResult, error) {
	for _, target := range visit.targets {
		if state := target.snapshot(); state.ScanID == scan.ID && state.Result != nil {
			return visit.limit(state.Result, scan.ClusterID)
		}
	}
	result, err := visit.database.Snapshot(ctx, scan.ID)
	if err != nil {
		return nil, err
	}
	return visit.limit(result, scan.ClusterID)
}
