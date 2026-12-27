package web

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/schedule"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const scansPerPage = 50

type scanRow struct {
	store.Scan
	URL       string
	OpenedURL string
	ClosedURL string
}

type scansView struct {
	framed
	Statuses []sortLink
	Rows     []scanRow
	Next     string
	Newest   string
	// Typical and Slowest are the median and the 90th percentile.
	Typical, Slowest time.Duration
	Sample           int
	Oldest           time.Time
	Compare          bool
}

var scanStatuses = []string{store.ScanSucceeded, store.ScanFailed, store.ScanInterrupted, store.ScanRunning}

// percentile uses the nearest rank, so the result is a real measurement.
func percentile(sorted []time.Duration, share float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[max(0, int(math.Ceil(share*float64(len(sorted))))-1)]
}

func (visit *visit) scanFilter() store.ScanFilter {
	filter := store.ScanFilter{}
	if !visit.cluster.All {
		// A scan that failed before it reached the cluster has only a target.
		if visit.cluster.target != nil {
			filter.Targets = []string{visit.cluster.target.name}
		} else {
			filter.Clusters = []string{visit.cluster.ID}
		}
	}
	return filter
}

func (visit *visit) scanRow(scan store.Scan) scanRow {
	row := scanRow{Scan: scan, URL: "/scans/" + strconv.FormatInt(scan.ID, 10)}
	if scan.Status == store.ScanSucceeded {
		row.OpenedURL, row.ClosedURL = row.URL+"#new", row.URL+"#resolved"
	}
	return row
}

func (visit *visit) handleScans() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	address := parseQuery("/scans", visit.r.URL.Query(), "cluster", "status", "before")
	filter := visit.scanFilter()
	filter.Limit = scansPerPage + 1
	view := &scansView{Statuses: []sortLink{{Label: "All", URL: visit.link("/scans"), Active: address.Get("status") == ""}}}
	for _, status := range scanStatuses {
		view.Statuses = append(view.Statuses, sortLink{Label: capitalize(status), URL: visit.link("/scans", "status", status), Active: address.Get("status") == status})
	}
	if status := address.Get("status"); slices.Contains(scanStatuses, status) {
		filter.Statuses = []string{status}
	}
	filter.Before, _ = strconv.ParseInt(address.Get("before"), 10, 64)
	scans, err := visit.database.Scans(visit.ctx(), filter)
	if err != nil {
		return err
	}
	if filter.Before > 0 {
		view.Newest = address.With("before", "")
	}
	if len(scans) > scansPerPage {
		scans = scans[:scansPerPage]
		view.Next = address.With("before", strconv.FormatInt(scans[len(scans)-1].ID, 10))
	}
	complete := 0
	for _, scan := range scans {
		view.Rows = append(view.Rows, visit.scanRow(scan))
		if scan.Status == store.ScanSucceeded {
			complete++
		}
	}
	view.Compare = complete > 1
	filter = visit.scanFilter()
	filter.Statuses, filter.Since, filter.Limit = []string{store.ScanSucceeded}, visit.now.AddDate(0, 0, -30), 1000
	recent, err := visit.database.Scans(visit.ctx(), filter)
	if err != nil {
		return err
	}
	var durations []time.Duration
	for _, scan := range recent {
		durations = append(durations, scan.Duration())
	}
	slices.Sort(durations)
	view.Typical, view.Slowest, view.Sample = percentile(durations, 0.5), percentile(durations, 0.9), len(durations)
	return visit.show(page{name: "scans", title: "Scans", description: "Every scan, also the failed ones. Open a scan to see what it found, or compare two of them."}, view)
}

type severityCount struct {
	Severity string
	Count    int
}

// scanFinding is one finding of a stored result, which can no longer change.
type scanFinding struct{ Severity, Title, Object, URL string }

// findingGroup shows at most scanFindings of a list.
type findingGroup struct {
	Total  int
	Rows   []scanFinding
	Hidden int
}

func (visit *visit) group(items []store.Finding) findingGroup {
	group := findingGroup{Total: len(items), Hidden: max(0, len(items)-scanFindings)}
	for _, item := range items[:len(items)-group.Hidden] {
		group.Rows = append(group.Rows, scanFinding{item.Severity, item.Title, item.Object, "/findings?open=" + item.ID + "&cluster=" + item.ClusterID})
	}
	return group
}

type scanView struct {
	framed
	Scan     scanRow
	Previous *scanRow
	Compare  string
	Counts   []severityCount
	Found    findingGroup
	Opened   findingGroup
	Resolved findingGroup
	Changes  []changeRow
	Kept     bool
}

const scanFindings = 200

func (visit *visit) handleScanPage() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	scan, err := visit.database.Scan(visit.ctx(), id)
	if err != nil {
		return err
	}
	view := &scanView{Scan: visit.scanRow(scan)}
	title := "Scan " + strconv.FormatInt(id, 10)
	if scan.Status != store.ScanSucceeded {
		return visit.show(page{name: "scan", menu: "scans", title: title, description: cmp.Or(scan.Cluster, scan.Target)}, view)
	}
	before, err := visit.database.Scans(visit.ctx(), store.ScanFilter{Clusters: []string{scan.ClusterID}, Statuses: []string{store.ScanSucceeded}, Before: id, Limit: 1})
	if err != nil {
		return err
	}
	if len(before) > 0 {
		row := visit.scanRow(before[0])
		view.Previous = &row
		view.Compare = fmt.Sprintf("/scans/compare?from=%d&to=%d", before[0].ID, id)
		diff, err := visit.compareScans(before[0], scan)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if diff != nil {
			view.Opened, view.Resolved = visit.group(diff.Opened), visit.group(diff.Resolved)
		}
	}
	changes, err := visit.database.ResourceChanges(visit.ctx(), store.ChangeFilter{Access: visit.access(), Scans: []int64{id}, Limit: rowsPerPage})
	if err != nil {
		return err
	}
	view.Changes = visit.changeRows(changes)
	result, err := visit.scanResult(visit.ctx(), scan)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if result != nil {
		items := history.Findings(scan.ClusterID, *result)
		view.Kept, view.Found = true, visit.group(items)
		counts := map[string]int{}
		for _, item := range items {
			counts[item.Severity]++
		}
		for _, severity := range store.FindingSchema.Field("severity").Values {
			if counts[severity] > 0 {
				view.Counts = append(view.Counts, severityCount{severity, counts[severity]})
			}
		}
	}
	return visit.show(page{name: "scan", menu: "scans", title: title, description: scan.Cluster}, view)
}

// compareScans reads both results. The store keeps complete ones only for a
// while, so either can be gone.
func (visit *visit) compareScans(older, newer store.Scan) (*history.Difference, error) {
	before, err := visit.scanResult(visit.ctx(), older)
	if err != nil {
		return nil, err
	}
	after, err := visit.scanResult(visit.ctx(), newer)
	if err != nil {
		return nil, err
	}
	difference := history.Compare(newer.ClusterID, *before, *after)
	return &difference, nil
}

type compareView struct {
	framed
	From, To                                scanRow
	Older                                   []scanRow
	Compared                                bool
	Opened, Resolved, Continuing, Unchecked findingGroup
	Changes                                 []changeRow
	Problem                                 string
	// Narrower explains why missing findings are not resolved ones.
	Narrower string
}

func (visit *visit) handleCompareScans() error {
	if err := visit.needsEverything(); err != nil {
		return err
	}
	values := visit.r.URL.Query()
	from, _ := strconv.ParseInt(values.Get("from"), 10, 64)
	to, _ := strconv.ParseInt(values.Get("to"), 10, 64)
	older, err := visit.database.Scan(visit.ctx(), from)
	if err != nil {
		return err
	}
	newer, err := visit.database.Scan(visit.ctx(), to)
	if err != nil {
		return err
	}
	if older.EndedAt.After(newer.EndedAt) {
		older, newer = newer, older
	}
	view := &compareView{From: visit.scanRow(older), To: visit.scanRow(newer)}
	screen := page{name: "scan-compare", menu: "scans", title: "Compare scans", description: fmt.Sprintf("Scan %d and scan %d", older.ID, newer.ID)}
	if older.Status != store.ScanSucceeded || newer.Status != store.ScanSucceeded || older.ClusterID != newer.ClusterID || older.ID == newer.ID {
		view.Problem = "Choose two different successful scans of the same cluster."
		return visit.show(screen, view)
	}
	if view.Older, err = visit.nearbyScans(newer); err != nil {
		return err
	}
	difference, err := visit.compareScans(older, newer)
	if errors.Is(err, store.ErrNotFound) {
		view.Problem = "One of these scans is older than the time that complete results are kept."
		return visit.show(screen, view)
	} else if err != nil {
		return err
	}
	view.Compared = true
	view.Opened, view.Resolved = visit.group(difference.Opened), visit.group(difference.Resolved)
	view.Continuing, view.Unchecked = visit.group(difference.Continuing), visit.group(difference.Unchecked)
	between, err := visit.database.Scans(visit.ctx(), store.ScanFilter{Clusters: []string{newer.ClusterID}, Statuses: []string{store.ScanSucceeded}, Before: newer.ID + 1, Since: older.StartedAt, Limit: 1000})
	if err != nil {
		return err
	}
	filter := store.ChangeFilter{Access: visit.access(), Limit: scanFindings}
	for _, scan := range between {
		if scan.ID > older.ID {
			filter.Scans = append(filter.Scans, scan.ID)
		}
	}
	changes, err := visit.database.ResourceChanges(visit.ctx(), filter)
	if err != nil {
		return err
	}
	view.Changes = visit.changeRows(changes)
	if !slices.Equal(older.Scope, newer.Scope) || !slices.Equal(older.Modules, newer.Modules) || older.Rules != newer.Rules || newer.Gaps > older.Gaps {
		view.Narrower = "These scans did not check the same things, so the numbers are not fully comparable."
	}
	return visit.show(screen, view)
}

func (visit *visit) nearbyScans(scan store.Scan) ([]scanRow, error) {
	scans, err := visit.database.Scans(visit.ctx(), store.ScanFilter{Clusters: []string{scan.ClusterID}, Statuses: []string{store.ScanSucceeded}, Before: scan.ID, Limit: 100})
	rows := make([]scanRow, len(scans))
	for index, item := range scans {
		rows[index] = visit.scanRow(item)
	}
	return rows, err
}

// handleScan starts a scan of the selected cluster, or of all of them.
func (visit *visit) handleScan() error {
	targets := visit.targets
	if !visit.cluster.All {
		if visit.cluster.target == nil {
			return refuse(http.StatusConflict, "This cluster is not configured any more, so KubeHunt cannot scan it.")
		}
		targets = []*clusterTarget{visit.cluster.target}
	}
	for _, target := range targets {
		if _, err := visit.startScan(target); err != nil && !errors.Is(err, schedule.ErrBusy) {
			return err
		}
	}
	return visit.redirect(safePath(visit.form("return")), "")
}

func (visit *visit) startScan(target *clusterTarget) (int64, error) {
	event := &store.Event{Actor: visit.who.Actor, Action: visit.action, EntityType: "scan", Outcome: store.OutcomeSuccess, Changes: store.Changes{"target": set(target.name), "namespaces": set(target.scanOptions.Namespaces)}}
	id, err := target.begin(visit.ctx(), "manual", visit.who.Actor, target.scanOptions, event)
	if err == nil {
		target.launch(id)
	}
	return id, err
}

// handleStatus tells the page scripts when a scan ends.
func (visit *visit) handleStatus() error {
	type status struct {
		Cluster  string `json:"cluster"`
		Scanning bool   `json:"scanning"`
		Busy     bool   `json:"busy"`
		Revision uint64 `json:"revision"`
	}
	items := []status{}
	for _, target := range visit.targets {
		if visit.cluster.All || visit.cluster.target == target {
			state := target.snapshot()
			items = append(items, status{target.name, state.Scanning, state.Scanning || state.AIAnalyzing || state.Verifying, state.ScanRevision})
		}
	}
	return visit.json(http.StatusOK, items)
}
