package web

import (
	"net/http"
	"slices"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/schedule"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	clusterCookie = "kubehunt-cluster"
	// allClusters is the choice that compares every cluster.
	allClusters = "all"
	// noCluster matches no record. It stands for a cluster without a scan, so
	// that its pages never show the data of other clusters.
	noCluster = "none"
)

// option is one cluster to choose from. A cluster that is no longer configured
// stays available through its history.
type option struct {
	Key, Name string
	// ID is empty until a scan has reached the cluster.
	ID     string
	target *clusterTarget
}

// selection is the cluster that a request asks about.
type selection struct {
	option
	All     bool
	options []option
}

// filter is the cluster ID for the database. An empty one means every cluster.
func (selection selection) filter() string {
	if selection.All {
		return ""
	}
	if selection.ID == "" {
		return noCluster
	}
	return selection.ID
}

func (console *console) options(known []store.Cluster) []option {
	var options []option
	used := map[string]bool{allClusters: true}
	for _, target := range console.targets {
		item := option{Key: target.name, Name: target.name, ID: target.snapshot().ClusterID, target: target}
		used[item.Key], used["id:"+item.ID] = true, true
		options = append(options, item)
	}
	for _, cluster := range known {
		if used["id:"+cluster.ID] {
			continue
		}
		item := option{Key: cluster.Name, Name: cluster.Name, ID: cluster.ID}
		if used[item.Key] {
			item.Key = cluster.ID
		}
		used[item.Key] = true
		options = append(options, item)
	}
	return options
}

func (visit *visit) selectCluster() error {
	if visit.who == nil {
		return nil
	}
	known, err := visit.database.Clusters(visit.ctx())
	if err != nil {
		return err
	}
	visit.cluster.options = visit.console.options(known)
	find := func(value string) bool {
		if value == allClusters && len(visit.cluster.options) > 1 {
			visit.cluster.All, visit.cluster.option = true, option{Key: allClusters, Name: "All clusters"}
			return true
		}
		index := slices.IndexFunc(visit.cluster.options, func(item option) bool { return item.Key == value || item.ID != "" && item.ID == value })
		if index >= 0 {
			visit.cluster.option = visit.cluster.options[index]
		}
		return index >= 0
	}
	if value := visit.r.URL.Query().Get("cluster"); value != "" {
		if !find(value) {
			return refuse(http.StatusNotFound, "There is no cluster named %q.", value)
		}
		if visit.who.KeyScopes == nil && visit.r.Method == http.MethodGet {
			http.SetCookie(visit.w, &http.Cookie{Name: clusterCookie, Value: visit.cluster.Key, Path: "/", MaxAge: 180 * 86400, HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: visit.r.TLS != nil, Quoted: true})
		}
		return nil
	}
	if cookie, err := visit.r.Cookie(clusterCookie); err == nil && visit.who.KeyScopes == nil && find(cookie.Value) {
		return nil
	}
	switch {
	case len(visit.cluster.options) == 1:
		visit.cluster.option = visit.cluster.options[0]
	case len(visit.targets) == 1 && visit.who.KeyScopes == nil:
		visit.cluster.option = visit.cluster.options[0]
	default:
		find(allClusters)
	}
	return nil
}

// health says how current the data of a cluster is.
type health struct {
	Scheduled bool
	Next      time.Time
	// Stale is set when the data is older than two intervals.
	Stale    bool
	Failures int
}

func (console *console) health(target string, last time.Time, schedules []store.Schedule) health {
	var result health
	now := console.now()
	longest := time.Duration(0)
	for _, item := range schedules {
		if item.Target != target || !item.Enabled {
			continue
		}
		result.Scheduled = true
		result.Failures = max(result.Failures, item.Failures)
		if result.Next.IsZero() || item.NextRun.Before(result.Next) {
			result.Next = item.NextRun
		}
		if expression, err := schedule.Parse(item.Expression, item.Timezone); err == nil {
			if period := expression.Period(now); longest == 0 || period < longest {
				longest = period
			}
		}
	}
	result.Stale = result.Scheduled && !last.IsZero() && now.Sub(last) > 2*longest
	return result
}

// result is the latest complete scan of the selected cluster, limited to what
// the person can see. It is nil without a scan.
func (visit *visit) result() (*domain.ScanResult, error) {
	if visit.cluster.All {
		return nil, nil
	}
	if visit.cluster.target != nil {
		return limit(visit.cluster.target.snapshot().Result, visit.access()), nil
	}
	scans, err := visit.database.Scans(visit.ctx(), store.ScanFilter{Clusters: []string{visit.cluster.ID}, Statuses: []string{store.ScanSucceeded}, Limit: 1})
	if err != nil || len(scans) == 0 {
		return nil, err
	}
	result, err := visit.database.Snapshot(visit.ctx(), scans[0].ID)
	if err != nil {
		return nil, err
	}
	return limit(result, visit.access()), nil
}

// lastScans returns the latest successful scan of the selected clusters.
func (visit *visit) lastScans() ([]store.Scan, error) {
	var scans []store.Scan
	for _, item := range visit.cluster.options {
		if item.ID == "" || !visit.cluster.All && item.Key != visit.cluster.Key {
			continue
		}
		found, err := visit.database.Scans(visit.ctx(), store.ScanFilter{Clusters: []string{item.ID}, Statuses: []string{store.ScanSucceeded}, Limit: 1})
		if err != nil {
			return nil, err
		}
		scans = append(scans, found...)
	}
	return scans, nil
}
