package history

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/entity"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

type clock struct{ now time.Time }

func (clock *clock) advance(duration time.Duration) { clock.now = clock.now.Add(duration) }

func open(t *testing.T, dir string) (*store.Store, *clock) {
	t.Helper()
	database, err := store.Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	clock := &clock{time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)}
	database.Now = func() time.Time { return clock.now }
	return database, clock
}

func scan(t *testing.T, database *store.Store, result domain.ScanResult) store.Scan {
	t.Helper()
	recorded, err := Record(t.Context(), database, begin(t, database), result)
	if err != nil {
		t.Fatal(err)
	}
	return recorded
}

func begin(t *testing.T, database *store.Store) int64 {
	t.Helper()
	var id int64
	if err := database.Write(t.Context(), func(tx *store.Tx) (err error) {
		id, err = tx.StartScan(store.Scan{Target: "prod", Trigger: "manual", Actor: "test"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func finding(rule, namespace, name string) domain.Finding {
	return domain.Finding{
		RuleID: rule, Title: rule, Severity: domain.SeverityHigh, PrimaryOWASP: domain.OWASPCategory{ID: rule[6:9]},
		Resource: domain.ResourceReference{Kind: "Deployment", Namespace: namespace, Name: name, UID: "uid-1"},
		Evidence: []domain.Evidence{{Field: "spec.containers[name=app].securityContext", Value: "true"}},
	}
}

func result(findings ...domain.Finding) domain.ScanResult {
	return domain.ScanResult{
		State: domain.ClusterState{
			Cluster:    domain.ClusterMetadata{Name: "prod", Context: "prod", Server: "https://prod.test"},
			Namespaces: []domain.Namespace{{Metadata: domain.Metadata{Name: "kube-system", UID: "cluster-uid"}}, {Metadata: domain.Metadata{Name: "shop", Labels: map[string]string{"team": "store"}}}},
		},
		Findings: findings,
		Coverage: []domain.CategoryCoverage{
			{Rules: []domain.RuleCoverage{{RuleID: "KSCAN-K01-001", Severity: domain.SeverityHigh, Status: domain.CoverageEvaluated}}},
			{Rules: []domain.RuleCoverage{{RuleID: "KSCAN-K02-001", Severity: domain.SeverityHigh, Status: domain.CoverageEvaluated, CrossNamespace: true}}},
			{Rules: []domain.RuleCoverage{{RuleID: "KSCAN-K05-001", Severity: domain.SeverityHigh, Status: domain.CoverageEvaluated}}},
		},
	}
}

func findings(t *testing.T, database *store.Store) map[string]store.Finding {
	t.Helper()
	found := map[string]store.Finding{}
	if err := database.Write(t.Context(), func(tx *store.Tx) error {
		clusters, err := tx.Clusters()
		if err != nil {
			return err
		}
		for _, cluster := range clusters {
			items, err := tx.ClusterFindings(cluster.ID)
			if err != nil {
				return err
			}
			for _, item := range items {
				found[item.Rule+" "+item.Object] = item
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return found
}

func eventTypes(t *testing.T, database *store.Store, id string) []string {
	t.Helper()
	events, err := database.FindingEvents(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, event := range events {
		types = append(types, event.Type)
	}
	return types
}

func TestFindingComesBackAsTheSameRecord(t *testing.T) {
	database, clock := open(t, "")
	privileged := finding("KSCAN-K01-001", "shop", "web")
	first := scan(t, database, result(privileged))
	started := clock.now
	clock.advance(time.Hour)
	if second := scan(t, database, result()); second.Resolved != 1 || second.Open != 0 {
		t.Fatalf("second scan = %+v", second)
	}
	clock.advance(time.Hour)
	privileged.Resource.UID = "uid-2" // The workload was created again.
	privileged.Evidence[0].Value = "changed"
	privileged.Severity = domain.SeverityCritical
	third := scan(t, database, result(privileged))

	found := findings(t, database)
	if len(found) != 1 {
		t.Fatalf("records = %v, want one", found)
	}
	item := found["KSCAN-K01-001 Deployment/shop/web"]
	if item.Reopened != 1 || !item.FirstSeen.Equal(started) || item.State != store.StateOpen || !item.ResolvedAt.IsZero() || item.Team != "store" {
		t.Errorf("finding = %+v", item)
	}
	if want := []string{"opened", "resolved", "reopened", "severity_changed", "due"}; !reflect.DeepEqual(eventTypes(t, database, item.ID), want) {
		t.Errorf("events = %v, want %v", eventTypes(t, database, item.ID), want)
	}
	if first.Rules != 3 || first.Score == nil || *first.Score != 66 {
		t.Errorf("posture = %d rules, score %v", first.Rules, first.Score)
	}
	if first.Opened != 1 || first.High != 1 || third.Reopened != 1 || third.Opened != 0 || third.Critical != 1 {
		t.Errorf("first = %+v, third = %+v", first, third)
	}
}

// TestDoneIsCheckedByTheNextScan covers the words of a person against what the
// scanner sees.
func TestDoneIsCheckedByTheNextScan(t *testing.T) {
	database, clock := open(t, "")
	problem := finding("KSCAN-K01-001", "shop", "web")
	scan(t, database, result(problem))
	id := findings(t, database)["KSCAN-K01-001 Deployment/shop/web"].ID
	set := func(status string) {
		t.Helper()
		if err := database.Write(t.Context(), func(tx *store.Tx) error {
			_, err := work.Apply(tx, work.Person{Name: "ada", Access: store.Everything}, []string{id}, work.Change{Status: &status})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	read := func() store.Finding { return findings(t, database)["KSCAN-K01-001 Deployment/shop/web"] }
	clock.advance(time.Hour)
	running := begin(t, database)
	clock.advance(time.Minute)
	set("done")
	clock.advance(time.Minute)
	if _, err := Record(t.Context(), database, running, result(problem)); err != nil {
		t.Fatal(err)
	}
	if item := read(); item.Status != "done" || item.NotFixed {
		t.Errorf("a scan that began before the fix undid it: %+v", item.Triage)
	}
	clock.advance(time.Hour)
	scan(t, database, result(problem))
	if item := read(); item.Status != "investigating" || !item.NotFixed || !slices.Contains(eventTypes(t, database, id), work.EventNotFixed) {
		t.Errorf("a finding that is still there = %+v", item.Triage)
	}
	clock.advance(time.Hour)
	set("fixing")
	if read().NotFixed {
		t.Error("the warning stays after a new status")
	}
	due := read().DueAt
	clock.advance(time.Hour)
	scan(t, database, result())
	clock.advance(time.Hour)
	scan(t, database, result(problem))
	if item := read(); item.Status != "new" || !item.DueAt.After(due) {
		t.Errorf("a finding that came back = %+v", item.Triage)
	}
}

func TestMissingPermissionDoesNotResolveFindings(t *testing.T) {
	database, _ := open(t, "")
	scan(t, database, result(finding("KSCAN-K05-001", "shop", "web")))
	blind := result()
	blind.State.Gaps = []domain.CollectionGap{{Kind: domain.KindNetworkPolicies, Reason: "forbidden"}}
	blind.Coverage[2].Rules[0].Status = domain.CoverageNotAssessed
	recorded := scan(t, database, blind)
	item := findings(t, database)["KSCAN-K05-001 Deployment/shop/web"]
	if item.State != store.StateNotObserved || !item.Open() || recorded.Resolved != 0 || recorded.Open != 1 || recorded.NotObserved != 1 {
		t.Fatalf("finding = %+v, scan = %+v", item, recorded)
	}
	if scan(t, database, result()).Resolved != 1 {
		t.Error("a complete scan did not resolve the finding")
	}
}

func TestScansOnlyCloseFindingsInTheirScope(t *testing.T) {
	everything := result(finding("KSCAN-K01-001", "shop", "web"), finding("KSCAN-K01-001", "bank", "api"), finding("KSCAN-K02-001", "shop", "account"), finding("KSCAN-K01-001", "", "cluster-object"))
	database, _ := open(t, "")
	scan(t, database, everything)
	narrow := result()
	narrow.State.Cluster.NamespaceScope = []string{"shop"}
	if recorded := scan(t, database, narrow); recorded.Resolved != 1 || recorded.Open != 3 {
		t.Fatalf("scan of one namespace = %+v", recorded)
	}
	found := findings(t, database)
	for name, state := range map[string]string{
		"KSCAN-K01-001 Deployment/shop/web":       store.StateResolved,
		"KSCAN-K01-001 Deployment/bank/api":       store.StateOpen,
		"KSCAN-K02-001 Deployment/shop/account":   store.StateOpen, // A binding in another namespace can still exist.
		"KSCAN-K01-001 Deployment/cluster-object": store.StateOpen,
	} {
		if found[name].State != state {
			t.Errorf("%s is %q, want %q", name, found[name].State, state)
		}
	}
}

func TestListPositionsAndRepeatedResultsAreOneFinding(t *testing.T) {
	database, _ := open(t, "")
	left, right := finding("KSCAN-K05-001", "shop", "policy"), finding("KSCAN-K05-001", "shop", "policy")
	left.Evidence[0].Field, right.Evidence[0].Field = "spec.egress[index=0].to", "spec.egress[index=3].to"
	right.Severity = domain.SeverityCritical
	if recorded := scan(t, database, result(left, right)); recorded.Open != 1 || recorded.Critical != 1 {
		t.Fatalf("scan = %+v", recorded)
	}
	moved := left
	moved.Evidence = []domain.Evidence{{Field: "spec.egress[index=7].to"}}
	if recorded := scan(t, database, result(moved)); recorded.Opened != 0 || recorded.Resolved != 0 {
		t.Fatalf("a reordered list changed the identity: %+v", recorded)
	}
}

func TestVulnerabilitiesAndCodeFollowTheirOwnModules(t *testing.T) {
	database, _ := open(t, "")
	workload := func(namespace string) domain.ResourceReference {
		return domain.ResourceReference{Kind: "Deployment", Namespace: namespace, Name: "web"}
	}
	images := func(tag string, items ...domain.Vulnerability) *domain.ImageScan {
		return &domain.ImageScan{Images: []domain.ImageReport{{Reference: "registry.test:5000/web:" + tag, Workloads: []domain.ResourceReference{workload("shop"), workload("bank")}, Vulnerabilities: items}}}
	}
	cve := domain.Vulnerability{ID: "CVE-2026-1", Severity: domain.SeverityCritical, Package: "openssl", KnownExploited: true, Priority: 90}
	full := result()
	full.Images = images("1", cve)
	full.Code = &domain.CodeScan{Root: "/src", Findings: []domain.CodeFinding{{Fingerprint: "f1", RuleID: "KSCAN-GO-001", Severity: domain.SeverityHigh, Path: "a.go"}, {Fingerprint: "f2", RuleID: "KSCAN-GO-001", Severity: domain.SeverityHigh, Path: "b.go"}}}
	if recorded := scan(t, database, full); recorded.Open != 4 || recorded.Exploited != 2 {
		t.Fatalf("scan = %+v", recorded)
	}
	if recorded := scan(t, database, result()); recorded.Resolved != 0 || recorded.Open != 4 {
		t.Fatalf("a scan without modules touched their findings: %+v", recorded)
	}
	rebuilt := result()
	rebuilt.Images = images("2", cve)
	rebuilt.Code = &domain.CodeScan{Root: "/src", Skipped: []domain.SkippedFile{{Path: "b.go"}}}
	if recorded := scan(t, database, rebuilt); recorded.Opened != 0 || recorded.Resolved != 1 || recorded.NotObserved != 1 {
		t.Fatalf("scan of a new tag = %+v", recorded)
	}
	broken := result()
	broken.Images = images("3")
	broken.Images.Images[0].Error = "pull failed"
	if recorded := scan(t, database, broken); recorded.Resolved != 0 || recorded.NotObserved != 2 {
		t.Fatalf("scan with an unreadable image = %+v", recorded)
	}
	fixed := result()
	fixed.Images = images("4")
	if recorded := scan(t, database, fixed); recorded.Resolved != 2 {
		t.Fatalf("scan of the fixed image = %+v", recorded)
	}
}

func TestFailedWriteKeepsThePreviousState(t *testing.T) {
	dir := t.TempDir()
	database, _ := open(t, dir)
	scan(t, database, result(finding("KSCAN-K01-001", "shop", "web")))
	id := begin(t, database)
	stopped := errors.New("stopped")
	err := database.Write(t.Context(), func(tx *store.Tx) error {
		if err := record(tx, id, result()); err != nil {
			return err
		}
		return stopped
	})
	if !errors.Is(err, stopped) {
		t.Fatal(err)
	}
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	database, _ = open(t, dir)
	if err := database.InterruptScans(t.Context()); err != nil {
		t.Fatal(err)
	}
	recorded, err := database.Scan(t.Context(), id)
	if err != nil || recorded.Status != store.ScanInterrupted {
		t.Fatalf("scan = %+v, %v", recorded, err)
	}
	if item := findings(t, database)["KSCAN-K01-001 Deployment/shop/web"]; item.State != store.StateOpen {
		t.Errorf("finding = %+v", item)
	}
}

func TestClusterKeepsItsHistoryWhenItsIdentityBecomesReadable(t *testing.T) {
	database, _ := open(t, "")
	unknown := result(finding("KSCAN-K01-001", "shop", "web"))
	unknown.State.Namespaces = nil
	if id := scan(t, database, unknown).ClusterID; id == "cluster-uid" || id == "" {
		t.Fatalf("cluster ID = %q", id)
	}
	if recorded := scan(t, database, result(finding("KSCAN-K01-001", "shop", "web"))); recorded.ClusterID != "cluster-uid" || recorded.Opened != 0 {
		t.Fatalf("scan = %+v", recorded)
	}
	if recorded := scan(t, database, unknown); recorded.ClusterID != "cluster-uid" {
		t.Fatalf("cluster ID = %q", recorded.ClusterID)
	}
}

func TestSnapshotRestoresTheWholeResult(t *testing.T) {
	database, _ := open(t, "")
	want := result(finding("KSCAN-K01-001", "shop", "web"))
	want.State.Collections = map[domain.ResourceKind]domain.CollectionMetadata{domain.KindPods: {Count: 1, StartedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}}
	want.Network = &domain.NetworkGraph{Nodes: []domain.NetworkNode{{ID: "a", Exposures: []domain.NetworkExposure{{Status: domain.ExposureOpen}}}}}
	recorded := scan(t, database, want)
	got, err := database.Snapshot(context.Background(), recorded.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*got, want) {
		t.Errorf("snapshot = %+v\nwant %+v", *got, want)
	}
}

// raceDetector is set in race_test.go.
var raceDetector bool

func TestLargeScanIsRecordedQuickly(t *testing.T) {
	if testing.Short() || raceDetector {
		t.Skip("a measurement")
	}
	database, _ := open(t, t.TempDir())
	large := make([]domain.Finding, 10000)
	for index := range large {
		large[index] = finding("KSCAN-K01-001", "ns-"+strconv.Itoa(index%40), "web-"+strconv.Itoa(index))
	}
	if recorded := scan(t, database, result(large...)); recorded.Open != len(large) {
		t.Fatalf("open = %d", recorded.Open)
	}
	started := time.Now()
	scan(t, database, result(large...))
	if elapsed := time.Since(started); elapsed > 10*time.Second {
		t.Errorf("recording 10,000 known findings took %s", elapsed)
	} else {
		t.Logf("recorded in %s", elapsed)
	}
}

func TestScanKeepsTheResultOfEveryRule(t *testing.T) {
	database, clock := open(t, "")
	first := result(finding("KSCAN-K01-001", "shop", "web"), finding("KSCAN-K01-001", "shop", "api"))
	first.State.Cluster.Version = "v1.35.1"
	first.Coverage[0].Rules[0].Checked = 7
	first.Coverage[1].Rules[0].Status, first.Coverage[1].Rules[0].Reason = domain.CoverageNotAssessed, "roles could not be read"
	begun := clock.now
	recorded := scan(t, database, first)
	if recorded.Kubernetes != "v1.35.1" {
		t.Errorf("Kubernetes version = %q", recorded.Kubernetes)
	}
	checks, err := database.Checks(t.Context(), recorded.ID)
	if err != nil {
		t.Fatal(err)
	}
	if check := checks["KSCAN-K01-001"]; check.Checked != 7 || check.Failed != 2 || check.Excepted != 0 {
		t.Errorf("check = %+v", check)
	}
	if check := checks["KSCAN-K02-001"]; check.Status != domain.CoverageNotAssessed || check.Reason == "" {
		t.Errorf("check = %+v", check)
	}

	// Two more scans on the next day: only the last one of a day counts.
	clock.advance(24 * time.Hour)
	scan(t, database, first)
	clock.advance(time.Hour)
	last := scan(t, database, result())
	past, err := database.CheckHistory(t.Context(), recorded.ClusterID, begun.Add(-time.Hour), 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(past) != 2 || past[0].ID != recorded.ID || past[1].ID != last.ID || past[0].Checks["KSCAN-K01-001"].Failed != 2 || past[1].Checks["KSCAN-K01-001"].Failed != 0 {
		t.Errorf("history = %+v", past)
	}
	// The day ends at midnight of the time zone: 09:00 and 10:00 in UTC are two
	// days where it is 14 hours later.
	if past, err = database.CheckHistory(t.Context(), recorded.ClusterID, begun.Add(-time.Hour), 14*time.Hour+30*time.Minute); err != nil || len(past) != 3 {
		t.Errorf("history in another time zone = %d scans, %v", len(past), err)
	}
}

// TestAssetsKeepTheirDecision scans three times and looks at the entities.
func TestAssetsKeepTheirDecision(t *testing.T) {
	database, clock := open(t, "")
	database.Now = func() time.Time { return clock.now }
	first := result(finding("KSCAN-K01-001", "shop", "web"))
	first.State.Deployments = []domain.Workload{{Metadata: domain.Metadata{Namespace: "shop", Name: "web", Labels: map[string]string{"env": "prod"}}, Template: domain.PodTemplate{Spec: domain.PodSpec{ServiceAccountName: "web"}}}}
	first.Findings[0].RiskScore = &domain.RiskScore{Score: 60}
	recorded := scan(t, database, first)

	everything := store.EntityFilter{Access: store.Everything}
	find := func() store.Entity {
		t.Helper()
		items, err := database.Entities(t.Context(), everything)
		if err != nil {
			t.Fatal(err)
		}
		index := slices.IndexFunc(items, func(item store.Entity) bool { return item.Object == "Deployment/shop/web" })
		if index < 0 {
			t.Fatalf("the workload is missing: %+v", items)
		}
		return items[index]
	}
	web := find()
	decide := func(mark string, version int) error {
		return database.Write(t.Context(), func(tx *store.Tx) error {
			return errors.Join(tx.MarkEntity(web.ID, version, mark, "why", "dana"), tx.RefreshCriticalAssets(recorded.ClusterID))
		})
	}
	if err := decide(store.MarkRejected, web.Version); err != nil {
		t.Fatal(err)
	}
	if err := decide(store.MarkCritical, web.Version); !errors.Is(err, store.ErrConflict) {
		t.Errorf("an old version overwrites a decision: %v", err)
	}
	clock.advance(24 * time.Hour)
	scan(t, database, first)
	if again := find(); again.ID != web.ID || again.Mark != store.MarkRejected || entity.Candidate(again) {
		t.Errorf("the decision is lost: %+v", again)
	}

	// The next scan cannot run the rule, so the finding still counts.
	blind := result()
	blind.State.Deployments = first.State.Deployments
	blind.Coverage[0].Rules[0].Status, blind.Coverage[0].Rules[0].Reason = domain.CoverageNotAssessed, "no access"
	clock.advance(24 * time.Hour)
	scan(t, database, blind)
	links, err := database.EntityFindings(t.Context(), everything)
	if err != nil || len(links[web.ID]) != 1 || len(find().Missing) != 1 {
		t.Errorf("a finding that was not assessed again is lost: %+v %v %v", links[web.ID], find().Missing, err)
	}
	scores, err := database.EntityScores(t.Context(), []int64{web.ID}, clock.now.AddDate(0, 0, -30))
	if err != nil || len(scores[web.ID]) != 2 || scores[web.ID][0].Score != 30 || scores[web.ID][0].Partial || !scores[web.ID][1].Partial || scores[web.ID][1].Model != entity.Model {
		t.Errorf("a day is stored only if the score changed: %+v %v", scores[web.ID], err)
	}

	// The workload goes, and comes back with a label.
	clock.advance(24 * time.Hour)
	scan(t, database, result())
	if items, err := database.Entities(t.Context(), everything); err != nil || slices.ContainsFunc(items, func(item store.Entity) bool { return item.ID == web.ID }) {
		t.Errorf("a deleted workload is still listed: %v", err)
	}
	first.State.Deployments[0].Metadata.Labels[ownership.CriticalityLabel] = "high"
	clock.advance(24 * time.Hour)
	scan(t, database, first)
	if back := find(); back.ID != web.ID || back.Mark != store.MarkRejected || !back.Critical() {
		t.Errorf("a label also marks an asset: %+v", back)
	}
	for _, item := range findings(t, database) {
		if !item.CriticalAsset {
			t.Errorf("the finding does not know that its asset is critical: %+v", item)
		}
	}
}
