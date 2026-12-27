package web

import (
	"database/sql"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	rulecatalog "github.com/sametsenturka/kubehunt/internal/rules/catalog"
)

// raceDetector is set in race_test.go.
var raceDetector bool

// TestPagesAreFastWithALargeHistory opens pages with 10,000 findings and 1,000
// scans. The goal is 500 ms for a page and one second for a dashboard.
func TestPagesAreFastWithALargeHistory(t *testing.T) {
	if testing.Short() || raceDetector {
		t.Skip("a measurement")
	}
	console, people := newAccountsIn(t, t.TempDir(), everyone)
	target, err := console.addTarget("production", &sequenceScanner{}, app.ScanOptions{})
	if err != nil {
		t.Fatal(err)
	}
	end := time.Now().UTC().Truncate(time.Second)
	now := end.AddDate(0, 0, -84)
	console.database.Now = func() time.Time { return now }
	severities := []domain.Severity{domain.SeverityCritical, domain.SeverityHigh, domain.SeverityMedium, domain.SeverityLow}
	result := domain.ScanResult{}
	for index := range 10000 {
		result.Findings = append(result.Findings, domain.Finding{RuleID: fmt.Sprintf("KSCAN-%03d", index%60), Title: "Finding", Severity: severities[index%4], PrimaryOWASP: domain.OWASPCategory{ID: fmt.Sprintf("K%02d", index%10+1)}, Resource: domain.ResourceReference{Kind: "Deployment", Namespace: fmt.Sprintf("ns-%d", index%40), Name: fmt.Sprintf("app-%d", index)}})
	}
	// 500 images with 300 packages each.
	result.Images = &domain.ImageScan{}
	for index := range 500 {
		digest := "sha256:" + fmt.Sprintf("%064x", index)
		contents := &domain.ImageInventory{Digest: digest, System: "debian", Release: "12"}
		for number := range 300 {
			name, version := fmt.Sprintf("package-%d", (index*7+number)%2000), fmt.Sprintf("1.%d", index%5)
			contents.Components = append(contents.Components, domain.Component{Ecosystem: "Debian", Name: name, Version: version, PURL: "pkg:deb/debian/" + name + "@" + version})
		}
		first := contents.Components[0]
		result.Images.Images = append(result.Images.Images, domain.ImageReport{
			Reference: fmt.Sprintf("registry.example.com/app-%d:1", index), Digest: digest, OS: "debian 12", Packages: 300, Inventory: contents,
			Workloads:       []domain.ResourceReference{{Kind: "Deployment", Namespace: fmt.Sprintf("team-%d", index%20), Name: fmt.Sprintf("app-%d", index)}},
			Vulnerabilities: []domain.Vulnerability{{ID: "CVE-2026-1", Package: first.Name, Version: first.Version, Ecosystem: first.Ecosystem, Severity: severities[index%4], Priority: 50}},
		})
	}
	give(t, target, &result)
	// The scans before have the same numbers, two hours apart.
	direct, err := sql.Open("sqlite", console.database.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	if _, err := direct.Exec(`WITH RECURSIVE step(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM step WHERE n < 999)
		INSERT INTO scans (cluster_id, target, scope, modules, status, trigger, actor, version, started_at, ended_at, rules, score, open, critical, high)
		SELECT cluster_id, target, scope, modules, status, trigger, actor, version, started_at + n * 7200000, ended_at + n * 7200000, rules, score, open, critical, high FROM scans, step`); err != nil {
		t.Fatal(err)
	}
	log := &auditLog{now: console.now().Add(-time.Minute)}
	log.add("dana", "create", "pods/exec", "checkout", "web-1", 101)
	console.hear(t, console.targets[0].snapshot().ClusterID, log)
	if _, err := direct.Exec(`WITH RECURSIVE step(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM step WHERE n < 9999)
		INSERT INTO signals (cluster_id, rule, title, severity, severity_rank, identity, address, detail, first_at, last_at, count, objects, created_at)
		SELECT cluster_id, rule, title, severity, severity_rank, identity || n % 500, address, detail, first_at - n * 240000, last_at - n * 240000, count, objects, created_at FROM signals, step`); err != nil {
		t.Fatal(err)
	}
	for _, rule := range rulecatalog.Rules() {
		if _, err := direct.Exec(`INSERT INTO scan_checks (scan_id, rule, severity, status, reason, checked, failed, excepted) SELECT id, ?, 'high', 'evaluated', '', 500, id % 2, 0 FROM scans`, rule.Metadata().ID); err != nil {
			t.Fatal(err)
		}
	}
	now = end
	admin := people["admin"]
	admin.enter(t)
	for _, path := range []string{"/", "/findings", "/findings?q=severity:critical", "/findings?as=table&by=namespace", "/dashboards/executive", "/compliance", "/compliance/owasp-k8s-2025?days=365", "/attack?open=T1611", "/asset-risk", "/asset-risk?group=all&open=1", "/catalog", "/catalog?as=treemap&by=namespace", "/catalog/1", "/teams", "/investigations/new?subject=asset:1", "/signals", "/signals/logs", "/signals/1", "/images", "/images/1", "/packages", "/packages/package?type=Debian&name=package-7", "/vulnerabilities?cluster=production", "/rules", "/rules/KSCAN-K01-001", "/settings/connections", "/scans", "/changes", apiPrefix + "findings?limit=1000"} {
		var times []time.Duration
		for range 3 {
			start := time.Now()
			if answer := admin.get(path); answer.Code != http.StatusOK {
				t.Fatalf("%s = %d", path, answer.Code)
			}
			times = append(times, time.Since(start))
		}
		slices.Sort(times)
		t.Logf("%-40s median %v, slowest %v", path, times[len(times)/2].Round(time.Millisecond), times[len(times)-1].Round(time.Millisecond))
		if slow := times[len(times)-1]; slow > 3*time.Second {
			// Shared runners are slower than the goal.
			t.Errorf("%s takes %v", path, slow)
		}
	}
}
