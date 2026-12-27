package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/report/machine"
	"github.com/sametsenturka/kubehunt/internal/sast"
)

var today = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

// report sends a result through a file, like two steps of a job do.
func report(t *testing.T, result domain.ScanResult) Scan {
	t.Helper()
	var text bytes.Buffer
	if err := (machine.JSON{}).Render(&text, result); err != nil {
		t.Fatal(err)
	}
	scan, err := ReadScan(&text)
	if err != nil {
		t.Fatal(err)
	}
	return scan
}

func code(t *testing.T, directory, file, content string) Scan {
	t.Helper()
	if err := os.WriteFile(filepath.Join(directory, file), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	scan, err := sast.Scan(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	return report(t, domain.ScanResult{Code: scan})
}

func policy(t *testing.T, text string) Policy {
	t.Helper()
	result, err := ReadPolicy([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func decide(t *testing.T, policy Policy, baseline *Baseline, scan Scan) Decision {
	t.Helper()
	decision, err := Decide(context.Background(), policy, baseline, "There is no file.", scan, today)
	if err != nil {
		t.Fatal(err)
	}
	return decision
}

func blocked(decision Decision) []string {
	var result []string
	for _, item := range decision.Blocked {
		result = append(result, item.Rule+" "+item.Object)
	}
	return result
}

const newOnly = "version: 1\nrules:\n  - name: No new findings\n    new_only: true\n    severity: low\n"

func TestOnlyNewProblemsCloseTheGate(t *testing.T) {
	directory := t.TempDir()
	const old = "package main\n\nimport \"crypto/md5\"\n\nfunc main() { _ = md5.New() }\n"
	before := code(t, directory, "a.go", old)
	if len(before.findings) != 1 {
		t.Fatalf("findings = %+v", before.findings)
	}
	baseline := before.Baseline(today)
	rules := policy(t, newOnly)

	moved := decide(t, rules, &baseline, code(t, directory, "a.go", "// A new line.\n\n"+old))
	if moved.ExitCode != ExitPassed || moved.New != 0 || moved.Gone != 0 || moved.Status != Passed {
		t.Errorf("a line above = %+v", moved)
	}
	added := decide(t, rules, &baseline, code(t, directory, "a.go", strings.Replace(old, "import \"crypto/md5\"\n", "import \"crypto/md5\"\nimport \"crypto/sha1\"\n\nfunc other() { _ = sha1.New() }\n", 1)))
	if got := blocked(added); added.ExitCode != ExitFailed || len(got) != 1 || !added.Blocked[0].New || !strings.HasPrefix(added.Blocked[0].Place, "a.go:6") || added.Rules[0].Blocked != 1 {
		t.Errorf("a new problem = %+v", added)
	}
	fixed := decide(t, rules, &baseline, code(t, directory, "a.go", "package main\n\nfunc main() {}\n"))
	if fixed.ExitCode != ExitPassed || fixed.Gone != 1 {
		t.Errorf("a fix = %+v", fixed)
	}
}

func finding(rule, kind, namespace, name string, severity domain.Severity) domain.Finding {
	return domain.Finding{RuleID: rule, Title: "Problem", Severity: severity, Remediation: "Fix it.", Resource: domain.ResourceReference{Kind: kind, Namespace: namespace, Name: name}, Evidence: []domain.Evidence{{Field: "spec"}}}
}

func cluster(findings ...domain.Finding) domain.ScanResult {
	result := domain.ScanResult{Findings: findings, Coverage: []domain.CategoryCoverage{{Rules: []domain.RuleCoverage{{RuleID: "KSCAN-K06-001", Status: domain.CoverageEvaluated}}}}}
	result.State.Cluster.StartedAt = today
	return result
}

func TestExceptionsEnd(t *testing.T) {
	scan := report(t, cluster(finding("KSCAN-K06-001", "Service", "web", "frontend", domain.SeverityHigh), finding("KSCAN-K06-001", "Service", "web", "other", domain.SeverityLow)))
	accepted := scan.Baseline(today)
	with := func(expires string) Policy {
		return policy(t, "version: 1\nrules:\n  - name: High\n    new_only: true\n    severity: high\nexceptions:\n  - id: KSCAN-K06-001\n    resource: \"Service/web/*\"\n    reason: Public entry point\n    expires: "+expires+"\n")
	}
	empty := Baseline{Modules: []string{moduleCluster}, Tool: scan.Tool}
	open := decide(t, with("2027-03-31"), &empty, scan)
	if open.ExitCode != ExitPassed || len(open.Excepted) != 1 || len(open.Warnings) != 0 {
		t.Errorf("a valid exception = %+v", open)
	}
	// The last day still counts, and the last two weeks give a warning.
	if last := decide(t, with("2026-12-27"), &empty, scan); last.ExitCode != ExitPassed || len(last.Warnings) != 1 || !strings.Contains(last.Warnings[0], "ends on 2026-12-27") {
		t.Errorf("the last day = %+v", last)
	}
	if early := decide(t, with("2027-01-10"), &empty, scan); len(early.Warnings) != 0 {
		t.Errorf("15 days before the end = %+v", early.Warnings)
	}
	// An ended exception closes the gate, also if the baseline has the problem.
	for _, baseline := range []*Baseline{&empty, &accepted} {
		if ended := decide(t, with("2026-12-26"), baseline, scan); ended.ExitCode != ExitFailed || !slices.Equal(blocked(ended), []string{"KSCAN-K06-001 Service/web/frontend"}) || !strings.Contains(strings.Join(ended.Blocked[0].Because, ""), "ended on 2026-12-26") {
			t.Errorf("an ended exception = %+v", ended)
		}
	}
	if unused := decide(t, with("2027-03-31"), &empty, report(t, cluster())); len(unused.Warnings) != 1 || !strings.Contains(unused.Warnings[0], "fits no finding") {
		t.Errorf("an exception for nothing = %+v", unused.Warnings)
	}
}

func TestAnIncompleteScanIsNoSuccess(t *testing.T) {
	rules := policy(t, newOnly)
	complete := report(t, cluster()).Baseline(today)
	complete.Modules = []string{moduleCluster, moduleImages, moduleCode}
	with := func(change func(*domain.ScanResult)) domain.ScanResult {
		result := cluster()
		result.Images, result.Code = &domain.ImageScan{}, &domain.CodeScan{Root: "."}
		change(&result)
		return result
	}
	for area, result := range map[string]domain.ScanResult{
		"module:images": with(func(result *domain.ScanResult) { result.Images = nil }),
		"module:code":   with(func(result *domain.ScanResult) { result.Code = nil }),
		"image:broken:1": with(func(result *domain.ScanResult) {
			result.Images.Images = []domain.ImageReport{{Reference: "broken:1", Error: "pull image: no route"}}
		}),
		"image:red:1": with(func(result *domain.ScanResult) {
			result.Images.Images = []domain.ImageReport{{Reference: "red:1", NotAssessed: []string{"RPM packages"}}}
		}),
		"database:age": with(func(result *domain.ScanResult) { result.Images.Database.Stale = true }),
		"code:big.go": with(func(result *domain.ScanResult) {
			result.Code.Skipped = []domain.SkippedFile{{Path: "big.go", Reason: "too large"}}
		}),
		"resource:Secret": with(func(result *domain.ScanResult) {
			result.State.Gaps = []domain.CollectionGap{{Kind: "Secret", Reason: "forbidden"}}
		}),
		"rule:KSCAN-K06-001": with(func(result *domain.ScanResult) { result.Coverage[0].Rules[0].Status = domain.CoveragePartial }),
		"scope:all":          with(func(result *domain.ScanResult) { result.State.Cluster.NamespaceScope = []string{"shop"} }),
	} {
		decision := decide(t, rules, &complete, report(t, result))
		if decision.ExitCode != ExitIncomplete || decision.Status != Incomplete || len(decision.Gaps) != 1 || decision.Gaps[0].Area != area {
			t.Errorf("%s = %d %+v", area, decision.ExitCode, decision.Gaps)
		}
		accepting := rules
		accepting.AcceptedGaps = policy(t, newOnly+"accepted_gaps:\n  - area: \""+area[:len(area)-1]+"*\"\n    reason: Known\n    expires: 2027-01-05\n").AcceptedGaps
		if decision := decide(t, accepting, &complete, report(t, result)); decision.ExitCode != ExitPassed || decision.Gaps[0].Accepted != "Known" || len(decision.Warnings) != 1 {
			t.Errorf("%s with an accepted gap = %d %+v", area, decision.ExitCode, decision)
		}
		accepting.AcceptedGaps[0].end = today
		if decision := decide(t, accepting, &complete, report(t, result)); decision.ExitCode != ExitIncomplete {
			t.Errorf("%s with an ended gap = %d", area, decision.ExitCode)
		}
	}
	// A problem that is there stays certain.
	broken := with(func(result *domain.ScanResult) {
		result.State.Gaps = []domain.CollectionGap{{Kind: "Secret", Reason: "forbidden"}}
		result.Findings = []domain.Finding{finding("KSCAN-K06-001", "Service", "web", "x", domain.SeverityHigh)}
	})
	if decision := decide(t, rules, &complete, report(t, broken)); decision.ExitCode != ExitFailed || len(decision.Gaps) != 1 {
		t.Errorf("a finding and a gap = %+v", decision)
	}
}

func TestWithoutABaseline(t *testing.T) {
	scan := report(t, cluster(finding("KSCAN-K06-001", "Service", "web", "frontend", domain.SeverityHigh)))
	missing := decide(t, policy(t, newOnly), nil, scan)
	if missing.ExitCode != ExitIncomplete || missing.New != 0 || !strings.Contains(missing.Gaps[0].Reason, "There is no file.") {
		t.Errorf("no baseline = %+v", missing)
	}
	// A rule about every finding needs none.
	if all := decide(t, policy(t, "version: 1\nrules:\n  - name: All\n    severity: high\n"), nil, scan); all.ExitCode != ExitFailed || len(all.Gaps) != 0 {
		t.Errorf("all findings = %+v", all)
	}
	other := Baseline{Modules: []string{moduleCode}, Tool: scan.Tool}
	if decision := decide(t, policy(t, newOnly), &other, scan); !slices.ContainsFunc(decision.Gaps, func(gap Gap) bool { return gap.Area == "baseline:cluster" }) {
		t.Errorf("a baseline of another part = %+v", decision.Gaps)
	}
}

func TestObserveOnlyTells(t *testing.T) {
	scan := report(t, cluster(finding("KSCAN-K06-001", "Service", "web", "frontend", domain.SeverityHigh)))
	decision := decide(t, policy(t, "version: 1\nmode: observe\nrules:\n  - name: All\n    severity: high\n"), nil, scan)
	var text bytes.Buffer
	if err := decision.Render(&text, "text"); err != nil {
		t.Fatal(err)
	}
	if decision.ExitCode != ExitPassed || decision.Status != Failed || !strings.Contains(text.String(), "Would be blocked") || !strings.Contains(text.String(), "Service/web/frontend") {
		t.Errorf("observe = %d %s", decision.ExitCode, &text)
	}
}

func images() domain.ScanResult {
	return domain.ScanResult{Images: &domain.ImageScan{Database: domain.VulnerabilityDatabase{KEV: true, EPSS: true}, Images: []domain.ImageReport{{Reference: "registry.example.com/web:2", Vulnerabilities: []domain.Vulnerability{
		{ID: "CVE-2026-1", Severity: domain.SeverityLow, KnownExploited: true, Package: "openssl", Version: "1", FixedVersion: "2", Ecosystem: "Alpine", Summary: "Bug"},
		{ID: "CVE-2026-2", Severity: domain.SeverityCritical, EPSS: 0.9, Package: "zlib", Version: "1", Ecosystem: "Alpine"},
	}}}}}
}

func TestQueriesOfTheConsoleWork(t *testing.T) {
	scan := report(t, images())
	for query, want := range map[string]string{"kev:true": "CVE-2026-1", "epss:>0.5": "CVE-2026-2", "package:openssl fix:yes": "CVE-2026-1", "severity:critical OR rule:none": "CVE-2026-2"} {
		decision := decide(t, policy(t, "version: 1\nrules:\n  - name: One\n    query: \""+query+"\"\n"), nil, scan)
		if len(decision.Blocked) != 1 || decision.Blocked[0].Rule != want {
			t.Errorf("%s blocks %+v", query, decision.Blocked)
		}
	}
	// A new tag of the image does not make old vulnerabilities new.
	baseline := scan.Baseline(today)
	next := images()
	next.Images.Images[0].Reference = "registry.example.com/web:3"
	if decision := decide(t, policy(t, newOnly), &baseline, report(t, next)); decision.ExitCode != ExitPassed || decision.New != 0 {
		t.Errorf("another tag = %+v", decision)
	}
	blind := images()
	blind.Images.Database.KEV = false
	if decision := decide(t, policy(t, "version: 1\nrules:\n  - name: One\n    query: \"kev:true rule:x\"\n"), nil, report(t, blind)); decision.ExitCode != ExitIncomplete {
		t.Errorf("without KEV data = %+v", decision)
	}
}

func TestPoliciesWithMistakesAreRefused(t *testing.T) {
	const rule = "version: 1\nrules:\n  - name: A\n    severity: high\n"
	for text, want := range map[string]string{
		"":                         "empty",
		"version: 2\nrules: []\n":  "version must be 1",
		"version: 1\n":             "no rule",
		rule + "mode: warn\n":      "mode must be",
		rule + "excptions: []\n":   "excptions",
		rule + "---\nversion: 1\n": "second document",
		rule + "  - name: A\n    severity: low\n":                                                          "exists twice",
		"version: 1\nrules:\n  - name: A\n":                                                                "needs a severity or a query",
		"version: 1\nrules:\n  - name: A\n    severity: hihg\n":                                            "severity must be",
		"version: 1\nrules:\n  - name: A\n    query: \"sevrity:high\"\n":                                   "no field named",
		"version: 1\nrules:\n  - name: A\n    query: \"assignee:me\"\n":                                    "a report has no field assignee",
		rule + "exceptions:\n  - id: X\n    resource: Y\n    expires: 2027-01-01\n":                        "a reason is missing",
		rule + "exceptions:\n  - id: X\n    resource: Y\n    reason: R\n":                                  "expires must be a date",
		rule + "exceptions:\n  - id: \"*\"\n    resource: \"*\"\n    reason: R\n    expires: 2027-01-01\n": "let everything through",
		rule + "accepted_gaps:\n  - area: \"*\"\n    reason: R\n    expires: 2027-01-01\n":                 "needs an area",
	} {
		if _, err := ReadPolicy([]byte(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q = %v, want %q", text, err, want)
		}
	}
}

func TestInputsThatAreNoReport(t *testing.T) {
	for _, text := range []string{"", "[]", "{}", `{"tool":{"name":"trivy"},"schemaVersion":"1.0","findings":[]}`, `{"tool":{"name":"kubehunt"},"schemaVersion":"2.0","findings":[]}`} {
		if _, err := ReadScan(strings.NewReader(text)); err == nil {
			t.Errorf("a scan from %q", text)
		}
		if _, err := ReadBaseline(strings.NewReader(text), today); err == nil {
			t.Errorf("a baseline from %q", text)
		}
	}
	if _, err := ReadBaseline(strings.NewReader(`{"kind":"kubehunt-baseline","schemaVersion":"2.0"}`), today); err == nil {
		t.Error("a baseline of another version")
	}
	scan := report(t, images())
	var text bytes.Buffer
	if err := scan.Baseline(today).Write(&text); err != nil {
		t.Fatal(err)
	}
	again, err := ReadBaseline(&text, today)
	if err != nil || len(again.Findings) != 2 || !slices.Equal(again.Modules, []string{moduleImages}) {
		t.Errorf("baseline = %+v %v", again, err)
	}
}

// The gate reads a file, and the console a scan. Both have to see the same
// identities.
func TestAReportKeepsTheIdentityOfFindings(t *testing.T) {
	path := finding("KSCAN-PATH-002", "Deployment", "shop", "web", domain.SeverityHigh)
	step := domain.AttackPathStep{Relationship: "uses", From: domain.AttackPathNode{Kind: "Deployment", Resource: &path.Resource}, To: domain.AttackPathNode{Kind: "APIResource", Attributes: map[string]string{"resource": "pods"}}}
	path.AttackPath = []domain.AttackPathStep{step}
	result := cluster(path, finding("KSCAN-K06-001", "Service", "web", "frontend", domain.SeverityHigh))
	result.Images = images().Images
	result.Code = &domain.CodeScan{Root: ".", Findings: []domain.CodeFinding{{Fingerprint: "f", RuleID: "KSCAN-GO-001", Path: "a.go", Line: 3, Severity: domain.SeverityHigh}}}
	var before, after []string
	for _, item := range history.Findings("", result) {
		before = append(before, item.Key)
	}
	scan := report(t, result)
	for _, item := range scan.findings {
		after = append(after, item.Key)
	}
	if len(before) != 5 || !slices.Equal(before, after) {
		t.Errorf("keys = %q, want %q", after, before)
	}
}

func TestReports(t *testing.T) {
	bad := finding("KSCAN-K06-001", "Service", "web", "x|<img src=//e>@team`\x1b[31m\u202e", domain.SeverityHigh)
	result := cluster(bad, finding("KSCAN-K06-001", "Service", "web", "old", domain.SeverityHigh))
	result.Code = &domain.CodeScan{Root: "src", Files: 1, Findings: []domain.CodeFinding{{Fingerprint: "f", RuleID: "KSCAN-GO-001", Title: "Command", Path: "a.go", Line: 3, Severity: domain.SeverityHigh}}}
	result.Images = images().Images
	result.State.Gaps = []domain.CollectionGap{{Kind: "Secret", Reason: "forbidden"}}
	baseline := report(t, cluster(finding("KSCAN-K06-001", "Service", "web", "old", domain.SeverityHigh))).Baseline(today)
	baseline.Modules = []string{moduleCluster, moduleCode, moduleImages}
	decision := decide(t, policy(t, newOnly), &baseline, report(t, result))
	render := func(format string) string {
		var text bytes.Buffer
		if err := decision.Render(&text, format); err != nil {
			t.Fatal(err)
		}
		return text.String()
	}
	if text := render("text"); strings.ContainsAny(text, "\x1b\u202e") || !strings.Contains(text, "a.go:3 (new)") || !strings.Contains(text, "openssl 1 in registry.example.com/web:2") || !strings.Contains(text, "resource:Secret: forbidden") {
		t.Errorf("text = %s", text)
	}
	if text := render("markdown"); strings.Contains(text, "<img") || strings.Contains(text, "@team") || strings.Contains(text, "x|") || !strings.Contains(text, "**The gate is closed: 4 findings break the policy.**") {
		t.Errorf("markdown = %s", text)
	}
	var log struct {
		Runs []struct {
			Results     []struct{ RuleID string }
			Invocations []struct {
				Notifications []struct{ Message struct{ Text string } } `json:"toolExecutionNotifications"`
			}
		}
	}
	if err := json.Unmarshal([]byte(render("sarif")), &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs[0].Results) != 4 || len(log.Runs[0].Invocations[0].Notifications) < 2 {
		t.Errorf("sarif = %+v", log)
	}
	var document map[string]any
	if err := json.Unmarshal([]byte(render("json")), &document); err != nil {
		t.Fatal(err)
	}
	if document["status"] != "failed" || document["exitCode"] != 1.0 || document["schemaVersion"] != "1.0" || len(document["blocked"].([]any)) != 4 || document["new"] != 4.0 {
		t.Errorf("json = %v", document)
	}
	if err := decision.Render(&bytes.Buffer{}, "xml"); err == nil {
		t.Error("an unknown format was written")
	}
	many := decision
	many.Blocked = slices.Repeat(decision.Blocked, 100)
	var text bytes.Buffer
	if err := errors.Join(many.Render(&text, "markdown")); err != nil || !strings.Contains(text.String(), "300 more are in the JSON output") {
		t.Errorf("a long summary = %v", err)
	}
}

func TestPatterns(t *testing.T) {
	for _, item := range []struct {
		pattern, name string
		want          bool
	}{{"a", "a", true}, {"a", "ab", false}, {"a*", "ab", true}, {"*b", "ab", true}, {"a*c*e", "abcde", true}, {"a*c*e", "abde", false}, {"ab*ba", "aba", false}, {"*", "", true}} {
		if got := fits(item.pattern, item.name); got != item.want {
			t.Errorf("fits(%q, %q) = %v", item.pattern, item.name, got)
		}
	}
}
