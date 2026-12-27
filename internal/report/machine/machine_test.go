package machine

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

func fixture() domain.ScanResult {
	return domain.ScanResult{
		State: domain.ClusterState{
			Cluster: domain.ClusterMetadata{Name: "demo", StartedAt: time.Unix(1, 0), EndedAt: time.Unix(2, 0)},
			Gaps:    []domain.CollectionGap{{Kind: domain.KindJobs, Reason: "forbidden"}},
		},
		Findings: []domain.Finding{{
			RuleID: "KSCAN-K01-001", Title: "Privileged container", Severity: domain.SeverityHigh, Fingerprint: "abc", Remediation: "Remove it.",
			Resource: domain.ResourceReference{Kind: "Deployment", Namespace: "shop", Name: "web"},
			Evidence: []domain.Evidence{{Message: "privileged=true"}}, PrimaryOWASP: domain.OWASPCategory{ID: "K01"},
		}},
		Images: &domain.ImageScan{Images: []domain.ImageReport{
			{Reference: "registry:5000/web:1", Vulnerabilities: []domain.Vulnerability{
				{ID: "CVE-1", Package: "a", Version: "1", Severity: domain.SeverityMedium, CVSS: 5.1, FixedVersion: "2"},
				{ID: "CVE-1", Package: "b", Version: "1", Severity: domain.SeverityCritical, CVSS: 9.8, KnownExploited: true},
			}},
			{Reference: "broken:1", Error: "unauthorized"},
		}},
		Code: &domain.CodeScan{Root: "src", Files: 1, Findings: []domain.CodeFinding{{RuleID: "KSCAN-GO-001", Title: "Command", Message: "m", Path: "cmd/a b.go", Line: 7, Severity: domain.SeverityLow, CWE: "CWE-78", Confidence: "high", Fingerprint: "def"}}},
	}
}

func TestJSONKeepsTheContract(t *testing.T) {
	var output bytes.Buffer
	if err := (JSON{}).Render(&output, fixture()); err != nil {
		t.Fatal(err)
	}
	var document struct {
		SchemaVersion string
		Cluster       struct{ Name string }
		Summary       struct{ Findings, Vulnerabilities, Code map[string]int }
		Findings      []struct{ RuleID, Severity, Fingerprint string }
		Gaps          []struct{ Kind string } `json:"collectionGaps"`
	}
	if err := json.Unmarshal(output.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	if document.SchemaVersion != SchemaVersion || document.Cluster.Name != "demo" || len(document.Gaps) != 1 || document.Findings[0].RuleID != "KSCAN-K01-001" {
		t.Errorf("document = %+v", document)
	}
	if document.Summary.Findings["high"] != 1 || document.Summary.Vulnerabilities["critical"] != 1 || document.Summary.Code["low"] != 1 {
		t.Errorf("summary = %+v", document.Summary)
	}

	output.Reset()
	if err := (JSON{}).Render(&output, domain.ScanResult{}); err != nil {
		t.Fatal(err)
	}
	if text := output.String(); !strings.Contains(text, `"findings": []`) || strings.Contains(text, `"images"`) {
		t.Errorf("empty report = %s, want an empty list and no modules that did not run", text)
	}
}

func TestSARIFResultsMatchTheirRules(t *testing.T) {
	var output bytes.Buffer
	if err := (SARIF{}).Render(&output, fixture()); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(output.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	if log.Version != "2.1.0" || len(run.Results) != 4 || len(run.Tool.Driver.Rules) != 3 {
		t.Fatalf("results = %d, rules = %d", len(run.Results), len(run.Tool.Driver.Rules))
	}
	wantURI := []string{"kubernetes/shop/Deployment/web", "images/registry%3A5000/web%3A1", "images/registry%3A5000/web%3A1", "src/cmd/a%20b.go"}
	wantLevel := []string{"error", "warning", "error", "note"}
	seen := map[string]bool{}
	for index, result := range run.Results {
		if run.Tool.Driver.Rules[result.RuleIndex].ID != result.RuleID {
			t.Errorf("result %d points to the wrong rule", index)
		}
		if uri := result.Locations[0].Physical.Artifact.URI; uri != wantURI[index] {
			t.Errorf("uri = %q, want %q", uri, wantURI[index])
		}
		if result.Level != wantLevel[index] {
			t.Errorf("level = %q, want %q", result.Level, wantLevel[index])
		}
		if fingerprint := result.Fingerprints["kubehunt/v1"]; fingerprint == "" || seen[fingerprint] {
			t.Errorf("fingerprint %q is empty or repeated", fingerprint)
		} else {
			seen[fingerprint] = true
		}
	}
	if severity := run.Tool.Driver.Rules[1].Properties.SecuritySeverity; severity != "9.8" {
		t.Errorf("rule severity = %q, want the highest of its results", severity)
	}
	if notifications := run.Invocations[0].Notifications; len(notifications) != 2 {
		t.Errorf("notifications = %+v, want the failed image and the collection gap", notifications)
	}
}

func TestSARIFKeepsTheMostSevereResults(t *testing.T) {
	result := domain.ScanResult{Findings: make([]domain.Finding, MaxResults+1)}
	for index := range result.Findings {
		result.Findings[index] = domain.Finding{RuleID: "LOW", Severity: domain.SeverityLow}
	}
	result.Findings[MaxResults] = domain.Finding{RuleID: "CRITICAL", Severity: domain.SeverityCritical}
	var output bytes.Buffer
	if err := (SARIF{}).Render(&output, result); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(output.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if run := log.Runs[0]; len(run.Results) != MaxResults || run.Results[0].RuleID != "CRITICAL" || len(run.Invocations[0].Notifications) != 1 {
		t.Errorf("results = %d, first = %s", len(run.Results), run.Results[0].RuleID)
	}
}
