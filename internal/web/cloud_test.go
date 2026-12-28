package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/cloud"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

type fakeCloudControlPlane struct {
	discoverCalls atomic.Int32
}

func (f *fakeCloudControlPlane) Discover(ctx context.Context, access app.CloudScanSpec, regions []string) ([]app.DiscoveredCloudCluster, []string, error) {
	f.discoverCalls.Add(1)
	return []app.DiscoveredCloudCluster{{
		Name: "goat-eks", ARN: "arn:aws:eks:eu-north-1:123456789012:cluster/goat-eks",
		Version: "1.35", Region: "eu-north-1", Endpoint: "https://abc123.gr7.eu-north-1.eks.amazonaws.com",
		Status: "ACTIVE", PrivateAccess: true, Tags: map[string]string{"team": "security"},
		CreatedAt: "2026-12-28T10:00:00Z",
	}}, nil, nil
}

func (f *fakeCloudControlPlane) Preflight(ctx context.Context, access app.CloudScanSpec) ([]app.CloudPreflightCheck, error) {
	return []app.CloudPreflightCheck{
		{Capability: "aws.sts.GetCallerIdentity", OK: true, Detail: "authenticated to AWS account 123456789012"},
		{Capability: "aws.eks.ListNodegroups", OK: false, Detail: "AccessDenied: missing eks:ListNodegroups", Action: "Attach kubehunt read-only IAM policy"},
	}, nil
}

type programmableCloudScanner struct {
	mode atomic.Int32 // 0 = findings, 1 = partial/no-findings, 2 = fail, 3 = clean evaluated
}

func (s *programmableCloudScanner) Scan(ctx context.Context, options app.ScanOptions) (domain.ScanResult, error) {
	switch s.mode.Load() {
	case 2:
		return domain.ScanResult{}, errors.New(`fetch failed: Get "https://sts.eu-north-1.amazonaws.com/?X-Amz-Signature=CANARY_SIGN_SECRET" unauthorized k8s-aws-v1.CANARY_BEARER`)
	}
	now := time.Now().UTC()
	state := domain.ClusterState{
		Cluster: domain.ClusterMetadata{Name: "goat-eks", Context: "aws:goat-eks", Server: "https://abc123.gr7.eu-north-1.eks.amazonaws.com", Version: "v1.35.0", StartedAt: now, EndedAt: now},
		Cloud: &domain.CloudState{
			Provider: "aws", Platform: "eks", NativeID: "arn:aws:eks:eu-north-1:123456789012:cluster/goat-eks",
			DisplayName: "goat-eks", ScopeID: "123456789012", Region: "eu-north-1",
			EKS: &domain.EKSContext{Status: "ACTIVE", KubernetesVersion: "1.35", Logs: map[string]bool{"audit": false}},
		},
	}
	var findings []domain.Finding
	status := domain.CoverageEvaluated
	switch s.mode.Load() {
	case 0:
		findings = []domain.Finding{
			{RuleID: "KSCAN-EKS-401", Title: "Audit disabled", Severity: domain.SeverityMedium, Resource: domain.ResourceReference{APIVersion: "eks.amazonaws.com/v1", Kind: "EKSCluster", Name: "arn:aws:eks:eu-north-1:123456789012:cluster/goat-eks"}, Evidence: []domain.Evidence{{Field: "logging.audit", Value: "false", Message: "audit logging disabled"}}, PrimaryOWASP: domain.OWASPCategory{ID: "K10", Version: "2025", Title: "Inadequate Logging And Monitoring"}, Description: "audit", Remediation: "enable"},
			{RuleID: "KSCAN-EKS-601", Title: "Missing tags", Severity: domain.SeverityInfo, Resource: domain.ResourceReference{APIVersion: "eks.amazonaws.com/v1", Kind: "EKSCluster", Name: "arn:aws:eks:eu-north-1:123456789012:cluster/goat-eks"}, Evidence: []domain.Evidence{{Field: "tags", Value: "none", Message: "no non-system tag"}}, CloudCategory: "governance", Description: "tags", Remediation: "tag"},
		}
	case 1:
		status = domain.CoverageNotAssessed
		state.Cloud.Gaps = []domain.CloudCollectionGap{{Kind: domain.KindEKSClusterSpec, Provider: "aws", Reason: "AccessDenied", Impact: "blocking"}}
		state.Gaps = append(state.Gaps, domain.CollectionGap{Kind: domain.KindEKSClusterSpec, Reason: "AccessDenied"})
	}
	result := domain.ScanResult{State: state, Findings: findings, CloudRules: []domain.RuleCoverage{{RuleID: "KSCAN-EKS-601", Severity: domain.SeverityInfo, Status: status, Checked: 1, CloudCategory: "governance"}}}
	if s.mode.Load() != 1 {
		result.Coverage = []domain.CategoryCoverage{{Category: domain.OWASPCategory{ID: "K10", Version: "2025"}, Status: domain.CoverageEvaluated, Rules: []domain.RuleCoverage{{RuleID: "KSCAN-EKS-401", Severity: domain.SeverityMedium, Status: domain.CoverageEvaluated, Checked: 1}}}}
	} else {
		result.Coverage = []domain.CategoryCoverage{{Category: domain.OWASPCategory{ID: "K10", Version: "2025"}, Status: domain.CoverageNotAssessed, Rules: []domain.RuleCoverage{{RuleID: "KSCAN-EKS-401", Severity: domain.SeverityMedium, Status: domain.CoverageNotAssessed}}}}
	}
	return result, nil
}

func newCloudConsole(t *testing.T) (*console, map[string]*person, *programmableCloudScanner) {
	t.Helper()
	console, people := newAccounts(t, everyone)
	plane := &fakeCloudControlPlane{}
	scanner := &programmableCloudScanner{}
	console.cloudControlPlanes = map[string]app.CloudControlPlane{"aws": plane}
	console.scanner = scanner
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	console.cloudSealer = &cloud.Sealer{MasterKey: key}
	console.cloudSecretsDir = t.TempDir()
	t.Cleanup(console.scans.Wait)
	return console, people, scanner
}

func TestCloudAPIContractAndCredentials(t *testing.T) {
	console, people, _ := newCloudConsole(t)
	client := people["admin"].withKey(t, "view", "scan", "triage", "audit", "configure", "administer")
	contract := readContract(t)
	ask := func(method, pattern, path, body string) any {
		t.Helper()
		recorder := client.json(method, path, body)
		return contract.answer(method, pattern, recorder)
	}

	// Create account
	created := ask(http.MethodPost, "/cloud-accounts", apiPrefix+"cloud-accounts", `{"name":"aws-prod","provider":"aws","auth_method":"default-chain","default_region":"eu-north-1","regions":["eu-north-1"],"external_id_ref":"env:KH_EXT"}`).(object)
	if created["credentials"].(object)["aws.externalId"] != "env" {
		t.Fatalf("credential source projection wrong: %v", created["credentials"])
	}
	id := fmt.Sprint(int64(created["id"].(float64)))

	// Raw secrets in create body are refused by strict decoder.
	if answer := client.json(http.MethodPost, apiPrefix+"cloud-accounts", `{"name":"bad","provider":"aws","secretAccessKey":"raw-secret"}`); answer.Code != http.StatusBadRequest {
		t.Fatalf("raw secret accepted: %d", answer.Code)
	}

	// Store encrypted external ID via /credentials; never echoed.
	setAns := ask(http.MethodPost, "/cloud-accounts/{id}/credentials", apiPrefix+"cloud-accounts/"+id+"/credentials", `{"field":"aws.externalId","value":"CANARY_EXTERNAL_SECRET","version":1}`).(object)
	if setAns["source"] != "stored-encrypted" {
		t.Fatalf("credential result = %v", setAns)
	}
	got := ask(http.MethodGet, "/cloud-accounts/{id}", apiPrefix+"cloud-accounts/"+id, "").(object)
	rawGot, _ := json.Marshal(got)
	if strings.Contains(string(rawGot), "CANARY_EXTERNAL_SECRET") {
		t.Fatal("stored secret echoed in GET response")
	}
	// Decrypt directly from SQLite row to prove it round-trips encrypted.
	accountID := int64(created["id"].(float64))
	sealed, err := console.database.CloudSecret(t.Context(), accountID, "aws.externalId")
	if err != nil {
		t.Fatal(err)
	}
	plain, err := console.cloudSealer.Unwrap(t.Context(), accountID, "aws.externalId", cloud.Sealed{WrapMode: sealed.WrapMode, WrappedDEK: sealed.WrappedDEK, Nonce: sealed.Nonce, Ciphertext: sealed.Ciphertext, KeyVersion: sealed.KeyVersion})
	if err != nil || string(plain) != "CANARY_EXTERNAL_SECRET" {
		t.Fatalf("unseal = %q, %v", plain, err)
	}
	// Audit events never contain the secret value.
	events, err := console.database.AuditEvents(t.Context(), store.AuditFilter{Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		text, _ := json.Marshal(event)
		if strings.Contains(string(text), "CANARY_EXTERNAL_SECRET") {
			t.Fatal("secret leaked into audit records")
		}
	}

	// Clear credential (version is now bumped by credential save; reload version).
	ver := int(got["version"].(float64))
	clearAns := ask(http.MethodPost, "/cloud-accounts/{id}/credentials/clear", apiPrefix+"cloud-accounts/"+id+"/credentials/clear", fmt.Sprintf(`{"field":"aws.externalId","version":%d}`, ver)).(object)
	if clearAns["configured"] != false {
		t.Fatalf("clear result = %v", clearAns)
	}

	// Sealer disabled -> 400 with structured code.
	console.cloudSealer = nil
	if answer := client.json(http.MethodPost, apiPrefix+"cloud-accounts/"+id+"/credentials", `{"field":"aws.secretAccessKey","value":"x","version":1}`); answer.Code != http.StatusBadRequest || !strings.Contains(answer.Body.String(), "secrets_storage_disabled") {
		t.Fatalf("disabled sealer response = %d %s", answer.Code, answer.Body)
	}

	// Remaining GET contracts with no data yet.
	ask(http.MethodGet, "/cloud-accounts", apiPrefix+"cloud-accounts?limit=10&provider=aws&enabled=true", "")
	ask(http.MethodGet, "/cloud-clusters", apiPrefix+"cloud-clusters", "")

	// Provider is immutable.
	if answer := client.json(http.MethodPut, apiPrefix+"cloud-accounts/"+id, fmt.Sprintf(`{"name":"aws-prod","provider":"gcp","version":%d}`, int(got["version"].(float64)))); answer.Code != http.StatusBadRequest {
		t.Fatalf("provider change accepted: %d", answer.Code)
	}
	// Stale version conflict.
	if answer := client.json(http.MethodPut, apiPrefix+"cloud-accounts/"+id, `{"name":"aws-prod","provider":"aws","version":99}`); answer.Code != http.StatusConflict {
		t.Fatalf("stale version conflict = %d, want 409", answer.Code)
	}
	// Confirm mismatch on DELETE.
	if answer := client.json(http.MethodDelete, apiPrefix+"cloud-accounts/"+id+"?confirm=wrong", ""); answer.Code != http.StatusBadRequest {
		t.Fatalf("confirm mismatch = %d", answer.Code)
	}
	// Unknown query parameter refused on every cloud GET.
	for _, route := range cloudRoutes {
		if route.method != http.MethodGet {
			continue
		}
		pattern := strings.ReplaceAll(route.pattern, "{id}", "999")
		if answer := client.get(apiPrefix + pattern + "?bogus=1"); answer.Code != http.StatusBadRequest {
			t.Fatalf("GET %s accepted unknown parameter: %d", pattern, answer.Code)
		}
	}
}

func TestCloudDiscoveryPreflightEnrollAndScanLifecycle(t *testing.T) {
	console, people, _ := newCloudConsole(t)
	admin := people["admin"]
	admin.enter(t)
	client := people["admin"].withKey(t, "view", "scan", "triage", "audit", "configure", "administer")
	contract := readContract(t)
	ask := func(method, pattern, path, body string) any {
		t.Helper()
		recorder := client.json(method, path, body)
		return contract.answer(method, pattern, recorder)
	}

	created := ask(http.MethodPost, "/cloud-accounts", apiPrefix+"cloud-accounts", `{"name":"aws-test","provider":"aws","scope_id":"123456789012","default_region":"eu-north-1","regions":["eu-north-1"]}`).(object)
	accountID := int64(created["id"].(float64))
	idStr := fmt.Sprint(accountID)

	// Preflight (browser form and API) -> partial status because one fake check fails.
	if answer := admin.post(cloudAccountsPath+"/"+idStr+"/test", nil); answer.Code != http.StatusSeeOther {
		t.Fatalf("browser test = %d", answer.Code)
	}
	testRes := ask(http.MethodPost, "/cloud-accounts/{id}/test", apiPrefix+"cloud-accounts/"+idStr+"/test", "").(object)
	if testRes["status"] != "partial" {
		t.Fatalf("preflight status = %v", testRes["status"])
	}

	// Discovery (browser + API).
	if answer := admin.post(cloudAccountsPath+"/"+idStr+"/discovery", nil); answer.Code != http.StatusSeeOther {
		t.Fatalf("browser discovery = %d", answer.Code)
	}
	clusters := ask(http.MethodPost, "/cloud-accounts/{id}/discovery", apiPrefix+"cloud-accounts/"+idStr+"/discovery", "").(object)["data"].(array)
	if len(clusters) != 1 {
		t.Fatalf("discovered clusters = %v", clusters)
	}
	ccObj := clusters[0].(object)
	ccID := int64(ccObj["id"].(float64))
	ccStr := fmt.Sprint(ccID)
	ask(http.MethodGet, "/cloud-clusters/{id}", apiPrefix+"cloud-clusters/"+ccStr, "")

	// Enroll via API and browser.
	enrolled := ask(http.MethodPost, "/cloud-clusters/{id}/enroll", apiPrefix+"cloud-clusters/"+ccStr+"/enroll", `{"enabled":true,"version":`+fmt.Sprint(int(ccObj["version"].(float64)))+`,"schedule":"6h","timezone":"UTC"}`).(object)
	if enrolled["enrolled"] != true {
		t.Fatalf("enroll response = %v", enrolled)
	}
	enrolledVersion := fmt.Sprint(int(enrolled["version"].(float64)))
	if answer := admin.post("/clouds/clusters/"+ccStr+"/enroll", url.Values{"enabled": {"yes"}, "version": {enrolledVersion}, "schedule": {"6h"}}); answer.Code != http.StatusSeeOther {
		t.Fatalf("browser enroll = %d %s", answer.Code, answer.Body)
	}

	// Scan now via API -> background scan runs and records findings + context.
	scanned := client.json(http.MethodPost, apiPrefix+"cloud-clusters/"+ccStr+"/scan", "{}")
	if scanned.Code != http.StatusAccepted {
		t.Fatalf("scan API = %d %s", scanned.Code, scanned.Body)
	}
	contract.answer(http.MethodPost, "/cloud-clusters/{id}/scan", scanned)
	// Second scan while first may still run -> 409 or starts after completion; enforce lock unit-wise below.
	console.scans.Wait()

	// Context and evidence endpoints follow OpenAPI.
	ask(http.MethodGet, "/cloud-clusters/{id}/context", apiPrefix+"cloud-clusters/"+ccStr+"/context", "")
	ask(http.MethodGet, "/cloud-clusters/{id}/evidence", apiPrefix+"cloud-clusters/"+ccStr+"/evidence?include_inactive=true&limit=10", "")

	// Findings carry cloud provenance columns and DomainCloud category fallback.
	findings, _, err := console.database.Findings(t.Context(), store.FindingQuery{Access: store.Everything, Now: console.now()}, store.Page{Limit: 100})
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings = %d, %v", len(findings), err)
	}
	byRule := map[string]store.Finding{}
	for _, f := range findings {
		byRule[f.Rule] = f
		if f.Provider != "aws" || f.CloudAccount != "123456789012" || f.Region != "eu-north-1" || f.CloudPlatform != "eks" {
			t.Fatalf("finding missing cloud columns: %+v", f)
		}
	}
	if byRule["KSCAN-EKS-601"].Category != "governance" {
		t.Fatalf("DomainCloud category = %q", byRule["KSCAN-EKS-601"].Category)
	}

	// Browser scan + failure redaction into scans.message.
	scanner := newCloudScannerForConsole(console)
	scanner.mode.Store(2)
	browserScan := admin.post("/clouds/clusters/"+ccStr+"/scan", nil)
	if browserScan.Code != http.StatusSeeOther {
		t.Fatalf("browser scan = %d", browserScan.Code)
	}
	console.scans.Wait()
	scans, err := console.database.Scans(t.Context(), store.ScanFilter{Statuses: []string{store.ScanFailed}, Limit: 5})
	if err != nil || len(scans) == 0 {
		t.Fatalf("no failed scans recorded: %v", err)
	}
	if strings.Contains(scans[0].Error, "CANARY_SIGN_SECRET") || strings.Contains(scans[0].Error, "CANARY_BEARER") || strings.Contains(scans[0].Error, "X-Amz-Signature=CANARY") {
		t.Fatalf("secret leaked into persisted scan error: %s", scans[0].Error)
	}

	// Partial cloud coverage must NOT resolve previous open findings; a complete scan DOES.
	// Scan 1 (mode 0) opened 2 findings. Run mode 1 (not_assessed): both must stay not-resolved.
	scanner.mode.Store(1)
	sc, err := console.database.CloudCluster(t.Context(), ccID)
	if err != nil {
		t.Fatal(err)
	}
	startDirectScan(t, console, sc, client)
	scanner.mode.Store(0)
	// Re-open to baseline first, then partial scan, then clean scan:
	runAndWaitScan(t, console, sc, client) // mode 0 ensures findings open
	scanner.mode.Store(1)
	runAndWaitScan(t, console, sc, client)
	for rule, before := range byRule {
		now, err := console.database.Finding(t.Context(), before.ID, store.Everything)
		if err != nil || now.State == store.StateResolved {
			t.Fatalf("finding %s resolved on not_assessed coverage: %+v %v", rule, now, err)
		}
	}
	scanner.mode.Store(3) // clean evaluated: zero findings, rules evaluated
	runAndWaitScan(t, console, sc, client)
	for rule, before := range byRule {
		now, err := console.database.Finding(t.Context(), before.ID, store.Everything)
		if err != nil || now.State != store.StateResolved {
			t.Fatalf("finding %s did not resolve after clean evaluated scan: %+v %v", rule, now, err)
		}
	}

	// Scoped namespace-only user cannot see cloud account/cluster APIs or pages.
	scoped := people["scoped"]
	if scoped.get("/clouds").Code != http.StatusForbidden || scoped.get(apiPrefix+"cloud-accounts").Code != http.StatusForbidden || scoped.get(apiPrefix+"cloud-clusters").Code != http.StatusForbidden {
		t.Fatal("scoped user accessed cloud accounts/clusters")
	}

	// Verify all browser/API write actions left audit records with expected action names.
	events, err := console.database.AuditEvents(t.Context(), store.AuditFilter{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	seenActions := map[string]bool{}
	for _, e := range events {
		seenActions[e.Action] = true
	}
	for _, action := range []string{"cloud_account.test", "cloud_account.discovery", "cloud_cluster.enroll", "scan.start"} {
		if !seenActions[action] {
			t.Errorf("missing audit action %s", action)
		}
	}
}

func newCloudScannerForConsole(console *console) *programmableCloudScanner {
	return console.scanner.(*programmableCloudScanner)
}

func startDirectScan(t *testing.T, console *console, cc store.CloudCluster, client *person) {
	t.Helper()
	res := client.json(http.MethodPost, fmt.Sprintf("%scloud-clusters/%d/scan", apiPrefix, cc.ID), "{}")
	if res.Code != http.StatusAccepted {
		t.Fatalf("start scan = %d %s", res.Code, res.Body)
	}
	console.scans.Wait()
}

func runAndWaitScan(t *testing.T, console *console, cc store.CloudCluster, client *person) {
	t.Helper()
	startDirectScan(t, console, cc, client)
}
