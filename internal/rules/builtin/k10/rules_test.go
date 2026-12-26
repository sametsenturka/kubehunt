package k10

import (
	"context"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
)

func TestRuleMetadata(t *testing.T) {
	t.Parallel()

	registered := Rules()
	if len(registered) != 2 {
		t.Fatalf("Rules() count = %d, want 2", len(registered))
	}
	for _, rule := range registered {
		metadata := rule.Metadata()
		if metadata.ID == "" || metadata.Version == "" || metadata.Title == "" || metadata.Description == "" || metadata.Remediation == "" || metadata.DefaultSeverity == "" {
			t.Errorf("incomplete metadata for %q: %#v", metadata.ID, metadata)
		}
		if len(metadata.AffectedResourceTypes) != 7 || len(metadata.RequiredCapabilities) == 0 || !hasMapping(metadata.OWASPMappings, "K10", rules.MappingPrimary) || !hasMapping(metadata.OWASPMappings, "K07", rules.MappingRelated) {
			t.Errorf("incomplete applicability or mapping metadata for %q: %#v", metadata.ID, metadata)
		}
	}
}

func TestAuditPolicyExplicitlyEmptyPositiveAndNegative(t *testing.T) {
	t.Parallel()

	finding := assertOneFinding(t, "KSCAN-K10-001", componentState("kube-apiserver", map[string]string{"audit-policy-file": "empty"}))
	if strings.Contains(finding.Evidence[0].Message, "/etc/") {
		t.Fatalf("evidence unexpectedly contains an audit file path: %#v", finding.Evidence)
	}
	for name, state := range map[string]domain.ClusterState{
		"configured":          componentState("kube-apiserver", map[string]string{"audit-policy-file": "configured"}),
		"missing":             componentState("kube-apiserver", nil),
		"different component": componentState("kubelet", map[string]string{"audit-policy-file": "empty"}),
	} {
		if findings := evaluateRule(t, "KSCAN-K10-001", state); len(findings) != 0 {
			t.Errorf("%s findings = %#v, want none", name, findings)
		}
	}
}

func TestLocalAuditLogExplicitlyEmptyPositiveAndNegative(t *testing.T) {
	t.Parallel()

	assertOneFinding(t, "KSCAN-K10-002", componentState("kube-apiserver", map[string]string{"audit-log-path": "empty"}))
	for name, state := range map[string]domain.ClusterState{
		"configured file":   componentState("kube-apiserver", map[string]string{"audit-log-path": "configured"}),
		"configured stdout": componentState("kube-apiserver", map[string]string{"audit-log-path": "stdout"}),
		"missing":           componentState("kube-apiserver", nil),
	} {
		if findings := evaluateRule(t, "KSCAN-K10-002", state); len(findings) != 0 {
			t.Errorf("%s findings = %#v, want none", name, findings)
		}
	}
}

func TestRulesAnalyzeRegularInitAndEphemeralContainers(t *testing.T) {
	t.Parallel()

	component := func(name string) domain.Container {
		return domain.Container{Name: name, ClusterComponent: &domain.ClusterComponentConfiguration{Name: "kube-apiserver", Flags: map[string]string{"audit-policy-file": "empty"}}}
	}
	state := domain.ClusterState{Pods: []domain.Pod{{Metadata: domain.Metadata{Name: "api", Namespace: "kube-system"}, Spec: domain.PodSpec{
		Containers:          []domain.Container{component("regular")},
		InitContainers:      []domain.Container{component("init")},
		EphemeralContainers: []domain.Container{component("debug")},
	}}}}
	findings := evaluateRule(t, "KSCAN-K10-001", state)
	if len(findings) != 3 {
		t.Fatalf("findings = %#v, want regular, init, and ephemeral findings", findings)
	}
	fields := findings[0].Evidence[0].Field + findings[1].Evidence[0].Field + findings[2].Evidence[0].Field
	for _, expected := range []string{"containers", "initContainers", "ephemeralContainers"} {
		if !strings.Contains(fields, expected) {
			t.Errorf("evidence does not contain %q: %q", expected, fields)
		}
	}
}

func componentState(component string, flags map[string]string) domain.ClusterState {
	return domain.ClusterState{Pods: []domain.Pod{{Metadata: domain.Metadata{Name: "component", Namespace: "kube-system"}, Spec: domain.PodSpec{Containers: []domain.Container{{Name: "component", ClusterComponent: &domain.ClusterComponentConfiguration{Name: component, Flags: flags}}}}}}}
}

func assertOneFinding(t *testing.T, ruleID string, state domain.ClusterState) domain.Finding {
	t.Helper()
	findings := evaluateRule(t, ruleID, state)
	if len(findings) != 1 || len(findings[0].Evidence) != 1 {
		t.Fatalf("%s findings = %#v, want one", ruleID, findings)
	}
	return findings[0]
}

func evaluateRule(t *testing.T, ruleID string, state domain.ClusterState) []domain.Finding {
	t.Helper()
	for _, rule := range Rules() {
		if rule.Metadata().ID != ruleID {
			continue
		}
		findings, err := rule.Evaluate(context.Background(), state)
		if err != nil {
			t.Fatalf("Evaluate(%s) error = %v", ruleID, err)
		}
		return findings
	}
	t.Fatalf("rule %s not registered", ruleID)
	return nil
}

func hasMapping(mappings []rules.OWASPMapping, category string, mappingType rules.MappingType) bool {
	for _, mapping := range mappings {
		if mapping.Category.ID == category && mapping.Type == mappingType {
			return true
		}
	}
	return false
}
