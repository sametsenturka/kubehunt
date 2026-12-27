package k07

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
	if len(registered) != 5 {
		t.Fatalf("Rules() count = %d, want 5", len(registered))
	}
	for _, rule := range registered {
		metadata := rule.Metadata()
		if metadata.ID == "" || metadata.Version == "" || metadata.Title == "" || metadata.Description == "" || metadata.Remediation == "" || metadata.DefaultSeverity == "" {
			t.Errorf("incomplete metadata for %q: %#v", metadata.ID, metadata)
		}
		if len(metadata.AffectedResourceTypes) != 7 || len(metadata.RequiredCapabilities) == 0 {
			t.Errorf("incomplete applicability metadata for %q: %#v", metadata.ID, metadata)
		}
		if !hasMapping(metadata.OWASPMappings, "K07", rules.MappingPrimary) {
			t.Errorf("missing K07 primary mapping for %q: %#v", metadata.ID, metadata.OWASPMappings)
		}
		if metadata.ID == "KSCAN-K07-002" && !hasMapping(metadata.OWASPMappings, "K09", rules.MappingRelated) {
			t.Errorf("%s missing related K09 mapping: %#v", metadata.ID, metadata.OWASPMappings)
		}
	}
}

func TestAPIServerAlwaysAllowPositiveAndNegative(t *testing.T) {
	t.Parallel()

	assertOneFinding(t, "KSCAN-K07-001", stateWithComponent("kube-apiserver", map[string]string{"authorization-mode": "Node,RBAC,AlwaysAllow"}))
	for name, flags := range map[string]map[string]string{
		"secure":  {"authorization-mode": "Node,RBAC"},
		"missing": nil,
		"similar": {"authorization-mode": "AlwaysAllowSomethingElse"},
	} {
		if findings := evaluateRule(t, "KSCAN-K07-001", stateWithComponent("kube-apiserver", flags)); len(findings) != 0 {
			t.Errorf("%s findings = %#v, want none", name, findings)
		}
	}
}

func TestAPIServerAnonymousAuthPositiveAndNegative(t *testing.T) {
	t.Parallel()

	assertOneFinding(t, "KSCAN-K07-002", stateWithComponent("kube-apiserver", map[string]string{"anonymous-auth": "true"}))
	for name, flags := range map[string]map[string]string{"false": {"anonymous-auth": "false"}, "missing": nil} {
		if findings := evaluateRule(t, "KSCAN-K07-002", stateWithComponent("kube-apiserver", flags)); len(findings) != 0 {
			t.Errorf("%s findings = %#v, want none", name, findings)
		}
	}
}

func TestKubeletAlwaysAllowPositiveAndNegative(t *testing.T) {
	t.Parallel()

	assertOneFinding(t, "KSCAN-K07-003", stateWithComponent("kubelet", map[string]string{"authorization-mode": "AlwaysAllow"}))
	for name, flags := range map[string]map[string]string{"webhook": {"authorization-mode": "Webhook"}, "missing": nil} {
		if findings := evaluateRule(t, "KSCAN-K07-003", stateWithComponent("kubelet", flags)); len(findings) != 0 {
			t.Errorf("%s findings = %#v, want none", name, findings)
		}
	}
}

func TestKubeletReadOnlyPortPositiveAndNegative(t *testing.T) {
	t.Parallel()

	assertOneFinding(t, "KSCAN-K07-004", stateWithComponent("kubelet", map[string]string{"read-only-port": "10255"}))
	for name, value := range map[string]string{"disabled": "0", "negative": "-1", "invalid": "not-a-port", "missing": ""} {
		flags := map[string]string{}
		if value != "" {
			flags["read-only-port"] = value
		}
		if findings := evaluateRule(t, "KSCAN-K07-004", stateWithComponent("kubelet", flags)); len(findings) != 0 {
			t.Errorf("%s findings = %#v, want none", name, findings)
		}
	}
}

func TestEtcdClientCertificateAuthPositiveAndNegative(t *testing.T) {
	t.Parallel()

	assertOneFinding(t, "KSCAN-K07-005", stateWithComponent("etcd", map[string]string{"client-cert-auth": "false"}))
	for name, flags := range map[string]map[string]string{"true": {"client-cert-auth": "true"}, "missing": nil} {
		if findings := evaluateRule(t, "KSCAN-K07-005", stateWithComponent("etcd", flags)); len(findings) != 0 {
			t.Errorf("%s findings = %#v, want none", name, findings)
		}
	}
}

func TestRulesIgnoreFlagsOnDifferentComponents(t *testing.T) {
	t.Parallel()

	for _, ruleID := range []string{"KSCAN-K07-001", "KSCAN-K07-002"} {
		if findings := evaluateRule(t, ruleID, stateWithComponent("application", map[string]string{"authorization-mode": "AlwaysAllow", "anonymous-auth": "true"})); len(findings) != 0 {
			t.Fatalf("%s findings = %#v, want none for non-component workload", ruleID, findings)
		}
	}
}

func TestRulesAnalyzeRegularInitAndEphemeralContainers(t *testing.T) {
	t.Parallel()

	container := func(name string) domain.Container {
		return domain.Container{Name: name, ClusterComponent: &domain.ClusterComponentConfiguration{Name: "kube-apiserver", Flags: map[string]string{"anonymous-auth": "true"}}}
	}
	state := domain.ClusterState{Pods: []domain.Pod{{
		Metadata: domain.Metadata{Name: "control-plane", Namespace: "kube-system"},
		Spec: domain.PodSpec{
			Containers:          []domain.Container{container("api")},
			InitContainers:      []domain.Container{container("init-api")},
			EphemeralContainers: []domain.Container{container("debug-api")},
		},
	}}}
	findings := evaluateRule(t, "KSCAN-K07-002", state)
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

func stateWithComponent(component string, flags map[string]string) domain.ClusterState {
	return domain.ClusterState{Pods: []domain.Pod{{
		Metadata: domain.Metadata{Name: "component", Namespace: "kube-system"},
		Spec: domain.PodSpec{Containers: []domain.Container{{
			Name: "component", ClusterComponent: &domain.ClusterComponentConfiguration{Name: component, Flags: flags},
		}}},
	}}}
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
