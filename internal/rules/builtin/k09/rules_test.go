package k09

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
	if len(registered) != 3 {
		t.Fatalf("Rules() count = %d, want 3", len(registered))
	}
	expectedRelated := map[string]string{"KSCAN-K09-001": "K02", "KSCAN-K09-002": "K01", "KSCAN-K09-003": "K07"}
	for _, rule := range registered {
		metadata := rule.Metadata()
		if metadata.ID == "" || metadata.Version == "" || metadata.Title == "" || metadata.Description == "" || metadata.Remediation == "" || metadata.DefaultSeverity == "" {
			t.Errorf("incomplete metadata for %q: %#v", metadata.ID, metadata)
		}
		if len(metadata.AffectedResourceTypes) == 0 || len(metadata.RequiredCapabilities) == 0 || !hasMapping(metadata.OWASPMappings, "K09", rules.MappingPrimary) {
			t.Errorf("incomplete metadata for %q: %#v", metadata.ID, metadata)
		}
		if related := expectedRelated[metadata.ID]; !hasMapping(metadata.OWASPMappings, related, rules.MappingRelated) {
			t.Errorf("%s missing related %s mapping: %#v", metadata.ID, related, metadata.OWASPMappings)
		}
	}
}

func TestAnonymousRBACPositiveAndSeverity(t *testing.T) {
	t.Parallel()

	state := anonymousBindingState("Group", "system:unauthenticated", domain.PolicyRule{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}, true)
	finding := assertOneFinding(t, "KSCAN-K09-001", state)
	if finding.Severity != domain.SeverityCritical {
		t.Fatalf("severity = %s, want critical for cluster-wide anonymous wildcard access", finding.Severity)
	}
	if !strings.Contains(finding.Evidence[0].Message, "system:unauthenticated") {
		t.Fatalf("anonymous subject missing from evidence: %#v", finding.Evidence)
	}

	userState := anonymousBindingState("User", "system:anonymous", domain.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}, false)
	if finding := assertOneFinding(t, "KSCAN-K09-001", userState); finding.Severity != domain.SeverityMedium {
		t.Fatalf("namespaced anonymous read severity = %s, want medium", finding.Severity)
	}

	secretState := anonymousBindingState("Group", "system:unauthenticated", domain.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}, true)
	if finding := assertOneFinding(t, "KSCAN-K09-001", secretState); finding.Severity != domain.SeverityCritical {
		t.Fatalf("cluster-wide anonymous Secret read severity = %s, want critical", finding.Severity)
	}
}

func TestAnonymousRBACNegativeAndPublicEndpointException(t *testing.T) {
	t.Parallel()

	for name, state := range map[string]domain.ClusterState{
		"authenticated group":  anonymousBindingState("Group", "system:authenticated", domain.PolicyRule{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}, true),
		"health endpoints":     anonymousBindingState("Group", "system:unauthenticated", domain.PolicyRule{NonResourceURLs: []string{"/healthz", "/livez", "/readyz", "/version", "/version/"}, Verbs: []string{"get"}}, true),
		"health wildcard verb": anonymousBindingState("Group", "system:unauthenticated", domain.PolicyRule{NonResourceURLs: []string{"/healthz"}, Verbs: []string{"*"}}, true),
		"dangling role": {
			ClusterRoleBindings: []domain.RoleBinding{{Metadata: domain.Metadata{Name: "anonymous"}, RoleRef: domain.RoleReference{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "missing"}, Subjects: []domain.Subject{{APIGroup: "rbac.authorization.k8s.io", Kind: "Group", Name: "system:unauthenticated"}}}},
		},
		"namespaced binding cannot grant non-resource URL": anonymousBindingState("Group", "system:unauthenticated", domain.PolicyRule{NonResourceURLs: []string{"/metrics"}, Verbs: []string{"get"}}, false),
		"namespaced binding cannot grant Nodes":            anonymousBindingState("Group", "system:unauthenticated", domain.PolicyRule{APIGroups: []string{""}, Resources: []string{"nodes/proxy"}, Verbs: []string{"get"}}, false),
	} {
		findings := evaluateRule(t, "KSCAN-K09-001", state)
		if name == "health wildcard verb" {
			if len(findings) != 1 {
				t.Errorf("%s findings = %#v, want one because wildcard verb exceeds GET-only exception", name, findings)
			}
			continue
		}
		if len(findings) != 0 {
			t.Errorf("%s findings = %#v, want none", name, findings)
		}
	}
}

func TestDefaultServiceAccountAutomountPositivePrecedence(t *testing.T) {
	t.Parallel()

	trueValue := true
	falseValue := false
	for name, state := range map[string]domain.ClusterState{
		"pod explicit true":                        workloadState("", &trueValue, nil),
		"service account true":                     workloadState("default", nil, &trueValue),
		"both unset default true":                  workloadState("default", nil, nil),
		"pod true overrides service account false": workloadState("default", &trueValue, &falseValue),
	} {
		if finding := assertOneFinding(t, "KSCAN-K09-002", state); finding.Resource.Kind != "Deployment" {
			t.Errorf("%s resource = %#v, want Deployment", name, finding.Resource)
		}
	}
}

func TestDefaultServiceAccountAutomountNegativeAndUnknown(t *testing.T) {
	t.Parallel()

	trueValue := true
	falseValue := false
	for name, state := range map[string]domain.ClusterState{
		"dedicated service account":                workloadState("application", &trueValue, &trueValue),
		"pod false overrides service account true": workloadState("default", &falseValue, &trueValue),
		"service account false":                    workloadState("default", nil, &falseValue),
		"missing account leaves default unknown":   {Deployments: workloadState("default", nil, nil).Deployments},
	} {
		if findings := evaluateRule(t, "KSCAN-K09-002", state); len(findings) != 0 {
			t.Errorf("%s findings = %#v, want none", name, findings)
		}
	}
}

func TestKubeletAnonymousAuthenticationPositiveNegativeAndContainerKinds(t *testing.T) {
	t.Parallel()

	component := func(name, value string) domain.Container {
		return domain.Container{Name: name, ClusterComponent: &domain.ClusterComponentConfiguration{Name: "kubelet", Flags: map[string]string{"anonymous-auth": value}}}
	}
	state := domain.ClusterState{Pods: []domain.Pod{{Metadata: domain.Metadata{Name: "node-agent", Namespace: "kube-system"}, Spec: domain.PodSpec{
		Containers:          []domain.Container{component("regular", "true")},
		InitContainers:      []domain.Container{component("init", "true")},
		EphemeralContainers: []domain.Container{component("debug", "true")},
	}}}}
	if findings := evaluateRule(t, "KSCAN-K09-003", state); len(findings) != 3 {
		t.Fatalf("findings = %#v, want regular, init, and ephemeral findings", findings)
	}

	for name, state := range map[string]domain.ClusterState{
		"false":               componentState("kubelet", map[string]string{"anonymous-auth": "false"}),
		"missing":             componentState("kubelet", nil),
		"different component": componentState("kube-apiserver", map[string]string{"anonymous-auth": "true"}),
	} {
		if findings := evaluateRule(t, "KSCAN-K09-003", state); len(findings) != 0 {
			t.Errorf("%s findings = %#v, want none", name, findings)
		}
	}
}

func anonymousBindingState(subjectKind, subjectName string, policy domain.PolicyRule, clusterScope bool) domain.ClusterState {
	role := domain.Role{Metadata: domain.Metadata{Name: "anonymous-reader"}, Rules: []domain.PolicyRule{policy}}
	binding := domain.RoleBinding{Metadata: domain.Metadata{Name: "anonymous"}, RoleRef: domain.RoleReference{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "anonymous-reader"}, Subjects: []domain.Subject{{APIGroup: "rbac.authorization.k8s.io", Kind: subjectKind, Name: subjectName}}}
	state := domain.ClusterState{ClusterRoles: []domain.Role{role}}
	if clusterScope {
		state.ClusterRoleBindings = []domain.RoleBinding{binding}
	} else {
		binding.Metadata.Namespace = "production"
		state.RoleBindings = []domain.RoleBinding{binding}
	}
	return state
}

func workloadState(serviceAccount string, podAutomount, accountAutomount *bool) domain.ClusterState {
	state := domain.ClusterState{Deployments: []domain.Workload{{
		Metadata: domain.Metadata{Name: "api", Namespace: "production"},
		Template: domain.PodTemplate{Spec: domain.PodSpec{ServiceAccountName: serviceAccount, AutomountServiceAccountToken: podAutomount}},
	}}}
	accountName := serviceAccount
	if accountName == "" {
		accountName = "default"
	}
	state.ServiceAccounts = []domain.ServiceAccount{{Metadata: domain.Metadata{Name: accountName, Namespace: "production"}, AutomountServiceAccountToken: accountAutomount}}
	return state
}

func componentState(component string, flags map[string]string) domain.ClusterState {
	return domain.ClusterState{Pods: []domain.Pod{{Metadata: domain.Metadata{Name: "component", Namespace: "kube-system"}, Spec: domain.PodSpec{Containers: []domain.Container{{Name: "component", ClusterComponent: &domain.ClusterComponentConfiguration{Name: component, Flags: flags}}}}}}}
}

func assertOneFinding(t *testing.T, ruleID string, state domain.ClusterState) domain.Finding {
	t.Helper()
	findings := evaluateRule(t, ruleID, state)
	if len(findings) != 1 || len(findings[0].Evidence) == 0 {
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
