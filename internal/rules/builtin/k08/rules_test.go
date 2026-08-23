package k08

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
	if len(registered) != 4 {
		t.Fatalf("Rules() count = %d, want 4", len(registered))
	}
	for _, rule := range registered {
		metadata := rule.Metadata()
		if metadata.ID == "" || metadata.Version == "" || metadata.Title == "" || metadata.Description == "" || metadata.Remediation == "" || metadata.DefaultSeverity == "" {
			t.Errorf("incomplete metadata for %q: %#v", metadata.ID, metadata)
		}
		if len(metadata.AffectedResourceTypes) == 0 || len(metadata.RequiredCapabilities) == 0 || !hasMapping(metadata.OWASPMappings, "K08", rules.MappingPrimary) {
			t.Errorf("incomplete metadata for %q: %#v", metadata.ID, metadata)
		}
	}
	expectedRelated := map[string]string{"KSCAN-K08-002": "K05", "KSCAN-K08-003": "K01", "KSCAN-K08-004": "K03"}
	for _, rule := range registered {
		category, related := expectedRelated[rule.Metadata().ID]
		if related && !hasMapping(rule.Metadata().OWASPMappings, category, rules.MappingRelated) {
			t.Errorf("%s missing related %s mapping: %#v", rule.Metadata().ID, category, rule.Metadata().OWASPMappings)
		}
	}
}

func TestCloudMappedServiceAccountPositiveAndNegative(t *testing.T) {
	t.Parallel()

	positive := cloudWorkloadState("runner", false, map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::123456789012:role/application"})
	finding := assertOneFinding(t, "KSCAN-K08-001", positive)
	if strings.Contains(finding.Evidence[0].Value, "123456789012") || strings.Contains(finding.Evidence[0].Message, "123456789012") {
		t.Fatalf("finding leaked cloud identity annotation value: %#v", finding.Evidence)
	}
	if !strings.Contains(finding.Evidence[0].Message, "AWS") {
		t.Fatalf("finding does not identify provider: %#v", finding.Evidence)
	}

	for name, state := range map[string]domain.ClusterState{
		"unused account":     {ServiceAccounts: positive.ServiceAccounts},
		"unknown annotation": cloudWorkloadState("runner", false, map[string]string{"example.com/role": "admin"}),
		"empty mapping":      cloudWorkloadState("runner", false, map[string]string{"eks.amazonaws.com/role-arn": ""}),
		"missing account":    {Pods: positive.Pods},
	} {
		if findings := evaluateRule(t, "KSCAN-K08-001", state); len(findings) != 0 {
			t.Errorf("%s findings = %#v, want none", name, findings)
		}
	}
}

func TestCloudIdentityUsesDefaultServiceAccountName(t *testing.T) {
	t.Parallel()

	state := cloudWorkloadState("", false, map[string]string{"iam.gke.io/gcp-service-account": "app@example.iam.gserviceaccount.com"})
	state.ServiceAccounts[0].Metadata.Name = "default"
	finding := assertOneFinding(t, "KSCAN-K08-001", state)
	if !strings.Contains(finding.Evidence[0].Message, "GCP") || !strings.Contains(finding.Evidence[0].Message, "default") {
		t.Fatalf("unexpected evidence: %#v", finding.Evidence)
	}
}

func TestMetadataEndpointEgressPositiveAndExceptions(t *testing.T) {
	t.Parallel()

	for name, rule := range map[string]domain.NetworkPolicyEgressRule{
		"all destinations and all ports": {},
		"all destinations on HTTP":       {Ports: []domain.NetworkPolicyPort{{Protocol: "TCP", Port: "80"}}},
		"exact IPv4":                     {To: []domain.NetworkPolicyPeer{{IPBlock: &domain.IPBlock{CIDR: "169.254.169.254/32"}}}},
		"broad IPv4":                     {To: []domain.NetworkPolicyPeer{{IPBlock: &domain.IPBlock{CIDR: "0.0.0.0/0"}}}},
		"IPv6":                           {To: []domain.NetworkPolicyPeer{{IPBlock: &domain.IPBlock{CIDR: "fd00:ec2::254/128"}}}},
		"HTTP in port range":             {To: []domain.NetworkPolicyPeer{{IPBlock: &domain.IPBlock{CIDR: "169.254.169.254/32"}}}, Ports: []domain.NetworkPolicyPort{{Protocol: "TCP", Port: "79", EndPort: int32Pointer(81)}}},
	} {
		state := metadataPolicyState([]string{"Egress"}, rule)
		if findings := evaluateRule(t, "KSCAN-K08-002", state); len(findings) != 1 {
			t.Errorf("%s findings = %#v, want one", name, findings)
		}
	}

	for name, state := range map[string]domain.ClusterState{
		"metadata excepted": metadataPolicyState([]string{"Egress"}, domain.NetworkPolicyEgressRule{To: []domain.NetworkPolicyPeer{{IPBlock: &domain.IPBlock{CIDR: "0.0.0.0/0", Except: []string{"169.254.169.254/32"}}}}}),
		"other CIDR":        metadataPolicyState([]string{"Egress"}, domain.NetworkPolicyEgressRule{To: []domain.NetworkPolicyPeer{{IPBlock: &domain.IPBlock{CIDR: "10.0.0.0/8"}}}}),
		"ingress only":      metadataPolicyState([]string{"Ingress"}, domain.NetworkPolicyEgressRule{}),
		"DNS only":          metadataPolicyState([]string{"Egress"}, domain.NetworkPolicyEgressRule{To: []domain.NetworkPolicyPeer{{IPBlock: &domain.IPBlock{CIDR: "0.0.0.0/0"}}}, Ports: []domain.NetworkPolicyPort{{Protocol: "UDP", Port: "53"}}}),
		"HTTPS only":        metadataPolicyState([]string{"Egress"}, domain.NetworkPolicyEgressRule{To: []domain.NetworkPolicyPeer{{IPBlock: &domain.IPBlock{CIDR: "0.0.0.0/0"}}}, Ports: []domain.NetworkPolicyPort{{Protocol: "TCP", Port: "443"}}}),
		"named port":        metadataPolicyState([]string{"Egress"}, domain.NetworkPolicyEgressRule{To: []domain.NetworkPolicyPeer{{IPBlock: &domain.IPBlock{CIDR: "0.0.0.0/0"}}}, Ports: []domain.NetworkPolicyPort{{Protocol: "TCP", Port: "http"}}}),
	} {
		if findings := evaluateRule(t, "KSCAN-K08-002", state); len(findings) != 0 {
			t.Errorf("%s findings = %#v, want none", name, findings)
		}
	}
}

func int32Pointer(value int32) *int32 { return &value }

func TestHostNetworkCloudIdentityPositiveAndNearMiss(t *testing.T) {
	t.Parallel()

	positive := cloudWorkloadState("runner", true, map[string]string{"azure.workload.identity/client-id": "00000000-0000-0000-0000-000000000001"})
	assertOneFinding(t, "KSCAN-K08-003", positive)

	for name, state := range map[string]domain.ClusterState{
		"pod network":      cloudWorkloadState("runner", false, map[string]string{"azure.workload.identity/client-id": "id"}),
		"no cloud mapping": cloudWorkloadState("runner", true, map[string]string{"example.com/id": "id"}),
		"missing account":  {Pods: positive.Pods},
	} {
		if findings := evaluateRule(t, "KSCAN-K08-003", state); len(findings) != 0 {
			t.Errorf("%s findings = %#v, want none", name, findings)
		}
	}
}

func TestCloudCredentialSecretEnvironmentPositiveAndNegative(t *testing.T) {
	t.Parallel()

	positive := workloadWithContainers(
		cloudCredentialContainer("app", "AWS_SECRET_ACCESS_KEY"),
		cloudCredentialContainer("init", "AZURE_CLIENT_SECRET"),
		cloudCredentialContainer("debug", "GOOGLE_CREDENTIALS"),
	)
	findings := evaluateRule(t, "KSCAN-K08-004", positive)
	if len(findings) != 3 {
		t.Fatalf("findings = %#v, want regular, init, and ephemeral cloud credential findings", findings)
	}

	negative := workloadWithContainers(domain.Container{
		Name: "app", SecretEnvironmentVariables: []domain.SecretEnvironmentVariable{{Name: "DATABASE_PASSWORD", SecretName: "database", SecretKey: "password"}},
	}, domain.Container{}, domain.Container{})
	if findings := evaluateRule(t, "KSCAN-K08-004", negative); len(findings) != 0 {
		t.Fatalf("negative findings = %#v, want none", findings)
	}
}

func cloudWorkloadState(serviceAccount string, hostNetwork bool, annotations map[string]string) domain.ClusterState {
	return domain.ClusterState{
		Pods: []domain.Pod{{
			Metadata: domain.Metadata{Name: "api", Namespace: "production"},
			Spec:     domain.PodSpec{ServiceAccountName: serviceAccount, HostNetwork: hostNetwork},
		}},
		ServiceAccounts: []domain.ServiceAccount{{Metadata: domain.Metadata{Name: serviceAccount, Namespace: "production", Annotations: annotations}}},
	}
}

func metadataPolicyState(policyTypes []string, egress domain.NetworkPolicyEgressRule) domain.ClusterState {
	return domain.ClusterState{NetworkPolicies: []domain.NetworkPolicy{{
		Metadata: domain.Metadata{Name: "egress", Namespace: "production"}, PolicyTypes: policyTypes, Egress: []domain.NetworkPolicyEgressRule{egress},
	}}}
}

func cloudCredentialContainer(name, environmentName string) domain.Container {
	return domain.Container{Name: name, SecretEnvironmentVariables: []domain.SecretEnvironmentVariable{{Name: environmentName, SecretName: "cloud-credentials", SecretKey: "credential"}}}
}

func workloadWithContainers(regular, init, ephemeral domain.Container) domain.ClusterState {
	return domain.ClusterState{Pods: []domain.Pod{{
		Metadata: domain.Metadata{Name: "api", Namespace: "production"},
		Spec:     domain.PodSpec{Containers: []domain.Container{regular}, InitContainers: []domain.Container{init}, EphemeralContainers: []domain.Container{ephemeral}},
	}}}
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
