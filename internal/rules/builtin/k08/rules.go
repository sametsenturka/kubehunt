package k08

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/rules/population"
	workloadtarget "github.com/sametsenturka/kubehunt/internal/rules/workload"
)

var (
	categoryK08 = domain.OWASPCategory{ID: "K08", Version: "2025", Title: "Cluster to Cloud Lateral Movement"}
	categoryK01 = domain.OWASPCategory{ID: "K01", Version: "2025", Title: "Insecure Workload Configurations"}
	categoryK03 = domain.OWASPCategory{ID: "K03", Version: "2025", Title: "Secrets Management Failures"}
	categoryK05 = domain.OWASPCategory{ID: "K05", Version: "2025", Title: "Missing Network Segmentation Controls"}
)

type stateRule struct {
	metadata rules.Metadata
	checked  population.Count
	evaluate func(context.Context, domain.ClusterState) []domain.Finding
}

func (rule stateRule) Metadata() rules.Metadata { return rule.metadata }

func (rule stateRule) Checked(state domain.ClusterState) int { return rule.checked(state) }

func (rule stateRule) Evaluate(ctx context.Context, state domain.ClusterState) ([]domain.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	findings := rule.evaluate(ctx, state)
	if err := ctx.Err(); err != nil {
		return findings, err
	}
	return findings, nil
}

func Rules() []rules.Rule {
	return []rules.Rule{
		newRule("KSCAN-K08-001", "Workload uses a cloud-mapped ServiceAccount", "A workload uses a ServiceAccount carrying a recognized cloud workload-identity annotation. This inventories a cluster-to-cloud trust relationship without evaluating cloud IAM permissions.", domain.SeverityInfo, []string{"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}, []domain.CapabilityID{domain.CapabilityPodsList, domain.CapabilityWorkloadTemplatesList, domain.CapabilityServiceAccountsList}, "Review the external workload-identity binding and ensure the cloud role grants only the APIs and resources required by this workload.", nil, population.Workloads(nil), evaluateCloudMappedWorkloads),
		newRule("KSCAN-K08-002", "NetworkPolicy permits cloud metadata endpoint egress", "An egress NetworkPolicy rule explicitly permits TCP port 80 to all destinations or an IP range containing a known cloud instance-metadata address without excluding it.", domain.SeverityMedium, []string{"NetworkPolicy"}, []domain.CapabilityID{domain.CapabilityNetworkPoliciesList}, "Block Pod access to provider metadata endpoints with an egress policy and provider controls, while allowing only explicitly required destinations.", &categoryK05, countPolicies, evaluateMetadataEgress),
		newRule("KSCAN-K08-003", "Host-network workload uses a cloud-mapped ServiceAccount", "A host-network workload uses a ServiceAccount with a recognized cloud workload-identity annotation, combining node-network access with a cluster-to-cloud trust relationship.", domain.SeverityMedium, []string{"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}, []domain.CapabilityID{domain.CapabilityPodsList, domain.CapabilityWorkloadTemplatesList, domain.CapabilityServiceAccountsList}, "Disable hostNetwork unless strictly required, review the cloud identity's least privilege, and restrict node metadata access with provider and network controls.", &categoryK01, population.Workloads(nil), evaluateHostNetworkCloudIdentity),
		newRule("KSCAN-K08-004", "Cloud credential Secret injected into environment", "A cloud credential-shaped environment variable is sourced from a Kubernetes Secret. The scanner does not inspect the credential value or lifetime.", domain.SeverityMedium, []string{"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}, []domain.CapabilityID{domain.CapabilityPodsList, domain.CapabilityWorkloadTemplatesList}, "Replace static cloud credentials with a workload-specific short-lived cloud identity and remove the credential from process environment state.", &categoryK03, population.Workloads(nil), evaluateCloudCredentialEnvironment),
	}
}

func newRule(id, title, description string, severity domain.Severity, affected []string, capabilities []domain.CapabilityID, remediation string, related *domain.OWASPCategory, checked population.Count, evaluate func(context.Context, domain.ClusterState) []domain.Finding) rules.Rule {
	mappings := []rules.OWASPMapping{{
		TaxonomyID: rules.OWASPTaxonomyID,
		Category:   categoryK08,
		Type:       rules.MappingPrimary,
		Rationale:  "The rule identifies explicit Kubernetes configuration that creates or broadens a potential cluster-to-cloud credential path.",
	}}
	if related != nil {
		mappings = append(mappings, rules.OWASPMapping{TaxonomyID: rules.OWASPTaxonomyID, Category: *related, Type: rules.MappingRelated, Rationale: relatedRationale(related.ID)})
	}
	return stateRule{metadata: rules.Metadata{ID: id, Version: "1.0.0", Title: title, Description: description, DefaultSeverity: severity, AffectedResourceTypes: affected, RequiredCapabilities: capabilities, Remediation: remediation, OWASPMappings: mappings, Techniques: rules.Techniques(id)}, checked: checked, evaluate: evaluate}
}

func relatedRationale(category string) string {
	switch category {
	case "K01":
		return "Host networking is the workload configuration that broadens node-network access."
	case "K03":
		return "The potential cloud credential is delivered through a Kubernetes Secret reference."
	case "K05":
		return "Native egress segmentation intent explicitly permits the metadata destination."
	default:
		return "The related category directly supports the cloud path indicator."
	}
}

type cloudIdentityMapping struct {
	Provider      string
	AnnotationKey string
}

var cloudIdentityAnnotations = []cloudIdentityMapping{
	{Provider: "AWS", AnnotationKey: "eks.amazonaws.com/role-arn"},
	{Provider: "Azure", AnnotationKey: "azure.workload.identity/client-id"},
	{Provider: "GCP", AnnotationKey: "iam.gke.io/gcp-service-account"},
}

func evaluateCloudMappedWorkloads(ctx context.Context, state domain.ClusterState) []domain.Finding {
	return evaluateCloudIdentityTargets(ctx, state, false)
}

func evaluateHostNetworkCloudIdentity(ctx context.Context, state domain.ClusterState) []domain.Finding {
	return evaluateCloudIdentityTargets(ctx, state, true)
}

func evaluateCloudIdentityTargets(ctx context.Context, state domain.ClusterState, requireHostNetwork bool) []domain.Finding {
	accounts := make(map[string]domain.ServiceAccount, len(state.ServiceAccounts))
	for _, account := range state.ServiceAccounts {
		accounts[account.Metadata.Namespace+"\x00"+account.Metadata.Name] = account
	}
	var findings []domain.Finding
	for _, target := range workloadtarget.Targets(state) {
		if ctx.Err() != nil {
			return findings
		}
		if requireHostNetwork && !target.Spec.HostNetwork {
			continue
		}
		serviceAccountName := target.Spec.ServiceAccountName
		if serviceAccountName == "" {
			serviceAccountName = "default"
		}
		account, found := accounts[target.Ref.Namespace+"\x00"+serviceAccountName]
		if !found {
			continue
		}
		for _, mapping := range cloudMappings(account.Metadata) {
			evidence := []domain.Evidence{{
				Field:   fmt.Sprintf("serviceAccount[%q].metadata.annotations[%q]", target.Ref.Namespace+"/"+serviceAccountName, mapping.AnnotationKey),
				Value:   mapping.Provider + " cloud identity configured",
				Message: fmt.Sprintf("%s/%s uses ServiceAccount %q with %s workload identity annotation %q; annotation value and effective IAM are not reported", target.Ref.Kind, target.Ref.Name, serviceAccountName, mapping.Provider, mapping.AnnotationKey),
			}}
			if requireHostNetwork {
				evidence = append([]domain.Evidence{{Field: target.SpecPath + ".hostNetwork", Value: "true", Message: "spec.hostNetwork=true"}}, evidence...)
			}
			findings = append(findings, domain.Finding{Resource: target.Ref, Evidence: evidence})
		}
	}
	return findings
}

func cloudMappings(metadata domain.Metadata) []cloudIdentityMapping {
	var result []cloudIdentityMapping
	for _, mapping := range cloudIdentityAnnotations {
		if strings.TrimSpace(metadata.Annotations[mapping.AnnotationKey]) != "" {
			result = append(result, mapping)
		}
	}
	return result
}

var metadataAddresses = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"),
	netip.MustParseAddr("fd00:ec2::254"),
}

func countPolicies(state domain.ClusterState) int {
	return population.Of(func(state domain.ClusterState) []domain.NetworkPolicy { return state.NetworkPolicies }, effectiveEgress)(state)
}

func evaluateMetadataEgress(ctx context.Context, state domain.ClusterState) []domain.Finding {
	var findings []domain.Finding
	for _, policy := range state.NetworkPolicies {
		if !effectiveEgress(policy) {
			continue
		}
		for ruleIndex, egress := range policy.Egress {
			if ctx.Err() != nil {
				return findings
			}
			if !permitsMetadataHTTP(egress.Ports) {
				continue
			}
			if len(egress.To) == 0 {
				findings = append(findings, domain.Finding{Resource: networkPolicyReference(policy.Metadata), Evidence: []domain.Evidence{{Field: fmt.Sprintf("spec.egress[index=%d]", ruleIndex), Value: "all destinations with metadata HTTP port permitted", Message: fmt.Sprintf("NetworkPolicy %q egress rule %d permits TCP port 80 to all destinations, including potential cloud metadata endpoints", policy.Metadata.Name, ruleIndex)}}})
				continue
			}
			for peerIndex, peer := range egress.To {
				if peer.IPBlock == nil {
					continue
				}
				for _, address := range allowedMetadataAddresses(*peer.IPBlock) {
					field := fmt.Sprintf("spec.egress[index=%d].to[index=%d].ipBlock", ruleIndex, peerIndex)
					value := peer.IPBlock.CIDR + " permits " + address.String()
					message := fmt.Sprintf("NetworkPolicy %q egress rule %d IPBlock %q permits cloud metadata address %s without an effective exception", policy.Metadata.Name, ruleIndex, peer.IPBlock.CIDR, address)
					findings = append(findings, domain.Finding{Resource: networkPolicyReference(policy.Metadata), Evidence: []domain.Evidence{{Field: field, Value: value, Message: message}}})
				}
			}
		}
	}
	return findings
}

func permitsMetadataHTTP(ports []domain.NetworkPolicyPort) bool {
	if len(ports) == 0 {
		return true
	}
	for _, port := range ports {
		protocol := strings.ToUpper(strings.TrimSpace(port.Protocol))
		if protocol != "" && protocol != "TCP" {
			continue
		}
		if port.Port == "" {
			return true
		}
		start, err := strconv.Atoi(strings.TrimSpace(port.Port))
		if err != nil {
			continue
		}
		end := start
		if port.EndPort != nil {
			end = int(*port.EndPort)
		}
		if start <= 80 && 80 <= end {
			return true
		}
	}
	return false
}

func allowedMetadataAddresses(block domain.IPBlock) []netip.Addr {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(block.CIDR))
	if err != nil {
		return nil
	}
	var result []netip.Addr
	for _, address := range metadataAddresses {
		if !prefix.Contains(address) || addressExcepted(address, block.Except) {
			continue
		}
		result = append(result, address)
	}
	return result
}

func addressExcepted(address netip.Addr, exceptions []string) bool {
	for _, value := range exceptions {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err == nil && prefix.Contains(address) {
			return true
		}
	}
	return false
}

func effectiveEgress(policy domain.NetworkPolicy) bool {
	if len(policy.PolicyTypes) == 0 {
		return len(policy.Egress) > 0
	}
	for _, policyType := range policy.PolicyTypes {
		if policyType == "Egress" {
			return true
		}
	}
	return false
}

var cloudCredentialEnvironmentNames = map[string]struct{}{
	"AWS_SECRET_ACCESS_KEY":     {},
	"AWS_SESSION_TOKEN":         {},
	"AZURE_CLIENT_SECRET":       {},
	"ARM_CLIENT_SECRET":         {},
	"GOOGLE_CREDENTIALS":        {},
	"GOOGLE_OAUTH_ACCESS_TOKEN": {},
}

func evaluateCloudCredentialEnvironment(ctx context.Context, state domain.ClusterState) []domain.Finding {
	var findings []domain.Finding
	for _, target := range workloadtarget.Targets(state) {
		if ctx.Err() != nil {
			return findings
		}
		for _, container := range workloadtarget.Containers(target, true) {
			for _, reference := range container.Value.SecretEnvironmentVariables {
				name := strings.ToUpper(strings.TrimSpace(reference.Name))
				if _, found := cloudCredentialEnvironmentNames[name]; !found || reference.SecretName == "" || reference.SecretKey == "" {
					continue
				}
				field := fmt.Sprintf("%s[name=%s].env[index=%d,name=%s].valueFrom.secretKeyRef", container.Field, container.Value.Name, reference.Index, reference.Name)
				value := reference.SecretName + "/" + reference.SecretKey
				message := fmt.Sprintf("%s %q sources cloud credential-shaped environment variable %q from Secret %q key %q; credential contents and lifetime are not inspected", container.Display, container.Value.Name, reference.Name, reference.SecretName, reference.SecretKey)
				findings = append(findings, domain.Finding{Resource: target.Ref, Evidence: []domain.Evidence{{Field: field, Value: value, Message: message}}})
			}
		}
	}
	return findings
}

func networkPolicyReference(metadata domain.Metadata) domain.ResourceReference {
	return domain.ResourceReference{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy", Namespace: metadata.Namespace, Name: metadata.Name, UID: metadata.UID}
}
