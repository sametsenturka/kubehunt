package k07

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/rules/population"
	workloadtarget "github.com/sametsenturka/kubehunt/internal/rules/workload"
)

var (
	category    = domain.OWASPCategory{ID: "K07", Version: "2025", Title: "Misconfigured And Vulnerable Cluster Components"}
	categoryK09 = domain.OWASPCategory{ID: "K09", Version: "2025", Title: "Broken Authentication Mechanisms"}
)

type workloadRule struct {
	metadata  rules.Metadata
	component string
	flag      string
	insecure  func(string) bool
}

func (rule workloadRule) Metadata() rules.Metadata { return rule.metadata }

func (rule workloadRule) Checked(state domain.ClusterState) int {
	return population.Component(rule.component, rule.flag)(state)
}

func (rule workloadRule) Evaluate(ctx context.Context, state domain.ClusterState) ([]domain.Finding, error) {
	var findings []domain.Finding
	for _, target := range workloadtarget.Targets(state) {
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		for _, container := range workloadtarget.Containers(target, true) {
			configuration := container.Value.ClusterComponent
			if configuration == nil || configuration.Name != rule.component {
				continue
			}
			value, found := configuration.Flags[rule.flag]
			if !found || !rule.insecure(value) {
				continue
			}
			field := fmt.Sprintf("%s[name=%s].command+args[--%s]", container.Field, container.Value.Name, rule.flag)
			message := fmt.Sprintf("%s %q recognized as %s explicitly sets --%s=%s", container.Display, container.Value.Name, rule.component, rule.flag, value)
			findings = append(findings, domain.Finding{Resource: target.Ref, Evidence: []domain.Evidence{{Field: field, Value: value, Message: message}}})
		}
	}
	return findings, nil
}

func Rules() []rules.Rule {
	return []rules.Rule{
		newRule("KSCAN-K07-001", "kube-apiserver uses AlwaysAllow authorization", "A recognized kube-apiserver container explicitly includes AlwaysAllow in its authorization modes, allowing authenticated requests without policy authorization.", domain.SeverityCritical, "kube-apiserver", "authorization-mode", "Remove AlwaysAllow and configure reviewed authorization modes such as Node and RBAC, then verify bootstrap and control-plane access paths.", containsAlwaysAllow),
		withRelatedK09(newRule("KSCAN-K07-002", "kube-apiserver explicitly enables anonymous authentication", "A recognized kube-apiserver container explicitly enables anonymous authentication, expanding the unauthenticated API surface subject to its authorization configuration.", domain.SeverityMedium, "kube-apiserver", "anonymous-auth", "Disable anonymous authentication where operationally possible, or tightly constrain anonymous authorization and non-resource endpoints with reviewed policy.", isTrue)),
		newRule("KSCAN-K07-003", "kubelet uses AlwaysAllow authorization", "A recognized kubelet container explicitly uses AlwaysAllow authorization instead of enforcing webhook authorization decisions.", domain.SeverityHigh, "kubelet", "authorization-mode", "Configure kubelet authorization mode Webhook with kubelet authentication and API-server authorization controls appropriate for the distribution.", containsAlwaysAllow),
		newRule("KSCAN-K07-004", "kubelet read-only port explicitly enabled", "A recognized kubelet container explicitly configures a positive unauthenticated read-only port.", domain.SeverityHigh, "kubelet", "read-only-port", "Set the kubelet read-only port to 0 and use authenticated, authorized kubelet endpoints for required monitoring and administration.", isPositiveInteger),
		newRule("KSCAN-K07-005", "etcd client certificate authentication explicitly disabled", "A recognized etcd container explicitly disables client certificate authentication for its client listener.", domain.SeverityHigh, "etcd", "client-cert-auth", "Enable client certificate authentication, use a trusted client CA, require TLS on client URLs, and rotate any credentials exposed under the previous configuration.", isFalse),
	}
}

func withRelatedK09(rule workloadRule) workloadRule {
	rule.metadata.OWASPMappings = append(rule.metadata.OWASPMappings, rules.OWASPMapping{
		TaxonomyID: rules.OWASPTaxonomyID,
		Category:   categoryK09,
		Type:       rules.MappingRelated,
		Rationale:  "Anonymous API-server authentication directly expands the unauthenticated request surface.",
	})
	return rule
}

func newRule(id, title, description string, severity domain.Severity, component, flag, remediation string, insecure func(string) bool) workloadRule {
	return workloadRule{
		metadata: rules.Metadata{
			ID:                    id,
			Version:               "1.0.0",
			Title:                 title,
			Description:           description,
			DefaultSeverity:       severity,
			AffectedResourceTypes: []string{"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"},
			RequiredCapabilities:  []domain.CapabilityID{domain.CapabilityPodsList, domain.CapabilityWorkloadTemplatesList, domain.CapabilityClusterComponentConfigurationObserve},
			Remediation:           remediation,
			Techniques:            rules.Techniques(id),
			OWASPMappings: []rules.OWASPMapping{{
				TaxonomyID: rules.OWASPTaxonomyID,
				Category:   category,
				Type:       rules.MappingPrimary,
				Rationale:  "The rule identifies an explicit insecure configuration on a recognized Kubernetes cluster component container.",
			}},
		},
		component: component,
		flag:      flag,
		insecure:  insecure,
	}
}

func containsAlwaysAllow(value string) bool {
	for _, mode := range strings.Split(value, ",") {
		if strings.EqualFold(strings.TrimSpace(mode), "AlwaysAllow") {
			return true
		}
	}
	return false
}

func isTrue(value string) bool  { return strings.EqualFold(strings.TrimSpace(value), "true") }
func isFalse(value string) bool { return strings.EqualFold(strings.TrimSpace(value), "false") }

func isPositiveInteger(value string) bool {
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	return err == nil && parsed > 0
}
