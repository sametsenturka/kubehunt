package k10

import (
	"context"
	"fmt"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/rules/population"
	workloadtarget "github.com/sametsenturka/kubehunt/internal/rules/workload"
)

var (
	categoryK10 = domain.OWASPCategory{ID: "K10", Version: "2025", Title: "Inadequate Logging And Monitoring"}
	categoryK07 = domain.OWASPCategory{ID: "K07", Version: "2025", Title: "Misconfigured And Vulnerable Cluster Components"}
)

type componentRule struct {
	metadata rules.Metadata
	flag     string
}

func (rule componentRule) Metadata() rules.Metadata { return rule.metadata }

func (rule componentRule) Checked(state domain.ClusterState) int {
	return population.Component("kube-apiserver", rule.flag)(state)
}

func (rule componentRule) Evaluate(ctx context.Context, state domain.ClusterState) ([]domain.Finding, error) {
	var findings []domain.Finding
	for _, target := range workloadtarget.Targets(state) {
		if err := ctx.Err(); err != nil {
			return findings, err
		}
		for _, container := range workloadtarget.Containers(target, true) {
			configuration := container.Value.ClusterComponent
			if configuration == nil || configuration.Name != "kube-apiserver" || configuration.Flags[rule.flag] != "empty" {
				continue
			}
			findings = append(findings, domain.Finding{Resource: target.Ref, Evidence: []domain.Evidence{{
				Field:   fmt.Sprintf("%s[name=%s].command+args[--%s]", container.Field, container.Value.Name, rule.flag),
				Value:   "empty",
				Message: fmt.Sprintf("%s %q recognized as kube-apiserver explicitly sets --%s to an empty value; no filesystem path is retained", container.Display, container.Value.Name, rule.flag),
			}}})
		}
	}
	return findings, nil
}

func Rules() []rules.Rule {
	return []rules.Rule{
		newRule(
			"KSCAN-K10-001",
			"Kubernetes API audit policy explicitly empty",
			"A recognized kube-apiserver container explicitly sets an empty audit policy file value. Kubernetes records no audit events when no audit policy is configured.",
			domain.SeverityHigh,
			"audit-policy-file",
			"Configure a reviewed audit policy file that captures authentication, authorization, credential issuance, RBAC changes, and other security-relevant API operations, then verify audit events reach durable storage.",
		),
		newRule(
			"KSCAN-K10-002",
			"Kubernetes API local audit log explicitly disabled",
			"A recognized kube-apiserver container explicitly sets an empty local audit log path. This disables the local log backend but does not prove that an audit webhook is absent.",
			domain.SeverityLow,
			"audit-log-path",
			"Configure a durable local audit log path or verify that a separately configured audit webhook reliably receives and retains the required events.",
		),
	}
}

func newRule(id, title, description string, severity domain.Severity, flag, remediation string) rules.Rule {
	return componentRule{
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
			OWASPMappings: []rules.OWASPMapping{
				{TaxonomyID: rules.OWASPTaxonomyID, Category: categoryK10, Type: rules.MappingPrimary, Rationale: "The explicit audit configuration weakens Kubernetes API security-event recording."},
				{TaxonomyID: rules.OWASPTaxonomyID, Category: categoryK07, Type: rules.MappingRelated, Rationale: "The logging weakness is expressed through an explicit kube-apiserver component configuration flag."},
			},
		},
		flag: flag,
	}
}
