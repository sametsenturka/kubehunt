// Package risk orders findings by context. It never changes a severity.
package risk

import (
	"fmt"
	"sort"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/profile"
	"github.com/sametsenturka/kubehunt/internal/reach"
	workloadtarget "github.com/sametsenturka/kubehunt/internal/rules/workload"
)

// Model identifies the scoring formula. Change it when any point value changes.
const Model = "kubehunt-context/v1"

const epssThreshold = 0.1

var severityPoints = map[domain.Severity]int{
	domain.SeverityCritical: 70, domain.SeverityHigh: 50, domain.SeverityMedium: 30, domain.SeverityLow: 12, domain.SeverityInfo: 3,
}

// Apply sets a risk score on every finding and returns the workload ranking.
func Apply(result *domain.ScanResult) {
	workloads := profile.Workloads(result.State, result.Network)
	context := make(map[string][]domain.RiskFactor, len(workloads))
	vulnerabilities := map[string][]domain.Vulnerability{}
	if result.Images != nil {
		for _, image := range result.Images.Images {
			for _, workload := range image.Workloads {
				vulnerabilities[key(workload)] = append(vulnerabilities[key(workload)], image.Vulnerabilities...)
			}
		}
	}
	for _, item := range workloads {
		context[key(item.Resource)] = factors(item, vulnerabilities[key(item.Resource)])
	}
	// A finding on a managed Pod takes the context of its controller.
	owners := map[string]string{}
	for _, pod := range result.State.Pods {
		if owner, found := workloadtarget.Owner(pod, result.State); found {
			owners[pod.Metadata.Namespace+"/Pod/"+pod.Metadata.Name] = key(owner)
		}
	}
	resolve := func(resource domain.ResourceReference) string {
		if owner, found := owners[key(resource)]; found {
			return owner
		}
		return key(resource)
	}

	onPath := map[string]struct{}{}
	for _, finding := range result.Findings {
		for _, supporting := range finding.SupportingFindings {
			onPath[supporting.Fingerprint] = struct{}{}
		}
	}

	type summary struct {
		findings, serious int
		highest           domain.Severity
		path              bool
	}
	summaries := map[string]*summary{}
	for index := range result.Findings {
		finding := &result.Findings[index]
		parts := []domain.RiskFactor{base(finding.Severity)}
		_, supports := onPath[finding.Fingerprint]
		if len(finding.AttackPath) > 0 {
			parts = append(parts, domain.RiskFactor{ID: "attack-path", Label: "Is a correlated attack path", Points: 10})
		} else if supports {
			parts = append(parts, domain.RiskFactor{ID: "attack-path", Label: "Supports an attack path", Points: 8})
		}
		owner := resolve(finding.Resource)
		parts = append(parts, context[owner]...)
		finding.RiskScore = &domain.RiskScore{Score: total(parts), Model: Model, Factors: parts}

		current := summaries[owner]
		if current == nil {
			current = &summary{}
			summaries[owner] = current
		}
		current.findings++
		current.path = current.path || supports || len(finding.AttackPath) > 0
		if finding.Severity.Rank() > current.highest.Rank() {
			current.highest = finding.Severity
		}
		if finding.Severity.Rank() >= domain.SeverityHigh.Rank() {
			current.serious++
		}
	}

	result.Workloads = result.Workloads[:0]
	for _, item := range workloads {
		id := key(item.Resource)
		entry := domain.WorkloadRisk{Resource: item.Resource, InternetExposed: item.Network != nil && item.Network.PubliclyExposed(), ReachableTargets: item.ReachableWorkloads, Vulnerabilities: len(vulnerabilities[id])}
		if current := summaries[id]; current != nil {
			entry.Findings, entry.HighestSeverity = current.findings, current.highest
			entry.Factors = append(entry.Factors, base(current.highest))
			if current.serious > 1 {
				entry.Factors = append(entry.Factors, domain.RiskFactor{ID: "more-findings", Label: fmt.Sprintf("%d more critical or high findings", current.serious-1), Points: min(6, 2*(current.serious-1))})
			}
			if current.path {
				entry.Factors = append(entry.Factors, domain.RiskFactor{ID: "attack-path", Label: "Is part of an attack path", Points: 8})
			}
		}
		entry.Factors = append(entry.Factors, context[id]...)
		entry.Score = total(entry.Factors)
		result.Workloads = append(result.Workloads, entry)
	}
	sort.SliceStable(result.Workloads, func(left, right int) bool { return result.Workloads[left].Score > result.Workloads[right].Score })
}

func key(resource domain.ResourceReference) string { return reach.NodeID(resource) }

func base(severity domain.Severity) domain.RiskFactor {
	return domain.RiskFactor{ID: "severity", Label: "Severity is " + string(severity), Points: severityPoints[severity]}
}

func total(factors []domain.RiskFactor) int {
	sum := 0
	for _, factor := range factors {
		sum += factor.Points
	}
	return max(0, min(100, sum))
}

func factors(item profile.Workload, vulnerabilities []domain.Vulnerability) []domain.RiskFactor {
	var result []domain.RiskFactor
	if item.Network != nil {
		var open, proxied string
		for _, exposure := range item.Network.Exposures {
			switch exposure.Status {
			case domain.ExposureOpen, domain.ExposureRestricted:
				open = exposure.Via
			case domain.ExposureProxied:
				proxied = exposure.Via
			}
		}
		if open != "" {
			result = append(result, domain.RiskFactor{ID: "external-exposure", Label: "Can be reached from outside the cluster through " + open, Points: 10})
		} else if proxied != "" {
			result = append(result, domain.RiskFactor{ID: "external-exposure", Label: "Receives external traffic through " + proxied, Points: 7})
		}
	}
	if item.Identity != nil {
		switch {
		case item.Identity.Admin:
			result = append(result, domain.RiskFactor{ID: "identity", Label: "Its ServiceAccount has unrestricted permissions", Points: 10})
		case item.Identity.SecretRead:
			result = append(result, domain.RiskFactor{ID: "identity", Label: "Its ServiceAccount can read Secrets", Points: 7})
		}
	}
	exploited, likely := 0, 0
	for _, vulnerability := range vulnerabilities {
		if vulnerability.KnownExploited {
			exploited++
		} else if vulnerability.EPSS >= epssThreshold {
			likely++
		}
	}
	if exploited > 0 {
		result = append(result, domain.RiskFactor{ID: "known-exploited", Label: fmt.Sprintf("Runs %d known exploited vulnerabilities (CISA KEV)", exploited), Points: 10})
	} else if likely > 0 {
		result = append(result, domain.RiskFactor{ID: "exploit-probability", Label: fmt.Sprintf("Runs %d vulnerabilities with EPSS of 10%% or more", likely), Points: 5})
	}
	return result
}
