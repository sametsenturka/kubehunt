// Package eks implements the deterministic Amazon EKS cloud security rule pack
// (KSCAN-EKS-*). Rules are pure functions over domain.ClusterState and never call
// AWS APIs.
package eks

import (
	"context"
	"sort"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
)

var (
	owaspK02 = domain.OWASPCategory{ID: "K02", Version: "2025", Title: "Overly Permissive Authorization Configurations"}
	owaspK03 = domain.OWASPCategory{ID: "K03", Version: "2025", Title: "Secrets Management Failures"}
	owaspK05 = domain.OWASPCategory{ID: "K05", Version: "2025", Title: "Missing Network Segmentation Controls"}
	owaspK06 = domain.OWASPCategory{ID: "K06", Version: "2025", Title: "Overly Exposed Kubernetes Components"}
	owaspK07 = domain.OWASPCategory{ID: "K07", Version: "2025", Title: "Misconfigured And Vulnerable Cluster Components"}
	owaspK08 = domain.OWASPCategory{ID: "K08", Version: "2025", Title: "Cluster to Cloud Lateral Movement"}
	owaspK09 = domain.OWASPCategory{ID: "K09", Version: "2025", Title: "Broken Authentication Mechanisms"}
	owaspK10 = domain.OWASPCategory{ID: "K10", Version: "2025", Title: "Inadequate Logging And Monitoring"}
)

type stateRule struct {
	metadata rules.Metadata
	checked  func(domain.ClusterState) int
	evaluate func(context.Context, domain.ClusterState) []domain.Finding
}

func (rule stateRule) Metadata() rules.Metadata { return rule.metadata }

func isEKSPlatform(state domain.ClusterState) bool {
	return state.Cloud != nil && state.Cloud.EKS != nil && state.Cloud.Provider == "aws" && state.Cloud.Platform == "eks"
}

func (rule stateRule) Checked(state domain.ClusterState) int {
	if !isEKSPlatform(state) {
		return 0
	}
	return rule.checked(state)
}

func (rule stateRule) Evaluate(ctx context.Context, state domain.ClusterState) ([]domain.Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !isEKSPlatform(state) {
		return nil, nil
	}
	findings := rule.evaluate(ctx, state)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return normalizeFindings(findings), nil
}

// Rules returns the complete deterministic EKS rule pack (30 rules; catalog
// KSCAN-EKS-403 is a manual Note control by design and has no rule).
func Rules() []rules.Rule {
	var out []rules.Rule
	out = append(out, networkRules()...)
	out = append(out, identityRules()...)
	out = append(out, kmsLoggingRules()...)
	out = append(out, lifecycleRules()...)
	out = append(out, governanceRules()...)
	return out
}

func newOWASPRule(
	id, title, description string,
	severity domain.Severity,
	primary domain.OWASPCategory,
	related []domain.OWASPCategory,
	resourceTypes []string,
	capabilities []domain.CapabilityID,
	remediation, rationale string,
	standards []string,
	checked func(domain.ClusterState) int,
	evaluate func(context.Context, domain.ClusterState) []domain.Finding,
) rules.Rule {
	mappings := []rules.OWASPMapping{{
		TaxonomyID: rules.OWASPTaxonomyID,
		Category:   primary,
		Type:       rules.MappingPrimary,
		Rationale:  rationale,
	}}
	for _, category := range related {
		mappings = append(mappings, rules.OWASPMapping{
			TaxonomyID: rules.OWASPTaxonomyID,
			Category:   category,
			Type:       rules.MappingRelated,
			Rationale:  rationale,
		})
	}
	return stateRule{
		metadata: rules.Metadata{
			ID:                    id,
			Version:               "1.0.0",
			Title:                 title,
			Description:           description,
			DefaultSeverity:       severity,
			OWASPMappings:         mappings,
			AffectedResourceTypes: resourceTypes,
			RequiredCapabilities:  capabilities,
			Remediation:           remediation,
			Techniques:            rules.Techniques(id),
			Standards:             standards,
		},
		checked:  checked,
		evaluate: evaluate,
	}
}

func newCloudRule(
	id, title, description string,
	severity domain.Severity,
	cloudCategory string,
	resourceTypes []string,
	capabilities []domain.CapabilityID,
	remediation string,
	standards []string,
	checked func(domain.ClusterState) int,
	evaluate func(context.Context, domain.ClusterState) []domain.Finding,
) rules.Rule {
	return stateRule{
		metadata: rules.Metadata{
			ID:                    id,
			Version:               "1.0.0",
			Title:                 title,
			Description:           description,
			DefaultSeverity:       severity,
			OWASPMappings:         nil,
			AffectedResourceTypes: resourceTypes,
			RequiredCapabilities:  capabilities,
			Remediation:           remediation,
			Techniques:            rules.Techniques(id),
			Domain:                rules.DomainCloud,
			CloudCategory:         cloudCategory,
			Standards:             standards,
		},
		checked:  checked,
		evaluate: evaluate,
	}
}

// normalizeFindings sorts evidence deterministically, deduplicates by canonical
// resource identity (at most one finding per resource per rule), and sorts the
// returned slice so shuffled collector inputs yield byte-identical findings.
func normalizeFindings(findings []domain.Finding) []domain.Finding {
	if len(findings) == 0 {
		return nil
	}
	prepared := make([]domain.Finding, 0, len(findings))
	for _, finding := range findings {
		if finding.Resource.Kind == "" || finding.Resource.Name == "" || len(finding.Evidence) == 0 {
			continue
		}
		evidence := make([]domain.Evidence, 0, len(finding.Evidence))
		for _, item := range finding.Evidence {
			if item.Field == "" {
				item.Field = "config"
			}
			if item.Value == "" {
				item.Value = "<none>"
			}
			if item.Message == "" {
				item.Message = "Observed EKS configuration value"
			}
			evidence = append(evidence, item)
		}
		sort.SliceStable(evidence, func(i, j int) bool {
			if evidence[i].Field != evidence[j].Field {
				return evidence[i].Field < evidence[j].Field
			}
			if evidence[i].Value != evidence[j].Value {
				return evidence[i].Value < evidence[j].Value
			}
			return evidence[i].Message < evidence[j].Message
		})
		deduped := evidence[:0]
		for _, item := range evidence {
			if len(deduped) > 0 && deduped[len(deduped)-1].Field == item.Field && deduped[len(deduped)-1].Value == item.Value {
				continue
			}
			deduped = append(deduped, item)
		}
		finding.Evidence = deduped
		finding.Namespace = finding.Resource.Namespace
		prepared = append(prepared, finding)
	}
	sort.SliceStable(prepared, func(i, j int) bool {
		left := prepared[i].Resource.Namespace + "\x00" + prepared[i].Resource.Kind + "\x00" + prepared[i].Resource.Name
		right := prepared[j].Resource.Namespace + "\x00" + prepared[j].Resource.Kind + "\x00" + prepared[j].Resource.Name
		if left != right {
			return left < right
		}
		return prepared[i].Severity.Rank() > prepared[j].Severity.Rank()
	})
	result := make([]domain.Finding, 0, len(prepared))
	for _, finding := range prepared {
		if len(result) > 0 {
			last := result[len(result)-1]
			if last.Resource.Namespace == finding.Resource.Namespace && last.Resource.Kind == finding.Resource.Kind && last.Resource.Name == finding.Resource.Name {
				continue
			}
		}
		result = append(result, finding)
	}
	if len(result) == 0 {
		return nil
	}
	return result
}

func eksContext(state domain.ClusterState) *domain.EKSContext {
	if state.Cloud == nil {
		return nil
	}
	return state.Cloud.EKS
}

func networkContext(state domain.ClusterState) *domain.CloudNetworkContext {
	if state.Cloud == nil {
		return nil
	}
	return state.Cloud.Network
}

func identityContext(state domain.ClusterState) *domain.CloudIdentityContext {
	if state.Cloud == nil {
		return nil
	}
	return state.Cloud.Identity
}

func clusterARN(state domain.ClusterState) string {
	if state.Cloud == nil {
		return ""
	}
	if state.Cloud.NativeID != "" {
		return state.Cloud.NativeID
	}
	return "arn:aws:eks:" + state.Cloud.Region + ":" + state.Cloud.ScopeID + ":cluster/" + state.Cloud.DisplayName
}

func clusterRef(state domain.ClusterState) domain.ResourceReference {
	return domain.ResourceReference{APIVersion: "eks.amazonaws.com/v1", Kind: "EKSCluster", Name: clusterARN(state)}
}

func clusterLabel(state domain.ClusterState) string {
	if state.Cloud == nil {
		return ""
	}
	if state.Cloud.DisplayName != "" {
		return state.Cloud.DisplayName
	}
	return state.Cloud.NativeID
}

func clusterFinding(state domain.ClusterState, evidence []domain.Evidence) domain.Finding {
	return domain.Finding{
		Resource:      clusterRef(state),
		ResourceLabel: clusterLabel(state),
		Evidence:      evidence,
	}
}

func nodeGroupResource(state domain.ClusterState, ng domain.EKSNodeGroup) (domain.ResourceReference, string) {
	name := ng.ARN
	if name == "" {
		name = clusterARN(state) + "/nodegroup/" + ng.Name
	}
	label := ng.Name
	if label == "" {
		label = name
	}
	return domain.ResourceReference{APIVersion: "eks.amazonaws.com/v1", Kind: "EKSNodeGroup", Name: name}, label
}

func roleResource(role domain.CloudIAMRole) (domain.ResourceReference, string) {
	label := role.Name
	if label == "" {
		label = shortARNName(role.ARN)
	}
	return domain.ResourceReference{APIVersion: "iam.amazonaws.com/v1", Kind: "IAMRole", Name: role.ARN}, label
}

func sgResourceName(sg domain.CloudSecurityGroup, cloud *domain.CloudState) string {
	if sg.ARN != "" {
		return sg.ARN
	}
	return "arn:aws:ec2:" + cloud.Region + ":" + cloud.ScopeID + ":security-group/" + sg.ID
}

func sgLabel(sg domain.CloudSecurityGroup) string {
	if sg.Name != "" {
		return sg.ID + " (" + sg.Name + ")"
	}
	return sg.ID
}

func shortARNName(arn string) string {
	arn = strings.TrimSpace(arn)
	if idx := strings.LastIndex(arn, "/"); idx >= 0 && idx+1 < len(arn) {
		return arn[idx+1:]
	}
	if idx := strings.LastIndex(arn, ":"); idx >= 0 && idx+1 < len(arn) {
		return arn[idx+1:]
	}
	if arn == "" {
		return "<unknown>"
	}
	return arn
}

func nonEmptyOr(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func sortedUnique(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		seen[value] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for value := range seen {
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func joinedSorted(values []string) string {
	sorted := sortedUnique(values)
	if len(sorted) == 0 {
		return "<none>"
	}
	return strings.Join(sorted, ", ")
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func containsAction(values []string, targets ...string) bool {
	for _, value := range values {
		upper := strings.ToUpper(strings.TrimSpace(value))
		for _, target := range targets {
			if upper == strings.ToUpper(target) {
				return true
			}
		}
	}
	return false
}

func inScopeNodeSG(purpose string) bool {
	return purpose == "cluster" || purpose == "nodes" || purpose == "additional"
}
