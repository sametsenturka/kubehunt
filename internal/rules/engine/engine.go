package engine

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
)

type Engine struct {
	rules []rules.Rule
}

func New(registered ...rules.Rule) (*Engine, error) {
	seen := make(map[string]struct{}, len(registered))
	for _, rule := range registered {
		if rule == nil {
			return nil, fmt.Errorf("validate rule catalog: rule is nil")
		}
		metadata := rule.Metadata()
		if err := validateMetadata(metadata); err != nil {
			return nil, fmt.Errorf("validate rule catalog: %w", err)
		}
		if _, exists := seen[metadata.ID]; exists {
			return nil, fmt.Errorf("validate rule catalog: duplicate rule ID %q", metadata.ID)
		}
		seen[metadata.ID] = struct{}{}
	}
	return &Engine{rules: append([]rules.Rule(nil), registered...)}, nil
}

func (engine *Engine) Evaluate(ctx context.Context, state domain.ClusterState) ([]domain.Finding, error) {
	if engine == nil {
		return nil, fmt.Errorf("evaluate rules: engine is nil")
	}
	var findings []domain.Finding
	var evaluationErrors []error
	for _, rule := range engine.rules {
		if err := ctx.Err(); err != nil {
			return findings, fmt.Errorf("evaluate rules: %w", err)
		}
		metadata := rule.Metadata()
		if status, _ := assess(metadata, state); status == domain.CoverageNotAssessed {
			continue
		}
		evaluated, err := evaluateSafely(ctx, rule, state)
		if err != nil {
			evaluationErrors = append(evaluationErrors, fmt.Errorf("rule %s: %w", metadata.ID, err))
			continue
		}
		for index := range evaluated {
			finding := &evaluated[index]
			applyMetadata(finding, metadata)
			if err := validateFinding(*finding); err != nil {
				evaluationErrors = append(evaluationErrors, fmt.Errorf("rule %s: %w", metadata.ID, err))
				continue
			}
			finding.Fingerprint = fingerprint(*finding)
			findings = append(findings, *finding)
		}
	}

	findings = deduplicate(findings)
	sortFindings(findings)
	if len(evaluationErrors) > 0 {
		return findings, fmt.Errorf("evaluate rules: %w", errors.Join(evaluationErrors...))
	}
	return findings, nil
}

// Coverage reports, per OWASP category, which rules ran on complete data. It
// is derived from collection gaps, so "no findings" can be read correctly.
func (engine *Engine) Coverage(state domain.ClusterState) []domain.CategoryCoverage {
	if engine == nil {
		return nil
	}
	byID := make(map[string]*domain.CategoryCoverage)
	var order []string
	for _, rule := range engine.rules {
		metadata := rule.Metadata()
		if !providerPlatformMatch(metadata, state) {
			continue
		}
		status, reason := assess(metadata, state)
		checked := 0
		if status != domain.CoverageNotAssessed {
			checked = rule.Checked(state)
		}
		for _, mapping := range metadata.OWASPMappings {
			if mapping.Type != rules.MappingPrimary {
				continue
			}
			category, found := byID[mapping.Category.ID]
			if !found {
				category = &domain.CategoryCoverage{Category: mapping.Category, Limitations: categoryLimitations[mapping.Category.ID]}
				byID[mapping.Category.ID] = category
				order = append(order, mapping.Category.ID)
			}
			category.Rules = append(category.Rules, domain.RuleCoverage{RuleID: metadata.ID, Title: metadata.Title, Severity: metadata.DefaultSeverity, Status: status, Reason: reason, CrossNamespace: slices.Contains(metadata.RequiredCapabilities, domain.CapabilityRoleBindingsList), Checked: checked})
		}
	}
	sort.Strings(order)
	result := make([]domain.CategoryCoverage, 0, len(order))
	for _, id := range order {
		category := byID[id]
		complete, skipped := 0, 0
		for _, rule := range category.Rules {
			switch rule.Status {
			case domain.CoverageEvaluated:
				complete++
			case domain.CoverageNotAssessed:
				skipped++
			}
		}
		switch {
		case skipped == len(category.Rules):
			category.Status = domain.CoverageNotAssessed
		case complete < len(category.Rules) || len(category.Limitations) > 0:
			category.Status = domain.CoveragePartial
		default:
			category.Status = domain.CoverageEvaluated
		}
		result = append(result, *category)
	}
	return result
}

// CloudRules reports coverage of DomainCloud rules (which have no primary OWASP
// mapping) applicable to the provider/platform of the scan.
func (engine *Engine) CloudRules(state domain.ClusterState) []domain.RuleCoverage {
	if engine == nil {
		return nil
	}
	var result []domain.RuleCoverage
	for _, rule := range engine.rules {
		metadata := rule.Metadata()
		if metadata.Domain != rules.DomainCloud || !providerPlatformMatch(metadata, state) {
			continue
		}
		status, reason := assess(metadata, state)
		checked := 0
		if status != domain.CoverageNotAssessed {
			checked = rule.Checked(state)
		}
		result = append(result, domain.RuleCoverage{
			RuleID: metadata.ID, Title: metadata.Title, Severity: metadata.DefaultSeverity,
			Status: status, Reason: reason, Checked: checked, CloudCategory: metadata.CloudCategory,
			CrossNamespace: slices.Contains(metadata.RequiredCapabilities, domain.CapabilityRoleBindingsList),
		})
	}
	return result
}

// providerPlatformMatch gates cloud rules on the scan's cloud provider and
// platform, so non-cloud scans never list EKS rules as not_assessed.
func providerPlatformMatch(metadata rules.Metadata, state domain.ClusterState) bool {
	for _, capability := range metadata.RequiredCapabilities {
		text := string(capability)
		if strings.HasPrefix(text, "aws.eks.") && (state.Cloud == nil || state.Cloud.Provider != "aws" || state.Cloud.Platform != "eks") {
			return false
		}
		if strings.HasPrefix(text, "aws.") && (state.Cloud == nil || state.Cloud.Provider != "aws") {
			return false
		}
	}
	return true
}

// categoryLimitations lists controls in each category that configuration
// scanning cannot observe. A category with a limitation is never "evaluated".
var categoryLimitations = map[string][]string{
	"K03": {"Secret contents, rotation, etcd encryption, and external secret stores are not assessed."},
	"K04": {"API server admission defaults and policy-engine custom resources are not assessed."},
	"K05": {"CNI enforcement, observed traffic, and vendor policy resources are not assessed."},
	"K06": {"Real Internet reachability, cloud firewalls, kubelet, and etcd exposure are not assessed."},
	"K07": {"Component versions, host configuration, and managed control planes are not assessed."},
	"K08": {"Effective cloud IAM permissions and metadata reachability are not assessed."},
	"K09": {"External identity providers, MFA, and certificate or token lifetime are not assessed."},
	"K10": {"Audit policy contents, retention, alerting, and response are not assessed."},
}

var capabilityKinds = map[domain.CapabilityID][]domain.ResourceKind{
	domain.CapabilityPodsList:                             {domain.KindPods},
	domain.CapabilityWorkloadTemplatesList:                {domain.KindDeployments, domain.KindStatefulSets, domain.KindDaemonSets, domain.KindReplicaSets, domain.KindJobs, domain.KindCronJobs},
	domain.CapabilityRolesList:                            {domain.KindRoles},
	domain.CapabilityClusterRolesList:                     {domain.KindClusterRoles},
	domain.CapabilityRoleBindingsList:                     {domain.KindRoleBindings},
	domain.CapabilityClusterRoleBindingsList:              {domain.KindClusterRoleBindings},
	domain.CapabilityNamespacesList:                       {domain.KindNamespaces},
	domain.CapabilityServicesList:                         {domain.KindServices},
	domain.CapabilityServiceAccountsList:                  {domain.KindServiceAccounts},
	domain.CapabilityIngressesList:                        {domain.KindIngresses},
	domain.CapabilityNetworkPoliciesList:                  {domain.KindNetworkPolicies},
	domain.CapabilityClusterComponentConfigurationObserve: {domain.KindPods},
	domain.CapabilityValidatingAdmissionPoliciesList:      {domain.KindValidatingAdmissionPolicies},
	domain.CapabilityValidatingAdmissionBindingsList:      {domain.KindValidatingAdmissionPolicyBindings},
	domain.CapabilityValidatingWebhookConfigurationsList:  {domain.KindValidatingWebhookConfigurations},
	domain.CapabilityEKSClusterDescribe:                   {domain.KindEKSClusterSpec},
	domain.CapabilityEKSNodegroupsDescribe:                {domain.KindEKSNodegroups},
	domain.CapabilityEKSAddonsDescribe:                    {domain.KindEKSAddons},
	domain.CapabilityEKSInsightsList:                      {domain.KindEKSInsights},
	domain.CapabilityEKSClusterVersionsDescribe:           {domain.KindEKSClusterVersions},
	domain.CapabilityEKSAccessEntriesDescribe:             {domain.KindEKSAccessEntries},
	domain.CapabilityEC2SecurityGroupsDescribe:            {domain.KindEC2SecurityGroups},
	domain.CapabilityEC2LaunchTemplatesDescribe:           {domain.KindEC2LaunchTemplates},
	domain.CapabilityELBDescribe:                          {domain.KindCloudLoadBalancers},
	domain.CapabilityIAMRoleRead:                          {domain.KindIAMRoles},
	domain.CapabilityKMSDescribe:                          {domain.KindKMSKeys},
}

// partialCapabilities degrade coverage to partial rather than not_assessed
// when their mapped kinds are missing.
var partialCapabilities = map[domain.CapabilityID]bool{
	domain.CapabilityWorkloadTemplatesList: true,
}

// assess decides whether a rule can run on the collected state. A missing
// required kind disables the rule, because an empty list would look like a pass
// or produce false positives. Workload templates are the exception: the
// remaining workloads are still valid evidence, so the rule runs as partial.
func assess(metadata rules.Metadata, state domain.ClusterState) (domain.CoverageStatus, string) {
	if !providerPlatformMatch(metadata, state) {
		return domain.CoverageNotAssessed, "cluster is not a matching cloud platform or cloud context was not collected"
	}
	if len(state.Gaps) == 0 {
		return domain.CoverageEvaluated, ""
	}
	gaps := make(map[domain.ResourceKind]struct{}, len(state.Gaps))
	for _, gap := range state.Gaps {
		gaps[gap.Kind] = struct{}{}
	}
	var blocking, degraded []string
	for _, capability := range metadata.RequiredCapabilities {
		for _, kind := range capabilityKinds[capability] {
			if _, missing := gaps[kind]; !missing {
				continue
			}
			if partialCapabilities[capability] {
				degraded = append(degraded, string(kind))
			} else {
				blocking = append(blocking, string(kind))
			}
		}
	}
	if len(blocking) > 0 {
		return domain.CoverageNotAssessed, "not collected: " + strings.Join(blocking, ", ")
	}
	if len(degraded) > 0 {
		return domain.CoveragePartial, "not collected: " + strings.Join(degraded, ", ")
	}
	return domain.CoverageEvaluated, ""
}

func evaluateSafely(ctx context.Context, rule rules.Rule, state domain.ClusterState) (findings []domain.Finding, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("panic during evaluation: %v", recovered)
		}
	}()
	return rule.Evaluate(ctx, state)
}

func validateMetadata(metadata rules.Metadata) error {
	switch {
	case metadata.ID == "":
		return fmt.Errorf("rule ID is empty")
	case metadata.Version == "":
		return fmt.Errorf("rule %s version is empty", metadata.ID)
	case metadata.Title == "":
		return fmt.Errorf("rule %s title is empty", metadata.ID)
	case metadata.Description == "":
		return fmt.Errorf("rule %s description is empty", metadata.ID)
	case metadata.DefaultSeverity.Rank() == 0:
		return fmt.Errorf("rule %s severity %q is invalid", metadata.ID, metadata.DefaultSeverity)
	case len(metadata.AffectedResourceTypes) == 0:
		return fmt.Errorf("rule %s has no affected resource types", metadata.ID)
	case len(metadata.RequiredCapabilities) == 0:
		return fmt.Errorf("rule %s has no required capabilities", metadata.ID)
	case metadata.Remediation == "":
		return fmt.Errorf("rule %s remediation is empty", metadata.ID)
	}
	primary := 0
	for _, mapping := range metadata.OWASPMappings {
		if mapping.TaxonomyID != rules.OWASPTaxonomyID || mapping.Category.ID == "" || mapping.Category.Version != "2025" || mapping.Rationale == "" {
			return fmt.Errorf("rule %s has an invalid OWASP mapping", metadata.ID)
		}
		if mapping.Type == rules.MappingPrimary {
			primary++
		} else if mapping.Type != rules.MappingRelated {
			return fmt.Errorf("rule %s has mapping with invalid type %q", metadata.ID, mapping.Type)
		}
	}
	for _, technique := range metadata.Techniques {
		if technique == "" || strings.ContainsAny(technique, " \t\r\n") {
			return fmt.Errorf("rule %s has an invalid technique ID %q", metadata.ID, technique)
		}
	}
	switch metadata.Domain {
	case "", rules.DomainOWASP:
		if metadata.CloudCategory != "" {
			return fmt.Errorf("rule %s sets cloudCategory without DomainCloud", metadata.ID)
		}
		if primary != 1 {
			return fmt.Errorf("rule %s must have exactly one primary OWASP mapping", metadata.ID)
		}
	case rules.DomainCloud:
		if !cloudCategories[metadata.CloudCategory] {
			return fmt.Errorf("rule %s has invalid cloudCategory %q", metadata.ID, metadata.CloudCategory)
		}
		if primary != 0 {
			return fmt.Errorf("rule %s DomainCloud rules must have no primary OWASP mapping", metadata.ID)
		}
	default:
		return fmt.Errorf("rule %s has invalid domain %q", metadata.ID, metadata.Domain)
	}
	return nil
}

var cloudCategories = map[string]bool{
	"network": true, "identity": true, "encryption": true, "secrets-encryption": true,
	"logging": true, "lifecycle": true, "policy": true, "governance": true,
}

func applyMetadata(finding *domain.Finding, metadata rules.Metadata) {
	finding.RuleID = metadata.ID
	finding.Title = metadata.Title
	if finding.Severity == "" {
		finding.Severity = metadata.DefaultSeverity
	}
	if finding.Description == "" {
		finding.Description = metadata.Description
	}
	if finding.Remediation == "" {
		finding.Remediation = metadata.Remediation
	}
	finding.Namespace = finding.Resource.Namespace
	if metadata.Domain == rules.DomainCloud {
		finding.CloudCategory = metadata.CloudCategory
	}
	for _, mapping := range metadata.OWASPMappings {
		if mapping.Type == rules.MappingPrimary {
			finding.PrimaryOWASP = mapping.Category
		} else {
			finding.RelatedOWASP = append(finding.RelatedOWASP, mapping.Category)
		}
	}
}

func validateFinding(finding domain.Finding) error {
	if finding.Resource.Kind == "" || finding.Resource.Name == "" {
		return fmt.Errorf("finding has an incomplete resource reference")
	}
	if len(finding.Evidence) == 0 {
		return fmt.Errorf("finding for %s/%s has no evidence", finding.Resource.Kind, finding.Resource.Name)
	}
	for _, evidence := range finding.Evidence {
		if evidence.Field == "" || evidence.Message == "" {
			return fmt.Errorf("finding for %s/%s has incomplete evidence", finding.Resource.Kind, finding.Resource.Name)
		}
	}
	return nil
}

func fingerprint(finding domain.Finding) string {
	parts := []string{"v1", finding.RuleID, finding.Resource.APIVersion, finding.Resource.Kind, finding.Resource.Namespace, finding.Resource.Name}
	for _, evidence := range finding.Evidence {
		parts = append(parts, evidence.Field, evidence.Value)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return fmt.Sprintf("%x", sum[:16])
}

func deduplicate(findings []domain.Finding) []domain.Finding {
	seen := make(map[string]struct{}, len(findings))
	result := make([]domain.Finding, 0, len(findings))
	for _, finding := range findings {
		if _, exists := seen[finding.Fingerprint]; exists {
			continue
		}
		seen[finding.Fingerprint] = struct{}{}
		result = append(result, finding)
	}
	return result
}

func sortFindings(findings []domain.Finding) {
	sort.SliceStable(findings, func(left, right int) bool {
		if findings[left].Severity.Rank() != findings[right].Severity.Rank() {
			return findings[left].Severity.Rank() > findings[right].Severity.Rank()
		}
		leftKey := findings[left].RuleID + "\x00" + findings[left].Resource.Kind + "\x00" + findings[left].Namespace + "\x00" + findings[left].Resource.Name + "\x00" + findings[left].Fingerprint
		rightKey := findings[right].RuleID + "\x00" + findings[right].Resource.Kind + "\x00" + findings[right].Namespace + "\x00" + findings[right].Resource.Name + "\x00" + findings[right].Fingerprint
		return leftKey < rightKey
	})
}
