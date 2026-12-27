package k09

import (
	"context"
	"fmt"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rbac"
	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/rules/population"
	workloadtarget "github.com/sametsenturka/kubehunt/internal/rules/workload"
)

var (
	categoryK09 = domain.OWASPCategory{ID: "K09", Version: "2025", Title: "Broken Authentication Mechanisms"}
	categoryK01 = domain.OWASPCategory{ID: "K01", Version: "2025", Title: "Insecure Workload Configurations"}
	categoryK02 = domain.OWASPCategory{ID: "K02", Version: "2025", Title: "Overly Permissive Authorization Configurations"}
	categoryK07 = domain.OWASPCategory{ID: "K07", Version: "2025", Title: "Misconfigured And Vulnerable Cluster Components"}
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
		newRule(
			"KSCAN-K09-001",
			"Anonymous identity receives effective RBAC permissions",
			"The system:unauthenticated group or system:anonymous user receives effective native Kubernetes RBAC permissions beyond reviewed GET-only health and version endpoints.",
			domain.SeverityMedium,
			[]string{"RoleBinding", "ClusterRoleBinding", "Role", "ClusterRole"},
			[]domain.CapabilityID{domain.CapabilityRolesList, domain.CapabilityClusterRolesList, domain.CapabilityRoleBindingsList, domain.CapabilityClusterRoleBindingsList},
			"Remove the anonymous subject from the binding. If unauthenticated health checks are operationally required, grant only reviewed GET access to the minimum health endpoints and constrain anonymous authentication at the API server.",
			categoryK02,
			"Native RBAC is the authorization mechanism that makes the anonymous identity's access effective.",
			population.Bindings,
			evaluateAnonymousRBAC,
		),
		newRule(
			"KSCAN-K09-002",
			"Default ServiceAccount API credential automount enabled",
			"A workload using the default ServiceAccount has automatic API credential mounting effectively enabled by its Pod or ServiceAccount configuration.",
			domain.SeverityMedium,
			[]string{"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"},
			[]domain.CapabilityID{domain.CapabilityPodsList, domain.CapabilityWorkloadTemplatesList, domain.CapabilityServiceAccountsList},
			"Set automountServiceAccountToken to false for workloads that do not call the Kubernetes API. When API access is required, use a dedicated least-privilege ServiceAccount instead of the namespace default.",
			categoryK01,
			"Automatic credential mounting is controlled by workload and ServiceAccount configuration.",
			population.Workloads(nil),
			evaluateDefaultServiceAccountAutomount,
		),
		newRule(
			"KSCAN-K09-003",
			"Kubelet explicitly enables anonymous authentication",
			"A recognized kubelet container explicitly enables anonymous authentication on the kubelet API.",
			domain.SeverityHigh,
			[]string{"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"},
			[]domain.CapabilityID{domain.CapabilityPodsList, domain.CapabilityWorkloadTemplatesList, domain.CapabilityClusterComponentConfigurationObserve},
			"Set kubelet anonymous-auth to false and require reviewed webhook authentication and authorization for kubelet API access.",
			categoryK07,
			"The authentication weakness is expressed through an explicit kubelet component configuration flag.",
			population.Component("kubelet", "anonymous-auth"),
			evaluateKubeletAnonymousAuthentication,
		),
	}
}

func newRule(id, title, description string, severity domain.Severity, affected []string, capabilities []domain.CapabilityID, remediation string, related domain.OWASPCategory, rationale string, checked population.Count, evaluate func(context.Context, domain.ClusterState) []domain.Finding) rules.Rule {
	return stateRule{
		metadata: rules.Metadata{
			ID:                    id,
			Version:               "1.0.0",
			Title:                 title,
			Description:           description,
			DefaultSeverity:       severity,
			AffectedResourceTypes: affected,
			RequiredCapabilities:  capabilities,
			Remediation:           remediation,
			Techniques:            rules.Techniques(id),
			OWASPMappings: []rules.OWASPMapping{
				{TaxonomyID: rules.OWASPTaxonomyID, Category: categoryK09, Type: rules.MappingPrimary, Rationale: "The rule identifies explicit Kubernetes-side evidence of an authentication mechanism or credential exposure weakness."},
				{TaxonomyID: rules.OWASPTaxonomyID, Category: related, Type: rules.MappingRelated, Rationale: rationale},
			},
		},
		checked:  checked,
		evaluate: evaluate,
	}
}

func evaluateAnonymousRBAC(ctx context.Context, state domain.ClusterState) []domain.Finding {
	model := rbac.Build(state)
	var findings []domain.Finding
	for _, assignment := range model.Assignments {
		if ctx.Err() != nil {
			return findings
		}
		if !assignment.SubjectValid || !assignment.RoleResolved || !isAnonymousSubject(assignment.Subject) {
			continue
		}
		permissions := materialAnonymousPermissions(assignment)
		if len(permissions) == 0 {
			continue
		}
		findings = append(findings, anonymousPermissionFinding(assignment, permissions))
	}
	return findings
}

func isAnonymousSubject(subject rbac.SubjectRef) bool {
	return (subject.Kind == "Group" && subject.Name == "system:unauthenticated") ||
		(subject.Kind == "User" && subject.Name == "system:anonymous")
}

func materialAnonymousPermissions(assignment rbac.Assignment) []rbac.Permission {
	result := make([]rbac.Permission, 0, len(assignment.Permissions))
	for _, permission := range assignment.Permissions {
		if !permissionEffectiveInScope(assignment, permission) {
			continue
		}
		if isReviewedPublicEndpointPermission(permission) {
			continue
		}
		if len(permission.Resources) == 0 && len(permission.NonResourceURLs) == 0 {
			continue
		}
		result = append(result, permission)
	}
	return result
}

func permissionEffectiveInScope(assignment rbac.Assignment, permission rbac.Permission) bool {
	if assignment.Scope == rbac.ScopeCluster {
		return len(permission.Resources) > 0 || len(permission.NonResourceURLs) > 0
	}
	// RoleBindings cannot grant cluster-scoped resources or non-resource URLs.
	// Unknown wildcard/custom-resource scope remains potentially namespaced.
	for _, apiGroup := range permission.APIGroups {
		for _, resource := range permission.Resources {
			if !knownClusterScopedResource(apiGroup, resource) {
				return true
			}
		}
	}
	return false
}

func knownClusterScopedResource(apiGroup, resource string) bool {
	if apiGroup == "*" || resource == "*" {
		return false
	}
	baseResource, _, _ := strings.Cut(resource, "/")
	_, found := clusterScopedResources[apiGroup+"/"+baseResource]
	return found
}

var clusterScopedResources = map[string]struct{}{
	"/namespaces":        {},
	"/nodes":             {},
	"/persistentvolumes": {},
	"admissionregistration.k8s.io/mutatingwebhookconfigurations":     {},
	"admissionregistration.k8s.io/validatingadmissionpolicies":       {},
	"admissionregistration.k8s.io/validatingadmissionpolicybindings": {},
	"admissionregistration.k8s.io/validatingwebhookconfigurations":   {},
	"apiextensions.k8s.io/customresourcedefinitions":                 {},
	"rbac.authorization.k8s.io/clusterrolebindings":                  {},
	"rbac.authorization.k8s.io/clusterroles":                         {},
	"storage.k8s.io/csidrivers":                                      {},
	"storage.k8s.io/csinodes":                                        {},
	"storage.k8s.io/storageclasses":                                  {},
	"storage.k8s.io/volumeattachments":                               {},
}

var reviewedPublicEndpoints = map[string]struct{}{
	"/healthz":  {},
	"/livez":    {},
	"/readyz":   {},
	"/version":  {},
	"/version/": {},
}

func isReviewedPublicEndpointPermission(permission rbac.Permission) bool {
	if len(permission.Resources) != 0 || len(permission.NonResourceURLs) == 0 || len(permission.Verbs) != 1 || !strings.EqualFold(permission.Verbs[0], "get") {
		return false
	}
	for _, endpoint := range permission.NonResourceURLs {
		if _, found := reviewedPublicEndpoints[endpoint]; !found {
			return false
		}
	}
	return true
}

func anonymousPermissionFinding(assignment rbac.Assignment, permissions []rbac.Permission) domain.Finding {
	scope := "cluster-wide"
	if assignment.Scope == rbac.ScopeNamespace {
		scope = fmt.Sprintf("namespace %q", assignment.Namespace)
	}
	roleValue := assignment.Role.Kind + "/" + assignment.Role.Name
	if assignment.Role.Namespace != "" {
		roleValue = assignment.Role.Kind + "/" + assignment.Role.Namespace + "/" + assignment.Role.Name
	}
	evidence := []domain.Evidence{
		{
			Field:   fmt.Sprintf("subjects[kind=%s,name=%s]", assignment.Subject.Kind, assignment.Subject.Name),
			Value:   assignment.Subject.Kind + "/" + assignment.Subject.Name,
			Message: fmt.Sprintf("anonymous subject %s %q receives %s access", assignment.Subject.Kind, assignment.Subject.Name, scope),
		},
		{Field: "roleRef", Value: roleValue, Message: fmt.Sprintf("binding references %s %q", assignment.Role.Kind, assignment.Role.Name)},
	}
	for index, permission := range permissions {
		evidence = append(evidence, domain.Evidence{
			Field:   fmt.Sprintf("effectivePermissions[index=%d]", index),
			Value:   permission.Canonical(),
			Message: "effective anonymous permission: " + permission.Canonical(),
		})
	}
	return domain.Finding{Severity: anonymousPermissionSeverity(assignment, permissions), Resource: assignment.Binding, Evidence: evidence}
}

func anonymousPermissionSeverity(assignment rbac.Assignment, permissions []rbac.Permission) domain.Severity {
	risk := 0
	for _, permission := range permissions {
		permissionRisk := 20
		switch {
		case permission.IsFullyWildcard():
			permissionRisk = 75
		case highImpactAnonymousPermission(permission):
			permissionRisk = 75
		case len(permission.Resources) > 0 && (permission.HasWildcardVerb() || permission.HasWildcardResource() || permission.HasWildcardAPIGroup()):
			permissionRisk = 55
		case len(permission.Resources) > 0:
			permissionRisk = 40
		}
		if permissionRisk > risk {
			risk = permissionRisk
		}
	}
	if assignment.Scope == rbac.ScopeCluster {
		risk += 10
	}
	switch {
	case risk >= 85:
		return domain.SeverityCritical
	case risk >= 65:
		return domain.SeverityHigh
	case risk >= 40:
		return domain.SeverityMedium
	case risk >= 20:
		return domain.SeverityLow
	default:
		return domain.SeverityInfo
	}
}

func highImpactAnonymousPermission(permission rbac.Permission) bool {
	for _, verb := range permission.Verbs {
		switch strings.ToLower(verb) {
		case "create", "update", "patch", "delete", "deletecollection", "bind", "escalate", "impersonate":
			if len(permission.Resources) > 0 {
				return true
			}
		}
	}
	for _, target := range []struct {
		apiGroup string
		resource string
		verb     string
	}{
		{"", "secrets", "get"},
		{"", "secrets", "list"},
		{"", "secrets", "watch"},
		{"", "pods/exec", "create"},
		{"", "pods/attach", "create"},
		{"", "serviceaccounts/token", "create"},
	} {
		if permission.Allows(target.apiGroup, target.resource, target.verb) {
			return true
		}
	}
	return false
}

func evaluateDefaultServiceAccountAutomount(ctx context.Context, state domain.ClusterState) []domain.Finding {
	accounts := make(map[string]domain.ServiceAccount, len(state.ServiceAccounts))
	for _, account := range state.ServiceAccounts {
		accounts[account.Metadata.Namespace+"\x00"+account.Metadata.Name] = account
	}
	var findings []domain.Finding
	for _, target := range workloadtarget.Targets(state) {
		if ctx.Err() != nil {
			return findings
		}
		serviceAccountName := target.Spec.ServiceAccountName
		if serviceAccountName == "" {
			serviceAccountName = "default"
		}
		if serviceAccountName != "default" {
			continue
		}
		automount, found := effectiveAutomountEvidence(target, accounts[target.Ref.Namespace+"\x00default"])
		if !found {
			continue
		}
		selectionMessage := fmt.Sprintf("%s/%s uses ServiceAccount %q", target.Ref.Kind, target.Ref.Name, serviceAccountName)
		if target.Spec.ServiceAccountName == "" {
			selectionMessage += " through Kubernetes' default ServiceAccount selection"
		}
		findings = append(findings, domain.Finding{Resource: target.Ref, Evidence: []domain.Evidence{
			{Field: target.SpecPath + ".serviceAccountName", Value: serviceAccountName, Message: selectionMessage},
			automount,
		}})
	}
	return findings
}

func effectiveAutomountEvidence(target workloadtarget.Target, account domain.ServiceAccount) (domain.Evidence, bool) {
	if target.Spec.AutomountServiceAccountToken != nil {
		if !*target.Spec.AutomountServiceAccountToken {
			return domain.Evidence{}, false
		}
		return domain.Evidence{
			Field:   target.SpecPath + ".automountServiceAccountToken",
			Value:   "true",
			Message: "workload explicitly enables automatic ServiceAccount API credential mounting",
		}, true
	}
	if account.Metadata.Name != "default" || account.Metadata.Namespace != target.Ref.Namespace {
		return domain.Evidence{}, false
	}
	if account.AutomountServiceAccountToken != nil {
		if !*account.AutomountServiceAccountToken {
			return domain.Evidence{}, false
		}
		return domain.Evidence{
			Field:   fmt.Sprintf("serviceAccount[%q].automountServiceAccountToken", target.Ref.Namespace+"/default"),
			Value:   "true",
			Message: "the collected default ServiceAccount explicitly enables automatic API credential mounting",
		}, true
	}
	return domain.Evidence{
		Field:   "effectiveAutomountServiceAccountToken",
		Value:   "true",
		Message: "workload and collected default ServiceAccount leave automountServiceAccountToken unset; Kubernetes defaults automatic API credential mounting to enabled",
	}, true
}

func evaluateKubeletAnonymousAuthentication(ctx context.Context, state domain.ClusterState) []domain.Finding {
	var findings []domain.Finding
	for _, target := range workloadtarget.Targets(state) {
		if ctx.Err() != nil {
			return findings
		}
		for _, container := range workloadtarget.Containers(target, true) {
			configuration := container.Value.ClusterComponent
			if configuration == nil || configuration.Name != "kubelet" || !strings.EqualFold(configuration.Flags["anonymous-auth"], "true") {
				continue
			}
			findings = append(findings, domain.Finding{Resource: target.Ref, Evidence: []domain.Evidence{{
				Field:   fmt.Sprintf("%s[name=%s].command+args[--anonymous-auth]", container.Field, container.Value.Name),
				Value:   "true",
				Message: fmt.Sprintf("%s %q recognized as kubelet explicitly sets --anonymous-auth=true", container.Display, container.Value.Name),
			}}})
		}
	}
	return findings
}
