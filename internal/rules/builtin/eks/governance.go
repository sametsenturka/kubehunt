package eks

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
)

const (
	rule601 = "KSCAN-EKS-601"
	rule602 = "KSCAN-EKS-602"
	rule603 = "KSCAN-EKS-603"
	rule604 = "KSCAN-EKS-604"
)

func governanceRules() []rules.Rule {
	clusterCaps := []domain.CapabilityID{domain.CapabilityEKSClusterDescribe}
	rbacCaps := []domain.CapabilityID{
		domain.CapabilityEKSClusterDescribe,
		domain.CapabilityRolesList,
		domain.CapabilityRoleBindingsList,
		domain.CapabilityClusterRolesList,
		domain.CapabilityClusterRoleBindingsList,
	}
	return []rules.Rule{
		newCloudRule(
			rule601,
			"EKS cluster lacks required ownership/environment tags",
			"EKS cluster tags do not contain at least one non-aws: tag key (Security Hub EKS.6 default), or are missing keys listed in the requiredTagKeys parameter. This is a governance/ownership hygiene signal.",
			domain.SeverityInfo,
			"governance",
			[]string{"EKSCluster"},
			clusterCaps,
			"Tag the EKS cluster with ownership, environment, and cost-center tags (excluding reserved aws: keys), and configure requiredTagKeys for organization-specific mandatory tags.",
			[]string{"security-hub:EKS.6"},
			func(domain.ClusterState) int { return 1 },
			evaluateEKS601,
		),
		newOWASPRule(
			rule602,
			"EKS cluster authentication mode uses legacy aws-auth ConfigMap",
			"The EKS accessConfig.authenticationMode is CONFIG_MAP, which relies on the unaudited aws-auth ConfigMap rather than EKS API access entries for IAM principal mappings.",
			domain.SeverityLow,
			owaspK09,
			nil,
			[]string{"EKSCluster"},
			clusterCaps,
			"Migrate aws-auth IAM mappings to EKS access entries and switch authenticationMode to API after verifying all existing principals work through access entries.",
			"Legacy aws-auth ConfigMap authentication mode lacks the auditability, IAM policy validation, and API-native lifecycle of EKS access entries.",
			nil,
			func(domain.ClusterState) int { return 1 },
			evaluateEKS602,
		),
		newCloudRule(
			rule603,
			"EKS hybrid authentication mode or bootstrap creator admin access",
			"Context-only informational finding: reports when authenticationMode is API_AND_CONFIG_MAP (both access entries and aws-auth ConfigMap active) or bootstrapClusterCreatorAdminPermissions is enabled.",
			domain.SeverityInfo,
			"identity",
			[]string{"EKSCluster"},
			clusterCaps,
			"Once migrations are complete, prefer authenticationMode=API. Review whether the original cluster creator IAM principal still requires cluster-admin permissions and disable bootstrap creator admin if not needed.",
			nil,
			func(domain.ClusterState) int { return 1 },
			evaluateEKS603,
		),
		newOWASPRule(
			rule604,
			"Non-system RBAC subject can write kube-system ConfigMaps while ConfigMap auth is enabled",
			"While EKS authenticationMode is CONFIG_MAP or API_AND_CONFIG_MAP, non-system Kubernetes subjects bound to Roles or ClusterRoles that allow create/update/patch on configmaps in kube-system can modify the aws-auth ConfigMap to escalate privileges.",
			domain.SeverityMedium,
			owaspK02,
			nil,
			[]string{"RoleBinding", "ClusterRoleBinding"},
			rbacCaps,
			"Restrict RBAC permissions to write ConfigMaps in kube-system so only trusted cluster administrators can do so, and migrate authenticationMode to API so aws-auth is no longer authoritative.",
			"Write access to kube-system ConfigMaps on ConfigMap-authenticated EKS clusters allows indirect modification of aws-auth identity mappings.",
			nil,
			checkedEKS604,
			evaluateEKS604,
		),
	}
}

func configMapAuthMode(mode string) bool {
	return mode == "CONFIG_MAP" || mode == "API_AND_CONFIG_MAP"
}

func evaluateEKS601(_ context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil {
		return nil
	}
	nonSystemCount := 0
	for key := range eks.Tags {
		if !strings.HasPrefix(key, "aws:") {
			nonSystemCount++
		}
	}
	var requiredKeys []string
	if param := state.Cloud.Parameters["requiredTagKeys"]; strings.TrimSpace(param) != "" {
		for _, part := range strings.Split(param, ",") {
			key := strings.TrimSpace(part)
			if key != "" {
				requiredKeys = append(requiredKeys, key)
			}
		}
	}
	var missing []string
	for _, key := range sortedUnique(requiredKeys) {
		if value, ok := eks.Tags[key]; !ok || strings.TrimSpace(value) == "" {
			missing = append(missing, key)
		}
	}
	failed := false
	var message string
	if len(requiredKeys) > 0 {
		failed = len(missing) > 0
		message = "Cluster tags are missing one or more requiredTagKeys configured by policy"
	} else {
		failed = nonSystemCount == 0
		message = "Cluster has no non-system (non aws:-prefixed) ownership tags"
	}
	if !failed {
		return nil
	}
	missingValue := joinedSorted(missing)
	if len(missing) == 0 {
		missingValue = "<none>"
	}
	return []domain.Finding{clusterFinding(state, []domain.Evidence{
		{Field: "tags.missingRequiredKeys", Value: missingValue, Message: message},
		{Field: "tags.nonSystemTagCount", Value: strconv.Itoa(nonSystemCount), Message: "Number of cluster tag keys that do not start with the reserved aws: prefix"},
	})}
}

func evaluateEKS602(_ context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil || eks.AuthenticationMode != "CONFIG_MAP" {
		return nil
	}
	return []domain.Finding{clusterFinding(state, []domain.Evidence{{
		Field:   "accessConfig.authenticationMode",
		Value:   eks.AuthenticationMode,
		Message: "Authentication relies solely on the legacy aws-auth ConfigMap instead of EKS API access entries",
	}})}
}

func evaluateEKS603(_ context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil {
		return nil
	}
	hybrid := eks.AuthenticationMode == "API_AND_CONFIG_MAP"
	if !hybrid && !eks.BootstrapCreatorAdmin {
		return nil
	}
	var details []string
	if hybrid {
		details = append(details, "hybrid API_AND_CONFIG_MAP mode means aws-auth ConfigMap entries still authorize principals alongside access entries")
	}
	if eks.BootstrapCreatorAdmin {
		details = append(details, "bootstrap cluster creator retains admin permissions (bootstrapClusterCreatorAdminPermissions=true)")
	}
	return []domain.Finding{clusterFinding(state, []domain.Evidence{
		{Field: "accessConfig.authenticationMode", Value: nonEmptyOr(eks.AuthenticationMode, "<none>"), Message: strings.Join(details, "; ")},
		{Field: "accessConfig.bootstrapClusterCreatorAdminPermissions", Value: strconv.FormatBool(eks.BootstrapCreatorAdmin), Message: "Whether bootstrap cluster creator admin permissions remain enabled"},
	})}
}

func checkedEKS604(state domain.ClusterState) int {
	eks := eksContext(state)
	if eks == nil || !configMapAuthMode(eks.AuthenticationMode) {
		return 0
	}
	count := 0
	for _, rb := range state.RoleBindings {
		if rb.Metadata.Namespace == "kube-system" {
			count++
		}
	}
	count += len(state.ClusterRoleBindings)
	return count
}

func policyRuleAllowsConfigMapWrite(rule domain.PolicyRule) bool {
	apiGroups := rule.APIGroups
	if len(apiGroups) == 0 {
		apiGroups = []string{""}
	}
	groupMatch := containsString(apiGroups, "") || containsString(apiGroups, "*")
	if !groupMatch {
		return false
	}
	resourceMatch := containsString(rule.Resources, "configmaps") || containsString(rule.Resources, "*")
	if !resourceMatch {
		return false
	}
	if len(rule.ResourceNames) > 0 && !containsString(rule.ResourceNames, "*") && !containsString(rule.ResourceNames, "aws-auth") {
		return false
	}
	return containsAction(rule.Verbs, "create", "update", "patch", "*")
}

func roleGrantsConfigMapWrite(role domain.Role) bool {
	for _, rule := range role.Rules {
		if policyRuleAllowsConfigMapWrite(rule) {
			return true
		}
	}
	return false
}

func nonSystemSubjects(subjects []domain.Subject) []string {
	var out []string
	for _, subject := range subjects {
		if strings.HasPrefix(subject.Name, "system:") || subject.Name == "" {
			continue
		}
		label := subject.Kind + ":" + subject.Name
		if subject.Kind == "ServiceAccount" && subject.Namespace != "" {
			label = subject.Kind + ":" + subject.Namespace + ":" + subject.Name
		}
		out = append(out, label)
	}
	return sortedUnique(out)
}

func evaluateEKS604(ctx context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil || !configMapAuthMode(eks.AuthenticationMode) {
		return nil
	}
	rolesByNS := make(map[string]domain.Role, len(state.Roles))
	for _, role := range state.Roles {
		rolesByNS[role.Metadata.Namespace+"\x00"+role.Metadata.Name] = role
	}
	clusterRoles := make(map[string]domain.Role, len(state.ClusterRoles))
	for _, role := range state.ClusterRoles {
		clusterRoles[role.Metadata.Name] = role
	}

	var findings []domain.Finding
	for _, binding := range state.RoleBindings {
		if ctx.Err() != nil {
			return findings
		}
		if binding.Metadata.Namespace != "kube-system" || binding.Metadata.Name == "" {
			continue
		}
		var role domain.Role
		var found bool
		switch binding.RoleRef.Kind {
		case "Role", "":
			role, found = rolesByNS[binding.Metadata.Namespace+"\x00"+binding.RoleRef.Name]
		case "ClusterRole":
			role, found = clusterRoles[binding.RoleRef.Name]
		}
		if !found || !roleGrantsConfigMapWrite(role) {
			continue
		}
		subjects := nonSystemSubjects(binding.Subjects)
		if len(subjects) == 0 {
			continue
		}
		findings = append(findings, domain.Finding{
			Resource: domain.ResourceReference{
				APIVersion: "rbac.authorization.k8s.io/v1",
				Kind:       "RoleBinding",
				Namespace:  binding.Metadata.Namespace,
				Name:       binding.Metadata.Name,
				UID:        binding.Metadata.UID,
			},
			ResourceLabel: binding.Metadata.Name,
			Evidence: []domain.Evidence{
				{Field: "accessConfig.authenticationMode", Value: eks.AuthenticationMode, Message: "EKS authentication mode includes aws-auth ConfigMap authorization"},
				{Field: "rbac.roleRef", Value: nonEmptyOr(binding.RoleRef.Kind, "Role") + "/" + binding.RoleRef.Name, Message: fmt.Sprintf("Role bound in kube-system allows create/update/patch on configmaps (%d verb rules checked)", len(role.Rules))},
				{Field: "rbac.subjects", Value: strings.Join(subjects, ", "), Message: "Non-system subjects that can write kube-system ConfigMaps through this binding"},
			},
		})
	}
	for _, binding := range state.ClusterRoleBindings {
		if ctx.Err() != nil {
			return findings
		}
		if binding.Metadata.Name == "" || binding.RoleRef.Kind != "ClusterRole" {
			continue
		}
		role, found := clusterRoles[binding.RoleRef.Name]
		if !found || !roleGrantsConfigMapWrite(role) {
			continue
		}
		subjects := nonSystemSubjects(binding.Subjects)
		if len(subjects) == 0 {
			continue
		}
		findings = append(findings, domain.Finding{
			Resource: domain.ResourceReference{
				APIVersion: "rbac.authorization.k8s.io/v1",
				Kind:       "ClusterRoleBinding",
				Name:       binding.Metadata.Name,
				UID:        binding.Metadata.UID,
			},
			ResourceLabel: binding.Metadata.Name,
			Evidence: []domain.Evidence{
				{Field: "accessConfig.authenticationMode", Value: eks.AuthenticationMode, Message: "EKS authentication mode includes aws-auth ConfigMap authorization"},
				{Field: "rbac.roleRef", Value: "ClusterRole/" + binding.RoleRef.Name, Message: "ClusterRole bound cluster-wide (including kube-system) allows create/update/patch on configmaps"},
				{Field: "rbac.subjects", Value: strings.Join(subjects, ", "), Message: "Non-system subjects that can write kube-system ConfigMaps through this binding"},
			},
		})
	}
	return findings
}
