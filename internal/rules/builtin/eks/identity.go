package eks

import (
	"context"
	"fmt"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
)

const (
	rule201 = "KSCAN-EKS-201"
	rule202 = "KSCAN-EKS-202"
	rule203 = "KSCAN-EKS-203"
	rule204 = "KSCAN-EKS-204"
	rule205 = "KSCAN-EKS-205"
	rule206 = "KSCAN-EKS-206"
	rule210 = "KSCAN-EKS-210"
	rule211 = "KSCAN-EKS-211"
)

var (
	iamRoleCaps     = []domain.CapabilityID{domain.CapabilityEKSClusterDescribe, domain.CapabilityIAMRoleRead}
	accessEntryCaps = []domain.CapabilityID{domain.CapabilityEKSClusterDescribe, domain.CapabilityEKSAccessEntriesDescribe}
)

func identityRules() []rules.Rule {
	return []rules.Rule{
		newOWASPRule(
			rule201,
			"IAM role for ServiceAccount has wildcard or missing sub trust condition",
			"An IAM role allowing sts:AssumeRoleWithWebIdentity has a trust policy condition with a missing, wildcard, or overly broad subject (sub) or audience (aud) condition, allowing unrelated service accounts or token audiences to assume the role.",
			domain.SeverityHigh,
			owaspK08,
			[]domain.OWASPCategory{owaspK02, owaspK09},
			[]string{"IAMRole"},
			iamRoleCaps,
			"Constrain trust policy conditions to StringEquals on <oidc-issuer-host>:aud=\"sts.amazonaws.com\" and :sub=\"system:serviceaccount:<namespace>:<serviceaccount>\" for the specific workload identity.",
			"Wildcard or missing sub/aud conditions on OIDC role trust allow cross-service-account or cross-audience token replay and lateral movement into cloud IAM roles.",
			nil,
			countIRSAWebIdentityRoles,
			evaluateEKS201,
		),
		newOWASPRule(
			rule202,
			"IAM role trust OIDC provider does not match cluster OIDC issuer",
			"An IAM role's web identity trust principal references an OIDC provider URL that differs from this EKS cluster's configured OIDC issuer, which can enable cross-cluster confused-deputy role assumption.",
			domain.SeverityHigh,
			owaspK08,
			nil,
			[]string{"IAMRole"},
			iamRoleCaps,
			"Align the IAM role trust principal's oidc-provider URL with this cluster's identity.oidc.issuer, or remove cross-cluster trust relationships that are not explicitly intended.",
			"Referencing another cluster's OIDC issuer in a role trusted by workloads can let identities in that cluster assume roles in this environment.",
			nil,
			countOIDCTrustRoles,
			evaluateEKS202,
		),
		newOWASPRule(
			rule203,
			"IAM role allows broad sts:AssumeRole on wildcard resources",
			"An inline or attached IAM policy on an EKS-mapped IAM role allows sts:AssumeRole (or sts:* / *) against wildcard role resources, enabling role-chaining lateral movement to other AWS roles.",
			domain.SeverityMedium,
			owaspK08,
			[]domain.OWASPCategory{owaspK02},
			[]string{"IAMRole"},
			iamRoleCaps,
			"Scope sts:AssumeRole permissions in IAM policies to the exact target role ARNs required by the application, and enforce external-id conditions where appropriate.",
			"Wildcard sts:AssumeRole permissions let a compromised workload identity chain into arbitrary other IAM roles in or across accounts.",
			nil,
			func(state domain.ClusterState) int { return len(identityRoles(state)) },
			evaluateEKS203,
		),
		newOWASPRule(
			rule204,
			"IAM role policy grants wildcard administrative or IAM privileges on all resources",
			"An IAM policy statement on an EKS-mapped role allows Action '*' or 'iam:*' on Resource '*', granting administrative control or full IAM privilege escalation capability.",
			domain.SeverityHigh,
			owaspK08,
			[]domain.OWASPCategory{owaspK02},
			[]string{"IAMRole"},
			iamRoleCaps,
			"Replace wildcard '*' or 'iam:*' policy statements with least-privilege actions scoped to specific resource ARNs, and separate IAM administration roles from workload roles.",
			"iam:* or * on Resource '*' allows a workload role to attach administrator policies or create credentials, escalating to full AWS account compromise.",
			nil,
			func(state domain.ClusterState) int { return len(identityRoles(state)) },
			evaluateEKS204,
		),
		newOWASPRule(
			rule205,
			"Broad resource wildcard in IAM role policy",
			"An IAM policy statement on an EKS-mapped role grants service-level wildcard actions (such as s3:*, secretsmanager:*, or kms:*) on wildcard resources. Statements owned by KSCAN-EKS-204 (iam:* or *) are excluded to avoid duplicate findings.",
			domain.SeverityLow,
			owaspK08,
			[]domain.OWASPCategory{owaspK02},
			[]string{"IAMRole"},
			iamRoleCaps,
			"Scope service permissions to specific API actions and resource ARNs (bucket names, secret names, KMS key ARNs) rather than service:* on all resources.",
			"Service-wide wildcard actions on all resources expand the blast radius of a compromised workload identity beyond its intended data.",
			nil,
			func(state domain.ClusterState) int {
				if state.Cloud.Parameters["reportServiceWildcards"] == "false" {
					return 0
				}
				return len(identityRoles(state))
			},
			evaluateEKS205,
		),
		newOWASPRule(
			rule206,
			"Cluster principal granted system:masters group via access entry",
			"An EKS access entry maps an IAM principal directly into the built-in Kubernetes system:masters group, which bypasses Kubernetes authorization webhooks and RBAC restrictions.",
			domain.SeverityCritical,
			owaspK02,
			nil,
			[]string{"EKSAccessEntry"},
			accessEntryCaps,
			"Remove system:masters from the access entry's kubernetesGroups and grant a scoped ClusterRoleBinding or EKS access policy appropriate to the principal's task.",
			"Members of system:masters bypass RBAC authorization checks, making group-based revocation or audit policy restrictions ineffective.",
			nil,
			accessEntriesChecked,
			evaluateEKS206,
		),
		newOWASPRule(
			rule210,
			"Cluster-wide AWS access policy grants excessive EKS permissions",
			"An EKS access policy association grants AmazonEKSClusterAdminPolicy at cluster scope (High), AmazonEKSAdminViewPolicy at cluster scope (Medium, includes Secrets read), or Admin/Edit policy covering kube-system (Low). These AWS-managed grants are invisible to Kubernetes RBAC API queries.",
			domain.SeverityHigh,
			owaspK02,
			nil,
			[]string{"EKSAccessEntry"},
			accessEntryCaps,
			"Disassociate broad AmazonEKSClusterAdminPolicy or AmazonEKSAdminViewPolicy associations and bind principals to scoped namespace access policies or least-privilege custom ClusterRoles.",
			"EKS access policies are enforced in the AWS authorization path and grant Kubernetes privileges that standard RBAC reviews cannot observe.",
			nil,
			accessEntriesChecked,
			evaluateEKS210,
		),
		newOWASPRule(
			rule211,
			"IAM user (rather than role) principal used in cluster access entries",
			"An EKS access entry maps a direct IAM user ARN as a cluster principal. Preferring IAM roles via IAM Identity Center or role assumption avoids long-lived user credentials and improves session attribution.",
			domain.SeverityLow,
			owaspK09,
			nil,
			[]string{"EKSAccessEntry"},
			accessEntryCaps,
			"Replace direct IAM user access entries with IAM role principals assumed through SSO or role chaining, then delete the user access entry.",
			"Direct IAM user principals rely on long-lived IAM user credentials rather than temporary role sessions for cluster authentication.",
			nil,
			accessEntriesChecked,
			evaluateEKS211,
		),
	}
}

func identityRoles(state domain.ClusterState) []domain.CloudIAMRole {
	identity := identityContext(state)
	if identity == nil {
		return nil
	}
	return identity.Roles
}

func accessEntries(state domain.ClusterState) []domain.EKSAccessEntry {
	identity := identityContext(state)
	if identity == nil {
		return nil
	}
	return identity.AccessEntries
}

func accessEntriesChecked(state domain.ClusterState) int {
	identity := identityContext(state)
	if identity == nil {
		return 0
	}
	n := len(identity.AccessEntries)
	if len(identity.AccessPolicyAssociations) > n {
		n = len(identity.AccessPolicyAssociations)
	}
	return n
}

func isWebIdentityStatement(statement domain.IAMStatement) bool {
	return statement.Effect == "Allow" && containsAction(statement.Actions, "sts:AssumeRoleWithWebIdentity")
}

func roleHasWebIdentity(role domain.CloudIAMRole) bool {
	for _, statement := range role.Trust {
		if isWebIdentityStatement(statement) {
			return true
		}
	}
	return false
}

func countIRSAWebIdentityRoles(state domain.ClusterState) int {
	count := 0
	for _, role := range identityRoles(state) {
		if roleHasWebIdentity(role) {
			count++
		}
	}
	return count
}

func conditionKeyMatches(key, short string) bool {
	key = strings.TrimSpace(key)
	return key == short || strings.HasSuffix(key, ":"+short) || strings.HasSuffix(key, "/"+short)
}

// classifySubValue returns the severity rank contribution: 0 for exact SA or
// non-wildcard scoped subject, 3 (medium) for namespace-scoped wildcard, and
// 4 (high) for unscoped wildcards.
func classifySubValue(value string) int {
	value = strings.TrimSpace(value)
	if value == "*" || value == "system:serviceaccount:*" || value == "system:serviceaccount:*:*" {
		return 4
	}
	if strings.HasPrefix(value, "system:serviceaccount:") {
		parts := strings.Split(value, ":")
		if len(parts) >= 4 {
			ns, sa := parts[2], strings.Join(parts[3:], ":")
			if ns != "" && ns != "*" && !strings.Contains(ns, "*") && sa != "" && sa != "*" && !strings.Contains(sa, "*") {
				return 0
			}
		}
		if len(parts) >= 3 && parts[2] != "" && parts[2] != "*" && !strings.Contains(parts[2], "*") {
			return 3
		}
		return 4
	}
	if strings.Contains(value, "*") {
		return 4
	}
	if value == "" {
		return 4
	}
	return 0
}

func evaluateEKS201(ctx context.Context, state domain.ClusterState) []domain.Finding {
	var findings []domain.Finding
	for _, role := range identityRoles(state) {
		if ctx.Err() != nil {
			return findings
		}
		if !roleHasWebIdentity(role) {
			continue
		}
		worst := 0
		fields := make(map[string][]string)
		messages := make(map[string][]string)
		addIssue := func(rank int, field, value, msg string) {
			if rank > worst {
				worst = rank
			}
			fields[field] = append(fields[field], value)
			messages[field] = append(messages[field], msg)
		}
		for _, statement := range role.Trust {
			if !isWebIdentityStatement(statement) {
				continue
			}
			if containsString(statement.Principals, "*") {
				addIssue(4, "assumeRolePolicyDocument.principal", "*", "Trust statement Principal is the wildcard '*'")
			}
			var subValues []string
			var audValues []string
			subFound, audFound := false, false
			for _, cond := range statement.Conditions {
				if conditionKeyMatches(cond.Key, "sub") {
					subFound = true
					subValues = append(subValues, cond.Values...)
				}
				if conditionKeyMatches(cond.Key, "aud") {
					audFound = true
					audValues = append(audValues, cond.Values...)
				}
			}
			if !subFound || len(subValues) == 0 {
				addIssue(4, "assumeRolePolicyDocument.condition.sub", "missing", "Trust policy lacks a condition restricting the subject (sub) claim")
			} else {
				nonExact := 0
				for _, value := range subValues {
					rank := classifySubValue(value)
					if rank > nonExact {
						nonExact = rank
					}
				}
				if nonExact == 3 {
					addIssue(3, "assumeRolePolicyDocument.condition.sub", joinedSorted(subValues), "sub condition uses a namespace-scoped wildcard: any ServiceAccount in that namespace can assume this role")
				} else if nonExact >= 4 {
					addIssue(4, "assumeRolePolicyDocument.condition.sub", joinedSorted(subValues), "sub condition contains an unscoped wildcard that admits ServiceAccounts across namespaces")
				}
			}
			if !audFound || len(audValues) == 0 {
				addIssue(4, "assumeRolePolicyDocument.condition.aud", "missing", "Trust policy lacks an audience (aud) condition, allowing tokens minted for other audiences to replay")
			} else {
				var wildcardAud []string
				for _, value := range audValues {
					if strings.Contains(value, "*") {
						wildcardAud = append(wildcardAud, value)
					}
				}
				if len(wildcardAud) > 0 {
					addIssue(4, "assumeRolePolicyDocument.condition.aud", joinedSorted(wildcardAud), "aud condition contains a wildcard allowing tokens for other audiences")
				}
			}
		}
		if worst == 0 {
			continue
		}
		severity := domain.SeverityHigh
		if worst == 3 {
			severity = domain.SeverityMedium
		}
		var evidence []domain.Evidence
		for field, values := range fields {
			evidence = append(evidence, domain.Evidence{
				Field:   field,
				Value:   joinedSorted(values),
				Message: strings.Join(sortedUnique(messages[field]), " "),
			})
		}
		ref, label := roleResource(role)
		findings = append(findings, domain.Finding{Resource: ref, ResourceLabel: label, Severity: severity, Evidence: evidence})
	}
	return findings
}

func normalizeOIDCURL(value string) string {
	value = strings.TrimRight(strings.TrimSpace(value), "/")
	value = strings.TrimPrefix(value, "https://")
	value = strings.TrimPrefix(value, "http://")
	return strings.ToLower(value)
}

func oidcProviderURLFromPrincipal(principal string) (string, bool) {
	const marker = "oidc-provider/"
	idx := strings.Index(principal, marker)
	if idx < 0 {
		return "", false
	}
	rest := principal[idx+len(marker):]
	if rest == "" {
		return "", false
	}
	return "https://" + rest, true
}

func roleHasOIDCPrincipal(role domain.CloudIAMRole) bool {
	for _, statement := range role.Trust {
		for _, principal := range statement.Principals {
			if _, ok := oidcProviderURLFromPrincipal(principal); ok {
				return true
			}
		}
	}
	return false
}

func countOIDCTrustRoles(state domain.ClusterState) int {
	count := 0
	for _, role := range identityRoles(state) {
		if roleHasOIDCPrincipal(role) {
			count++
		}
	}
	return count
}

func evaluateEKS202(ctx context.Context, state domain.ClusterState) []domain.Finding {
	eks := eksContext(state)
	if eks == nil || eks.OIDCIssuer == "" {
		return nil
	}
	normIssuer := normalizeOIDCURL(eks.OIDCIssuer)
	var findings []domain.Finding
	for _, role := range identityRoles(state) {
		if ctx.Err() != nil {
			return findings
		}
		var mismatches []string
		for _, statement := range role.Trust {
			if statement.Effect != "Allow" {
				continue
			}
			for _, principal := range statement.Principals {
				providerURL, ok := oidcProviderURLFromPrincipal(principal)
				if !ok {
					continue
				}
				if normalizeOIDCURL(providerURL) != normIssuer {
					mismatches = append(mismatches, providerURL)
				}
			}
		}
		if len(mismatches) == 0 {
			continue
		}
		ref, label := roleResource(role)
		findings = append(findings, domain.Finding{
			Resource:      ref,
			ResourceLabel: label,
			Evidence: []domain.Evidence{
				{Field: "assumeRolePolicyDocument.principal.oidcProvider", Value: joinedSorted(mismatches), Message: "Trust principal references OIDC provider(s) belonging to a different issuer"},
				{Field: "cluster.oidcIssuer", Value: eks.OIDCIssuer, Message: "Expected EKS cluster OIDC issuer URL"},
			},
		})
	}
	return findings
}

func statementMatchesResourceWildcard(statement domain.IAMStatement) (bool, []string) {
	var matched []string
	for _, resource := range statement.Resources {
		resource = strings.TrimSpace(resource)
		if resource == "*" || resource == "arn:aws:iam::*:role/*" || (strings.Contains(resource, "*") && strings.Contains(resource, ":role/")) {
			matched = append(matched, resource)
		}
	}
	return len(matched) > 0, matched
}

func isAdminWildcardStatement(statement domain.IAMStatement) bool {
	if statement.Effect != "Allow" || !containsString(statement.Resources, "*") {
		return false
	}
	return containsAction(statement.Actions, "*", "iam:*")
}

func evaluateEKS203(ctx context.Context, state domain.ClusterState) []domain.Finding {
	var findings []domain.Finding
	for _, role := range identityRoles(state) {
		if ctx.Err() != nil {
			return findings
		}
		var actions, resources []string
		for _, statement := range role.Policies {
			if statement.Effect != "Allow" || !containsAction(statement.Actions, "sts:AssumeRole", "sts:*", "*") {
				continue
			}
			ok, matchedResources := statementMatchesResourceWildcard(statement)
			if !ok {
				continue
			}
			actions = append(actions, statement.Actions...)
			resources = append(resources, matchedResources...)
		}
		if len(actions) == 0 {
			continue
		}
		ref, label := roleResource(role)
		findings = append(findings, domain.Finding{
			Resource:      ref,
			ResourceLabel: label,
			Evidence: []domain.Evidence{
				{Field: "policies.Action", Value: joinedSorted(actions), Message: "Policy statement permits broad role assumption actions"},
				{Field: "policies.Resource", Value: joinedSorted(resources), Message: "Policy statement applies role assumption to wildcard role resources"},
			},
		})
	}
	return findings
}

func evaluateEKS204(ctx context.Context, state domain.ClusterState) []domain.Finding {
	var findings []domain.Finding
	for _, role := range identityRoles(state) {
		if ctx.Err() != nil {
			return findings
		}
		var offendingActions []string
		for _, statement := range role.Policies {
			if !isAdminWildcardStatement(statement) {
				continue
			}
			for _, action := range statement.Actions {
				trimmed := strings.TrimSpace(action)
				if trimmed == "*" || strings.EqualFold(trimmed, "iam:*") {
					offendingActions = append(offendingActions, trimmed)
				}
			}
		}
		if len(offendingActions) == 0 {
			continue
		}
		ref, label := roleResource(role)
		findings = append(findings, domain.Finding{
			Resource:      ref,
			ResourceLabel: label,
			Evidence: []domain.Evidence{
				{Field: "policies.Action", Value: joinedSorted(offendingActions), Message: "Policy statement grants administrative wildcard or full IAM control actions"},
				{Field: "policies.Resource", Value: "*", Message: "Policy statement applies to all AWS resources"},
			},
		})
	}
	return findings
}

func serviceWildcardActions(statement domain.IAMStatement) []string {
	var out []string
	for _, action := range statement.Actions {
		action = strings.TrimSpace(action)
		lower := strings.ToLower(action)
		if strings.HasSuffix(lower, ":*") && lower != "iam:*" {
			out = append(out, action)
		}
	}
	return out
}

func evaluateEKS205(ctx context.Context, state domain.ClusterState) []domain.Finding {
	if state.Cloud.Parameters["reportServiceWildcards"] == "false" {
		return nil
	}
	var findings []domain.Finding
	for _, role := range identityRoles(state) {
		if ctx.Err() != nil {
			return findings
		}
		var actions, resources []string
		for _, statement := range role.Policies {
			if statement.Effect != "Allow" {
				continue
			}
			if isAdminWildcardStatement(statement) {
				// Owned by KSCAN-EKS-204; never duplicate the same statement here.
				continue
			}
			svcActions := serviceWildcardActions(statement)
			if len(svcActions) == 0 {
				continue
			}
			var wildcardResources []string
			for _, resource := range statement.Resources {
				if strings.Contains(resource, "*") {
					wildcardResources = append(wildcardResources, resource)
				}
			}
			if len(wildcardResources) == 0 {
				continue
			}
			actions = append(actions, svcActions...)
			resources = append(resources, wildcardResources...)
		}
		if len(actions) == 0 {
			continue
		}
		ref, label := roleResource(role)
		findings = append(findings, domain.Finding{
			Resource:      ref,
			ResourceLabel: label,
			Evidence: []domain.Evidence{
				{Field: "policies.Action", Value: joinedSorted(actions), Message: "Policy statement grants service-level wildcard actions"},
				{Field: "policies.Resource", Value: joinedSorted(resources), Message: "Policy statement applies service wildcards to wildcard resources"},
			},
		})
	}
	return findings
}

func evaluateEKS206(ctx context.Context, state domain.ClusterState) []domain.Finding {
	var findings []domain.Finding
	for _, entry := range accessEntries(state) {
		if ctx.Err() != nil {
			return findings
		}
		if entry.PrincipalARN == "" || !containsString(entry.KubernetesGroups, "system:masters") {
			continue
		}
		findings = append(findings, domain.Finding{
			Resource:      domain.ResourceReference{APIVersion: "eks.amazonaws.com/v1", Kind: "EKSAccessEntry", Name: entry.PrincipalARN},
			ResourceLabel: shortARNName(entry.PrincipalARN),
			Evidence: []domain.Evidence{
				{Field: "accessEntry.kubernetesGroups", Value: joinedSorted(entry.KubernetesGroups), Message: "Access entry grants membership in the system:masters superuser group, which bypasses Kubernetes authorization webhooks"},
				{Field: "accessEntry.principalArn", Value: entry.PrincipalARN, Message: "IAM principal mapped to system:masters via EKS access entry"},
			},
		})
	}
	return findings
}

func evaluateEKS210(ctx context.Context, state domain.ClusterState) []domain.Finding {
	identity := identityContext(state)
	if identity == nil {
		return nil
	}
	var findings []domain.Finding
	for _, assoc := range identity.AccessPolicyAssociations {
		if ctx.Err() != nil {
			return findings
		}
		if assoc.PrincipalArn == "" || assoc.PolicyArn == "" {
			continue
		}
		var severity domain.Severity
		var reason string
		switch {
		case assoc.ScopeType == "cluster" && strings.HasSuffix(assoc.PolicyArn, "/AmazonEKSClusterAdminPolicy"):
			severity = domain.SeverityHigh
			reason = "Cluster-scoped AmazonEKSClusterAdminPolicy grants full cluster-admin privileges"
		case assoc.ScopeType == "cluster" && strings.HasSuffix(assoc.PolicyArn, "/AmazonEKSAdminViewPolicy"):
			severity = domain.SeverityMedium
			reason = "Cluster-scoped AmazonEKSAdminViewPolicy grants read access including Kubernetes Secrets"
		case strings.HasSuffix(assoc.PolicyArn, "/AmazonEKSAdminPolicy") || strings.HasSuffix(assoc.PolicyArn, "/AmazonEKSEditPolicy"):
			coversKubeSystem := len(assoc.Namespaces) == 0 || containsString(assoc.Namespaces, "kube-system")
			if (assoc.ScopeType == "namespace" || assoc.ScopeType == "") && coversKubeSystem {
				severity = domain.SeverityLow
				reason = "Admin/Edit access policy scope covers kube-system, which permits ConfigMap writes (including aws-auth on ConfigMap-enabled clusters)"
			}
		}
		if severity == "" {
			continue
		}
		namespacesValue := joinedSorted(assoc.Namespaces)
		if len(assoc.Namespaces) == 0 {
			namespacesValue = "<all>"
		}
		findings = append(findings, domain.Finding{
			Resource: domain.ResourceReference{
				APIVersion: "eks.amazonaws.com/v1",
				Kind:       "EKSAccessEntry",
				Name:       assoc.PrincipalArn + "#" + assoc.PolicyArn + "#" + assoc.ScopeType,
			},
			ResourceLabel: shortARNName(assoc.PrincipalArn) + " · " + shortARNName(assoc.PolicyArn),
			Severity:      severity,
			Evidence: []domain.Evidence{
				{Field: "accessPolicy.namespaces", Value: namespacesValue, Message: "Namespaces included in the access policy association scope"},
				{Field: "accessPolicy.policyArn", Value: assoc.PolicyArn, Message: fmt.Sprintf("%s (principal %s)", reason, assoc.PrincipalArn)},
				{Field: "accessPolicy.scopeType", Value: nonEmptyOr(assoc.ScopeType, "namespace"), Message: "Access policy association scope type"},
			},
		})
	}
	return findings
}

func evaluateEKS211(ctx context.Context, state domain.ClusterState) []domain.Finding {
	var findings []domain.Finding
	for _, entry := range accessEntries(state) {
		if ctx.Err() != nil {
			return findings
		}
		arn := entry.PrincipalARN
		if arn == "" || !strings.Contains(arn, ":iam::") || !strings.Contains(arn, ":user/") {
			continue
		}
		findings = append(findings, domain.Finding{
			Resource:      domain.ResourceReference{APIVersion: "eks.amazonaws.com/v1", Kind: "EKSAccessEntry", Name: arn},
			ResourceLabel: shortARNName(arn),
			Evidence: []domain.Evidence{{
				Field:   "accessEntry.principalArn",
				Value:   arn,
				Message: "EKS access entry principal is a direct IAM user rather than an assumable IAM role",
			}},
		})
	}
	return findings
}
