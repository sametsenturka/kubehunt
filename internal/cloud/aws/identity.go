package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"golang.org/x/time/rate"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const (
	maxIAMRolesPerScan = 200
	maxRolePolicies    = 200
)

func (c *Collector) collectIdentity(ctx context.Context, clients *Clients, clusterName string, referencedRoleARNs []string, limiter *rate.Limiter, identity *domain.CloudIdentityContext, gaps *gapSet) {
	podRoleARNs := c.collectPodIdentity(ctx, clients.EKS, clusterName, limiter, identity, gaps)
	c.collectAccessEntries(ctx, clients.EKS, clusterName, limiter, identity, gaps)

	roleARNSet := map[string]struct{}{}
	for _, arn := range referencedRoleARNs {
		if strings.TrimSpace(arn) != "" {
			roleARNSet[strings.TrimSpace(arn)] = struct{}{}
		}
	}
	for _, arn := range podRoleARNs {
		if strings.TrimSpace(arn) != "" {
			roleARNSet[strings.TrimSpace(arn)] = struct{}{}
		}
	}
	roleARNs := make([]string, 0, len(roleARNSet))
	for arn := range roleARNSet {
		roleARNs = append(roleARNs, arn)
	}
	sort.Strings(roleARNs)
	if len(roleARNs) > maxIAMRolesPerScan {
		roleARNs = roleARNs[:maxIAMRolesPerScan]
	}

	if clients.IAM == nil {
		if len(roleARNs) > 0 {
			gaps.add(domain.KindIAMRoles, "iam client not configured")
		}
		return
	}
	for _, roleARN := range roleARNs {
		if err := limiter.Wait(ctx); err != nil {
			gaps.add(domain.KindIAMRoles, formatGapReason("iam role read canceled", err))
			break
		}
		role, err := collectIAMRole(ctx, clients.IAM, roleARN)
		if err != nil {
			gaps.add(domain.KindIAMRoles, formatGapReason("iam:GetRole/policies failed", err))
			continue
		}
		identity.Roles = append(identity.Roles, role)
	}
	sort.Slice(identity.Roles, func(i, j int) bool { return identity.Roles[i].ARN < identity.Roles[j].ARN })
}

func (c *Collector) collectPodIdentity(ctx context.Context, eksClient eksAPI, clusterName string, limiter *rate.Limiter, identity *domain.CloudIdentityContext, _ *gapSet) []string {
	var roleARNs []string
	var nextToken *string
	for page := 0; page < maxListPages; page++ {
		if err := limiter.Wait(ctx); err != nil {
			return roleARNs
		}
		out, err := eksClient.ListPodIdentityAssociations(ctx, &eks.ListPodIdentityAssociationsInput{
			ClusterName: awssdk.String(clusterName),
			NextToken:   nextToken,
		})
		if err != nil || out == nil {
			// Non-fatal and no dedicated gap kind: omit failed summaries.
			return roleARNs
		}
		for _, summary := range out.Associations {
			assoc := domain.PodIdentityAssociation{
				Namespace:      awssdk.ToString(summary.Namespace),
				ServiceAccount: awssdk.ToString(summary.ServiceAccount),
				AssociationID:  awssdk.ToString(summary.AssociationId),
			}
			// ListPodIdentityAssociations returns summaries WITHOUT RoleArn/Tags;
			// DescribePodIdentityAssociation supplies the full association.
			if summary.AssociationId != nil && *summary.AssociationId != "" {
				if err := limiter.Wait(ctx); err == nil {
					full, derr := eksClient.DescribePodIdentityAssociation(ctx, &eks.DescribePodIdentityAssociationInput{
						ClusterName:   awssdk.String(clusterName),
						AssociationId: summary.AssociationId,
					})
					if derr == nil && full != nil && full.Association != nil {
						a := full.Association
						assoc.RoleArn = awssdk.ToString(a.RoleArn)
						assoc.Tags = copyStringMap(a.Tags, false)
						if assoc.Namespace == "" {
							assoc.Namespace = awssdk.ToString(a.Namespace)
						}
						if assoc.ServiceAccount == "" {
							assoc.ServiceAccount = awssdk.ToString(a.ServiceAccount)
						}
						if assoc.AssociationID == "" {
							assoc.AssociationID = awssdk.ToString(a.AssociationId)
						}
					}
				}
			}
			if assoc.RoleArn != "" {
				roleARNs = append(roleARNs, assoc.RoleArn)
			}
			identity.PodIdentityAssociations = append(identity.PodIdentityAssociations, assoc)
		}
		nextToken = out.NextToken
		if nextToken == nil || *nextToken == "" {
			break
		}
	}
	sort.Slice(identity.PodIdentityAssociations, func(i, j int) bool {
		a, b := identity.PodIdentityAssociations[i], identity.PodIdentityAssociations[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.ServiceAccount != b.ServiceAccount {
			return a.ServiceAccount < b.ServiceAccount
		}
		return a.AssociationID < b.AssociationID
	})
	return roleARNs
}

func (c *Collector) collectAccessEntries(ctx context.Context, eksClient eksAPI, clusterName string, limiter *rate.Limiter, identity *domain.CloudIdentityContext, gaps *gapSet) {
	var principals []string
	var nextToken *string
	for page := 0; page < maxListPages; page++ {
		if err := limiter.Wait(ctx); err != nil {
			gaps.add(domain.KindEKSAccessEntries, formatGapReason("eks:ListAccessEntries canceled", err))
			return
		}
		out, err := eksClient.ListAccessEntries(ctx, &eks.ListAccessEntriesInput{
			ClusterName: awssdk.String(clusterName),
			NextToken:   nextToken,
		})
		if err != nil {
			gaps.add(domain.KindEKSAccessEntries, formatGapReason("eks:ListAccessEntries failed", err))
			return
		}
		if out == nil {
			break
		}
		principals = append(principals, out.AccessEntries...)
		nextToken = out.NextToken
		if nextToken == nil || *nextToken == "" {
			break
		}
	}

	for _, principal := range principals {
		if principal == "" {
			continue
		}
		if err := limiter.Wait(ctx); err != nil {
			gaps.add(domain.KindEKSAccessEntries, formatGapReason("eks:DescribeAccessEntry canceled", err))
			break
		}
		out, err := eksClient.DescribeAccessEntry(ctx, &eks.DescribeAccessEntryInput{
			ClusterName:  awssdk.String(clusterName),
			PrincipalArn: awssdk.String(principal),
		})
		if err != nil || out == nil || out.AccessEntry == nil {
			if err == nil {
				err = errors.New("DescribeAccessEntry returned empty access entry")
			}
			gaps.add(domain.KindEKSAccessEntries, formatGapReason("eks:DescribeAccessEntry failed", err))
			continue
		}
		entry := out.AccessEntry
		arn := awssdk.ToString(entry.PrincipalArn)
		if arn == "" {
			arn = principal
		}
		identity.AccessEntries = append(identity.AccessEntries, domain.EKSAccessEntry{
			PrincipalARN:     arn,
			Type:             awssdk.ToString(entry.Type),
			KubernetesGroups: sortedCopyStrings(entry.KubernetesGroups),
		})

		pNext := ""
		for page := 0; page < maxListPages; page++ {
			if err := limiter.Wait(ctx); err != nil {
				gaps.add(domain.KindEKSAccessEntries, formatGapReason("eks:ListAssociatedAccessPolicies canceled", err))
				break
			}
			in := &eks.ListAssociatedAccessPoliciesInput{
				ClusterName:  awssdk.String(clusterName),
				PrincipalArn: awssdk.String(arn),
			}
			if pNext != "" {
				in.NextToken = awssdk.String(pNext)
			}
			polOut, perr := eksClient.ListAssociatedAccessPolicies(ctx, in)
			if perr != nil {
				gaps.add(domain.KindEKSAccessEntries, formatGapReason("eks:ListAssociatedAccessPolicies failed", perr))
				break
			}
			if polOut == nil {
				break
			}
			for _, ap := range polOut.AssociatedAccessPolicies {
				assoc := domain.AccessPolicyAssociation{
					PrincipalArn: arn,
					PolicyArn:    awssdk.ToString(ap.PolicyArn),
					ScopeType:    "cluster",
				}
				if ap.AccessScope != nil {
					if scopeType := strings.ToLower(string(ap.AccessScope.Type)); scopeType != "" {
						assoc.ScopeType = scopeType
					}
					assoc.Namespaces = sortedCopyStrings(ap.AccessScope.Namespaces)
				}
				identity.AccessPolicyAssociations = append(identity.AccessPolicyAssociations, assoc)
			}
			if polOut.NextToken == nil || *polOut.NextToken == "" {
				break
			}
			pNext = *polOut.NextToken
		}
	}
	sort.Slice(identity.AccessEntries, func(i, j int) bool {
		return identity.AccessEntries[i].PrincipalARN < identity.AccessEntries[j].PrincipalARN
	})
	sort.Slice(identity.AccessPolicyAssociations, func(i, j int) bool {
		a, b := identity.AccessPolicyAssociations[i], identity.AccessPolicyAssociations[j]
		if a.PrincipalArn != b.PrincipalArn {
			return a.PrincipalArn < b.PrincipalArn
		}
		return a.PolicyArn < b.PolicyArn
	})
}

func roleNameFromARN(roleARN string) (string, error) {
	idx := strings.Index(roleARN, ":role/")
	if idx < 0 {
		return "", fmt.Errorf("invalid IAM role ARN format")
	}
	rest := roleARN[idx+len(":role/"):]
	name := rest
	if slash := strings.LastIndex(rest, "/"); slash >= 0 {
		name = rest[slash+1:]
	}
	if name == "" {
		return "", fmt.Errorf("IAM role ARN has empty role name")
	}
	return name, nil
}

func collectIAMRole(ctx context.Context, iamClient iamAPI, roleARN string) (domain.CloudIAMRole, error) {
	roleName, err := roleNameFromARN(roleARN)
	if err != nil {
		return domain.CloudIAMRole{}, err
	}
	out, err := iamClient.GetRole(ctx, &iam.GetRoleInput{RoleName: awssdk.String(roleName)})
	if err != nil {
		return domain.CloudIAMRole{}, fmt.Errorf("GetRole: %w", err)
	}
	if out == nil || out.Role == nil {
		return domain.CloudIAMRole{}, errors.New("GetRole returned no role")
	}
	iamRole := out.Role
	resolvedName := awssdk.ToString(iamRole.RoleName)
	if resolvedName == "" {
		resolvedName = roleName
	}
	resolvedARN := awssdk.ToString(iamRole.Arn)
	if resolvedARN == "" {
		resolvedARN = roleARN
	}
	role := domain.CloudIAMRole{
		ARN:    resolvedARN,
		Name:   resolvedName,
		RoleID: awssdk.ToString(iamRole.RoleId),
	}

	if doc := strings.TrimSpace(awssdk.ToString(iamRole.AssumeRolePolicyDocument)); doc != "" {
		stmts, err := parseIAMPolicyDocument(doc, "")
		if err != nil {
			return domain.CloudIAMRole{}, fmt.Errorf("parse AssumeRolePolicyDocument: %w", err)
		}
		role.Trust = stmts
	}

	// Inline policies.
	marker := ""
	policyCount := 0
	for page := 0; page < maxListPages; page++ {
		in := &iam.ListRolePoliciesInput{RoleName: awssdk.String(roleName)}
		if marker != "" {
			in.Marker = awssdk.String(marker)
		}
		lout, err := iamClient.ListRolePolicies(ctx, in)
		if err != nil {
			return domain.CloudIAMRole{}, fmt.Errorf("ListRolePolicies: %w", err)
		}
		if lout == nil {
			break
		}
		for _, polName := range lout.PolicyNames {
			if policyCount >= maxRolePolicies {
				break
			}
			policyCount++
			gout, err := iamClient.GetRolePolicy(ctx, &iam.GetRolePolicyInput{
				RoleName:   awssdk.String(roleName),
				PolicyName: awssdk.String(polName),
			})
			if err != nil || gout == nil {
				if err == nil {
					err = errors.New("GetRolePolicy returned empty response")
				}
				return domain.CloudIAMRole{}, fmt.Errorf("GetRolePolicy: %w", err)
			}
			stmts, err := parseIAMPolicyDocument(awssdk.ToString(gout.PolicyDocument), polName)
			if err != nil {
				return domain.CloudIAMRole{}, fmt.Errorf("parse inline policy %s: %w", polName, err)
			}
			role.Policies = append(role.Policies, stmts...)
		}
		if !lout.IsTruncated || lout.Marker == nil || *lout.Marker == "" {
			break
		}
		marker = *lout.Marker
	}

	// Attached managed policies — always resolve GetPolicy DefaultVersionId.
	marker = ""
	for page := 0; page < maxListPages; page++ {
		in := &iam.ListAttachedRolePoliciesInput{RoleName: awssdk.String(roleName)}
		if marker != "" {
			in.Marker = awssdk.String(marker)
		}
		lout, err := iamClient.ListAttachedRolePolicies(ctx, in)
		if err != nil {
			return domain.CloudIAMRole{}, fmt.Errorf("ListAttachedRolePolicies: %w", err)
		}
		if lout == nil {
			break
		}
		for _, attached := range lout.AttachedPolicies {
			if policyCount >= maxRolePolicies {
				break
			}
			policyCount++
			polARN := awssdk.ToString(attached.PolicyArn)
			if polARN == "" {
				continue
			}
			pout, err := iamClient.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: awssdk.String(polARN)})
			if err != nil || pout == nil || pout.Policy == nil {
				if err == nil {
					err = errors.New("GetPolicy returned empty policy")
				}
				return domain.CloudIAMRole{}, fmt.Errorf("GetPolicy: %w", err)
			}
			defaultVersion := awssdk.ToString(pout.Policy.DefaultVersionId)
			if defaultVersion == "" {
				return domain.CloudIAMRole{}, fmt.Errorf("GetPolicy returned empty DefaultVersionId for policy %s", polARN)
			}
			vout, err := iamClient.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{
				PolicyArn: awssdk.String(polARN),
				VersionId: awssdk.String(defaultVersion),
			})
			if err != nil || vout == nil || vout.PolicyVersion == nil {
				if err == nil {
					err = errors.New("GetPolicyVersion returned empty policy version")
				}
				return domain.CloudIAMRole{}, fmt.Errorf("GetPolicyVersion: %w", err)
			}
			stmts, err := parseIAMPolicyDocument(awssdk.ToString(vout.PolicyVersion.Document), polARN)
			if err != nil {
				return domain.CloudIAMRole{}, fmt.Errorf("parse managed policy %s: %w", polARN, err)
			}
			role.Policies = append(role.Policies, stmts...)
		}
		if !lout.IsTruncated || lout.Marker == nil || *lout.Marker == "" {
			break
		}
		marker = *lout.Marker
	}

	sortIAMStatements(role.Trust)
	sortIAMStatements(role.Policies)
	return role, nil
}

func sortIAMStatements(stmts []domain.IAMStatement) {
	sort.Slice(stmts, func(i, j int) bool {
		a, b := stmts[i], stmts[j]
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.Effect != b.Effect {
			return a.Effect < b.Effect
		}
		if strings.Join(a.Actions, ",") != strings.Join(b.Actions, ",") {
			return strings.Join(a.Actions, ",") < strings.Join(b.Actions, ",")
		}
		return strings.Join(a.Resources, ",") < strings.Join(b.Resources, ",")
	})
}

type policyDocumentJSON struct {
	Statement json.RawMessage `json:"Statement"`
}

type policyStatementJSON struct {
	Effect    string                     `json:"Effect"`
	Action    json.RawMessage            `json:"Action"`
	NotAction json.RawMessage            `json:"NotAction"`
	Resource  json.RawMessage            `json:"Resource"`
	Principal json.RawMessage            `json:"Principal"`
	Condition map[string]json.RawMessage `json:"Condition"`
}

func decodePolicyDocumentJSON(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	candidates := []string{trimmed}
	if dec, err := url.PathUnescape(trimmed); err == nil {
		candidates = append(candidates, dec)
	}
	if dec, err := url.QueryUnescape(trimmed); err == nil {
		candidates = append(candidates, dec)
	}
	for _, candidate := range candidates {
		b := []byte(candidate)
		if json.Valid(b) && len(bytes.TrimSpace(b)) > 0 && bytes.TrimSpace(b)[0] == '{' {
			return b, nil
		}
	}
	return nil, errors.New("policy document is not valid URL-encoded JSON")
}

func parseIAMPolicyDocument(raw, source string) ([]domain.IAMStatement, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("empty policy document")
	}
	docBytes, err := decodePolicyDocumentJSON(raw)
	if err != nil {
		return nil, err
	}
	var doc policyDocumentJSON
	if err := json.Unmarshal(docBytes, &doc); err != nil {
		return nil, errors.New("policy document JSON unmarshal failed")
	}
	statementRaw := bytes.TrimSpace(doc.Statement)
	if len(statementRaw) == 0 {
		return nil, nil
	}
	var rawStatements []json.RawMessage
	if statementRaw[0] == '[' {
		if err := json.Unmarshal(statementRaw, &rawStatements); err != nil {
			return nil, errors.New("policy Statement array unmarshal failed")
		}
	} else {
		rawStatements = []json.RawMessage{statementRaw}
	}

	var out []domain.IAMStatement
	for _, rs := range rawStatements {
		var sj policyStatementJSON
		if err := json.Unmarshal(rs, &sj); err != nil {
			return nil, errors.New("policy statement unmarshal failed")
		}
		stmt := domain.IAMStatement{
			Effect:    sj.Effect,
			Actions:   stringListFromJSON(sj.Action),
			Resources: stringListFromJSON(sj.Resource),
			Source:    source,
		}
		if len(stmt.Actions) == 0 && len(sj.NotAction) > 0 {
			// Preserve NotAction visibility as negated action strings without dropping intent.
			for _, a := range stringListFromJSON(sj.NotAction) {
				stmt.Actions = append(stmt.Actions, "NotAction:"+a)
			}
		}
		stmt.Principals = principalsFromJSON(sj.Principal)
		stmt.Conditions = conditionsFromJSON(sj.Condition)
		out = append(out, stmt)
	}
	return out, nil
}

func stringListFromJSON(raw json.RawMessage) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err == nil {
		return []string{single}
	}
	var list []any
	if err := json.Unmarshal(trimmed, &list); err == nil {
		vals := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := scalarToString(item); ok {
				vals = append(vals, s)
			}
		}
		return dedupSortedStrings(vals)
	}
	return nil
}

func scalarToString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case bool:
		return strconv.FormatBool(t), true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case json.Number:
		return t.String(), true
	default:
		return "", false
	}
}

func principalsFromJSON(raw json.RawMessage) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err == nil {
		return []string{single}
	}
	var byType map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &byType); err == nil {
		keys := make([]string, 0, len(byType))
		for k := range byType {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var vals []string
		for _, k := range keys {
			vals = append(vals, stringListFromJSON(byType[k])...)
		}
		return dedupSortedStrings(vals)
	}
	return nil
}

// conditionsFromJSON converts an IAM Condition block into IAMCondition entries.
// Convention: IAMCondition.Key stores the FULL original IAM condition key string
// verbatim (e.g. "oidc.eks.eu-north-1.amazonaws.com/id/XXXX:sub" or "aws:PrincipalArn").
// Rule code must match condition keys with strings.HasSuffix(cond.Key, ":sub") or
// strings.HasSuffix(cond.Key, ":aud") / strings.HasSuffix(cond.Key, "/sub") — never
// expect only the bare suffix "sub". Keys like "aws:PrincipalArn" have no port suffix.
func conditionsFromJSON(cond map[string]json.RawMessage) []domain.IAMCondition {
	if len(cond) == 0 {
		return nil
	}
	operators := make([]string, 0, len(cond))
	for op := range cond {
		operators = append(operators, op)
	}
	sort.Strings(operators)

	var out []domain.IAMCondition
	for _, op := range operators {
		var kv map[string]json.RawMessage
		if err := json.Unmarshal(cond[op], &kv); err != nil {
			continue
		}
		keys := make([]string, 0, len(kv))
		for k := range kv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = append(out, domain.IAMCondition{
				Operator: op,
				Key:      k,
				Values:   stringListFromJSON(kv[k]),
			})
		}
	}
	return out
}
