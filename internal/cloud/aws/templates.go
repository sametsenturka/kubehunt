package aws

import (
	"fmt"
	"strings"
)

// ReadOnlyIAMPolicyJSON returns the exact read-only EKS scanner IAM policy from
// standard 02 §2.6. Contains zero write actions and never uses Action: "*".
// (EC2 and ELB Describe* actions do not support resource-level ARNs so Resource
// is "*" for those statement groups — an AWS constraint, not a wildcard write.)
func ReadOnlyIAMPolicyJSON() string {
	return `{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EKSClusterRead",
      "Effect": "Allow",
      "Action": [
        "eks:DescribeCluster",
        "eks:ListNodegroups",
        "eks:DescribeNodegroup",
        "eks:ListAddons",
        "eks:DescribeAddon",
        "eks:ListFargateProfiles",
        "eks:DescribeFargateProfile",
        "eks:ListAccessEntries",
        "eks:DescribeAccessEntry",
        "eks:ListAssociatedAccessPolicies",
        "eks:ListPodIdentityAssociations",
        "eks:DescribePodIdentityAssociation",
        "eks:ListIdentityProviderConfigs",
        "eks:DescribeIdentityProviderConfig",
        "eks:ListInsights",
        "eks:DescribeInsight"
      ],
      "Resource": ["arn:aws:eks:*:*:cluster/*", "arn:aws:eks:*:*:nodegroup/*", "arn:aws:eks:*:*:addon/*", "arn:aws:eks:*:*:access-entry/*", "arn:aws:eks:*:*:fargateprofile/*", "arn:aws:eks:*:*:podidentityassociation/*"]
    },
    {
      "Sid": "EKSAccountCatalogRead",
      "Effect": "Allow",
      "Action": [
        "eks:ListClusters",
        "eks:ListAccessPolicies",
        "eks:DescribeClusterVersions",
        "eks:DescribeAddonVersions"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EC2NetworkAndTemplateRead",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSecurityGroupRules",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeLaunchTemplateVersions",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeRules",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTags"
      ],
      "Resource": "*"
    },
    {
      "Sid": "KMSKeyMetadataRead",
      "Effect": "Allow",
      "Action": ["kms:DescribeKey", "kms:GetKeyRotationStatus"],
      "Resource": "*"
    },
    {
      "Sid": "IAMTrustMetadataRead",
      "Effect": "Allow",
      "Action": [
        "iam:GetRole",
        "iam:ListRolePolicies",
        "iam:GetRolePolicy",
        "iam:ListAttachedRolePolicies",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:GetOpenIDConnectProvider",
        "iam:ListOpenIDConnectProviders",
        "iam:ListAccountAliases"
      ],
      "Resource": "*"
    }
  ]
}
`
}

// ReadOnlyClusterRoleYAML is the canonical kubehunt-readonly manifest from
// standard 03 §1.2 (Namespace, ClusterRole with 19 resource kinds and get,list
// verbs only — NO secrets — plus ClusterRoleBinding to group kubehunt:readers).
const ReadOnlyClusterRoleYAML = `apiVersion: v1
kind: Namespace
metadata:
  name: kubehunt-system
  labels:
    app.kubernetes.io/name: kubehunt
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: kubehunt-readonly
  labels:
    app.kubernetes.io/name: kubehunt
rules:
  - apiGroups: [""]
    resources: ["namespaces", "pods", "services", "serviceaccounts"]
    verbs: ["get", "list"]
  - apiGroups: ["apps"]
    resources: ["deployments", "statefulsets", "daemonsets", "replicasets"]
    verbs: ["get", "list"]
  - apiGroups: ["batch"]
    resources: ["jobs", "cronjobs"]
    verbs: ["get", "list"]
  - apiGroups: ["networking.k8s.io"]
    resources: ["ingresses", "networkpolicies"]
    verbs: ["get", "list"]
  - apiGroups: ["rbac.authorization.k8s.io"]
    resources: ["roles", "clusterroles", "rolebindings", "clusterrolebindings"]
    verbs: ["get", "list"]
  - apiGroups: ["admissionregistration.k8s.io"]
    resources:
      - "validatingadmissionpolicies"
      - "validatingadmissionpolicybindings"
      - "validatingwebhookconfigurations"
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: kubehunt-readonly-readers
  labels:
    app.kubernetes.io/name: kubehunt
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: kubehunt-readonly
subjects:
  - kind: Group
    apiGroup: rbac.authorization.k8s.io
    name: kubehunt:readers
`

// ScannerClusterRoleYAML renders ReadOnlyClusterRoleYAML with a custom group
// subject (defaults to kubehunt:readers when group is empty).
func ScannerClusterRoleYAML(group string) string {
	group = strings.TrimSpace(group)
	if group == "" || group == "kubehunt:readers" {
		return ReadOnlyClusterRoleYAML
	}
	quoted := "'" + strings.ReplaceAll(group, "'", "''") + "'"
	return strings.Replace(ReadOnlyClusterRoleYAML, "    name: kubehunt:readers\n", "    name: "+quoted+"\n", 1)
}

// AccessEntryCommand returns a display-only AWS CLI command for onboarding UI
// copy blocks. KubeHunt never executes it.
func AccessEntryCommand(cluster, region, principalARN, group string) string {
	if strings.TrimSpace(group) == "" {
		group = "kubehunt:readers"
	}
	return fmt.Sprintf(
		"aws eks create-access-entry --cluster-name %s --region %s --principal-arn %s --type STANDARD --kubernetes-groups %s",
		cliArg(cluster), cliArg(region), cliArg(principalARN), cliArg(group),
	)
}

func cliArg(s string) string {
	if s == "" {
		return "''"
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
			continue
		case strings.ContainsRune("._:/@+=,-", r):
			continue
		default:
			return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
		}
	}
	return s
}
