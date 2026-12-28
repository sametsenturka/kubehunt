package domain

// Cloud context capability IDs. A capability maps to a synthetic ResourceKind
// in engine.capabilityKinds so engine.assess marks a rule not_assessed when the
// cloud API read it depends on failed or was not permitted.
const (
	CapabilityEKSClusterDescribe         CapabilityID = "aws.eks.cluster.describe"
	CapabilityEKSNodegroupsDescribe      CapabilityID = "aws.eks.nodegroups.describe"
	CapabilityEKSAddonsDescribe          CapabilityID = "aws.eks.addons.describe"
	CapabilityEKSInsightsList            CapabilityID = "aws.eks.insights.list"
	CapabilityEKSClusterVersionsDescribe CapabilityID = "aws.eks.clusterversions.describe"
	CapabilityEKSAccessEntriesDescribe   CapabilityID = "aws.eks.accessentries.describe"
	CapabilityEC2SecurityGroupsDescribe  CapabilityID = "aws.ec2.securitygroups.describe"
	CapabilityEC2LaunchTemplatesDescribe CapabilityID = "aws.ec2.launchtemplates.describe"
	CapabilityELBDescribe                CapabilityID = "aws.elb.loadbalancers.describe"
	CapabilityIAMRoleRead                CapabilityID = "aws.iam.roles.read"
	CapabilityKMSDescribe                CapabilityID = "aws.kms.keys.describe"
)

// Synthetic ResourceKind keys for cloud collection gaps. They are never part
// of InventoryKinds, which holds Kubernetes API resources only.
const (
	KindEKSClusterSpec     ResourceKind = "Cloud/EKSClusterSpec"
	KindEKSNodegroups      ResourceKind = "Cloud/EKSNodegroups"
	KindEKSAddons          ResourceKind = "Cloud/EKSAddons"
	KindEKSInsights        ResourceKind = "Cloud/EKSInsights"
	KindEKSClusterVersions ResourceKind = "Cloud/EKSClusterVersions"
	KindEKSAccessEntries   ResourceKind = "Cloud/EKSAccessEntries"
	KindEC2SecurityGroups  ResourceKind = "Cloud/EC2SecurityGroups"
	KindEC2LaunchTemplates ResourceKind = "Cloud/EC2LaunchTemplates"
	KindCloudLoadBalancers ResourceKind = "Cloud/LoadBalancers"
	KindIAMRoles           ResourceKind = "Cloud/IAMRoles"
	KindKMSKeys            ResourceKind = "Cloud/KMSKeys"
)

// CloudState is the normalized, read-only cloud control-plane snapshot taken
// during one scan. Cloud rules read only this value and never call cloud APIs.
type CloudState struct {
	Provider       string `json:"provider"`
	Platform       string `json:"platform"`
	NativeID       string `json:"nativeId"`
	DisplayName    string `json:"displayName"`
	ScopeID        string `json:"scopeId"`
	ScopeName      string `json:"scopeName,omitempty"`
	Region         string `json:"region"`
	LocationKind   string `json:"locationKind,omitempty"`
	CreatedAt      string `json:"createdAt,omitempty"`
	CloudAccountID int64  `json:"cloudAccountId,omitempty"`

	EKS      *EKSContext             `json:"eks,omitempty"`
	Network  *CloudNetworkContext    `json:"network,omitempty"`
	Identity *CloudIdentityContext   `json:"identity,omitempty"`
	External []ExternalPostureSource `json:"external,omitempty"`

	Parameters map[string]string    `json:"parameters,omitempty"`
	Gaps       []CloudCollectionGap `json:"gaps,omitempty"`
}

type CloudCollectionGap struct {
	Kind     ResourceKind `json:"kind"`
	Provider string       `json:"provider"`
	Reason   string       `json:"reason"`
	Impact   string       `json:"impact"` // blocking | partial
}

type ExternalPostureSource struct {
	Source  string `json:"source"`
	Enabled bool   `json:"enabled"`
	Detail  string `json:"detail,omitempty"`
}

// EKSContext holds normalized Amazon EKS DescribeCluster, node group, addon and
// version catalog facts.
type EKSContext struct {
	Status                 string            `json:"status"`
	KubernetesVersion      string            `json:"kubernetesVersion"`
	PlatformVersion        string            `json:"platformVersion,omitempty"`
	EndpointPublicAccess   bool              `json:"endpointPublicAccess"`
	EndpointPrivateAccess  bool              `json:"endpointPrivateAccess"`
	PublicAccessCidrs      []string          `json:"publicAccessCidrs"`
	VPCID                  string            `json:"vpcId,omitempty"`
	SubnetIDs              []string          `json:"subnetIds,omitempty"`
	SecurityGroupIDs       []string          `json:"securityGroupIds,omitempty"`
	ClusterSecurityGroupID string            `json:"clusterSecurityGroupId,omitempty"`
	EncryptionKeyARNs      []string          `json:"encryptionKeyArns,omitempty"`
	KMSKeys                []CloudKMSKey     `json:"kmsKeys,omitempty"`
	Logs                   map[string]bool   `json:"logs,omitempty"`
	AuthenticationMode     string            `json:"authenticationMode"`
	BootstrapCreatorAdmin  bool              `json:"bootstrapCreatorAdmin"`
	OIDCIssuer             string            `json:"oidcIssuer,omitempty"`
	IPFamily               string            `json:"ipFamily,omitempty"`
	AutoMode               bool              `json:"autoMode"`
	SupportType            string            `json:"supportType,omitempty"`
	Tags                   map[string]string `json:"tags,omitempty"`
	Addons                 []EKSAddon        `json:"addons,omitempty"`
	NodeGroups             []EKSNodeGroup    `json:"nodeGroups,omitempty"`
	FargateProfiles        []string          `json:"fargateProfiles,omitempty"`
	// ClusterVersions maps a major.minor string (such as "1.35") to its support
	// lifecycle status from DescribeClusterVersions.
	ClusterVersions map[string]EKSVersionSupport `json:"clusterVersions,omitempty"`
}

type EKSVersionSupport struct {
	Status           string `json:"status"` // STANDARD_SUPPORT, EXTENDED_SUPPORT, UNSUPPORTED
	EndOfStandardEnd string `json:"endOfStandardSupport,omitempty"`
	EndOfExtendedEnd string `json:"endOfExtendedSupport,omitempty"`
}

type CloudKMSKey struct {
	KeyARN           string `json:"keyArn"`
	KeyManager       string `json:"keyManager"` // AWS or CUSTOMER
	KeyState         string `json:"keyState"`
	KeySpec          string `json:"keySpec,omitempty"`
	KeyUsage         string `json:"keyUsage,omitempty"`
	KeyID            string `json:"keyId,omitempty"`
	RotationEnabled  *bool  `json:"rotationEnabled,omitempty"`
	RotationObserved bool   `json:"rotationObserved"`
}

type EKSAddon struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	Status         string `json:"status"`
	DefaultVersion string `json:"defaultVersion,omitempty"`
}

type EKSNodeGroup struct {
	Name                  string            `json:"name"`
	ARN                   string            `json:"arn"`
	Version               string            `json:"version"`
	AmiType               string            `json:"amiType"`
	Status                string            `json:"status"`
	CapacityType          string            `json:"capacityType,omitempty"`
	LaunchTemplateID      string            `json:"launchTemplateId,omitempty"`
	LaunchTemplateVersion string            `json:"launchTemplateVersion,omitempty"`
	IMDSObserved          bool              `json:"imdsObserved"`
	IMDSTokens            string            `json:"imdsTokens,omitempty"`
	IMDSHopLimit          int               `json:"imdsHopLimit,omitempty"`
	InstanceTypes         []string          `json:"instanceTypes,omitempty"`
	Labels                map[string]string `json:"labels,omitempty"`
}

type CloudNetworkContext struct {
	SecurityGroups []CloudSecurityGroup `json:"securityGroups,omitempty"`
	LoadBalancers  []CloudLoadBalancer  `json:"loadBalancers,omitempty"`
}

type CloudSecurityGroup struct {
	ID    string `json:"id"`
	ARN   string `json:"arn,omitempty"`
	Name  string `json:"name"`
	VPCID string `json:"vpcId,omitempty"`
	// Purpose classifies why the security group is in scope: cluster, nodes,
	// additional, or load-balancer.
	Purpose string              `json:"purpose"`
	Rules   []SecurityGroupRule `json:"rules,omitempty"`
}

type SecurityGroupRule struct {
	Egress   bool   `json:"egress"`
	Protocol string `json:"protocol"` // ipProtocol, e.g. tcp, udp, -1
	FromPort int32  `json:"fromPort"`
	ToPort   int32  `json:"toPort"`
	CidrIPv4 string `json:"cidrIpv4,omitempty"`
	CidrIPv6 string `json:"cidrIpv6,omitempty"`
	GroupID  string `json:"groupId,omitempty"` // referenced source/destination SG, if any
}

type CloudLoadBalancer struct {
	ARN              string            `json:"arn"`
	Name             string            `json:"name"`
	Scheme           string            `json:"scheme"` // internet-facing or internal
	DNSName          string            `json:"dnsName"`
	VPCID            string            `json:"vpcId,omitempty"`
	SecurityGroupIDs []string          `json:"securityGroupIds,omitempty"`
	Tags             map[string]string `json:"tags,omitempty"`
	Listeners        []CloudListener   `json:"listeners,omitempty"`
}

type CloudListener struct {
	ARN                     string `json:"arn"`
	Port                    int32  `json:"port"`
	Protocol                string `json:"protocol"`
	DefaultActionType       string `json:"defaultActionType"` // forward, redirect, fixed-response, ...
	DefaultRedirectProtocol string `json:"defaultRedirectProtocol,omitempty"`
}

type CloudIdentityContext struct {
	// Roles holds IAM roles referenced by IRSA annotations or EKS Pod Identity
	// associations, with parsed trust and permission policy statements.
	Roles                    []CloudIAMRole            `json:"roles,omitempty"`
	PodIdentityAssociations  []PodIdentityAssociation  `json:"podIdentityAssociations,omitempty"`
	AccessEntries            []EKSAccessEntry          `json:"accessEntries,omitempty"`
	AccessPolicyAssociations []AccessPolicyAssociation `json:"accessPolicyAssociations,omitempty"`
}

type CloudIAMRole struct {
	ARN      string         `json:"arn"`
	Name     string         `json:"name"`
	RoleID   string         `json:"roleId,omitempty"`
	Trust    []IAMStatement `json:"trust,omitempty"`
	Policies []IAMStatement `json:"policies,omitempty"`
}

// IAMStatement is a parsed subset of an IAM policy statement. No raw policy
// document blobs are stored in evidence.
type IAMStatement struct {
	Effect     string         `json:"effect"`
	Actions    []string       `json:"actions,omitempty"`
	Resources  []string       `json:"resources,omitempty"`
	Principals []string       `json:"principals,omitempty"` // ARNs or URLs from Principal
	Conditions []IAMCondition `json:"conditions,omitempty"`
	// Source is the inline policy name or managed policy ARN the statement came
	// from (empty for the role trust policy).
	Source string `json:"source,omitempty"`
}

type IAMCondition struct {
	Operator string   `json:"operator"` // e.g. StringEquals, StringLike
	Key      string   `json:"key"`      // full IAM condition key (e.g. oidc.eks...:sub); match HasSuffix ":sub" or ":aud"
	Values   []string `json:"values"`
}

type PodIdentityAssociation struct {
	Namespace      string            `json:"namespace"`
	ServiceAccount string            `json:"serviceAccount"`
	RoleArn        string            `json:"roleArn"`
	AssociationID  string            `json:"associationId"`
	Tags           map[string]string `json:"tags,omitempty"`
}

type EKSAccessEntry struct {
	PrincipalARN     string   `json:"principalArn"`
	Type             string   `json:"type"`
	KubernetesGroups []string `json:"kubernetesGroups,omitempty"`
}

type AccessPolicyAssociation struct {
	PrincipalArn string   `json:"principalArn"`
	PolicyArn    string   `json:"policyArn"`
	ScopeType    string   `json:"scopeType"` // cluster or namespace
	Namespaces   []string `json:"namespaces,omitempty"`
}
