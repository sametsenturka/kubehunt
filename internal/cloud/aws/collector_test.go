package aws

import (
	"context"
	"encoding/base64"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"

	"github.com/sametsenturka/kubehunt/internal/domain"
	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
)

// Verify structural satisfaction without importing internal/app.
var (
	_ interface {
		Collect(context.Context, kubeclient.CloudAccess) (domain.CloudState, error)
	} = (*Collector)(nil)
	_ interface {
		PrepareCloud(context.Context, kubeclient.CloudAccess) (string, []byte, error)
	} = (*Collector)(nil)
)

const (
	testClusterARN = "arn:aws:eks:eu-north-1:123456789012:cluster/prod-eks"
	testCMKARN     = "arn:aws:kms:eu-north-1:123456789012:key/key-cmk"
	testCA_PEM     = "-----BEGIN CERTIFICATE-----\nMIICExampleCertData==\n-----END CERTIFICATE-----\n"
)

type fixtureFakes struct {
	eks *fakeEKS
	ec2 *fakeEC2
	kms *fakeKMS
	iam *fakeIAM
	elb *fakeELB
	sts *fakeSTS
}

func newHappyClients() (*Clients, *fixtureFakes) {
	createdAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	endSupportStd := time.Date(2027, 5, 1, 0, 0, 0, 0, time.UTC)
	f := &fixtureFakes{}

	f.sts = &fakeSTS{account: "123456789012"}
	f.eks = &fakeEKS{
		describeClusterOut: &eks.DescribeClusterOutput{
			Cluster: &ekstypes.Cluster{
				Name:            strPtr("prod-eks"),
				Arn:             strPtr(testClusterARN),
				Version:         strPtr("1.35"),
				PlatformVersion: strPtr("eks.12"),
				Status:          ekstypes.ClusterStatusActive,
				CreatedAt:       &createdAt,
				Endpoint:        strPtr("https://ABCDE.gr7.eu-north-1.eks.amazonaws.com"),
				CertificateAuthority: &ekstypes.Certificate{
					Data: strPtr(base64.StdEncoding.EncodeToString([]byte(testCA_PEM))),
				},
				ResourcesVpcConfig: &ekstypes.VpcConfigResponse{
					VpcId:                  strPtr("vpc-123"),
					SubnetIds:              []string{"subnet-2", "subnet-1"},
					SecurityGroupIds:       []string{"sg-add"},
					ClusterSecurityGroupId: strPtr("sg-cluster"),
					EndpointPublicAccess:   true,
					EndpointPrivateAccess:  false,
					PublicAccessCidrs:      []string{"10.0.0.0/8", "0.0.0.0/0"},
				},
				EncryptionConfig: []ekstypes.EncryptionConfig{
					{Resources: []string{"secrets"}, Provider: &ekstypes.Provider{KeyArn: strPtr(testCMKARN)}},
				},
				Logging: &ekstypes.Logging{
					ClusterLogging: []ekstypes.LogSetup{
						{Enabled: awssdk.Bool(true), Types: []ekstypes.LogType{"api", "authenticator"}},
						{Enabled: awssdk.Bool(false), Types: []ekstypes.LogType{"audit"}},
					},
				},
				AccessConfig: &ekstypes.AccessConfigResponse{
					AuthenticationMode:                      ekstypes.AuthenticationModeConfigMap,
					BootstrapClusterCreatorAdminPermissions: awssdk.Bool(true),
				},
				Identity:                &ekstypes.Identity{Oidc: &ekstypes.OIDC{Issuer: strPtr("https://oidc.eks.eu-north-1.amazonaws.com/id/EXAMPLE")}},
				KubernetesNetworkConfig: &ekstypes.KubernetesNetworkConfigResponse{IpFamily: ekstypes.IpFamilyIpv4},
				UpgradePolicy:           &ekstypes.UpgradePolicyResponse{SupportType: ekstypes.SupportType("STANDARD")},
				Tags:                    map[string]string{"team": "security"},
			},
		},
		listNodegroups: []*eks.ListNodegroupsOutput{
			{Nodegroups: []string{"ng-b"}, NextToken: strPtr("page2")},
			{Nodegroups: []string{"ng-a"}},
		},
		nodegroups: map[string]*eks.DescribeNodegroupOutput{
			"ng-a": {Nodegroup: &ekstypes.Nodegroup{
				NodegroupName: strPtr("ng-a"),
				NodegroupArn:  strPtr("arn:aws:eks:eu-north-1:123456789012:nodegroup/prod-eks/ng-a/xyz"),
				Version:       strPtr("1.35.2-eks"),
				AmiType:       ekstypes.AMITypes("CUSTOM"),
				Status:        ekstypes.NodegroupStatusActive,
				CapacityType:  ekstypes.CapacityTypes("ON_DEMAND"),
				InstanceTypes: []string{"m5.large"},
				LaunchTemplate: &ekstypes.LaunchTemplateSpecification{
					Id: strPtr("lt-123"), Version: strPtr("4"),
				},
			}},
			"ng-b": {Nodegroup: &ekstypes.Nodegroup{
				NodegroupName: strPtr("ng-b"),
				NodegroupArn:  strPtr("arn:aws:eks:eu-north-1:123456789012:nodegroup/prod-eks/ng-b/abc"),
				Version:       strPtr("1.35.2-eks"),
				AmiType:       ekstypes.AMITypes("AL2023_x86_64_STANDARD"),
				Status:        ekstypes.NodegroupStatusActive,
				CapacityType:  ekstypes.CapacityTypes("SPOT"),
			}},
		},
		listAddons: []*eks.ListAddonsOutput{
			{Addons: []string{"vpc-cni", "aws-guardduty-agent"}},
		},
		addons: map[string]*eks.DescribeAddonOutput{
			"vpc-cni": {Addon: &ekstypes.Addon{
				AddonName: strPtr("vpc-cni"), AddonVersion: strPtr("v1.19.0-eksbuild.1"), Status: ekstypes.AddonStatusActive,
			}},
			"aws-guardduty-agent": {Addon: &ekstypes.Addon{
				AddonName: strPtr("aws-guardduty-agent"), AddonVersion: strPtr("v1.15.0-eksbuild.1"), Status: ekstypes.AddonStatusActive,
			}},
		},
		addonVersions: map[string]*eks.DescribeAddonVersionsOutput{
			"vpc-cni": {Addons: []ekstypes.AddonInfo{
				{
					AddonName: strPtr("vpc-cni"),
					AddonVersions: []ekstypes.AddonVersionInfo{
						{AddonVersion: strPtr("v1.19.0-eksbuild.1"), Compatibilities: []ekstypes.Compatibility{{DefaultVersion: false}}},
						{AddonVersion: strPtr("v1.20.0-eksbuild.2"), Compatibilities: []ekstypes.Compatibility{{DefaultVersion: true, ClusterVersion: strPtr("1.35")}}},
					},
				},
			}},
		},
		clusterVersions: []*eks.DescribeClusterVersionsOutput{
			{
				ClusterVersions: []ekstypes.ClusterVersionInformation{
					{ClusterVersion: strPtr("1.35.2"), VersionStatus: ekstypes.VersionStatus("STANDARD_SUPPORT"), EndOfStandardSupportDate: &endSupportStd},
				},
				NextToken: strPtr("cv2"),
			},
			{
				ClusterVersions: []ekstypes.ClusterVersionInformation{
					{ClusterVersion: strPtr("1.34.5"), VersionStatus: ekstypes.VersionStatus("EXTENDED_SUPPORT")},
				},
			},
		},
		fargateNames: []string{"fp-1"},
		podSummaries: []*eks.ListPodIdentityAssociationsOutput{{
			Associations: []ekstypes.PodIdentityAssociationSummary{{
				AssociationId:  strPtr("pa-1"),
				Namespace:      strPtr("default"),
				ServiceAccount: strPtr("app-sa"),
			}},
		}},
		podFull: map[string]*eks.DescribePodIdentityAssociationOutput{
			"pa-1": {Association: &ekstypes.PodIdentityAssociation{
				AssociationId:  strPtr("pa-1"),
				RoleArn:        strPtr("arn:aws:iam::123456789012:role/PodIdentityRole"),
				Namespace:      strPtr("default"),
				ServiceAccount: strPtr("app-sa"),
				Tags:           map[string]string{"app": "demo"},
			}},
		},
		accessEntries: []string{"arn:aws:iam::123456789012:role/AdminEntry"},
		describeAccessEntry: map[string]*eks.DescribeAccessEntryOutput{
			"arn:aws:iam::123456789012:role/AdminEntry": {AccessEntry: &ekstypes.AccessEntry{
				PrincipalArn:     strPtr("arn:aws:iam::123456789012:role/AdminEntry"),
				Type:             strPtr("STANDARD"),
				KubernetesGroups: []string{"system:masters"},
			}},
		},
		accessPolicies: map[string]*eks.ListAssociatedAccessPoliciesOutput{
			"arn:aws:iam::123456789012:role/AdminEntry": {AssociatedAccessPolicies: []ekstypes.AssociatedAccessPolicy{{
				PolicyArn: strPtr("arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminViewPolicy"),
				AccessScope: &ekstypes.AccessScope{
					Type: ekstypes.AccessScopeTypeNamespace, Namespaces: []string{"kube-system"},
				},
			}}},
		},
	}

	trustJSON := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:oidc-provider/oidc.eks.eu-north-1.amazonaws.com/id/EXAMPLE"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"oidc.eks.eu-north-1.amazonaws.com/id/EXAMPLE:aud":"sts.amazonaws.com"},"ForAnyValue:StringLike":{"oidc.eks.eu-north-1.amazonaws.com/id/EXAMPLE:sub":["system:serviceaccount:*"]}}},{"Effect":"Allow","Principal":"*","Action":["sts:AssumeRole"],"Resource":"*"}]}`
	inlineJSON := `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}}`
	polARN := "arn:aws:iam::123456789012:policy/DefaultVerPolicy"
	v1Doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`
	v3Doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::bucket/*"]}]}`

	f.iam = &fakeIAM{
		roleErrs: map[string]error{},
		roles: map[string]*iam.GetRoleOutput{
			"IRSAAppRole": {Role: &iamtypes.Role{
				RoleName:                 strPtr("IRSAAppRole"),
				RoleId:                   strPtr("AROAEXAMPLEID"),
				Arn:                      strPtr("arn:aws:iam::123456789012:role/IRSAAppRole"),
				AssumeRolePolicyDocument: strPtr(url.PathEscape(trustJSON)),
			}},
			"PodIdentityRole": {Role: &iamtypes.Role{
				RoleName:                 strPtr("PodIdentityRole"),
				Arn:                      strPtr("arn:aws:iam::123456789012:role/PodIdentityRole"),
				AssumeRolePolicyDocument: strPtr(url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"pods.eks.amazonaws.com"},"Action":"sts:AssumeRole"}]}`)),
			}},
		},
		inlineNames: map[string][]string{"IRSAAppRole": {"inline-assume"}},
		inlinePolicies: map[string]map[string]*iam.GetRolePolicyOutput{
			"IRSAAppRole": {"inline-assume": {PolicyName: strPtr("inline-assume"), PolicyDocument: strPtr(url.PathEscape(inlineJSON))}},
		},
		attached: map[string][]string{"IRSAAppRole": {polARN}},
		policies: map[string]*iam.GetPolicyOutput{
			polARN: {Policy: &iamtypes.Policy{Arn: strPtr(polARN), DefaultVersionId: strPtr("v3")}},
		},
		policyVersions: map[string]map[string]*iam.GetPolicyVersionOutput{
			polARN: {
				"v1": {PolicyVersion: &iamtypes.PolicyVersion{VersionId: strPtr("v1"), Document: strPtr(url.PathEscape(v1Doc))}},
				"v3": {PolicyVersion: &iamtypes.PolicyVersion{VersionId: strPtr("v3"), Document: strPtr(url.PathEscape(v3Doc))}},
			},
		},
	}

	f.kms = &fakeKMS{
		describeOut: map[string]*kms.DescribeKeyOutput{
			testCMKARN: {KeyMetadata: &kmstypes.KeyMetadata{
				Arn: strPtr(testCMKARN), KeyId: strPtr("key-cmk"),
				KeyManager: kmstypes.KeyManagerTypeCustomer, KeySpec: kmstypes.KeySpecSymmetricDefault,
				KeyUsage: kmstypes.KeyUsageTypeEncryptDecrypt, KeyState: kmstypes.KeyStateEnabled,
			}},
		},
		rotationOut: map[string]*kms.GetKeyRotationStatusOutput{
			testCMKARN: {KeyRotationEnabled: false},
		},
	}

	f.ec2 = &fakeEC2{
		ltVersions: map[string]*ec2.DescribeLaunchTemplateVersionsOutput{
			"lt-123": {LaunchTemplateVersions: []ec2types.LaunchTemplateVersion{{
				VersionNumber: awssdk.Int64(4),
				LaunchTemplateData: &ec2types.ResponseLaunchTemplateData{
					MetadataOptions: &ec2types.LaunchTemplateInstanceMetadataOptions{
						HttpTokens:              ec2types.LaunchTemplateHttpTokensStateOptional,
						HttpPutResponseHopLimit: awssdk.Int32(2),
					},
					SecurityGroupIds: []string{"sg-lt"},
				},
			}}},
		},
		sgs: &ec2.DescribeSecurityGroupsOutput{SecurityGroups: []ec2types.SecurityGroup{
			{GroupId: strPtr("sg-cluster"), GroupName: strPtr("eks-cluster-sg"), VpcId: strPtr("vpc-123")},
			{GroupId: strPtr("sg-add"), GroupName: strPtr("extra-sg"), VpcId: strPtr("vpc-123")},
			{GroupId: strPtr("sg-lt"), GroupName: strPtr("lt-sg"), VpcId: strPtr("vpc-123")},
			{GroupId: strPtr("sg-lb"), GroupName: strPtr("alb-sg"), VpcId: strPtr("vpc-123")},
		}},
		sgRules: map[string][]*ec2.DescribeSecurityGroupRulesOutput{
			"sg-cluster": {
				{SecurityGroupRules: []ec2types.SecurityGroupRule{
					{IsEgress: awssdk.Bool(false), IpProtocol: strPtr("tcp"), FromPort: awssdk.Int32(22), ToPort: awssdk.Int32(22), CidrIpv4: strPtr("0.0.0.0/0")},
					{IsEgress: awssdk.Bool(true), IpProtocol: strPtr("-1")}, // nil ports -> -1
				}},
			},
			"sg-lb": {{
				SecurityGroupRules: []ec2types.SecurityGroupRule{{
					IsEgress: awssdk.Bool(false), IpProtocol: strPtr("tcp"), FromPort: awssdk.Int32(80), ToPort: awssdk.Int32(80),
					ReferencedGroupInfo: &ec2types.ReferencedSecurityGroup{GroupId: strPtr("sg-ref")},
				}},
			}},
		},
	}

	lbARN := "arn:aws:elasticloadbalancing:eu-north-1:123456789012:loadbalancer/app/lb-in-vpc/abc123"
	f.elb = &fakeELB{
		lbs: &elasticloadbalancingv2.DescribeLoadBalancersOutput{LoadBalancers: []elbv2types.LoadBalancer{
			{
				LoadBalancerArn: strPtr(lbARN), LoadBalancerName: strPtr("lb-in-vpc"),
				Scheme: elbv2types.LoadBalancerSchemeEnumInternetFacing, VpcId: strPtr("vpc-123"),
				DNSName: strPtr("lb-in-vpc.eu-north-1.elb.amazonaws.com"), SecurityGroups: []string{"sg-lb"},
			},
			{
				LoadBalancerArn:  strPtr("arn:aws:elasticloadbalancing:eu-north-1:123456789012:loadbalancer/app/lb-other/def"),
				LoadBalancerName: strPtr("lb-other"), VpcId: strPtr("vpc-other"), SecurityGroups: []string{"sg-other"},
			},
		}},
		tags: &elasticloadbalancingv2.DescribeTagsOutput{TagDescriptions: []elbv2types.TagDescription{{
			ResourceArn: strPtr(lbARN), Tags: []elbv2types.Tag{{Key: strPtr("kubernetes.io/cluster/prod-eks"), Value: strPtr("owned")}},
		}}},
		listeners: map[string][]*elasticloadbalancingv2.DescribeListenersOutput{
			lbARN: {
				{
					Listeners: []elbv2types.Listener{{
						ListenerArn: strPtr(lbARN + "/listener/443"), Port: awssdk.Int32(443), Protocol: elbv2types.ProtocolEnumHttps,
						DefaultActions: []elbv2types.Action{{Type: elbv2types.ActionTypeEnumRedirect, RedirectConfig: &elbv2types.RedirectActionConfig{Protocol: strPtr("HTTPS")}}},
					}},
					NextMarker: strPtr("l2"),
				},
				{
					Listeners: []elbv2types.Listener{{
						ListenerArn: strPtr(lbARN + "/listener/80"), Port: awssdk.Int32(80), Protocol: elbv2types.ProtocolEnumHttp,
						DefaultActions: []elbv2types.Action{{Type: elbv2types.ActionTypeEnumForward}},
					}},
				},
			},
		},
	}

	clients := &Clients{EKS: f.eks, EC2: f.ec2, KMS: f.kms, IAM: f.iam, ELB: f.elb, STS: f.sts}
	return clients, f
}

func gapKinds(state domain.CloudState) []string {
	var out []string
	for _, g := range state.Gaps {
		out = append(out, string(g.Kind))
	}
	sort.Strings(out)
	return out
}

func TestCollectHappyPath(t *testing.T) {
	clients, f := newHappyClients()
	c := NewCollectorWithClients(clients)
	spec := kubeclient.CloudAccess{
		Provider: "aws", Region: "eu-north-1", Name: "prod-eks", ClusterID: testClusterARN,
		ReferencedRoleARNs: []string{"arn:aws:iam::123456789012:role/IRSAAppRole", "arn:aws:iam::123456789012:role/IRSAAppRole"},
		Parameters:         map[string]string{"oldestVersionSupported": "1.35"},
	}
	state, err := c.Collect(context.Background(), spec)
	if err != nil {
		t.Fatalf("Collect error: %v", err)
	}
	if len(state.Gaps) != 0 {
		t.Fatalf("expected zero gaps on happy path, got %+v (reasons: %+v)", state.Gaps, state.Gaps)
	}
	if state.Provider != "aws" || state.Platform != "eks" || state.NativeID != testClusterARN || state.DisplayName != "prod-eks" {
		t.Fatalf("unexpected identity fields: %+v", state)
	}
	if state.ScopeID != "123456789012" || state.Region != "eu-north-1" || state.CreatedAt != "2026-01-02T03:04:05Z" {
		t.Fatalf("unexpected scope/created fields: %+v", state)
	}
	if state.Parameters["oldestVersionSupported"] != "1.35" || state.EKS == nil || state.Network == nil || state.Identity == nil {
		t.Fatal("missing nested context or parameters")
	}

	eksCtx := state.EKS
	if eksCtx.Status != "ACTIVE" || eksCtx.KubernetesVersion != "1.35" || eksCtx.PlatformVersion != "eks.12" {
		t.Fatalf("bad cluster basic fields: %+v", eksCtx)
	}
	if !eksCtx.EndpointPublicAccess || eksCtx.EndpointPrivateAccess {
		t.Fatal("public/private access mismatch")
	}
	if !reflect.DeepEqual(eksCtx.PublicAccessCidrs, []string{"0.0.0.0/0", "10.0.0.0/8"}) {
		t.Fatalf("PublicAccessCidrs not sorted: %v", eksCtx.PublicAccessCidrs)
	}
	if eksCtx.VPCID != "vpc-123" || eksCtx.ClusterSecurityGroupID != "sg-cluster" {
		t.Fatalf("VPC fields wrong: %+v", eksCtx)
	}
	if !reflect.DeepEqual(eksCtx.SecurityGroupIDs, []string{"sg-add", "sg-cluster"}) {
		t.Fatalf("SecurityGroupIDs = %v", eksCtx.SecurityGroupIDs)
	}
	if !reflect.DeepEqual(eksCtx.EncryptionKeyARNs, []string{testCMKARN}) || len(eksCtx.KMSKeys) != 1 {
		t.Fatalf("KMS fields wrong: %+v", eksCtx)
	}
	km := eksCtx.KMSKeys[0]
	if km.KeyManager != "CUSTOMER" || km.KeySpec != "SYMMETRIC_DEFAULT" || km.KeyUsage != "ENCRYPT_DECRYPT" || km.KeyState != "Enabled" || km.KeyID != "key-cmk" || !km.RotationObserved || km.RotationEnabled == nil || *km.RotationEnabled {
		t.Fatalf("unexpected KMSKey: %+v", km)
	}
	if eksCtx.Logs["api"] != true || eksCtx.Logs["authenticator"] != true || eksCtx.Logs["audit"] != false || eksCtx.Logs["controllerManager"] != false || eksCtx.Logs["scheduler"] != false {
		t.Fatalf("Logs map wrong: %v", eksCtx.Logs)
	}
	if eksCtx.AuthenticationMode != "CONFIG_MAP" || !eksCtx.BootstrapCreatorAdmin || eksCtx.OIDCIssuer == "" || eksCtx.IPFamily != "ipv4" || eksCtx.AutoMode != false || eksCtx.SupportType != "STANDARD" {
		t.Fatalf("auth/network/automode fields wrong: %+v", eksCtx)
	}
	if eksCtx.Tags["team"] != "security" {
		t.Fatalf("tags not copied: %v", eksCtx.Tags)
	}

	// Node groups sorted by name, IMDS from LT version 4.
	if len(eksCtx.NodeGroups) != 2 || eksCtx.NodeGroups[0].Name != "ng-a" || eksCtx.NodeGroups[1].Name != "ng-b" {
		t.Fatalf("nodegroups not sorted/populated: %+v", eksCtx.NodeGroups)
	}
	ngA := eksCtx.NodeGroups[0]
	if ngA.LaunchTemplateID != "lt-123" || ngA.LaunchTemplateVersion != "4" || !ngA.IMDSObserved || ngA.IMDSTokens != "optional" || ngA.IMDSHopLimit != 2 || ngA.AmiType != "CUSTOM" || ngA.CapacityType != "ON_DEMAND" {
		t.Fatalf("ng-a fields wrong: %+v", ngA)
	}
	if eksCtx.NodeGroups[1].IMDSObserved {
		t.Fatal("ng-b without LT should have IMDSObserved=false")
	}
	f.ec2.mu.Lock()
	if len(f.ec2.ltInputs) != 1 || !reflect.DeepEqual(f.ec2.ltInputs[0].Versions, []string{"4"}) || awssdk.ToString(f.ec2.ltInputs[0].LaunchTemplateId) != "lt-123" {
		t.Fatalf("unexpected DescribeLaunchTemplateVersions inputs: %+v", f.ec2.ltInputs)
	}
	f.ec2.mu.Unlock()

	// Addons sorted, DefaultVersion picked from defaultVersion==true compatibility.
	if len(eksCtx.Addons) != 2 || eksCtx.Addons[0].Name != "aws-guardduty-agent" || eksCtx.Addons[1].Name != "vpc-cni" {
		t.Fatalf("addons wrong: %+v", eksCtx.Addons)
	}
	if eksCtx.Addons[1].DefaultVersion != "v1.20.0-eksbuild.2" {
		t.Fatalf("DefaultVersion = %q", eksCtx.Addons[1].DefaultVersion)
	}
	if !reflect.DeepEqual(eksCtx.FargateProfiles, []string{"fp-1"}) {
		t.Fatalf("fargate = %v", eksCtx.FargateProfiles)
	}
	if eksCtx.ClusterVersions["1.35"].Status != "STANDARD_SUPPORT" || eksCtx.ClusterVersions["1.35"].EndOfStandardEnd != "2027-05-01T00:00:00Z" || eksCtx.ClusterVersions["1.34"].Status != "EXTENDED_SUPPORT" {
		t.Fatalf("ClusterVersions = %+v", eksCtx.ClusterVersions)
	}

	// Security groups.
	if len(state.Network.SecurityGroups) != 4 {
		t.Fatalf("expected 4 SGs, got %+v", state.Network.SecurityGroups)
	}
	purposes := map[string]string{}
	for _, sg := range state.Network.SecurityGroups {
		purposes[sg.ID] = sg.Purpose
	}
	wantPurposes := map[string]string{"sg-add": "additional", "sg-cluster": "cluster", "sg-lb": "load-balancer", "sg-lt": "nodes"}
	if !reflect.DeepEqual(purposes, wantPurposes) {
		t.Fatalf("SG purposes = %v, want %v", purposes, wantPurposes)
	}
	var clusterSG domain.CloudSecurityGroup
	for _, sg := range state.Network.SecurityGroups {
		if sg.ID == "sg-cluster" {
			clusterSG = sg
		}
	}
	if clusterSG.Name != "eks-cluster-sg" || clusterSG.ARN != "arn:aws:ec2:eu-north-1:123456789012:security-group/sg-cluster" || len(clusterSG.Rules) != 2 {
		t.Fatalf("cluster SG wrong: %+v", clusterSG)
	}
	// Find egress -1 rule: ports must be -1 not 0.
	foundEgressAll := false
	for _, r := range clusterSG.Rules {
		if r.Egress && r.Protocol == "-1" {
			foundEgressAll = true
			if r.FromPort != -1 || r.ToPort != -1 {
				t.Fatalf("nil ports must be -1, got %+v", r)
			}
		}
	}
	if !foundEgressAll {
		t.Fatal("missing egress -1 rule")
	}

	// Load balancers: only VPC-matching LB included, listeners sorted, redirect protocol set.
	if len(state.Network.LoadBalancers) != 1 {
		t.Fatalf("LBs = %+v", state.Network.LoadBalancers)
	}
	lb := state.Network.LoadBalancers[0]
	if lb.Name != "lb-in-vpc" || lb.Scheme != "internet-facing" || len(lb.Listeners) != 2 {
		t.Fatalf("LB fields: %+v", lb)
	}
	if lb.Listeners[0].Port != 80 || lb.Listeners[0].DefaultActionType != "forward" || lb.Listeners[1].Port != 443 || lb.Listeners[1].DefaultActionType != "redirect" || lb.Listeners[1].DefaultRedirectProtocol != "HTTPS" {
		t.Fatalf("LB listeners: %+v", lb.Listeners)
	}

	// Identity.
	id := state.Identity
	if len(id.PodIdentityAssociations) != 1 || id.PodIdentityAssociations[0].RoleArn != "arn:aws:iam::123456789012:role/PodIdentityRole" || id.PodIdentityAssociations[0].Tags["app"] != "demo" {
		t.Fatalf("pod identity wrong: %+v", id.PodIdentityAssociations)
	}
	if len(id.AccessEntries) != 1 || id.AccessEntries[0].Type != "STANDARD" || !reflect.DeepEqual(id.AccessEntries[0].KubernetesGroups, []string{"system:masters"}) {
		t.Fatalf("access entries wrong: %+v", id.AccessEntries)
	}
	if len(id.AccessPolicyAssociations) != 1 || id.AccessPolicyAssociations[0].ScopeType != "namespace" || !reflect.DeepEqual(id.AccessPolicyAssociations[0].Namespaces, []string{"kube-system"}) {
		t.Fatalf("access policy associations wrong: %+v", id.AccessPolicyAssociations)
	}
	if len(id.Roles) != 2 || id.Roles[0].Name != "IRSAAppRole" || id.Roles[1].Name != "PodIdentityRole" {
		t.Fatalf("expected 2 sorted IAM roles (IRSA + PodIdentity), got %+v", id.Roles)
	}
	irsa := id.Roles[0]
	if irsa.RoleID != "AROAEXAMPLEID" || len(irsa.Trust) != 2 {
		t.Fatalf("trust not parsed: %+v", irsa)
	}
	// Find Federated statement and wildcard statement.
	var federatedStmt, wildcardStmt *domain.IAMStatement
	for i := range irsa.Trust {
		s := &irsa.Trust[i]
		for _, p := range s.Principals {
			if strings.HasPrefix(p, "arn:aws:iam::123456789012:oidc-provider/") {
				federatedStmt = s
			}
		}
		if len(s.Principals) == 1 && s.Principals[0] == "*" {
			wildcardStmt = s
		}
	}
	if federatedStmt == nil || wildcardStmt == nil {
		t.Fatalf("expected federated and wildcard trust statements, got %+v", irsa.Trust)
	}
	if !reflect.DeepEqual(wildcardStmt.Actions, []string{"sts:AssumeRole"}) || !reflect.DeepEqual(wildcardStmt.Resources, []string{"*"}) {
		t.Fatalf("string vs array action normalization failed: %+v", wildcardStmt)
	}
	foundSub, foundAud := false, false
	for _, cond := range federatedStmt.Conditions {
		if strings.HasSuffix(cond.Key, ":sub") {
			foundSub = true
			if cond.Operator != "ForAnyValue:StringLike" || !reflect.DeepEqual(cond.Values, []string{"system:serviceaccount:*"}) || !strings.Contains(cond.Key, "oidc.eks.eu-north-1.amazonaws.com/id/EXAMPLE") {
				t.Fatalf("sub condition mismatch: %+v", cond)
			}
		}
		if strings.HasSuffix(cond.Key, ":aud") {
			foundAud = true
		}
	}
	if !foundSub || !foundAud {
		t.Fatalf("full condition keys not preserved: %+v", federatedStmt.Conditions)
	}
	// Managed policy: DefaultVersionId v3 used, v1 NEVER fetched.
	f.iam.mu.Lock()
	if !reflect.DeepEqual(f.iam.requestedVersions, []string{"v3"}) {
		t.Fatalf("GetPolicyVersion called with %v, want only [v3]", f.iam.requestedVersions)
	}
	f.iam.mu.Unlock()
	foundInlineAssume := false
	for _, p := range irsa.Policies {
		for _, a := range p.Actions {
			if a == "s3:*" {
				t.Fatalf("non-default v1 policy was evaluated! %+v", irsa.Policies)
			}
		}
		if p.Source == "inline-assume" && reflect.DeepEqual(p.Actions, []string{"sts:AssumeRole"}) && reflect.DeepEqual(p.Resources, []string{"*"}) {
			foundInlineAssume = true
		}
		if p.Source == "arn:aws:iam::123456789012:policy/DefaultVerPolicy" && reflect.DeepEqual(p.Actions, []string{"s3:GetObject"}) {
			// default version statement present
		}
	}
	if !foundInlineAssume {
		t.Fatalf("inline policy statement missing: %+v", irsa.Policies)
	}
	if len(state.External) != 1 || state.External[0].Source != "aws-guardduty-eks-addon" || !state.External[0].Enabled {
		t.Fatalf("External posture = %+v", state.External)
	}
}

func TestCollectPartialFailures(t *testing.T) {
	ctx := context.Background()
	spec := kubeclient.CloudAccess{Provider: "aws", Region: "eu-north-1", Name: "prod-eks", ClusterID: testClusterARN}
	urlLeak := "https://eks.eu-north-1.amazonaws.com/clusters/prod-eks?X-Amz-Signature=secretcanary123456"

	t.Run("DescribeAddon AccessDenied only gaps addons", func(t *testing.T) {
		clients, _ := newHappyClients()
		clients.EKS.(*fakeEKS).addonErrs = map[string]error{
			"vpc-cni": &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "not authorized to perform eks:DescribeAddon " + urlLeak},
		}
		c := NewCollectorWithClients(clients)
		state, err := c.Collect(ctx, spec)
		if err != nil {
			t.Fatalf("expected nil error on partial collection, got %v", err)
		}
		if got := gapKinds(state); !reflect.DeepEqual(got, []string{string(domain.KindEKSAddons)}) {
			t.Fatalf("gaps = %v, want only [Cloud/EKSAddons]", got)
		}
		g := state.Gaps[0]
		if g.Impact != "blocking" || g.Provider != "aws" || !strings.Contains(g.Reason, "AccessDeniedException") {
			t.Fatalf("gap fields: %+v", g)
		}
		if strings.Contains(g.Reason, urlLeak) || strings.Contains(g.Reason, "X-Amz-Signature") || strings.Contains(g.Reason, "?") {
			t.Fatalf("gap reason leaked URL query: %q", g.Reason)
		}
		// Other families still collected (1 IAM role from Pod Identity).
		if len(state.EKS.NodeGroups) != 2 || len(state.Network.SecurityGroups) != 4 || len(state.Identity.Roles) != 1 {
			t.Fatalf("unrelated families were dropped: NG=%d SG=%d Roles=%d", len(state.EKS.NodeGroups), len(state.Network.SecurityGroups), len(state.Identity.Roles))
		}
	})

	t.Run("DescribeKey AccessDenied gaps KMS and skips missing metadata", func(t *testing.T) {
		clients, _ := newHappyClients()
		clients.KMS.(*fakeKMS).describeErr = map[string]error{
			testCMKARN: &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "AccessDenied on " + urlLeak},
		}
		state, err := NewCollectorWithClients(clients).Collect(ctx, spec)
		if err != nil {
			t.Fatal(err)
		}
		if got := gapKinds(state); !reflect.DeepEqual(got, []string{string(domain.KindKMSKeys)}) {
			t.Fatalf("gaps = %v, want [Cloud/KMSKeys]", got)
		}
		if len(state.EKS.KMSKeys) != 0 || !reflect.DeepEqual(state.EKS.EncryptionKeyARNs, []string{testCMKARN}) {
			t.Fatalf("KMSKeys must be empty (not fake pass) while EncryptionKeyARNs still lists configured ARN: %+v", state.EKS)
		}
		if strings.Contains(state.Gaps[0].Reason, "secretcanary") {
			t.Fatalf("leaked signature in KMS gap: %s", state.Gaps[0].Reason)
		}
	})

	t.Run("LaunchTemplate error dedups one gap and leaves IMDSObserved false", func(t *testing.T) {
		clients, _ := newHappyClients()
		// Give both nodegroups LTs that fail.
		fEKS := clients.EKS.(*fakeEKS)
		fEKS.nodegroups["ng-b"].Nodegroup.LaunchTemplate = &ekstypes.LaunchTemplateSpecification{Id: strPtr("lt-999"), Version: strPtr("$Latest")}
		clients.EC2.(*fakeEC2).ltErrors = map[string]error{
			"lt-123": &smithy.GenericAPIError{Code: "UnauthorizedOperation", Message: "denied " + urlLeak},
			"lt-999": &smithy.GenericAPIError{Code: "UnauthorizedOperation", Message: "denied " + urlLeak},
		}
		state, err := NewCollectorWithClients(clients).Collect(ctx, spec)
		if err != nil {
			t.Fatal(err)
		}
		if got := gapKinds(state); !reflect.DeepEqual(got, []string{string(domain.KindEC2LaunchTemplates)}) {
			t.Fatalf("expected single deduped EC2LaunchTemplates gap, got %v", got)
		}
		for _, ng := range state.EKS.NodeGroups {
			if ng.IMDSObserved {
				t.Fatalf("IMDSObserved must be false when LT fetch failed: %+v", ng)
			}
		}
		if !strings.Contains(ngAInfo(state).LaunchTemplateVersion, "4") {
			t.Fatal("nodegroup LT metadata from DescribeNodegroup should still be populated")
		}
	})

	t.Run("DescribeCluster failure returns error AND KindEKSClusterSpec gap", func(t *testing.T) {
		clients, _ := newHappyClients()
		clients.EKS.(*fakeEKS).describeClusterErr = &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "denied"}
		state, err := NewCollectorWithClients(clients).Collect(ctx, spec)
		if err == nil {
			t.Fatal("expected non-nil error when DescribeCluster fails")
		}
		if got := gapKinds(state); !reflect.DeepEqual(got, []string{string(domain.KindEKSClusterSpec)}) {
			t.Fatalf("gaps = %v, want [Cloud/EKSClusterSpec]", got)
		}
	})

	t.Run("Unusable config errors", func(t *testing.T) {
		c := NewCollectorWithClients(newHappyClientsWithClientsOnly())
		if _, err := c.Collect(ctx, kubeclient.CloudAccess{Region: "", Name: "x"}); err == nil {
			t.Fatal("expected error for empty region")
		}
		if _, err := c.Collect(ctx, kubeclient.CloudAccess{Region: "eu-north-1"}); err == nil {
			t.Fatal("expected error for empty cluster name")
		}
	})
}

func ngAInfo(state domain.CloudState) domain.EKSNodeGroup {
	for _, ng := range state.EKS.NodeGroups {
		if ng.Name == "ng-a" {
			return ng
		}
	}
	return domain.EKSNodeGroup{}
}

func newHappyClientsWithClientsOnly() *Clients {
	clients, _ := newHappyClients()
	return clients
}

func TestPrepareCloudAndCallerAccount(t *testing.T) {
	clients, f := newHappyClients()
	c := NewCollectorWithClients(clients)
	ctx := context.Background()

	spec := kubeclient.CloudAccess{
		Region: "eu-north-1", ClusterID: testClusterARN, // derive name from ClusterID
		Parameters: map[string]string{"accountId": "123456789012"},
	}
	endpoint, ca, err := c.PrepareCloud(ctx, spec)
	if err != nil {
		t.Fatalf("PrepareCloud failed: %v", err)
	}
	if endpoint != "https://ABCDE.gr7.eu-north-1.eks.amazonaws.com" || string(ca) != testCA_PEM {
		t.Fatalf("endpoint/ca mismatch: %q %q", endpoint, string(ca))
	}
	if acct, err := c.CallerAccountID(ctx); err != nil || acct != "123456789012" {
		t.Fatalf("CallerAccountID = %q, %v", acct, err)
	}

	// Account mismatch names both IDs.
	spec.Parameters["accountId"] = "999999999999"
	_, _, err = c.PrepareCloud(ctx, spec)
	if err == nil || !strings.Contains(err.Error(), "123456789012") || !strings.Contains(err.Error(), "999999999999") {
		t.Fatalf("expected mismatch error naming both account IDs, got %v", err)
	}

	// Empty or bad CA base64 fails.
	spec.Parameters = nil
	f.eks.describeClusterOut.Cluster.CertificateAuthority.Data = strPtr("not-valid-base64!!!")
	if _, _, err := c.PrepareCloud(ctx, spec); err == nil {
		t.Fatal("expected invalid base64 CA error")
	}
}
