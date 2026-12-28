package aws

import (
	"context"
	"sync"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

func strPtr(s string) *string { return &s }

type fakeSTS struct {
	stsAPI
	mu      sync.Mutex
	account string
	err     error
}

func (f *fakeSTS) GetCallerIdentity(ctx context.Context, in *sts.GetCallerIdentityInput, optFns ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return &sts.GetCallerIdentityOutput{Account: strPtr(f.account)}, nil
}

type fakeEKS struct {
	eksAPI
	mu sync.Mutex

	describeClusterOut *eks.DescribeClusterOutput
	describeClusterErr error

	listClusters    []*eks.ListClustersOutput
	listClustersErr error

	listNodegroups    []*eks.ListNodegroupsOutput
	listNodegroupsErr error
	nodegroups        map[string]*eks.DescribeNodegroupOutput
	nodegroupErrs     map[string]error

	listAddons    []*eks.ListAddonsOutput
	listAddonsErr error
	addons        map[string]*eks.DescribeAddonOutput
	addonErrs     map[string]error
	addonVersions map[string]*eks.DescribeAddonVersionsOutput

	clusterVersions    []*eks.DescribeClusterVersionsOutput
	clusterVersionsErr error

	fargateNames []string

	podSummaries []*eks.ListPodIdentityAssociationsOutput
	podFull      map[string]*eks.DescribePodIdentityAssociationOutput

	accessEntries       []string
	describeAccessEntry map[string]*eks.DescribeAccessEntryOutput
	accessPolicies      map[string]*eks.ListAssociatedAccessPoliciesOutput
}

func (f *fakeEKS) DescribeCluster(ctx context.Context, in *eks.DescribeClusterInput, optFns ...func(*eks.Options)) (*eks.DescribeClusterOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.describeClusterErr != nil {
		return nil, f.describeClusterErr
	}
	return f.describeClusterOut, nil
}

func (f *fakeEKS) ListClusters(ctx context.Context, in *eks.ListClustersInput, optFns ...func(*eks.Options)) (*eks.ListClustersOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listClustersErr != nil {
		return nil, f.listClustersErr
	}
	if len(f.listClusters) == 0 {
		return &eks.ListClustersOutput{}, nil
	}
	if in.NextToken == nil {
		return f.listClusters[0], nil
	}
	for i := 0; i < len(f.listClusters)-1; i++ {
		if awssdk.ToString(f.listClusters[i].NextToken) == *in.NextToken {
			return f.listClusters[i+1], nil
		}
	}
	return f.listClusters[len(f.listClusters)-1], nil
}

func (f *fakeEKS) ListNodegroups(ctx context.Context, in *eks.ListNodegroupsInput, optFns ...func(*eks.Options)) (*eks.ListNodegroupsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listNodegroupsErr != nil {
		return nil, f.listNodegroupsErr
	}
	if len(f.listNodegroups) == 0 {
		return &eks.ListNodegroupsOutput{}, nil
	}
	if in.NextToken == nil {
		return f.listNodegroups[0], nil
	}
	for i := 0; i < len(f.listNodegroups)-1; i++ {
		if awssdk.ToString(f.listNodegroups[i].NextToken) == *in.NextToken {
			return f.listNodegroups[i+1], nil
		}
	}
	return f.listNodegroups[len(f.listNodegroups)-1], nil
}

func (f *fakeEKS) DescribeNodegroup(ctx context.Context, in *eks.DescribeNodegroupInput, optFns ...func(*eks.Options)) (*eks.DescribeNodegroupOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := awssdk.ToString(in.NodegroupName)
	if err := f.nodegroupErrs[name]; err != nil {
		return nil, err
	}
	return f.nodegroups[name], nil
}

func (f *fakeEKS) ListAddons(ctx context.Context, in *eks.ListAddonsInput, optFns ...func(*eks.Options)) (*eks.ListAddonsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listAddonsErr != nil {
		return nil, f.listAddonsErr
	}
	if len(f.listAddons) == 0 {
		return &eks.ListAddonsOutput{}, nil
	}
	if in.NextToken == nil {
		return f.listAddons[0], nil
	}
	for i := 0; i < len(f.listAddons)-1; i++ {
		if awssdk.ToString(f.listAddons[i].NextToken) == *in.NextToken {
			return f.listAddons[i+1], nil
		}
	}
	return f.listAddons[len(f.listAddons)-1], nil
}

func (f *fakeEKS) DescribeAddon(ctx context.Context, in *eks.DescribeAddonInput, optFns ...func(*eks.Options)) (*eks.DescribeAddonOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := awssdk.ToString(in.AddonName)
	if err := f.addonErrs[name]; err != nil {
		return nil, err
	}
	return f.addons[name], nil
}

func (f *fakeEKS) DescribeAddonVersions(ctx context.Context, in *eks.DescribeAddonVersionsInput, optFns ...func(*eks.Options)) (*eks.DescribeAddonVersionsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if out, ok := f.addonVersions[awssdk.ToString(in.AddonName)]; ok {
		return out, nil
	}
	return &eks.DescribeAddonVersionsOutput{}, nil
}

func (f *fakeEKS) DescribeClusterVersions(ctx context.Context, in *eks.DescribeClusterVersionsInput, optFns ...func(*eks.Options)) (*eks.DescribeClusterVersionsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.clusterVersionsErr != nil {
		return nil, f.clusterVersionsErr
	}
	if len(f.clusterVersions) == 0 {
		return &eks.DescribeClusterVersionsOutput{}, nil
	}
	if in.NextToken == nil {
		return f.clusterVersions[0], nil
	}
	for i := 0; i < len(f.clusterVersions)-1; i++ {
		if awssdk.ToString(f.clusterVersions[i].NextToken) == *in.NextToken {
			return f.clusterVersions[i+1], nil
		}
	}
	return f.clusterVersions[len(f.clusterVersions)-1], nil
}

func (f *fakeEKS) ListFargateProfiles(ctx context.Context, in *eks.ListFargateProfilesInput, optFns ...func(*eks.Options)) (*eks.ListFargateProfilesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &eks.ListFargateProfilesOutput{FargateProfileNames: f.fargateNames}, nil
}

func (f *fakeEKS) ListPodIdentityAssociations(ctx context.Context, in *eks.ListPodIdentityAssociationsInput, optFns ...func(*eks.Options)) (*eks.ListPodIdentityAssociationsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.podSummaries) == 0 {
		return &eks.ListPodIdentityAssociationsOutput{}, nil
	}
	return f.podSummaries[0], nil
}

func (f *fakeEKS) DescribePodIdentityAssociation(ctx context.Context, in *eks.DescribePodIdentityAssociationInput, optFns ...func(*eks.Options)) (*eks.DescribePodIdentityAssociationOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.podFull[awssdkToString(in.AssociationId)], nil
}

func (f *fakeEKS) ListAccessEntries(ctx context.Context, in *eks.ListAccessEntriesInput, optFns ...func(*eks.Options)) (*eks.ListAccessEntriesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &eks.ListAccessEntriesOutput{AccessEntries: f.accessEntries}, nil
}

func (f *fakeEKS) DescribeAccessEntry(ctx context.Context, in *eks.DescribeAccessEntryInput, optFns ...func(*eks.Options)) (*eks.DescribeAccessEntryOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.describeAccessEntry[awssdk.ToString(in.PrincipalArn)], nil
}

func (f *fakeEKS) ListAssociatedAccessPolicies(ctx context.Context, in *eks.ListAssociatedAccessPoliciesInput, optFns ...func(*eks.Options)) (*eks.ListAssociatedAccessPoliciesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if out, ok := f.accessPolicies[awssdkToString(in.PrincipalArn)]; ok {
		return out, nil
	}
	return &eks.ListAssociatedAccessPoliciesOutput{}, nil
}

type fakeEC2 struct {
	ec2API
	mu           sync.Mutex
	ltVersions   map[string]*ec2.DescribeLaunchTemplateVersionsOutput
	ltErrors     map[string]error
	ltInputs     []*ec2.DescribeLaunchTemplateVersionsInput
	sgs          *ec2.DescribeSecurityGroupsOutput
	sgErr        error
	sgRules      map[string][]*ec2.DescribeSecurityGroupRulesOutput
	sgRuleErrors map[string]error
}

func (f *fakeEC2) DescribeLaunchTemplateVersions(ctx context.Context, in *ec2.DescribeLaunchTemplateVersionsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeLaunchTemplateVersionsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ltInputs = append(f.ltInputs, in)
	id := awssdk.ToString(in.LaunchTemplateId)
	if err := f.ltErrors[id]; err != nil {
		return nil, err
	}
	return f.ltVersions[id], nil
}

func (f *fakeEC2) DescribeSecurityGroups(ctx context.Context, in *ec2.DescribeSecurityGroupsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sgErr != nil {
		return nil, f.sgErr
	}
	if f.sgs != nil {
		return f.sgs, nil
	}
	return &ec2.DescribeSecurityGroupsOutput{}, nil
}

func (f *fakeEC2) DescribeSecurityGroupRules(ctx context.Context, in *ec2.DescribeSecurityGroupRulesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupRulesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sgID := ""
	if len(in.Filters) > 0 && len(in.Filters[0].Values) > 0 {
		sgID = in.Filters[0].Values[0]
	}
	if err := f.sgRuleErrors[sgID]; err != nil {
		return nil, err
	}
	pages := f.sgRules[sgID]
	if len(pages) == 0 {
		return &ec2.DescribeSecurityGroupRulesOutput{}, nil
	}
	if in.NextToken == nil {
		return pages[0], nil
	}
	for i := 0; i < len(pages)-1; i++ {
		if awssdk.ToString(pages[i].NextToken) == *in.NextToken {
			return pages[i+1], nil
		}
	}
	return pages[len(pages)-1], nil
}

type fakeKMS struct {
	kmsAPI
	describeOut map[string]*kms.DescribeKeyOutput
	describeErr map[string]error
	rotationOut map[string]*kms.GetKeyRotationStatusOutput
	rotationErr map[string]error
}

func (f *fakeKMS) DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, optFns ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	id := awssdk.ToString(in.KeyId)
	if err := f.describeErr[id]; err != nil {
		return nil, err
	}
	return f.describeOut[id], nil
}

func (f *fakeKMS) GetKeyRotationStatus(ctx context.Context, in *kms.GetKeyRotationStatusInput, optFns ...func(*kms.Options)) (*kms.GetKeyRotationStatusOutput, error) {
	id := awssdkToString(in.KeyId)
	if err := f.rotationErr[id]; err != nil {
		return nil, err
	}
	return f.rotationOut[id], nil
}

type fakeIAM struct {
	iamAPI
	mu                sync.Mutex
	roles             map[string]*iam.GetRoleOutput
	roleErrs          map[string]error
	roleInputs        []string
	inlineNames       map[string][]string
	inlinePolicies    map[string]map[string]*iam.GetRolePolicyOutput
	attached          map[string][]string
	policies          map[string]*iam.GetPolicyOutput
	policyVersions    map[string]map[string]*iam.GetPolicyVersionOutput
	requestedVersions []string
}

func (f *fakeIAM) GetRole(ctx context.Context, in *iam.GetRoleInput, optFns ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := awssdk.ToString(in.RoleName)
	f.roleInputs = append(f.roleInputs, name)
	if err := f.roleErrs[name]; err != nil {
		return nil, err
	}
	return f.roles[name], nil
}

func (f *fakeIAM) ListRolePolicies(ctx context.Context, in *iam.ListRolePoliciesInput, optFns ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &iam.ListRolePoliciesOutput{PolicyNames: f.inlineNames[awssdk.ToString(in.RoleName)]}, nil
}

func (f *fakeIAM) GetRolePolicy(ctx context.Context, in *iam.GetRolePolicyInput, optFns ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	byName := f.inlinePolicies[awssdk.ToString(in.RoleName)]
	return byName[awssdk.ToString(in.PolicyName)], nil
}

func (f *fakeIAM) ListAttachedRolePolicies(ctx context.Context, in *iam.ListAttachedRolePoliciesInput, optFns ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &iam.ListAttachedRolePoliciesOutput{}
	for _, arn := range f.attached[awssdk.ToString(in.RoleName)] {
		out.AttachedPolicies = append(out.AttachedPolicies, iamtypes.AttachedPolicy{PolicyArn: strPtr(arn)})
	}
	return out, nil
}

func (f *fakeIAM) GetPolicy(ctx context.Context, in *iam.GetPolicyInput, optFns ...func(*iam.Options)) (*iam.GetPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.policies[awssdk.ToString(in.PolicyArn)], nil
}

func (f *fakeIAM) GetPolicyVersion(ctx context.Context, in *iam.GetPolicyVersionInput, optFns ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requestedVersions = append(f.requestedVersions, awssdk.ToString(in.VersionId))
	byVer := f.policyVersions[awssdk.ToString(in.PolicyArn)]
	return byVer[awssdkToString(in.VersionId)], nil
}

type fakeELB struct {
	elbAPI
	lbs       *elasticloadbalancingv2.DescribeLoadBalancersOutput
	lbErr     error
	tags      *elasticloadbalancingv2.DescribeTagsOutput
	listeners map[string][]*elasticloadbalancingv2.DescribeListenersOutput
}

func (f *fakeELB) DescribeLoadBalancers(ctx context.Context, in *elasticloadbalancingv2.DescribeLoadBalancersInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeLoadBalancersOutput, error) {
	if f.lbErr != nil {
		return nil, f.lbErr
	}
	return f.lbs, nil
}

func (f *fakeELB) DescribeTags(ctx context.Context, in *elasticloadbalancingv2.DescribeTagsInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeTagsOutput, error) {
	if f.tags != nil {
		return f.tags, nil
	}
	return &elasticloadbalancingv2.DescribeTagsOutput{}, nil
}

func (f *fakeELB) DescribeListeners(ctx context.Context, in *elasticloadbalancingv2.DescribeListenersInput, optFns ...func(*elasticloadbalancingv2.Options)) (*elasticloadbalancingv2.DescribeListenersOutput, error) {
	arn := awssdkToString(in.LoadBalancerArn)
	pages := f.listeners[arn]
	if len(pages) == 0 {
		return &elasticloadbalancingv2.DescribeListenersOutput{}, nil
	}
	if in.Marker == nil {
		return pages[0], nil
	}
	for i := 0; i < len(pages)-1; i++ {
		if awssdk.ToString(pages[i].NextMarker) == *in.Marker {
			return pages[i+1], nil
		}
	}
	return pages[len(pages)-1], nil
}

func awssdkToString(s *string) string { return awssdk.ToString(s) }
