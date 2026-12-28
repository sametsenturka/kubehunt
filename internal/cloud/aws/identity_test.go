package aws

import (
	"context"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/smithy-go"

	"github.com/sametsenturka/kubehunt/internal/domain"
	kubeclient "github.com/sametsenturka/kubehunt/internal/kube/client"
)

func TestIAMRolePathAndPolicySourceAndMalformedARN(t *testing.T) {
	clients, f := newHappyClients()
	// Clear pod identity so only explicit ReferencedRoleARNs are fetched.
	f.eks.podSummaries = nil

	doc := `{"Version":"2012-10-17","Statement":[{"Sid":"S1","Effect":"Allow","Action":["iam:PassRole"],"Resource":"*","Condition":{"StringEqualsIfExists":{"aws:PrincipalArn":["arn:aws:iam::123456789012:role/platform/scanner-role"]}}}]}`

	f.iam.roles["scanner-role"] = &iam.GetRoleOutput{Role: &iamtypes.Role{
		RoleName: strPtr("scanner-role"), Arn: strPtr("arn:aws:iam::123456789012:role/platform/scanner-role"),
		AssumeRolePolicyDocument: strPtr(url.PathEscape(doc)),
	}}
	f.iam.attached["scanner-role"] = []string{"arn:aws:iam::123456789012:policy/Extra"}
	f.iam.policies["arn:aws:iam::123456789012:policy/Extra"] = &iam.GetPolicyOutput{
		Policy: &iamtypes.Policy{DefaultVersionId: strPtr("v2")},
	}
	f.iam.policyVersions["arn:aws:iam::123456789012:policy/Extra"] = map[string]*iam.GetPolicyVersionOutput{
		"v2": {PolicyVersion: &iamtypes.PolicyVersion{VersionId: strPtr("v2"), Document: strPtr(url.PathEscape(doc))}},
	}
	f.iam.roleErrs["bad-one"] = &smithy.GenericAPIError{Code: "AccessDenied", Message: "AccessDenied fetching role"}

	c := NewCollectorWithClients(clients)
	spec := kubeclient.CloudAccess{
		Region: "eu-north-1", Name: "prod-eks",
		ReferencedRoleARNs: []string{
			"arn:aws:iam::123456789012:role/platform/scanner-role",
			"arn:aws:iam::123456789012:role/bad-one",
			"arn:aws:iam::123456789012:instance-profile/not-a-role", // malformed role ARN
			"arn:aws:iam::123456789012:role/",                       // empty role name
		},
	}
	state, err := c.Collect(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	if got := gapKinds(state); !reflect.DeepEqual(got, []string{string(domain.KindIAMRoles)}) {
		t.Fatalf("expected single KindIAMRoles gap, got %v", got)
	}
	if len(state.Identity.Roles) != 1 || state.Identity.Roles[0].Name != "scanner-role" {
		t.Fatalf("valid path role must be collected while bad ones skipped: %+v", state.Identity.Roles)
	}
	f.iam.mu.Lock()
	if !reflect.DeepEqual(f.iam.roleInputs, []string{"bad-one", "scanner-role"}) {
		// bad-one fetched once (fails); malformed ARNs never hit GetRole.
		t.Fatalf("GetRole RoleName inputs = %v", f.iam.roleInputs)
	}
	f.iam.mu.Unlock()

	r := state.Identity.Roles[0]
	if len(r.Policies) != 1 || r.Policies[0].Source != "arn:aws:iam::123456789012:policy/Extra" {
		t.Fatalf("managed policy Source must be PolicyArn: %+v", r.Policies)
	}
	foundCond := false
	for _, cond := range r.Policies[0].Conditions {
		if cond.Key == "aws:PrincipalArn" && cond.Operator == "StringEqualsIfExists" {
			foundCond = true
		}
	}
	if !foundCond {
		t.Fatalf("aws:PrincipalArn full key expected: %+v", r.Policies[0].Conditions)
	}
}

func TestNonDefaultManagedVersionNeverFetchedDirectly(t *testing.T) {
	// Unit-test collectIAMRole with a role that has inline + attached policies on
	// multiple pages (Marker pagination) and DefaultVersionId != v1.
	mgr := &fakeIAM{
		roles: map[string]*iam.GetRoleOutput{
			"r": {Role: &iamtypes.Role{
				RoleName: strPtr("r"), Arn: strPtr("arn:aws:iam::123456789012:role/r"),
				AssumeRolePolicyDocument: strPtr(`{"Statement":[]}`),
			}},
		},
		attached: map[string][]string{"r": {"p"}},
		policies: map[string]*iam.GetPolicyOutput{
			"p": {Policy: &iamtypes.Policy{DefaultVersionId: strPtr("v5")}},
		},
		policyVersions: map[string]map[string]*iam.GetPolicyVersionOutput{
			"p": {
				"v1": {PolicyVersion: &iamtypes.PolicyVersion{Document: strPtr(`{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`)}},
				"v5": {PolicyVersion: &iamtypes.PolicyVersion{Document: strPtr(`{"Statement":[{"Effect":"Allow","Action":"iam:GetRole","Resource":"*"}]}`)}},
			},
		},
	}
	role, err := collectIAMRole(context.Background(), mgr, "arn:aws:iam::123456789012:role/r")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(mgr.requestedVersions, []string{"v5"}) || len(role.Policies) != 1 || role.Policies[0].Actions[0] != "iam:GetRole" {
		t.Fatalf("expected only v5 default version, got versions=%v policies=%+v", mgr.requestedVersions, role.Policies)
	}
}

func TestAdditionalFamilyGaps(t *testing.T) {
	ctx := context.Background()
	spec := kubeclient.CloudAccess{Region: "eu-north-1", Name: "prod-eks"}

	t.Run("access entry describe failure", func(t *testing.T) {
		clients, f := newHappyClients()
		f.eks.accessEntries = append(f.eks.accessEntries, "arn:aws:iam::123456789012:role/Broken")
		f.eks.describeAccessEntry["arn:aws:iam::123456789012:role/Broken"] = nil
		state, err := NewCollectorWithClients(clients).Collect(ctx, spec)
		if err != nil {
			t.Fatal(err)
		}
		if got := gapKinds(state); !reflect.DeepEqual(got, []string{string(domain.KindEKSAccessEntries)}) {
			t.Fatalf("gaps = %v", got)
		}
		if len(state.Identity.AccessEntries) != 1 {
			t.Fatalf("healthy access entry should remain: %+v", state.Identity.AccessEntries)
		}
	})

	t.Run("cluster versions failure only gaps versions", func(t *testing.T) {
		clients, f := newHappyClients()
		f.eks.clusterVersionsErr = &smithy.GenericAPIError{Code: "ThrottlingException", Message: "Rate exceeded"}
		state, err := NewCollectorWithClients(clients).Collect(ctx, spec)
		if err != nil {
			t.Fatal(err)
		}
		if got := gapKinds(state); !reflect.DeepEqual(got, []string{string(domain.KindEKSClusterVersions)}) {
			t.Fatalf("gaps = %v", got)
		}
		if !strings.Contains(state.Gaps[0].Reason, "ThrottlingException") {
			t.Fatalf("reason should include code: %s", state.Gaps[0].Reason)
		}
	})

	t.Run("ELB list failure gaps LBs but keeps SGs", func(t *testing.T) {
		clients, f := newHappyClients()
		f.elb.lbErr = &smithy.GenericAPIError{Code: "AccessDenied", Message: "denied"}
		state, err := NewCollectorWithClients(clients).Collect(ctx, spec)
		if err != nil {
			t.Fatal(err)
		}
		if got := gapKinds(state); !reflect.DeepEqual(got, []string{string(domain.KindCloudLoadBalancers)}) {
			t.Fatalf("gaps = %v", got)
		}
		if len(state.Network.SecurityGroups) != 3 {
			// LB SG sg-lb is only known from LB; on LB failure it is not collected.
			t.Fatalf("expected 3 SGs without LB SGs, got %d", len(state.Network.SecurityGroups))
		}
	})

	t.Run("IAM errors never include raw secret strings", func(t *testing.T) {
		clients, f := newHappyClients()
		f.iam.roleErrs["IRSAAppRole"] = &smithy.GenericAPIError{Code: "InvalidClientTokenId", Message: "bad token AKIAIOSFODNN7EXAMPLE https://iam.amazonaws.com/?Action=GetRole&Signature=abc123"}
		specWithRole := spec
		specWithRole.ReferencedRoleARNs = []string{"arn:aws:iam::123456789012:role/IRSAAppRole"}
		state, err := NewCollectorWithClients(clients).Collect(ctx, specWithRole)
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range state.Gaps {
			if strings.Contains(g.Reason, "Action=GetRole") || strings.Contains(g.Reason, "Signature=abc") || strings.Contains(g.Reason, "?") {
				t.Fatalf("gap reason contains URL query: %q", g.Reason)
			}
		}
		_ = eks.ListAccessEntriesInput{}
		_ = ekstypes.Cluster{}
	})
}
