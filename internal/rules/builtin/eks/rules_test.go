package eks_test

import (
	"context"
	"encoding/json"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/eks"
	"github.com/sametsenturka/kubehunt/internal/rules/engine"
)

func boolPtr(b bool) *bool { return &b }

func cleanEKSState() domain.ClusterState {
	arn := "arn:aws:eks:eu-north-1:123456789012:cluster/clean-eks"
	issuerHost := "oidc.eks.eu-north-1.amazonaws.com/id/EXAMPLEOIDC123"
	return domain.ClusterState{
		Cluster: domain.ClusterMetadata{Name: "clean-eks", Version: "v1.35.2-eks-49d8fe8"},
		Cloud: &domain.CloudState{
			Provider:    "aws",
			Platform:    "eks",
			NativeID:    arn,
			DisplayName: "clean-eks",
			ScopeID:     "123456789012",
			Region:      "eu-north-1",
			EKS: &domain.EKSContext{
				Status:                "ACTIVE",
				KubernetesVersion:     "1.35",
				PlatformVersion:       "eks.13",
				EndpointPublicAccess:  false,
				EndpointPrivateAccess: true,
				PublicAccessCidrs:     []string{"10.0.0.0/16"},
				EncryptionKeyARNs:     []string{"arn:aws:kms:eu-north-1:123456789012:key/11111111-2222-3333-4444-555555555555"},
				KMSKeys: []domain.CloudKMSKey{{
					KeyARN:          "arn:aws:kms:eu-north-1:123456789012:key/11111111-2222-3333-4444-555555555555",
					KeyManager:      "CUSTOMER",
					KeyState:        "Enabled",
					KeySpec:         "SYMMETRIC_DEFAULT",
					KeyUsage:        "ENCRYPT_DECRYPT",
					RotationEnabled: boolPtr(true),
				}},
				Logs: map[string]bool{
					"audit":             true,
					"api":               true,
					"authenticator":     true,
					"scheduler":         false,
					"controllerManager": false,
				},
				AuthenticationMode:    "API",
				BootstrapCreatorAdmin: false,
				OIDCIssuer:            "https://" + issuerHost,
				AutoMode:              false,
				Tags:                  map[string]string{"Environment": "prod", "aws:eks:cluster-name": "clean-eks"},
				Addons: []domain.EKSAddon{{
					Name: "vpc-cni", Version: "v1.19.0-eksbuild.1", DefaultVersion: "v1.19.0-eksbuild.1", Status: "ACTIVE",
				}},
				NodeGroups: []domain.EKSNodeGroup{{
					Name:             "ng-clean",
					ARN:              arn + "/nodegroup/ng-clean/abcd",
					Version:          "v1.35.2-eks-49d8fe8",
					AmiType:          "AL2023_x86_64_STANDARD",
					Status:           "ACTIVE",
					LaunchTemplateID: "lt-0123456789abcdef0",
					IMDSObserved:     true,
					IMDSTokens:       "required",
					IMDSHopLimit:     1,
				}},
				ClusterVersions: map[string]domain.EKSVersionSupport{
					"1.35": {Status: "STANDARD_SUPPORT"},
					"1.34": {Status: "STANDARD_SUPPORT"},
				},
			},
			Network: &domain.CloudNetworkContext{
				SecurityGroups: []domain.CloudSecurityGroup{{
					ID:      "sg-0123456789abcdef0",
					ARN:     "arn:aws:ec2:eu-north-1:123456789012:security-group/sg-0123456789abcdef0",
					Name:    "clean-nodes",
					Purpose: "nodes",
					Rules: []domain.SecurityGroupRule{{
						Egress: false, Protocol: "tcp", FromPort: 443, ToPort: 443, CidrIPv4: "10.0.0.0/16",
					}},
				}},
				LoadBalancers: []domain.CloudLoadBalancer{{
					ARN:    "arn:aws:elasticloadbalancing:eu-north-1:123456789012:loadbalancer/app/clean/123456",
					Name:   "clean-internal-lb",
					Scheme: "internal",
					Listeners: []domain.CloudListener{{
						Port: 443, Protocol: "HTTPS", DefaultActionType: "forward",
					}},
				}},
			},
			Identity: &domain.CloudIdentityContext{
				Roles: []domain.CloudIAMRole{{
					ARN:    "arn:aws:iam::123456789012:role/eks-sa-clean",
					Name:   "eks-sa-clean",
					RoleID: "AROACLEAN1234567890",
					Trust: []domain.IAMStatement{{
						Effect:     "Allow",
						Actions:    []string{"sts:AssumeRoleWithWebIdentity"},
						Principals: []string{"arn:aws:iam::123456789012:oidc-provider/" + issuerHost},
						Conditions: []domain.IAMCondition{
							{Operator: "StringEquals", Key: issuerHost + ":sub", Values: []string{"system:serviceaccount:prod:app-sa"}},
							{Operator: "StringEquals", Key: issuerHost + ":aud", Values: []string{"sts.amazonaws.com"}},
						},
					}},
					Policies: []domain.IAMStatement{{
						Effect: "Allow", Actions: []string{"s3:GetObject"}, Resources: []string{"arn:aws:s3:::clean-bucket/data/*"}, Source: "inline-app",
					}},
				}},
				AccessEntries: []domain.EKSAccessEntry{{
					PrincipalARN:     "arn:aws:iam::123456789012:role/platform-admins-sso",
					Type:             "STANDARD",
					KubernetesGroups: []string{"platform-admins"},
				}},
				AccessPolicyAssociations: []domain.AccessPolicyAssociation{{
					PrincipalArn: "arn:aws:iam::123456789012:role/readonly-sso",
					PolicyArn:    "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy",
					ScopeType:    "namespace",
					Namespaces:   []string{"default"},
				}},
			},
		},
	}
}

type ruleCase struct {
	id       string
	severity domain.Severity
	mutate   func(*domain.ClusterState)
}

func ruleCases() []ruleCase {
	return []ruleCase{
		{"KSCAN-EKS-101", domain.SeverityHigh, func(s *domain.ClusterState) {
			s.Cloud.EKS.EndpointPublicAccess = true
			s.Cloud.EKS.PublicAccessCidrs = []string{"0.0.0.0/0"}
		}},
		{"KSCAN-EKS-102", domain.SeverityLow, func(s *domain.ClusterState) {
			s.Cloud.EKS.EndpointPublicAccess = true
			s.Cloud.EKS.PublicAccessCidrs = []string{"203.0.113.5/32"}
		}},
		{"KSCAN-EKS-103", domain.SeverityLow, func(s *domain.ClusterState) {
			s.Cloud.EKS.EndpointPrivateAccess = false
		}},
		{"KSCAN-EKS-104", domain.SeverityHigh, func(s *domain.ClusterState) {
			s.Cloud.Network.SecurityGroups[0].Rules = append(s.Cloud.Network.SecurityGroups[0].Rules, domain.SecurityGroupRule{
				Protocol: "tcp", FromPort: 22, ToPort: 22, CidrIPv4: "0.0.0.0/0",
			})
		}},
		{"KSCAN-EKS-105", domain.SeverityMedium, func(s *domain.ClusterState) {
			s.Cloud.Network.SecurityGroups[0].Rules = append(s.Cloud.Network.SecurityGroups[0].Rules, domain.SecurityGroupRule{
				Protocol: "tcp", FromPort: 30000, ToPort: 32767, CidrIPv4: "0.0.0.0/0",
			})
			s.Services = append(s.Services, domain.Service{Metadata: domain.Metadata{Name: "web", Namespace: "prod"}, Type: "NodePort"})
		}},
		{"KSCAN-EKS-106", domain.SeverityMedium, func(s *domain.ClusterState) {
			s.Cloud.Network.LoadBalancers = append(s.Cloud.Network.LoadBalancers, domain.CloudLoadBalancer{
				ARN: "arn:aws:elasticloadbalancing:eu-north-1:123456789012:loadbalancer/app/pub/1", Name: "pub-lb", Scheme: "internet-facing",
				Listeners: []domain.CloudListener{{Port: 80, Protocol: "HTTP", DefaultActionType: "forward"}},
			})
		}},
		{"KSCAN-EKS-107", domain.SeverityMedium, func(s *domain.ClusterState) {
			s.Cloud.EKS.NodeGroups[0].IMDSTokens = "optional"
		}},
		{"KSCAN-EKS-108", domain.SeverityMedium, func(s *domain.ClusterState) {
			s.Cloud.EKS.NodeGroups[0].IMDSHopLimit = 2
		}},
		{"KSCAN-EKS-109", domain.SeverityHigh, func(s *domain.ClusterState) {
			s.Cloud.Network.LoadBalancers = append(s.Cloud.Network.LoadBalancers, domain.CloudLoadBalancer{
				ARN: "arn:aws:elasticloadbalancing:eu-north-1:123456789012:loadbalancer/app/pub2/2", Name: "pub2-lb", Scheme: "internet-facing",
				SecurityGroupIDs: []string{"sg-lbpublic"},
			})
			s.Cloud.Network.SecurityGroups = append(s.Cloud.Network.SecurityGroups,
				domain.CloudSecurityGroup{ID: "sg-lbpublic", Name: "lb-public-sg", Purpose: "load-balancer", Rules: []domain.SecurityGroupRule{{
					Protocol: "-1", FromPort: -1, ToPort: -1, CidrIPv4: "0.0.0.0/0",
				}}},
				domain.CloudSecurityGroup{ID: "sg-lbinternal", Name: "lb-internal-sg", Purpose: "load-balancer", Rules: []domain.SecurityGroupRule{{
					Protocol: "-1", FromPort: -1, ToPort: -1, CidrIPv4: "0.0.0.0/0",
				}}},
			)
			s.Cloud.Network.LoadBalancers = append(s.Cloud.Network.LoadBalancers, domain.CloudLoadBalancer{
				ARN: "arn:aws:elasticloadbalancing:eu-north-1:123456789012:loadbalancer/app/int/3", Name: "int-lb", Scheme: "internal",
				SecurityGroupIDs: []string{"sg-lbinternal"},
			})
		}},
		{"KSCAN-EKS-201", domain.SeverityHigh, func(s *domain.ClusterState) {
			s.Cloud.Identity.Roles = append(s.Cloud.Identity.Roles, domain.CloudIAMRole{
				ARN: "arn:aws:iam::123456789012:role/irsa-wildcard", Name: "irsa-wildcard",
				Trust: []domain.IAMStatement{{
					Effect: "Allow", Actions: []string{"sts:AssumeRoleWithWebIdentity"},
					Principals: []string{"arn:aws:iam::123456789012:oidc-provider/oidc.eks.eu-north-1.amazonaws.com/id/EXAMPLEOIDC123"},
					Conditions: []domain.IAMCondition{
						{Operator: "StringLike", Key: "sub", Values: []string{"*"}},
						{Operator: "StringEquals", Key: "aud", Values: []string{"sts.amazonaws.com"}},
					},
				}},
			})
		}},
		{"KSCAN-EKS-202", domain.SeverityHigh, func(s *domain.ClusterState) {
			s.Cloud.Identity.Roles = append(s.Cloud.Identity.Roles, domain.CloudIAMRole{
				ARN: "arn:aws:iam::123456789012:role/cross-cluster-role", Name: "cross-cluster-role",
				Trust: []domain.IAMStatement{{
					Effect: "Allow", Actions: []string{"sts:AssumeRoleWithWebIdentity"},
					Principals: []string{"arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-west-2.amazonaws.com/id/OTHERCLUSTER"},
					Conditions: []domain.IAMCondition{
						{Operator: "StringEquals", Key: "sub", Values: []string{"system:serviceaccount:prod:sa"}},
						{Operator: "StringEquals", Key: "aud", Values: []string{"sts.amazonaws.com"}},
					},
				}},
			})
		}},
		{"KSCAN-EKS-203", domain.SeverityMedium, func(s *domain.ClusterState) {
			s.Cloud.Identity.Roles[0].Policies = append(s.Cloud.Identity.Roles[0].Policies, domain.IAMStatement{
				Effect: "Allow", Actions: []string{"sts:AssumeRole"}, Resources: []string{"*"},
			})
		}},
		{"KSCAN-EKS-204", domain.SeverityHigh, func(s *domain.ClusterState) {
			s.Cloud.Identity.Roles[0].Policies = append(s.Cloud.Identity.Roles[0].Policies, domain.IAMStatement{
				Effect: "Allow", Actions: []string{"iam:*"}, Resources: []string{"*"},
			})
		}},
		{"KSCAN-EKS-205", domain.SeverityLow, func(s *domain.ClusterState) {
			s.Cloud.Identity.Roles[0].Policies = append(s.Cloud.Identity.Roles[0].Policies, domain.IAMStatement{
				Effect: "Allow", Actions: []string{"secretsmanager:*"}, Resources: []string{"*"},
			})
		}},
		{"KSCAN-EKS-206", domain.SeverityCritical, func(s *domain.ClusterState) {
			s.Cloud.Identity.AccessEntries = append(s.Cloud.Identity.AccessEntries, domain.EKSAccessEntry{
				PrincipalARN: "arn:aws:iam::123456789012:role/superuser-entry", Type: "STANDARD", KubernetesGroups: []string{"system:masters"},
			})
		}},
		{"KSCAN-EKS-210", domain.SeverityHigh, func(s *domain.ClusterState) {
			s.Cloud.Identity.AccessPolicyAssociations = append(s.Cloud.Identity.AccessPolicyAssociations, domain.AccessPolicyAssociation{
				PrincipalArn: "arn:aws:iam::123456789012:role/cluster-admin-entry",
				PolicyArn:    "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
				ScopeType:    "cluster",
			})
		}},
		{"KSCAN-EKS-211", domain.SeverityLow, func(s *domain.ClusterState) {
			s.Cloud.Identity.AccessEntries = append(s.Cloud.Identity.AccessEntries, domain.EKSAccessEntry{
				PrincipalARN: "arn:aws:iam::123456789012:user/alice", Type: "STANDARD",
			})
		}},
		{"KSCAN-EKS-301", domain.SeverityHigh, func(s *domain.ClusterState) {
			s.Cloud.EKS.KMSKeys[0].KeyState = "Disabled"
		}},
		{"KSCAN-EKS-302", domain.SeverityMedium, func(s *domain.ClusterState) {
			s.Cloud.Parameters = map[string]string{"requireCustomerManagedKey": "true"}
			s.Cloud.EKS.EncryptionKeyARNs = nil
			s.Cloud.EKS.KMSKeys = []domain.CloudKMSKey{{KeyARN: "arn:aws:kms:eu-north-1:123456789012:key/aws-default", KeyManager: "AWS", KeyState: "Enabled"}}
		}},
		{"KSCAN-EKS-303", domain.SeverityLow, func(s *domain.ClusterState) {
			s.Cloud.EKS.KMSKeys[0].RotationEnabled = boolPtr(false)
		}},
		{"KSCAN-EKS-401", domain.SeverityMedium, func(s *domain.ClusterState) {
			s.Cloud.EKS.Logs["audit"] = false
		}},
		{"KSCAN-EKS-402", domain.SeverityLow, func(s *domain.ClusterState) {
			s.Cloud.EKS.Logs["api"] = false
		}},
		{"KSCAN-EKS-501", domain.SeverityHigh, func(s *domain.ClusterState) {
			s.Cloud.EKS.KubernetesVersion = "v1.27.16-eks-abc"
			s.Cloud.EKS.ClusterVersions["1.27"] = domain.EKSVersionSupport{Status: "UNSUPPORTED", EndOfStandardEnd: "2025-07-24T00:00:00Z"}
		}},
		{"KSCAN-EKS-502", domain.SeverityLow, func(s *domain.ClusterState) {
			s.Cloud.EKS.NodeGroups[0].Version = "v1.34.5-eks-1234"
		}},
		{"KSCAN-EKS-503", domain.SeverityHigh, func(s *domain.ClusterState) {
			s.Cloud.EKS.NodeGroups[0].Version = "v1.27.10-eks-old"
			s.Cloud.EKS.ClusterVersions["1.27"] = domain.EKSVersionSupport{Status: "UNSUPPORTED"}
		}},
		{"KSCAN-EKS-504", domain.SeverityInfo, func(s *domain.ClusterState) {
			s.Cloud.EKS.Addons[0].Version = "v1.18.0-eksbuild.1"
		}},
		{"KSCAN-EKS-601", domain.SeverityInfo, func(s *domain.ClusterState) {
			s.Cloud.EKS.Tags = map[string]string{"aws:cloudformation:stack-name": "eks-stack"}
		}},
		{"KSCAN-EKS-602", domain.SeverityLow, func(s *domain.ClusterState) {
			s.Cloud.EKS.AuthenticationMode = "CONFIG_MAP"
		}},
		{"KSCAN-EKS-603", domain.SeverityInfo, func(s *domain.ClusterState) {
			s.Cloud.EKS.AuthenticationMode = "API_AND_CONFIG_MAP"
		}},
		{"KSCAN-EKS-604", domain.SeverityMedium, func(s *domain.ClusterState) {
			s.Cloud.EKS.AuthenticationMode = "CONFIG_MAP"
			s.Roles = append(s.Roles, domain.Role{
				Metadata: domain.Metadata{Name: "configmap-editor", Namespace: "kube-system"},
				Rules:    []domain.PolicyRule{{Verbs: []string{"update", "patch"}, APIGroups: []string{""}, Resources: []string{"configmaps"}}},
			})
			s.RoleBindings = append(s.RoleBindings, domain.RoleBinding{
				Metadata: domain.Metadata{Name: "bind-cm-editor", Namespace: "kube-system"},
				RoleRef:  domain.RoleReference{Kind: "Role", Name: "configmap-editor", APIGroup: "rbac.authorization.k8s.io"},
				Subjects: []domain.Subject{{Kind: "User", Name: "alice", APIGroup: "rbac.authorization.k8s.io"}},
			})
		}},
	}
}

func findRule(t *testing.T, id string) rules.Rule {
	t.Helper()
	for _, r := range eks.Rules() {
		if r.Metadata().ID == id {
			return r
		}
	}
	t.Fatalf("rule %s not found in eks.Rules()", id)
	return nil
}

func TestRulesCountAndEngineMetadata(t *testing.T) {
	all := eks.Rules()
	seen := make(map[string]rules.Metadata, len(all))
	for _, r := range all {
		m := r.Metadata()
		if m.Version != "1.0.0" {
			t.Errorf("%s Version = %q, want 1.0.0", m.ID, m.Version)
		}
		if m.DefaultSeverity.Rank() == 0 {
			t.Errorf("%s invalid DefaultSeverity %q", m.ID, m.DefaultSeverity)
		}
		if strings.Join(m.Techniques, ",") != strings.Join(rules.Techniques(m.ID), ",") {
			t.Errorf("%s Techniques = %v, want catalog mapping %v", m.ID, m.Techniques, rules.Techniques(m.ID))
		}
		if len(m.AffectedResourceTypes) == 0 || len(m.RequiredCapabilities) == 0 || m.Remediation == "" || m.Description == "" {
			t.Errorf("%s incomplete metadata", m.ID)
		}
		hasClusterCap := false
		for _, c := range m.RequiredCapabilities {
			if c == domain.CapabilityEKSClusterDescribe {
				hasClusterCap = true
			}
		}
		if !hasClusterCap {
			t.Errorf("%s missing CapabilityEKSClusterDescribe", m.ID)
		}
		switch m.Domain {
		case rules.DomainCloud:
			if m.ID != "KSCAN-EKS-601" && m.ID != "KSCAN-EKS-603" {
				t.Errorf("unexpected DomainCloud rule %s", m.ID)
			}
			if len(m.OWASPMappings) != 0 {
				t.Errorf("%s DomainCloud should have no OWASPMappings", m.ID)
			}
			if m.CloudCategory != "governance" && m.CloudCategory != "identity" {
				t.Errorf("%s unexpected CloudCategory %q", m.ID, m.CloudCategory)
			}
		default:
			primary := 0
			for _, mapping := range m.OWASPMappings {
				if mapping.Type == rules.MappingPrimary {
					primary++
				}
			}
			if primary != 1 {
				t.Errorf("%s primary mapping count = %d, want 1", m.ID, primary)
			}
			if m.CloudCategory != "" {
				t.Errorf("%s OWASP rule must not set CloudCategory", m.ID)
			}
		}
		if _, dup := seen[m.ID]; dup {
			t.Fatalf("duplicate rule ID %s", m.ID)
		}
		seen[m.ID] = m
	}
	// Note: 30 executable rules are specified in §5 (403 is a Manual Note control).
	if len(all) != 30 {
		t.Fatalf("expected 30 rules from the specified ID list, got %d", len(all))
	}
	cases := ruleCases()
	if len(cases) != len(all) {
		t.Fatalf("table test cases count %d does not match Rules() count %d", len(cases), len(all))
	}
	for _, c := range cases {
		if _, ok := seen[c.id]; !ok {
			t.Errorf("table case ID %s missing from Rules()", c.id)
		}
	}
	if _, err := engine.New(all...); err != nil {
		t.Fatalf("engine.New(eks.Rules()...) failed: %v", err)
	}
	eng, err := engine.New(all...)
	if err != nil {
		t.Fatal(err)
	}
	if cloudRules := eng.CloudRules(cleanEKSState()); len(cloudRules) != 2 {
		t.Fatalf("expected 2 DomainCloud coverage entries, got %d", len(cloudRules))
	}
}

func TestCleanBaselinePassesAllRules(t *testing.T) {
	state := cleanEKSState()
	eng, err := engine.New(eks.Rules()...)
	if err != nil {
		t.Fatal(err)
	}
	findings, err := eng.Evaluate(context.Background(), state)
	if err != nil {
		t.Fatalf("engine.Evaluate on clean baseline failed: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("clean baseline produced %d findings: %+v", len(findings), findings)
	}
	for _, r := range eks.Rules() {
		f, err := r.Evaluate(context.Background(), state)
		if err != nil || len(f) != 0 {
			t.Errorf("%s on clean baseline: findings=%d err=%v", r.Metadata().ID, len(f), err)
		}
	}
	// Check that rules whose applicable resources exist actually checked >0 objects.
	mustCheckPositive := []string{"101", "102", "103", "104", "105", "107", "108", "201", "202", "203", "204", "205", "206", "210", "211", "301", "303", "401", "402", "501", "502", "503", "504", "601", "602", "603"}
	for _, suffix := range mustCheckPositive {
		r := findRule(t, "KSCAN-EKS-"+suffix)
		if r.Checked(state) == 0 {
			t.Errorf("expected %s Checked > 0 on clean baseline", suffix)
		}
	}
}

func TestPerRuleFailFixturesAndDeterminism(t *testing.T) {
	eng, err := engine.New(eks.Rules()...)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, tc := range ruleCases() {
		t.Run(tc.id, func(t *testing.T) {
			state := cleanEKSState()
			tc.mutate(&state)
			r := findRule(t, tc.id)
			if r.Checked(state) <= 0 {
				t.Fatalf("%s Checked = %d, want > 0 on failing fixture", tc.id, r.Checked(state))
			}
			first, err := r.Evaluate(ctx, state)
			if err != nil {
				t.Fatalf("Evaluate error: %v", err)
			}
			second, err := r.Evaluate(ctx, state)
			if err != nil {
				t.Fatalf("second Evaluate error: %v", err)
			}
			if !reflect.DeepEqual(first, second) {
				t.Fatalf("Evaluate not deterministic across runs")
			}
			var matched int
			for _, f := range first {
				if f.RuleID != "" {
					t.Errorf("direct rule Evaluate should leave RuleID to engine applyMetadata, got %q", f.RuleID)
				}
				if f.Resource.Kind == "" || f.Resource.Name == "" {
					t.Errorf("incomplete Resource reference: %+v", f.Resource)
				}
				if f.Resource.Kind != "RoleBinding" && f.Resource.Kind != "ClusterRoleBinding" && f.Resource.Namespace != "" {
					t.Errorf("cloud finding Namespace must be empty, got %q", f.Resource.Namespace)
				}
				if len(f.Evidence) == 0 {
					t.Errorf("finding has no evidence")
				}
				seenFields := map[string]bool{}
				for _, ev := range f.Evidence {
					if ev.Field == "" || ev.Message == "" || ev.Value == "" {
						t.Errorf("incomplete evidence item: %+v", ev)
					}
					if seenFields[ev.Field] {
						t.Errorf("duplicate evidence Field %q (postureKey location noise)", ev.Field)
					}
					seenFields[ev.Field] = true
				}
				if tc.id != "KSCAN-EKS-201" {
					matched++
				}
			}
			if len(first) == 0 {
				t.Fatalf("expected at least 1 finding from %s", tc.id)
			}

			// Run through engine to exercise applyMetadata, validateFinding, and fingerprints.
			engineFindings, err := eng.Evaluate(ctx, state)
			if err != nil {
				t.Fatalf("engine.Evaluate returned validation error: %v", err)
			}
			gotRule := 0
			severities := map[domain.Severity]int{}
			for _, f := range engineFindings {
				if f.RuleID != tc.id {
					continue
				}
				gotRule++
				severities[f.Severity]++
				if f.Fingerprint == "" {
					t.Errorf("engine did not compute fingerprint")
				}
				m := r.Metadata()
				if m.Domain != rules.DomainCloud {
					if f.PrimaryOWASP.ID == "" || f.Title != m.Title || f.Remediation == "" || f.Description == "" {
						t.Errorf("engine metadata not applied properly on %+v", f)
					}
					if f.CloudCategory != "" {
						t.Errorf("OWASP finding should not have CloudCategory %q", f.CloudCategory)
					}
				} else {
					if f.CloudCategory != m.CloudCategory || f.PrimaryOWASP.ID != "" {
						t.Errorf("DomainCloud metadata misapplied: %+v", f)
					}
				}
			}
			if gotRule != len(first) {
				t.Errorf("engine emitted %d findings for %s, direct Evaluate emitted %d", gotRule, tc.id, len(first))
			}
			if severities[tc.severity] == 0 {
				t.Errorf("expected severity %s for %s, got severities %v", tc.severity, tc.id, severities)
			}
			_ = matched
		})
	}
}

func TestSeverityBranchesAndEdgeConditions(t *testing.T) {
	ctx := context.Background()
	eval := func(t *testing.T, id string, mutate func(*domain.ClusterState)) []domain.Finding {
		t.Helper()
		s := cleanEKSState()
		mutate(&s)
		f, err := findRule(t, id).Evaluate(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}

	// 101: public with narrow CIDR passes 101; empty CIDRs fails 101; opt-out parameter disables.
	if f := eval(t, "KSCAN-EKS-101", func(s *domain.ClusterState) {
		s.Cloud.EKS.EndpointPublicAccess = true
		s.Cloud.EKS.PublicAccessCidrs = []string{"203.0.113.0/24"}
	}); len(f) != 0 {
		t.Errorf("101 flagged narrow CIDR public endpoint")
	}
	if f := eval(t, "KSCAN-EKS-101", func(s *domain.ClusterState) {
		s.Cloud.EKS.EndpointPublicAccess = true
		s.Cloud.EKS.PublicAccessCidrs = nil
	}); len(f) != 1 {
		t.Errorf("101 should flag empty PublicAccessCidrs default 0.0.0.0/0, got %d", len(f))
	}

	// 104/105: protocol -1 covers SSH and NodePort; load-balancer purpose excluded from 104/105.
	if f := eval(t, "KSCAN-EKS-104", func(s *domain.ClusterState) {
		s.Cloud.Network.SecurityGroups[0].Purpose = "load-balancer"
		s.Cloud.Network.SecurityGroups[0].Rules[0] = domain.SecurityGroupRule{Protocol: "tcp", FromPort: 3389, ToPort: 3389, CidrIPv6: "::/0"}
	}); len(f) != 0 {
		t.Errorf("104 should exclude load-balancer SG purpose")
	}
	if f := eval(t, "KSCAN-EKS-104", func(s *domain.ClusterState) {
		s.Cloud.Network.SecurityGroups[0].Rules[0] = domain.SecurityGroupRule{Protocol: "tcp", FromPort: 3389, ToPort: 3389, CidrIPv6: "::/0"}
	}); len(f) != 1 {
		t.Errorf("104 should flag IPv6 RDP")
	}

	// 106: HTTP redirect to HTTPS must pass.
	if f := eval(t, "KSCAN-EKS-106", func(s *domain.ClusterState) {
		s.Cloud.Network.LoadBalancers = append(s.Cloud.Network.LoadBalancers, domain.CloudLoadBalancer{
			ARN: "arn:aws:elasticloadbalancing:eu-north-1:123456789012:loadbalancer/app/redir/1", Name: "redir", Scheme: "internet-facing",
			Listeners: []domain.CloudListener{{Port: 80, Protocol: "HTTP", DefaultActionType: "redirect", DefaultRedirectProtocol: "HTTPS"}},
		})
	}); len(f) != 0 {
		t.Errorf("106 flagged HTTP->HTTPS redirect listener")
	}

	// 201 branches: namespace-scoped wildcard Medium, missing aud High, wildcard aud High.
	f201 := eval(t, "KSCAN-EKS-201", func(s *domain.ClusterState) {
		s.Cloud.Identity.Roles[0].Trust[0].Conditions[0].Operator = "StringLike"
		s.Cloud.Identity.Roles[0].Trust[0].Conditions[0].Values = []string{"system:serviceaccount:prod:*"}
	})
	if len(f201) != 1 || f201[0].Severity != domain.SeverityMedium {
		t.Fatalf("201 namespace-scoped wildcard: got %+v, want 1 Medium", f201)
	}
	for _, key := range []string{"aud", "oidc.eks.eu-north-1.amazonaws.com/id/EXAMPLEOIDC123:aud"} {
		f := eval(t, "KSCAN-EKS-201", func(s *domain.ClusterState) {
			conds := s.Cloud.Identity.Roles[0].Trust[0].Conditions
			var kept []domain.IAMCondition
			for _, c := range conds {
				if c.Key == key || (key == "aud" && len(c.Values) == 1 && c.Values[0] == "sts.amazonaws.com") {
					continue
				}
				kept = append(kept, c)
			}
			s.Cloud.Identity.Roles[0].Trust[0].Conditions = kept
		})
		if len(f) != 1 || f[0].Severity != domain.SeverityHigh {
			t.Errorf("201 missing aud should be High: %+v", f)
		}
	}
	f201aud := eval(t, "KSCAN-EKS-201", func(s *domain.ClusterState) {
		s.Cloud.Identity.Roles[0].Trust[0].Conditions[1].Values = []string{"*"}
	})
	if len(f201aud) != 1 || f201aud[0].Severity != domain.SeverityHigh {
		t.Errorf("201 wildcard aud should be High")
	}

	// 203/204/205 non-duplication: iam:* on * emits 204 but NOT 205.
	iamState := cleanEKSState()
	iamState.Cloud.Identity.Roles[0].Policies = append(iamState.Cloud.Identity.Roles[0].Policies, domain.IAMStatement{Effect: "Allow", Actions: []string{"iam:*", "*"}, Resources: []string{"*"}})
	if f, _ := findRule(t, "KSCAN-EKS-205").Evaluate(ctx, iamState); len(f) != 0 {
		t.Errorf("205 duplicated 204 on iam:* / * actions")
	}
	if f, _ := findRule(t, "KSCAN-EKS-204").Evaluate(ctx, iamState); len(f) != 1 {
		t.Errorf("204 should emit 1 finding for iam:* and *")
	}

	// 206 must NOT flag default cluster-admin ClusterRoleBinding, 211 must catch gov user ARNs.
	s206 := cleanEKSState()
	s206.ClusterRoleBindings = append(s206.ClusterRoleBindings, domain.RoleBinding{
		Metadata: domain.Metadata{Name: "cluster-admin"},
		RoleRef:  domain.RoleReference{Kind: "ClusterRole", Name: "cluster-admin"},
		Subjects: []domain.Subject{{Kind: "Group", Name: "system:masters"}},
	})
	if f, _ := findRule(t, "KSCAN-EKS-206").Evaluate(ctx, s206); len(f) != 0 {
		t.Errorf("206 flagged default cluster-admin ClusterRoleBinding")
	}
	if f := eval(t, "KSCAN-EKS-211", func(s *domain.ClusterState) {
		s.Cloud.Identity.AccessEntries = append(s.Cloud.Identity.AccessEntries, domain.EKSAccessEntry{PrincipalARN: "arn:aws-us-gov:iam::123456789012:user/govuser"})
	}); len(f) != 1 {
		t.Errorf("211 should flag GovCloud IAM user ARN")
	}

	// 210 branches.
	s210 := cleanEKSState()
	s210.Cloud.Identity.AccessPolicyAssociations = []domain.AccessPolicyAssociation{
		{PrincipalArn: "arn:aws:iam::123456789012:role/a", PolicyArn: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminViewPolicy", ScopeType: "cluster"},
		{PrincipalArn: "arn:aws:iam::123456789012:role/b", PolicyArn: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy", ScopeType: "namespace", Namespaces: []string{"kube-system", "prod"}},
		{PrincipalArn: "arn:aws:iam::123456789012:role/c", PolicyArn: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy", ScopeType: "namespace"},
	}
	if f, err := findRule(t, "KSCAN-EKS-210").Evaluate(ctx, s210); err != nil || len(f) != 3 {
		t.Fatalf("210 expected 3 findings, got %d (%v)", len(f), err)
	} else {
		wantSevs := map[domain.Severity]bool{domain.SeverityMedium: true, domain.SeverityLow: false}
		for _, finding := range f {
			delete(wantSevs, finding.Severity)
		}
		if len(wantSevs) != 0 {
			t.Errorf("210 branch severities mismatch: %+v", f)
		}
	}

	// 302 KMS AWS-owned key with non-empty EncryptionKeyARNs and param enabled.
	if f := eval(t, "KSCAN-EKS-302", func(s *domain.ClusterState) {
		s.Cloud.Parameters = map[string]string{"requireCustomerManagedKey": "true"}
		s.Cloud.EKS.KMSKeys = append(s.Cloud.EKS.KMSKeys, domain.CloudKMSKey{KeyARN: "arn:aws:kms:eu-north-1:123456789012:key/aws", KeyManager: "AWS", KeyState: "Enabled"})
	}); len(f) != 1 {
		t.Errorf("302 should flag AWS-owned KMS key when param true")
	}

	// 303 skips asymmetric keys with rotation false.
	if f := eval(t, "KSCAN-EKS-303", func(s *domain.ClusterState) {
		s.Cloud.EKS.KMSKeys = append(s.Cloud.EKS.KMSKeys, domain.CloudKMSKey{KeyARN: "arn:aws:kms:...:asym", KeyManager: "CUSTOMER", KeySpec: "RSA_2048", KeyUsage: "SIGN_VERIFY", RotationEnabled: boolPtr(false)})
	}); len(f) != 0 {
		t.Errorf("303 flagged non-symmetric key")
	}

	// 402 only runs when audit enabled.
	if f := eval(t, "KSCAN-EKS-402", func(s *domain.ClusterState) {
		s.Cloud.EKS.Logs["audit"] = false
		s.Cloud.EKS.Logs["api"] = false
	}); len(f) != 0 {
		t.Errorf("402 flagged when audit itself disabled")
	}

	// 501 extended support Medium + DELETING skipped; 502 lag >=2 Medium + param lag; 503 EXTENDED Medium + custom AMI skipped.
	f501ext := eval(t, "KSCAN-EKS-501", func(s *domain.ClusterState) {
		s.Cloud.EKS.KubernetesVersion = "1.32"
		s.Cloud.EKS.ClusterVersions["1.32"] = domain.EKSVersionSupport{Status: "EXTENDED_SUPPORT", EndOfStandardEnd: "2026-01-01"}
	})
	if len(f501ext) != 1 || f501ext[0].Severity != domain.SeverityMedium {
		t.Errorf("501 EXTENDED_SUPPORT should be Medium, got %+v", f501ext)
	}
	s501del := cleanEKSState()
	s501del.Cloud.EKS.Status = "DELETING"
	s501del.Cloud.EKS.KubernetesVersion = "1.20"
	s501del.Cloud.EKS.ClusterVersions["1.20"] = domain.EKSVersionSupport{Status: "UNSUPPORTED"}
	if r := findRule(t, "KSCAN-EKS-501"); r.Checked(s501del) != 0 {
		t.Errorf("501 should have Checked 0 on DELETING")
	} else if f, _ := r.Evaluate(ctx, s501del); len(f) != 0 {
		t.Errorf("501 emitted on DELETING cluster")
	}
	f502med := eval(t, "KSCAN-EKS-502", func(s *domain.ClusterState) {
		s.Cloud.EKS.NodeGroups[0].Version = "v1.33.1-eks-aa"
	})
	if len(f502med) != 1 || f502med[0].Severity != domain.SeverityMedium {
		t.Errorf("502 lag 2 should be Medium, got %+v", f502med)
	}
	s502param := cleanEKSState()
	s502param.Cloud.EKS.NodeGroups[0].Version = "v1.34.1-eks-aa"
	s502param.Cloud.Parameters = map[string]string{"maxAllowedMinorLag": "1"}
	if r := findRule(t, "KSCAN-EKS-502"); r.Checked(s502param) != 1 {
		t.Errorf("502 Checked should stay 1 with relaxed lag threshold")
	} else if f, _ := r.Evaluate(ctx, s502param); len(f) != 0 {
		t.Errorf("502 lag=1 should be allowed when maxAllowedMinorLag=1")
	}
	f503ext := eval(t, "KSCAN-EKS-503", func(s *domain.ClusterState) {
		s.Cloud.EKS.NodeGroups[0].Version = "v1.32.9-eks-bb"
		s.Cloud.EKS.ClusterVersions["1.32"] = domain.EKSVersionSupport{Status: "EXTENDED_SUPPORT"}
	})
	if len(f503ext) != 1 || f503ext[0].Severity != domain.SeverityMedium {
		t.Errorf("503 EXTENDED_SUPPORT should be Medium, got %+v", f503ext)
	}
	s503custom := cleanEKSState()
	s503custom.Cloud.EKS.NodeGroups[0].AmiType = "CUSTOM"
	s503custom.Cloud.EKS.NodeGroups[0].Version = ""
	if r := findRule(t, "KSCAN-EKS-503"); r.Checked(s503custom) != 0 {
		t.Errorf("503 Checked should exclude custom AMI node group with unknown version")
	}

	// 504 skips non-ACTIVE cluster.
	s504 := cleanEKSState()
	s504.Cloud.EKS.Status = "UPDATING"
	s504.Cloud.EKS.Addons[0].Version = "v1.0.0"
	if r := findRule(t, "KSCAN-EKS-504"); r.Checked(s504) != 0 {
		t.Errorf("504 Checked should be 0 when cluster UPDATING")
	}

	// 601 requiredTagKeys branch.
	s601 := cleanEKSState()
	s601.Cloud.Parameters = map[string]string{"requiredTagKeys": "Environment, Owner"}
	if f, _ := findRule(t, "KSCAN-EKS-601").Evaluate(ctx, s601); len(f) != 1 {
		t.Errorf("601 should fail when requiredTagKeys Owner missing")
	}
	s601.Cloud.EKS.Tags["Owner"] = "team-platform"
	if f, _ := findRule(t, "KSCAN-EKS-601").Evaluate(ctx, s601); len(f) != 0 {
		t.Errorf("601 should pass once all requiredTagKeys present")
	}

	// 603 bootstrap creator admin branch with API mode.
	if f := eval(t, "KSCAN-EKS-603", func(s *domain.ClusterState) {
		s.Cloud.EKS.BootstrapCreatorAdmin = true
	}); len(f) != 1 {
		t.Errorf("603 should flag BootstrapCreatorAdmin")
	}
}

func TestOptInAndOptOutParameters(t *testing.T) {
	ctx := context.Background()
	type paramCase struct {
		id     string
		params map[string]string
		fail   func(*domain.ClusterState)
	}
	cases := []paramCase{
		{"KSCAN-EKS-101", map[string]string{"allowUnrestrictedPublicAPI": "true"}, func(s *domain.ClusterState) {
			s.Cloud.EKS.EndpointPublicAccess = true
			s.Cloud.EKS.PublicAccessCidrs = []string{"0.0.0.0/0"}
		}},
		{"KSCAN-EKS-108", map[string]string{"allowPodMetadataAccess": "true"}, func(s *domain.ClusterState) {
			s.Cloud.EKS.NodeGroups[0].IMDSHopLimit = 5
		}},
		{"KSCAN-EKS-205", map[string]string{"reportServiceWildcards": "false"}, func(s *domain.ClusterState) {
			s.Cloud.Identity.Roles[0].Policies = append(s.Cloud.Identity.Roles[0].Policies, domain.IAMStatement{Effect: "Allow", Actions: []string{"s3:*"}, Resources: []string{"*"}})
		}},
		{"KSCAN-EKS-302", nil, func(s *domain.ClusterState) {
			s.Cloud.EKS.EncryptionKeyARNs = nil
		}},
	}
	for _, pc := range cases {
		s := cleanEKSState()
		s.Cloud.Parameters = pc.params
		if pc.fail != nil {
			pc.fail(&s)
		}
		r := findRule(t, pc.id)
		if r.Checked(s) != 0 {
			t.Errorf("%s Checked = %d with parameter disabled, want 0", pc.id, r.Checked(s))
		}
		f, err := r.Evaluate(ctx, s)
		if err != nil || len(f) != 0 {
			t.Errorf("%s Evaluate = %d findings (err=%v) with parameter disabled, want 0", pc.id, len(f), err)
		}
	}
}

func Test604RBACScenarios(t *testing.T) {
	r := findRule(t, "KSCAN-EKS-604")
	ctx := context.Background()

	// API mode must pass and have Checked == 0.
	sAPI := cleanEKSState()
	sAPI.Roles = append(sAPI.Roles, domain.Role{Metadata: domain.Metadata{Name: "cm", Namespace: "kube-system"}, Rules: []domain.PolicyRule{{Verbs: []string{"*"}, Resources: []string{"*"}, APIGroups: []string{"*"}}}})
	sAPI.RoleBindings = append(sAPI.RoleBindings, domain.RoleBinding{Metadata: domain.Metadata{Name: "b", Namespace: "kube-system"}, RoleRef: domain.RoleReference{Kind: "Role", Name: "cm"}, Subjects: []domain.Subject{{Kind: "User", Name: "alice"}}})
	if r.Checked(sAPI) != 0 {
		t.Errorf("604 Checked should be 0 in API mode")
	}
	if f, _ := r.Evaluate(ctx, sAPI); len(f) != 0 {
		t.Errorf("604 emitted finding in API mode")
	}

	// system: subjects and non-kube-system RoleBindings pass in CONFIG_MAP mode.
	sClean := cleanEKSState()
	sClean.Cloud.EKS.AuthenticationMode = "CONFIG_MAP"
	sClean.Roles = append(sClean.Roles, domain.Role{Metadata: domain.Metadata{Name: "cm", Namespace: "kube-system"}, Rules: []domain.PolicyRule{{Verbs: []string{"create", "update"}, APIGroups: []string{""}, Resources: []string{"configmaps"}}}})
	sClean.RoleBindings = append(sClean.RoleBindings,
		domain.RoleBinding{Metadata: domain.Metadata{Name: "sys-b"}, RoleRef: domain.RoleReference{Kind: "Role", Name: "cm"}, Subjects: []domain.Subject{{Kind: "Group", Name: "system:masters"}}},
		domain.RoleBinding{Metadata: domain.Metadata{Name: "sys-b2", Namespace: "kube-system"}, RoleRef: domain.RoleReference{Kind: "Role", Name: "cm"}, Subjects: []domain.Subject{{Kind: "ServiceAccount", Namespace: "kube-system", Name: "system:serviceaccount:kube-system:default"}}},
	)
	// Note "sys-b" has no namespace -> default "" namespace, not kube-system, so not counted. Move sys-b into kube-system explicitly:
	sClean.RoleBindings[0].Metadata.Namespace = "kube-system"
	sClean.ClusterRoleBindings = append(sClean.ClusterRoleBindings, domain.RoleBinding{
		Metadata: domain.Metadata{Name: "cluster-admin"},
		RoleRef:  domain.RoleReference{Kind: "ClusterRole", Name: "cluster-admin"},
		Subjects: []domain.Subject{{Kind: "Group", Name: "system:masters"}},
	})
	sClean.ClusterRoles = append(sClean.ClusterRoles, domain.Role{Metadata: domain.Metadata{Name: "cluster-admin"}, Rules: []domain.PolicyRule{{Verbs: []string{"*"}, Resources: []string{"*"}, APIGroups: []string{"*"}}}})
	if f, _ := r.Evaluate(ctx, sClean); len(f) != 0 {
		t.Errorf("604 flagged system: subjects or non-kube-system RoleBinding: %+v", f)
	}

	// ClusterRoleBinding with non-system Group granting configmaps write fails.
	sCRB := cleanEKSState()
	sCRB.Cloud.EKS.AuthenticationMode = "API_AND_CONFIG_MAP"
	sCRB.ClusterRoles = append(sCRB.ClusterRoles, domain.Role{Metadata: domain.Metadata{Name: "custom-cm-cr"}, Rules: []domain.PolicyRule{{Verbs: []string{"patch"}, APIGroups: []string{""}, Resources: []string{"configmaps"}}}})
	sCRB.ClusterRoleBindings = append(sCRB.ClusterRoleBindings, domain.RoleBinding{
		Metadata: domain.Metadata{Name: "custom-crb"},
		RoleRef:  domain.RoleReference{Kind: "ClusterRole", Name: "custom-cm-cr"},
		Subjects: []domain.Subject{{Kind: "Group", Name: "ops-team"}},
	})
	if f, err := r.Evaluate(ctx, sCRB); err != nil || len(f) != 1 {
		t.Fatalf("604 ClusterRoleBinding expected 1 finding, got %d err %v", len(f), err)
	} else if f[0].Resource.Kind != "ClusterRoleBinding" || f[0].Resource.Namespace != "" {
		t.Errorf("unexpected 604 resource %+v", f[0].Resource)
	}
}

func TestShuffledInputsProduceByteIdenticalFindings(t *testing.T) {
	base := cleanEKSState()
	base.Cloud.EKS.EndpointPublicAccess = true
	base.Cloud.EKS.PublicAccessCidrs = []string{"0.0.0.0/0", "::/0"}
	base.Cloud.EKS.Logs["audit"] = false
	base.Cloud.EKS.NodeGroups[0].IMDSTokens = "optional"
	base.Cloud.EKS.NodeGroups[0].IMDSHopLimit = 3
	base.Cloud.EKS.NodeGroups[0].Version = "1.33"
	base.Cloud.EKS.NodeGroups = append(base.Cloud.EKS.NodeGroups, domain.EKSNodeGroup{Name: "ng-2", Version: "1.27", LaunchTemplateID: "lt-2", IMDSObserved: true, IMDSTokens: "optional", IMDSHopLimit: 4})
	base.Cloud.EKS.ClusterVersions["1.27"] = domain.EKSVersionSupport{Status: "UNSUPPORTED"}
	base.Cloud.EKS.KMSKeys = append(base.Cloud.EKS.KMSKeys, domain.CloudKMSKey{KeyARN: "arn:aws:kms:eu-north-1:123456789012:key/bad", KeyManager: "CUSTOMER", KeyState: "Disabled", RotationEnabled: boolPtr(false)})
	base.Cloud.EKS.KMSKeys[0].RotationEnabled = boolPtr(false)
	base.Cloud.EKS.Addons[0].Version = "old"
	base.Cloud.EKS.Tags = map[string]string{}
	base.Cloud.Network.SecurityGroups[0].Rules = append(base.Cloud.Network.SecurityGroups[0].Rules,
		domain.SecurityGroupRule{Protocol: "-1", FromPort: -1, ToPort: -1, CidrIPv4: "0.0.0.0/0"},
		domain.SecurityGroupRule{Protocol: "tcp", FromPort: 30000, ToPort: 30500, CidrIPv6: "::/0"},
		domain.SecurityGroupRule{Protocol: "tcp", FromPort: 22, ToPort: 22, CidrIPv4: "0.0.0.0/0"},
	)
	base.Cloud.Identity.Roles = append(base.Cloud.Identity.Roles, domain.CloudIAMRole{
		ARN: "arn:aws:iam::123456789012:role/messy", Name: "messy",
		Trust: []domain.IAMStatement{{
			Effect: "Allow", Actions: []string{"sts:AssumeRoleWithWebIdentity"},
			Principals: []string{"arn:aws:iam::123456789012:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/XYZ"},
			Conditions: []domain.IAMCondition{{Key: "sub", Values: []string{"system:serviceaccount:prod:*", "*"}}},
		}},
		Policies: []domain.IAMStatement{
			{Effect: "Allow", Actions: []string{"iam:*", "sts:AssumeRole"}, Resources: []string{"*", "arn:aws:iam::*:role/*"}},
			{Effect: "Allow", Actions: []string{"s3:*", "kms:*"}, Resources: []string{"*"}},
		},
	})
	base.Cloud.Identity.AccessEntries = append(base.Cloud.Identity.AccessEntries,
		domain.EKSAccessEntry{PrincipalARN: "arn:aws:iam::123456789012:role/m1", KubernetesGroups: []string{"system:masters"}},
		domain.EKSAccessEntry{PrincipalARN: "arn:aws:iam::123456789012:user/u1"},
	)
	base.Cloud.Identity.AccessPolicyAssociations = append(base.Cloud.Identity.AccessPolicyAssociations,
		domain.AccessPolicyAssociation{PrincipalArn: "arn:aws:iam::123456789012:role/p1", PolicyArn: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy", ScopeType: "cluster"},
		domain.AccessPolicyAssociation{PrincipalArn: "arn:aws:iam::123456789012:role/p2", PolicyArn: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminViewPolicy", ScopeType: "cluster"},
	)

	eng, err := engine.New(eks.Rules()...)
	if err != nil {
		t.Fatal(err)
	}
	wantFindings, err := eng.Evaluate(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, err := json.Marshal(wantFindings)
	if err != nil {
		t.Fatal(err)
	}

	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 10; i++ {
		s := base
		// Deep copy slices we shuffle so base is not mutated.
		s.Cloud = cloneCloudForShuffle(base.Cloud)
		s.Cloud.EKS.PublicAccessCidrs = append([]string(nil), base.Cloud.EKS.PublicAccessCidrs...)
		s.Cloud.EKS.NodeGroups = append([]domain.EKSNodeGroup(nil), base.Cloud.EKS.NodeGroups...)
		s.Cloud.EKS.KMSKeys = append([]domain.CloudKMSKey(nil), base.Cloud.EKS.KMSKeys...)
		s.Cloud.EKS.Addons = append([]domain.EKSAddon(nil), base.Cloud.EKS.Addons...)
		s.Cloud.Network = &domain.CloudNetworkContext{SecurityGroups: append([]domain.CloudSecurityGroup(nil), base.Cloud.Network.SecurityGroups...), LoadBalancers: append([]domain.CloudLoadBalancer(nil), base.Cloud.Network.LoadBalancers...)}
		s.Cloud.Network.SecurityGroups[0].Rules = append([]domain.SecurityGroupRule(nil), base.Cloud.Network.SecurityGroups[0].Rules...)
		s.Cloud.Identity = &domain.CloudIdentityContext{
			Roles:                    append([]domain.CloudIAMRole(nil), base.Cloud.Identity.Roles...),
			AccessEntries:            append([]domain.EKSAccessEntry(nil), base.Cloud.Identity.AccessEntries...),
			AccessPolicyAssociations: append([]domain.AccessPolicyAssociation(nil), base.Cloud.Identity.AccessPolicyAssociations...),
		}
		s.Cloud.Identity.Roles[1].Policies = append([]domain.IAMStatement(nil), base.Cloud.Identity.Roles[1].Policies...)
		s.Cloud.Identity.Roles[1].Trust = append([]domain.IAMStatement(nil), base.Cloud.Identity.Roles[1].Trust...)

		rng.Shuffle(len(s.Cloud.EKS.PublicAccessCidrs), func(i, j int) {
			s.Cloud.EKS.PublicAccessCidrs[i], s.Cloud.EKS.PublicAccessCidrs[j] = s.Cloud.EKS.PublicAccessCidrs[j], s.Cloud.EKS.PublicAccessCidrs[i]
		})
		rng.Shuffle(len(s.Cloud.EKS.NodeGroups), func(i, j int) {
			s.Cloud.EKS.NodeGroups[i], s.Cloud.EKS.NodeGroups[j] = s.Cloud.EKS.NodeGroups[j], s.Cloud.EKS.NodeGroups[i]
		})
		rng.Shuffle(len(s.Cloud.EKS.KMSKeys), func(i, j int) {
			s.Cloud.EKS.KMSKeys[i], s.Cloud.EKS.KMSKeys[j] = s.Cloud.EKS.KMSKeys[j], s.Cloud.EKS.KMSKeys[i]
		})
		rng.Shuffle(len(s.Cloud.Network.SecurityGroups[0].Rules), func(i, j int) {
			r := s.Cloud.Network.SecurityGroups[0].Rules
			r[i], r[j] = r[j], r[i]
		})
		rng.Shuffle(len(s.Cloud.Identity.Roles), func(i, j int) {
			s.Cloud.Identity.Roles[i], s.Cloud.Identity.Roles[j] = s.Cloud.Identity.Roles[j], s.Cloud.Identity.Roles[i]
		})
		rng.Shuffle(len(s.Cloud.Identity.AccessEntries), func(i, j int) {
			s.Cloud.Identity.AccessEntries[i], s.Cloud.Identity.AccessEntries[j] = s.Cloud.Identity.AccessEntries[j], s.Cloud.Identity.AccessEntries[i]
		})
		rng.Shuffle(len(s.Cloud.Identity.AccessPolicyAssociations), func(i, j int) {
			s.Cloud.Identity.AccessPolicyAssociations[i], s.Cloud.Identity.AccessPolicyAssociations[j] = s.Cloud.Identity.AccessPolicyAssociations[j], s.Cloud.Identity.AccessPolicyAssociations[i]
		})

		got, err := eng.Evaluate(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		gotJSON, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotJSON) != string(wantJSON) {
			t.Fatalf("iteration %d produced non-deterministic findings after shuffle", i)
		}
	}
}

func cloneCloudForShuffle(c *domain.CloudState) *domain.CloudState {
	cp := *c
	eksCopy := *c.EKS
	cp.EKS = &eksCopy
	return &cp
}
