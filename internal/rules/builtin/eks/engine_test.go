package eks_test

import (
	"context"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rules"
	"github.com/sametsenturka/kubehunt/internal/rules/builtin/eks"
	"github.com/sametsenturka/kubehunt/internal/rules/engine"
)

func collectEKSRuleCoverage(eng *engine.Engine, state domain.ClusterState) map[string]domain.RuleCoverage {
	out := make(map[string]domain.RuleCoverage)
	for _, cat := range eng.Coverage(state) {
		for _, rc := range cat.Rules {
			out[rc.RuleID] = rc
		}
	}
	for _, rc := range eng.CloudRules(state) {
		out[rc.RuleID] = rc
	}
	return out
}

func TestNonCloudAndWrongPlatformStates(t *testing.T) {
	ctx := context.Background()
	eng, err := engine.New(eks.Rules()...)
	if err != nil {
		t.Fatal(err)
	}

	for _, state := range []domain.ClusterState{
		{}, // nil Cloud
		{Cloud: &domain.CloudState{Provider: "aws", Platform: "ec2-k8s", EKS: &domain.EKSContext{Logs: map[string]bool{"audit": false}}}},
		{Cloud: &domain.CloudState{Provider: "gcp", Platform: "gke"}},
	} {
		findings, err := eng.Evaluate(ctx, state)
		if err != nil || len(findings) != 0 {
			t.Fatalf("non-matching state produced findings %d (err %v)", len(findings), err)
		}
		coverage := collectEKSRuleCoverage(eng, state)
		if len(coverage) != 0 {
			t.Fatalf("non-matching state reported %d EKS coverage entries, want 0", len(coverage))
		}
	}

	// Missing EKS sub-context on an EKS platform: engine platform filter matches,
	// but our Checked/Evaluate guards must return 0/nil so nothing is emitted.
	missingEKS := domain.ClusterState{Cloud: &domain.CloudState{Provider: "aws", Platform: "eks", EKS: nil}}
	if findings, err := eng.Evaluate(ctx, missingEKS); err != nil || len(findings) != 0 {
		t.Fatalf("missing EKS context produced %d engine findings (err %v)", len(findings), err)
	}
	for _, r := range eks.Rules() {
		if r.Checked(missingEKS) != 0 {
			t.Errorf("%s Checked != 0 on missing EKS context", r.Metadata().ID)
		}
		if f, err := r.Evaluate(ctx, missingEKS); err != nil || len(f) != 0 {
			t.Errorf("%s emitted findings on missing EKS context", r.Metadata().ID)
		}
	}

	for _, state := range []domain.ClusterState{
		{}, // nil Cloud
		{Cloud: &domain.CloudState{Provider: "aws", Platform: "ec2-k8s", EKS: &domain.EKSContext{Logs: map[string]bool{"audit": false}}}},
		{Cloud: &domain.CloudState{Provider: "gcp", Platform: "gke"}},
		{Cloud: &domain.CloudState{Provider: "aws", Platform: "eks", EKS: nil}}, // missing EKS context
	} {
		for _, r := range eks.Rules() {
			if r.Checked(state) != 0 {
				t.Errorf("%s Checked = %d on nil/mismatched EKS context, want 0", r.Metadata().ID, r.Checked(state))
			}
			f, err := r.Evaluate(ctx, state)
			if err != nil || len(f) != 0 {
				t.Errorf("%s Evaluate on nil/mismatched EKS context = %d findings (err %v)", r.Metadata().ID, len(f), err)
			}
		}
	}
}

func TestPartialCapabilityGapMarksDependentRulesNotAssessed(t *testing.T) {
	eng, err := engine.New(eks.Rules()...)
	if err != nil {
		t.Fatal(err)
	}
	state := cleanEKSState()
	state.Cloud.EKS.Logs["audit"] = false // 401 should still evaluate and find this
	state.Cloud.Network.SecurityGroups[0].Rules = append(state.Cloud.Network.SecurityGroups[0].Rules, domain.SecurityGroupRule{
		Protocol: "tcp", FromPort: 22, ToPort: 22, CidrIPv4: "0.0.0.0/0",
	})
	state.Gaps = []domain.CollectionGap{{Kind: domain.KindEC2SecurityGroups, Reason: "AccessDenied"}}

	cov := collectEKSRuleCoverage(eng, state)
	for _, id := range []string{"KSCAN-EKS-104", "KSCAN-EKS-105"} {
		rc, ok := cov[id]
		if !ok {
			t.Fatalf("rule %s missing from Coverage", id)
		}
		if rc.Status != domain.CoverageNotAssessed || rc.Checked != 0 {
			t.Errorf("rule %s status = %s checked=%d, want not_assessed checked=0", id, rc.Status, rc.Checked)
		}
	}
	if cov["KSCAN-EKS-401"].Status != domain.CoverageEvaluated {
		t.Fatalf("401 should remain evaluated when SG collection has a gap, got %s", cov["KSCAN-EKS-401"].Status)
	}
	findings, err := eng.Evaluate(context.Background(), state)
	if err != nil {
		t.Fatal(err)
	}
	got401 := false
	for _, f := range findings {
		if f.RuleID == "KSCAN-EKS-104" || f.RuleID == "KSCAN-EKS-105" {
			t.Errorf("gap-skipped rule %s emitted finding %+v", f.RuleID, f)
		}
		if f.RuleID == "KSCAN-EKS-401" {
			got401 = true
		}
	}
	if !got401 {
		t.Errorf("401 should emit audit-disabled finding when SG gap exists")
	}

	// Verify each cloud capability maps to not_assessed for its dependent rules.
	capCases := []struct {
		kind    domain.ResourceKind
		ruleIDs []string
	}{
		{domain.KindEKSClusterSpec, allIDsFromRules()},
		{domain.KindEKSNodegroups, []string{"KSCAN-EKS-107", "KSCAN-EKS-108", "KSCAN-EKS-502", "KSCAN-EKS-503"}},
		{domain.KindEKSAddons, []string{"KSCAN-EKS-504"}},
		{domain.KindEKSClusterVersions, []string{"KSCAN-EKS-501", "KSCAN-EKS-503"}},
		{domain.KindEKSAccessEntries, []string{"KSCAN-EKS-206", "KSCAN-EKS-210", "KSCAN-EKS-211"}},
		{domain.KindEC2SecurityGroups, []string{"KSCAN-EKS-104", "KSCAN-EKS-105", "KSCAN-EKS-109"}},
		{domain.KindEC2LaunchTemplates, []string{"KSCAN-EKS-107", "KSCAN-EKS-108"}},
		{domain.KindCloudLoadBalancers, []string{"KSCAN-EKS-106", "KSCAN-EKS-109"}},
		{domain.KindIAMRoles, []string{"KSCAN-EKS-201", "KSCAN-EKS-202", "KSCAN-EKS-203", "KSCAN-EKS-204", "KSCAN-EKS-205"}},
		{domain.KindKMSKeys, []string{"KSCAN-EKS-301", "KSCAN-EKS-302", "KSCAN-EKS-303"}},
	}
	for _, cc := range capCases {
		s := cleanEKSState()
		s.Cloud.Parameters = map[string]string{"requireCustomerManagedKey": "true"} // keep 302 active so not_assessed status proves gap gating
		s.Gaps = []domain.CollectionGap{{Kind: cc.kind, Reason: "simulated gap"}}
		c := collectEKSRuleCoverage(eng, s)
		for _, id := range cc.ruleIDs {
			rc, ok := c[id]
			if !ok || rc.Status != domain.CoverageNotAssessed {
				t.Errorf("gap %s: rule %s expected not_assessed in coverage, got %+v (present=%v)", cc.kind, id, rc, ok)
			}
		}
	}

	// RBAC K8s gaps block 604.
	s604 := cleanEKSState()
	s604.Cloud.EKS.AuthenticationMode = "CONFIG_MAP"
	for _, kind := range []domain.ResourceKind{domain.KindRoles, domain.KindRoleBindings, domain.KindClusterRoles, domain.KindClusterRoleBindings} {
		s604.Gaps = []domain.CollectionGap{{Kind: kind, Reason: "forbidden"}}
		c := collectEKSRuleCoverage(eng, s604)
		if c["KSCAN-EKS-604"].Status != domain.CoverageNotAssessed {
			t.Errorf("604 should be not_assessed when RBAC kind %s has a gap", kind)
		}
	}
}

func allIDsFromRules() []string {
	var ids []string
	for _, r := range eks.Rules() {
		ids = append(ids, r.Metadata().ID)
	}
	return ids
}

func TestCancelledContextReturnsError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := cleanEKSState()
	s.Cloud.EKS.Logs["audit"] = false
	for _, r := range eks.Rules() {
		if _, err := r.Evaluate(ctx, s); err == nil {
			t.Errorf("%s should return context error when ctx cancelled", r.Metadata().ID)
		}
	}
	_ = rules.DomainOWASP
}
