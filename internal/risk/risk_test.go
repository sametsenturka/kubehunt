package risk

import (
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

func fixture() domain.ScanResult {
	deployment := domain.ResourceReference{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "shop", Name: "web"}
	return domain.ScanResult{
		State: domain.ClusterState{
			Deployments: []domain.Workload{
				{Metadata: domain.Metadata{Namespace: "shop", Name: "web"}},
				{Metadata: domain.Metadata{Namespace: "shop", Name: "batch"}},
			},
			Pods: []domain.Pod{{Metadata: domain.Metadata{Namespace: "shop", Name: "web-1", Owners: []domain.OwnerReference{{Kind: "Deployment", Name: "web", Controller: true}}}}},
		},
		Network: &domain.NetworkGraph{Nodes: []domain.NetworkNode{{ID: "shop/Deployment/web", Resource: deployment, Exposures: []domain.NetworkExposure{{Status: domain.ExposureOpen, Via: "Service web"}}}}},
		Images:  &domain.ImageScan{Images: []domain.ImageReport{{Workloads: []domain.ResourceReference{deployment}, Vulnerabilities: []domain.Vulnerability{{ID: "CVE-1", KnownExploited: true}, {ID: "CVE-2", EPSS: 0.5}}}}},
		Findings: []domain.Finding{
			{Fingerprint: "pod", Severity: domain.SeverityHigh, Resource: domain.ResourceReference{Kind: "Pod", Namespace: "shop", Name: "web-1"}},
			{Fingerprint: "batch", Severity: domain.SeverityHigh, Resource: domain.ResourceReference{Kind: "Deployment", Namespace: "shop", Name: "batch"}},
			{Fingerprint: "path", Severity: domain.SeverityMedium, Resource: domain.ResourceReference{Kind: "ServiceAccount", Namespace: "shop", Name: "x"}, AttackPath: make([]domain.AttackPathStep, 1), SupportingFindings: []domain.SupportingFinding{{Fingerprint: "batch"}}},
		},
	}
}

func TestApplyScoresContextWithoutChangingSeverity(t *testing.T) {
	result := fixture()
	Apply(&result)

	// Severity 50, open exposure 10, and a known exploited vulnerability 10.
	// The Pod inherits all of it from its Deployment.
	want := []int{70, 58, 40}
	for index, finding := range result.Findings {
		if finding.RiskScore == nil || finding.RiskScore.Score != want[index] || finding.RiskScore.Model != Model {
			t.Errorf("%s: score = %+v, want %d", finding.Fingerprint, finding.RiskScore, want[index])
			continue
		}
		sum := 0
		for _, factor := range finding.RiskScore.Factors {
			sum += factor.Points
		}
		if sum != finding.RiskScore.Score {
			t.Errorf("%s: factors add up to %d, but the score is %d", finding.Fingerprint, sum, finding.RiskScore.Score)
		}
	}
	for index, finding := range fixture().Findings {
		if result.Findings[index].Severity != finding.Severity {
			t.Errorf("%s: severity changed to %s", finding.Fingerprint, result.Findings[index].Severity)
		}
	}

	if len(result.Workloads) != 2 || result.Workloads[0].Resource.Name != "web" {
		t.Fatalf("workload order = %+v, want web first", result.Workloads)
	}
	web := result.Workloads[0]
	if !web.InternetExposed || web.Findings != 1 || web.Vulnerabilities != 2 || web.HighestSeverity != domain.SeverityHigh {
		t.Errorf("web = %+v", web)
	}
}

func TestScoreStaysWithinRange(t *testing.T) {
	result := fixture()
	result.Findings[0].Severity = domain.SeverityCritical
	result.Findings[0].AttackPath = make([]domain.AttackPathStep, 1)
	result.State.ServiceAccounts = []domain.ServiceAccount{{Metadata: domain.Metadata{Namespace: "shop", Name: "default"}}}
	result.State.ClusterRoles = []domain.Role{{Metadata: domain.Metadata{Name: "admin"}, Rules: []domain.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}}}
	result.State.ClusterRoleBindings = []domain.RoleBinding{{Metadata: domain.Metadata{Name: "admin"}, RoleRef: domain.RoleReference{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "admin"}, Subjects: []domain.Subject{{Kind: "ServiceAccount", Namespace: "shop", Name: "default"}}}}
	Apply(&result)
	if score := result.Findings[0].RiskScore; score.Score != 100 {
		t.Errorf("score = %+v, want the maximum of 100", score)
	}
}
