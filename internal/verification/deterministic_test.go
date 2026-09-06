package verification

import (
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/graph/build"
	"testing"
)

func TestDeterministicVerificationRequiresFreshCorrelation(t *testing.T) {
	state := domain.ClusterState{
		Pods:            []domain.Pod{{Metadata: domain.Metadata{Name: "app", Namespace: "prod"}, Spec: domain.PodSpec{ServiceAccountName: "app"}}},
		ServiceAccounts: []domain.ServiceAccount{{Metadata: domain.Metadata{Name: "app", Namespace: "prod"}}},
	}
	graph, err := build.Build(state, nil)
	if err != nil {
		t.Fatal(err)
	}
	edges := graph.Edges()
	if len(edges) != 1 {
		t.Fatalf("expected one edge: %v", edges)
	}
	edge := edges[0]
	from, _ := graph.Node(edge.From)
	to, _ := graph.Node(edge.To)
	original := domain.Finding{RuleID: "KSCAN-PATH-002", AttackPath: []domain.AttackPathStep{{EdgeID: string(edge.ID), From: domain.AttackPathNode{ID: string(from.ID), Resource: from.Ref}, To: domain.AttackPathNode{ID: string(to.ID), Resource: to.Ref}, Relationship: string(edge.Type)}}}
	fresh := domain.ScanResult{State: state, Findings: []domain.Finding{original}}
	result, err := VerifyFinding(original, fresh)
	if err != nil || result.Status != "CONFIGURATION_SUPPORTED" {
		t.Fatalf("%+v %v", result, err)
	}
	fresh.Findings = nil
	result, err = VerifyFinding(original, fresh)
	if err != nil || result.Status != "PARTIAL" {
		t.Fatalf("missing prerequisites accepted: %+v %v", result, err)
	}
	fresh.State.Pods = nil
	result, err = VerifyFinding(original, fresh)
	if err != nil || result.Status != "NOT_ASSESSED" {
		t.Fatalf("removed edge accepted: %+v %v", result, err)
	}
}
