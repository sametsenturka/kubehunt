package verification

import (
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/graph/build"
	"github.com/sametsenturka/kubehunt/internal/graph/model"
)

// VerifyFinding requires fresh correlation as well as confirmed edges. This
// prevents surviving topology from validating a remediated security condition.
func VerifyFinding(original domain.Finding, fresh domain.ScanResult) (Result, error) {
	graph, err := build.Build(fresh.State, nil)
	if err != nil {
		return Result{}, err
	}
	result := Result{Status: "NOT_ASSESSED"}
	supported := 0
	for _, step := range original.AttackPath {
		check := StepResult{From: nodeLabel(step.From), To: nodeLabel(step.To), Relationship: step.Relationship, Status: "NOT_OBSERVED", Message: "Relationship not confirmed in the fresh scan."}
		edge, ok := graph.Edge(model.EdgeID(step.EdgeID))
		if ok && string(edge.From) == step.From.ID && string(edge.To) == step.To.ID && string(edge.Type) == step.Relationship && edge.Confidence == model.ConfidenceConfirmed && len(edge.Evidence) > 0 {
			check.Status = "SUPPORTED"
			check.Message = "Relationship confirmed in fresh Kubernetes configuration."
			check.Evidence = edge.Evidence
			supported++
		}
		result.Steps = append(result.Steps, check)
	}
	if supported > 0 {
		result.Status = "PARTIAL"
	}
	if supported == 0 || supported != len(original.AttackPath) {
		return result, nil
	}
	for _, candidate := range fresh.Findings {
		if candidate.RuleID != original.RuleID || len(candidate.AttackPath) != len(original.AttackPath) {
			continue
		}
		same := true
		for i, step := range candidate.AttackPath {
			if step.EdgeID != original.AttackPath[i].EdgeID {
				same = false
				break
			}
		}
		if same {
			result.Status = "CONFIGURATION_SUPPORTED"
			return result, nil
		}
	}
	result.Steps = append(result.Steps, StepResult{Relationship: "correlation prerequisites", Status: "NOT_OBSERVED", Message: "The correlation rule no longer emits this path. Its supporting security conditions may have changed."})
	return result, nil
}

func nodeLabel(node domain.AttackPathNode) string {
	if node.Resource == nil {
		return node.Kind + "/" + node.Attributes["resource"]
	}
	ref := node.Resource
	if ref.Namespace != "" {
		return ref.Kind + "/" + ref.Namespace + "/" + ref.Name
	}
	return ref.Kind + "/" + ref.Name
}
