// Package verification checks AI relationship claims against fresh collected configuration.
package verification

import (
	"fmt"
	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/graph/build"
	"github.com/sametsenturka/kubehunt/internal/graph/model"
	"github.com/sametsenturka/kubehunt/internal/rbac"
	"strings"
)

type StepResult struct {
	From, Relationship, To, Status, Message string
	Evidence                                []domain.Evidence
}
type Result struct {
	Status string
	Steps  []StepResult
}

func Verify(path ai.AttackPath, state domain.ClusterState) (Result, error) {
	graph, err := build.Build(state, nil)
	if err != nil {
		return Result{}, err
	}
	result := Result{Status: "NOT_ASSESSED"}
	supported := 0
	for _, step := range path.Steps {
		check := StepResult{From: step.From, Relationship: step.Relationship, To: step.To, Status: "NOT_ASSESSED", Message: "This claim cannot be checked using supported configuration relationships."}
		from, okFrom := resolve(graph, step.From)
		to, okTo := resolve(graph, step.To)
		if !okFrom || !okTo {
			check.Message = "An endpoint is missing, ambiguous, outside scan scope, or lacks an exact Kind/namespace/name reference."
		} else if step.Relationship == "read_secrets" || step.Relationship == "create_pods" {
			if from.Kind == "ServiceAccount" && to.Kind == "Namespace" {
				check.Status = "NOT_OBSERVED"
				check.Message = "No unrestricted native RBAC grant for this namespace was observed."
				resource, verb := "secrets", "get"
				if step.Relationship == "create_pods" {
					resource, verb = "pods", "create"
				}
				for _, assignment := range rbac.Build(state).Assignments {
					if !assignment.SubjectValid || !assignment.RoleResolved || assignment.Subject.Kind != "ServiceAccount" || assignment.Subject.Name != from.Ref.Name || assignment.Subject.Namespace != from.Ref.Namespace {
						continue
					}
					if assignment.Scope != rbac.ScopeCluster && assignment.Namespace != to.Ref.Name {
						continue
					}
					for _, p := range assignment.Permissions {
						allowed := p.Allows("", resource, verb)
						if resource == "secrets" {
							allowed = allowed || p.Allows("", resource, "list") || p.Allows("", resource, "watch")
						}
						if allowed && len(p.ResourceNames) == 0 {
							check.Status = "SUPPORTED"
							check.Message = "Native RBAC configuration grants this operation; credential use and admission are not tested."
							check.Evidence = append(check.Evidence, domain.Evidence{Field: "rules", Message: fmt.Sprintf("%s/%s/%s through %s/%s/%s: %s", assignment.Role.Kind, assignment.Role.Namespace, assignment.Role.Name, assignment.Binding.Kind, assignment.Binding.Namespace, assignment.Binding.Name, p.Canonical())})
						}
					}
				}
			}
		} else {
			switch model.EdgeType(step.Relationship) {
			case model.EdgeCreates, model.EdgeUses, model.EdgeBoundVia, model.EdgeReferences, model.EdgeExposes, model.EdgeRoutesTo, model.EdgeSelects:
				check.Status = "NOT_OBSERVED"
				check.Message = "No confirmed relationship with evidence was observed in this scan."
				for _, edge := range graph.Outgoing(from.ID) {
					if edge.To == to.ID && string(edge.Type) == step.Relationship && edge.Confidence == model.ConfidenceConfirmed && len(edge.Evidence) > 0 {
						check.Status = "SUPPORTED"
						check.Message = "Configuration relationship confirmed; runtime behavior is not tested."
						check.Evidence = append(check.Evidence, edge.Evidence...)
					}
				}
			}
		}
		if check.Status == "SUPPORTED" {
			supported++
		}
		result.Steps = append(result.Steps, check)
	}
	if supported > 0 {
		result.Status = "PARTIAL"
	}
	if supported == len(path.Steps) && supported > 0 {
		result.Status = "CONFIGURATION_SUPPORTED"
		for i := 1; i < len(path.Steps); i++ {
			if path.Steps[i-1].To != path.Steps[i].From {
				result.Status = "PARTIAL"
			}
		}
	}
	return result, nil
}

func resolve(graph *model.Graph, label string) (model.Node, bool) {
	parts := strings.Split(label, "/")
	if len(parts) != 2 && len(parts) != 3 {
		return model.Node{}, false
	}
	var found model.Node
	count := 0
	for _, node := range graph.NodesByKind(parts[0]) {
		if node.Ref == nil || node.Attributes["observed"] != "true" {
			continue
		}
		ref := node.Ref
		match := len(parts) == 2 && ref.Namespace == "" && ref.Name == parts[1]
		if len(parts) == 3 {
			match = ref.Namespace == parts[1] && ref.Name == parts[2]
		}
		if match {
			found = node
			count++
		}
	}
	return found, count == 1
}
