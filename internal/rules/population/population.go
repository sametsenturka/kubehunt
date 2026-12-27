// Package population counts the objects that a rule looks at. Without this
// number, a rule that found nothing to check would look like a rule that passed.
package population

import (
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rbac"
	workloadtarget "github.com/sametsenturka/kubehunt/internal/rules/workload"
)

// Count returns the number of objects in the inventory that a rule applies to.
type Count func(domain.ClusterState) int

// Workloads counts controllers, standalone Pods, and Pods with ephemeral
// containers. A nil filter accepts all of them.
func Workloads(applies func(workloadtarget.Target) bool) Count {
	return func(state domain.ClusterState) int {
		count := 0
		for _, target := range append(workloadtarget.Targets(state), workloadtarget.EphemeralTargets(state)...) {
			if applies == nil || applies(target) {
				count++
			}
		}
		return count
	}
}

// Bindings counts the bindings that grant at least one permission.
func Bindings(state domain.ClusterState) int {
	seen := map[domain.ResourceReference]bool{}
	for _, assignment := range rbac.Build(state).Assignments {
		if assignment.SubjectValid && assignment.RoleResolved {
			seen[assignment.Binding] = true
		}
	}
	return len(seen)
}

// Component counts the containers of a cluster component that set a flag. The
// result is zero if one of them does not set it, because the scan cannot know
// which value that one uses.
func Component(name, flag string) Count {
	return func(state domain.ClusterState) int {
		count := 0
		for _, target := range workloadtarget.Targets(state) {
			for _, container := range workloadtarget.Containers(target, true) {
				configuration := container.Value.ClusterComponent
				if configuration == nil || configuration.Name != name {
					continue
				}
				if _, set := configuration.Flags[flag]; !set {
					return 0
				}
				count++
			}
		}
		return count
	}
}

// Of counts the items of one list that pass the filter.
func Of[Item any](list func(domain.ClusterState) []Item, applies func(Item) bool) Count {
	return func(state domain.ClusterState) int {
		count := 0
		for _, item := range list(state) {
			if applies == nil || applies(item) {
				count++
			}
		}
		return count
	}
}
