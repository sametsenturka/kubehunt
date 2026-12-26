package workload

import (
	"slices"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

func owned(name, kind, owner string) domain.Metadata {
	metadata := domain.Metadata{Namespace: "shop", Name: name}
	if kind != "" {
		metadata.Owners = []domain.OwnerReference{{Kind: kind, Name: owner, Controller: true}}
	}
	return metadata
}

func names(targets []Target) []string {
	var result []string
	for _, target := range targets {
		result = append(result, target.Ref.Kind+"/"+target.Ref.Name)
	}
	slices.Sort(result)
	return result
}

func TestTargetsReportsEachConfigurationOnce(t *testing.T) {
	debug := domain.Pod{Metadata: owned("web-1-a", "ReplicaSet", "web-1")}
	debug.Spec.EphemeralContainers = []domain.Container{{Name: "debugger"}}
	state := domain.ClusterState{
		Deployments: []domain.Workload{{Metadata: owned("web", "", "")}},
		ReplicaSets: []domain.Workload{{Metadata: owned("web-1", "Deployment", "web")}, {Metadata: owned("legacy", "", "")}, {Metadata: owned("rollout", "Rollout", "custom")}},
		CronJobs:    []domain.Workload{{Metadata: owned("nightly", "", "")}},
		Jobs:        []domain.Workload{{Metadata: owned("nightly-1", "CronJob", "nightly")}, {Metadata: owned("migrate", "", "")}},
		Pods: []domain.Pod{
			debug,
			{Metadata: owned("nightly-1-a", "Job", "nightly-1")},
			{Metadata: owned("static", "Node", "node-1")},
		},
	}
	want := []string{"CronJob/nightly", "Deployment/web", "Job/migrate", "Pod/static", "ReplicaSet/legacy", "ReplicaSet/rollout"}
	if got := names(Targets(state)); !slices.Equal(got, want) {
		t.Errorf("Targets() = %v, want %v", got, want)
	}
	if got := names(EphemeralTargets(state)); !slices.Equal(got, []string{"Pod/web-1-a"}) {
		t.Errorf("EphemeralTargets() = %v, want the managed Pod with a debug container", got)
	}
	for index, want := range []string{"web", "nightly"} {
		if owner, found := Owner(state.Pods[index], state); !found || owner.Name != want {
			t.Errorf("Owner(%s) = %+v, want %s", state.Pods[index].Metadata.Name, owner, want)
		}
	}
}

func TestOwnerFallsBackToTheDeploymentSelector(t *testing.T) {
	pod := domain.Pod{Metadata: owned("web-1-a", "ReplicaSet", "web-1")}
	pod.Metadata.Labels = map[string]string{"app": "web"}
	state := domain.ClusterState{Deployments: []domain.Workload{{Metadata: owned("web", "", ""), Selector: domain.LabelSelector{MatchLabels: map[string]string{"app": "web"}}}}}
	if owner, found := Owner(pod, state); !found || owner.Kind != "Deployment" {
		t.Errorf("Owner() = %+v, %v, want the Deployment when ReplicaSets were not collected", owner, found)
	}
}
