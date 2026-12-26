// Package workload provides deterministic workload targeting shared by rules.
package workload

import (
	"fmt"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const templatePath = "spec.template.spec"

// Target is a Pod or supported controller template that should be assessed.
type Target struct {
	Ref      domain.ResourceReference
	Spec     domain.PodSpec
	SpecPath string
	Labels   map[string]string
}

// Container identifies a container and its canonical field location.
type Container struct {
	Value   domain.Container
	Field   string
	Display string
}

// Controllers returns every collected controller that is not itself managed by
// another collected controller. A ReplicaSet owned by a collected Deployment or
// a Job owned by a collected CronJob is represented by its owner.
func Controllers(state domain.ClusterState) []Target {
	result := make([]Target, 0, len(state.Deployments)+len(state.StatefulSets)+len(state.DaemonSets)+len(state.CronJobs))
	add := func(apiVersion, kind, path string, items []domain.Workload) {
		for _, item := range items {
			if controllerCollected(item.Metadata, state) {
				continue
			}
			result = append(result, Target{Ref: reference(apiVersion, kind, item.Metadata), Spec: item.Template.Spec, SpecPath: path, Labels: item.Template.Labels})
		}
	}
	add("apps/v1", "Deployment", templatePath, state.Deployments)
	add("apps/v1", "StatefulSet", templatePath, state.StatefulSets)
	add("apps/v1", "DaemonSet", templatePath, state.DaemonSets)
	add("apps/v1", "ReplicaSet", templatePath, state.ReplicaSets)
	add("batch/v1", "Job", templatePath, state.Jobs)
	add("batch/v1", "CronJob", "spec.jobTemplate."+templatePath, state.CronJobs)
	return result
}

// Targets returns supported desired-state workloads and standalone Pods. Pods
// represented by a collected controller are suppressed so one configuration
// does not produce controller/Pod duplicates.
func Targets(state domain.ClusterState) []Target {
	result := Controllers(state)
	for _, pod := range state.Pods {
		if _, represented := Owner(pod, state); represented {
			continue
		}
		result = append(result, Target{Ref: reference("v1", "Pod", pod.Metadata), Spec: pod.Spec, SpecPath: "spec", Labels: pod.Metadata.Labels})
	}
	return result
}

// EphemeralTargets returns controller-managed Pods reduced to their ephemeral
// containers. Those containers never exist in a controller template, so they
// would otherwise disappear when the Pod is represented by its controller.
func EphemeralTargets(state domain.ClusterState) []Target {
	var result []Target
	for _, pod := range state.Pods {
		if len(pod.Spec.EphemeralContainers) == 0 {
			continue
		}
		if _, represented := Owner(pod, state); !represented {
			continue
		}
		spec := domain.PodSpec{OSName: pod.Spec.OSName, SecurityContext: pod.Spec.SecurityContext, Volumes: pod.Spec.Volumes, EphemeralContainers: pod.Spec.EphemeralContainers}
		result = append(result, Target{Ref: reference("v1", "Pod", pod.Metadata), Spec: spec, SpecPath: "spec", Labels: pod.Metadata.Labels})
	}
	return result
}

// Containers returns regular and init containers and optionally ephemeral
// containers, preserving canonical field paths for evidence.
func Containers(target Target, includeEphemeral bool) []Container {
	capacity := len(target.Spec.Containers) + len(target.Spec.InitContainers)
	if includeEphemeral {
		capacity += len(target.Spec.EphemeralContainers)
	}
	result := make([]Container, 0, capacity)
	for _, item := range target.Spec.Containers {
		result = append(result, Container{Value: item, Field: target.SpecPath + ".containers", Display: "container"})
	}
	for _, item := range target.Spec.InitContainers {
		result = append(result, Container{Value: item, Field: target.SpecPath + ".initContainers", Display: "initContainer"})
	}
	if includeEphemeral {
		for _, item := range target.Spec.EphemeralContainers {
			result = append(result, Container{Value: item, Field: target.SpecPath + ".ephemeralContainers", Display: "ephemeralContainer"})
		}
	}
	return result
}

func ContainerField(container Container, suffix string) string {
	return fmt.Sprintf("%s[name=%s].%s", container.Field, container.Value.Name, suffix)
}

func reference(apiVersion, kind string, metadata domain.Metadata) domain.ResourceReference {
	return domain.ResourceReference{APIVersion: apiVersion, Kind: kind, Namespace: metadata.Namespace, Name: metadata.Name, UID: metadata.UID}
}

// Owner resolves the topmost collected controller of a Pod.
func Owner(pod domain.Pod, state domain.ClusterState) (domain.ResourceReference, bool) {
	return ownerOf(pod.Metadata, state)
}

func ownerOf(metadata domain.Metadata, state domain.ClusterState) (domain.ResourceReference, bool) {
	for _, owner := range metadata.Owners {
		if !owner.Controller {
			continue
		}
		apiVersion := "apps/v1"
		var items []domain.Workload
		switch owner.Kind {
		case "Deployment":
			items = state.Deployments
		case "StatefulSet":
			items = state.StatefulSets
		case "DaemonSet":
			items = state.DaemonSets
		case "ReplicaSet":
			items = state.ReplicaSets
		case "Job":
			apiVersion, items = "batch/v1", state.Jobs
		case "CronJob":
			apiVersion, items = "batch/v1", state.CronJobs
		default:
			continue
		}
		if item, found := workloadNamed(items, metadata.Namespace, owner.Name); found {
			if parent, managed := ownerOf(item.Metadata, state); managed {
				return parent, true
			}
			return reference(apiVersion, owner.Kind, item.Metadata), true
		}
		if owner.Kind == "ReplicaSet" {
			// ReplicaSets may be unavailable. Fall back to the Deployment selector.
			for _, deployment := range state.Deployments {
				if deployment.Metadata.Namespace == metadata.Namespace && deployment.Selector.Matches(metadata.Labels) {
					return reference("apps/v1", "Deployment", deployment.Metadata), true
				}
			}
		}
	}
	return domain.ResourceReference{}, false
}

func controllerCollected(metadata domain.Metadata, state domain.ClusterState) bool {
	_, found := ownerOf(metadata, state)
	return found
}

func workloadNamed(workloads []domain.Workload, namespace, name string) (domain.Workload, bool) {
	for _, item := range workloads {
		if item.Metadata.Namespace == namespace && item.Metadata.Name == name {
			return item, true
		}
	}
	return domain.Workload{}, false
}
