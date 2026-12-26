// Package ownership decides which team owns a cluster object.
package ownership

import (
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

// Labels are the label and annotation names that can hold the owning team, in
// order of priority.
var Labels = []string{"kubehunt.io/team", "app.kubernetes.io/part-of", "team", "owner"}

// Source says which step decided the owner.
type Source string

const (
	SourceWorkload  Source = "workload label"
	SourceNamespace Source = "namespace label"
	SourceNone      Source = "none"
)

// Owner is the team of an object. An empty team means that nobody claims it.
type Owner struct {
	Team   string
	Source Source
}

// Index looks up owners from the labels of one scan.
type Index struct {
	objects    map[string]string
	namespaces map[string]string
}

func objectKey(kind, namespace, name string) string { return kind + "/" + namespace + "/" + name }

// New reads the labels of workloads, services, and namespaces.
func New(state domain.ClusterState) *Index {
	index := &Index{objects: map[string]string{}, namespaces: map[string]string{}}
	add := func(kind string, metadata domain.Metadata) {
		if team := fromLabels(metadata); team != "" {
			index.objects[objectKey(kind, metadata.Namespace, metadata.Name)] = team
		}
	}
	for _, item := range state.Namespaces {
		if team := fromLabels(item.Metadata); team != "" {
			index.namespaces[item.Metadata.Name] = team
		}
	}
	for _, item := range state.Pods {
		add("Pod", item.Metadata)
	}
	for kind, items := range map[string][]domain.Workload{"Deployment": state.Deployments, "StatefulSet": state.StatefulSets, "DaemonSet": state.DaemonSets, "ReplicaSet": state.ReplicaSets, "Job": state.Jobs, "CronJob": state.CronJobs} {
		for _, item := range items {
			add(kind, item.Metadata)
		}
	}
	for _, item := range state.Services {
		add("Service", item.Metadata)
	}
	for _, item := range state.Ingresses {
		add("Ingress", item.Metadata)
	}
	for _, item := range state.ServiceAccounts {
		add("ServiceAccount", item.Metadata)
	}
	return index
}

func fromLabels(metadata domain.Metadata) string {
	for _, name := range Labels {
		for _, values := range []map[string]string{metadata.Labels, metadata.Annotations} {
			if value := strings.TrimSpace(values[name]); value != "" && len(value) <= 128 {
				return value
			}
		}
	}
	return ""
}

// Of returns the owner of an object.
func (index *Index) Of(resource domain.ResourceReference) Owner {
	if team := index.objects[objectKey(resource.Kind, resource.Namespace, resource.Name)]; team != "" {
		return Owner{team, SourceWorkload}
	}
	name := resource.Namespace
	if resource.Kind == "Namespace" {
		name = resource.Name
	}
	if team := index.namespaces[name]; team != "" {
		return Owner{team, SourceNamespace}
	}
	return Owner{Source: SourceNone}
}
