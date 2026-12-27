// Package ownership decides which team owns a cluster object.
package ownership

import (
	"cmp"
	"slices"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	// CriticalityLabel marks an object that the organization depends on. KubeHunt
	// only reads it.
	CriticalityLabel = "kubehunt.io/criticality"

	kindNamespace = "Namespace"
	longestTeam   = 128
)

// Labels are the usual label and annotation names that can hold the owning team,
// in order of priority.
var Labels = []string{"kubehunt.io/team", "app.kubernetes.io/part-of", "team", "owner"}

// EnvironmentLabels are the names that can hold the environment.
var EnvironmentLabels = []string{"kubehunt.io/environment", "app.kubernetes.io/environment", "environment", "env", "stage"}

// Criticalities are the levels of importance, the highest first.
var Criticalities = []string{"critical", "high", "medium", "low"}

// Source says which step decided a value.
type Source string

const (
	SourceManual    Source = "manual"
	SourceWorkload  Source = "workload label"
	SourceNamespace Source = "namespace label"
	// SourceNamespaceOwner is a decision of a person about the namespace.
	SourceNamespaceOwner Source = "namespace owner"
	// SourceUser is the workload that runs an image.
	SourceUser  Source = "its workload"
	SourceTable Source = "table"
	SourceNone  Source = "none"
)

// Value is a decided value with its source. An empty text means that nothing
// decided it.
type Value struct {
	Text   string
	Source Source
}

// Owner is the team of an object. An empty team means that nobody claims it.
type Owner struct {
	Team   string
	Source Source
}

// Settings are the parts of the order that do not come from the cluster.
type Settings struct {
	// Cluster is the name of the cluster, for the table.
	Cluster string
	Labels  []string
	Manual  map[string]string
	Table   *Table
}

// Index looks up owners from the labels of one scan.
type Index struct {
	settings Settings
	objects  map[string]store.Declared
}

func objectOf(resource domain.ResourceReference) string {
	return store.ObjectName(resource.Kind, resource.Namespace, resource.Name)
}

// New reads the labels of workloads, services, roles, and namespaces.
func New(state domain.ClusterState, settings Settings) *Index {
	index := From(nil, settings)
	add := func(kind string, metadata domain.Metadata) {
		if declared := index.declaredBy(metadata); declared != (store.Declared{}) {
			index.objects[store.ObjectName(kind, metadata.Namespace, metadata.Name)] = declared
		}
	}
	for _, item := range state.Namespaces {
		add(kindNamespace, item.Metadata)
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
	for kind, items := range map[string][]domain.Role{"Role": state.Roles, "ClusterRole": state.ClusterRoles} {
		for _, item := range items {
			add(kind, item.Metadata)
		}
	}
	return index
}

// From makes an index of what the labels of each object said before.
func From(objects map[string]store.Declared, settings Settings) *Index {
	if objects == nil {
		objects = map[string]store.Declared{}
	}
	if settings.Labels == nil {
		settings.Labels = Labels
	}
	return &Index{settings: settings, objects: objects}
}

func (index *Index) declaredBy(metadata domain.Metadata) store.Declared {
	criticality := strings.ToLower(first(metadata, []string{CriticalityLabel}))
	if !slices.Contains(Criticalities, criticality) {
		criticality = ""
	}
	return store.Declared{Team: first(metadata, index.settings.Labels), Environment: first(metadata, EnvironmentLabels), Criticality: criticality}
}

func first(metadata domain.Metadata, names []string) string {
	for _, name := range names {
		for _, values := range []map[string]string{metadata.Labels, metadata.Annotations} {
			if value := strings.TrimSpace(values[name]); value != "" && len(value) <= longestTeam {
				return value
			}
		}
	}
	return ""
}

// Declared returns what the labels of an object itself say.
func (index *Index) Declared(resource domain.ResourceReference) store.Declared {
	return index.objects[objectOf(resource)]
}

func namespaceOf(resource domain.ResourceReference) string {
	if resource.Kind == kindNamespace {
		return resource.Name
	}
	return resource.Namespace
}

// Of returns the owner of an object: the team that a person chose, the labels of
// the object, those of its namespace, the ownership table, or nobody.
func (index *Index) Of(resource domain.ResourceReference) Owner {
	return index.owner(resource, index.Declared(resource).Team)
}

// OfFinding does the same for an object that only a finding remembers.
func (index *Index) OfFinding(resource domain.ResourceReference, declared string) Owner {
	return index.owner(resource, cmp.Or(index.Declared(resource).Team, declared))
}

func (index *Index) owner(resource domain.ResourceReference, declared string) Owner {
	namespace := store.ObjectName(kindNamespace, "", namespaceOf(resource))
	switch {
	case index.settings.Manual[objectOf(resource)] != "":
		return Owner{index.settings.Manual[objectOf(resource)], SourceManual}
	case declared != "" && resource.Kind != kindNamespace:
		return Owner{declared, SourceWorkload}
	case declared != "":
		return Owner{declared, SourceNamespace}
	case index.settings.Manual[namespace] != "":
		return Owner{index.settings.Manual[namespace], SourceNamespaceOwner}
	case index.objects[namespace].Team != "":
		return Owner{index.objects[namespace].Team, SourceNamespace}
	}
	if team := index.settings.Table.value(index.settings.Cluster, resource, func(row Row) string { return row.Team }); team != "" {
		return Owner{team, SourceTable}
	}
	return Owner{Source: SourceNone}
}

// OfImage returns the owner of an image in a namespace. The labels of an image
// are not in the cluster, so its workloads stand for them.
func (index *Index) OfImage(image domain.ResourceReference, workloads []domain.ResourceReference) Owner {
	if team := index.settings.Manual[objectOf(image)]; team != "" {
		return Owner{team, SourceManual}
	}
	sorted := slices.SortedFunc(slices.Values(workloads), func(left, right domain.ResourceReference) int {
		return cmp.Compare(objectOf(left), objectOf(right))
	})
	for _, workload := range sorted {
		if workload.Namespace == image.Namespace {
			if owner := index.Of(workload); owner.Team != "" {
				return Owner{owner.Team, SourceUser}
			}
		}
	}
	return index.Of(image)
}

// Environment returns where an object runs: by its own label, the label of its
// namespace, or the ownership table.
func (index *Index) Environment(resource domain.ResourceReference) Value {
	if value := index.Declared(resource).Environment; value != "" {
		return Value{value, SourceWorkload}
	}
	if value := index.objects[store.ObjectName(kindNamespace, "", namespaceOf(resource))].Environment; value != "" {
		return Value{value, SourceNamespace}
	}
	if value := index.settings.Table.value(index.settings.Cluster, resource, func(row Row) string { return row.Environment }); value != "" {
		return Value{value, SourceTable}
	}
	return Value{Source: SourceNone}
}

// Criticality returns how much the organization depends on an object, by its own
// label or the ownership table.
func (index *Index) Criticality(resource domain.ResourceReference) Value {
	if value := index.Declared(resource).Criticality; value != "" {
		return Value{value, SourceWorkload}
	}
	if value := index.settings.Table.value(index.settings.Cluster, resource, func(row Row) string { return row.Criticality }); value != "" {
		return Value{value, SourceTable}
	}
	return Value{Source: SourceNone}
}
