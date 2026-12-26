// Package profile derives the per-workload facts shared by risk scoring and
// insights, so both describe a workload in the same way.
package profile

import (
	"sort"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/rbac"
	"github.com/sametsenturka/kubehunt/internal/reach"
	workloadtarget "github.com/sametsenturka/kubehunt/internal/rules/workload"
)

// Identity summarizes the resolved RBAC permissions of one subject.
type Identity struct {
	Subject         rbac.SubjectRef
	Resource        domain.ResourceReference
	Assignments     int
	ClusterScope    int
	Resources       int
	SecretRead      bool
	SecretWildcard  bool
	Admin           bool
	Impersonate     bool
	WorkloadWrite   bool
	WildcardRules   int
	WritePermission int
}

// Workload holds the facts about one workload.
type Workload struct {
	Resource           domain.ResourceReference
	Privileged         int
	AddedCapabilities  int
	HostNamespaces     int
	HostPaths          int
	RootAllowed        int
	Containers         int
	SecretReferences   int
	Images             []string
	TokenMounted       bool
	Identity           *Identity
	Network            *domain.NetworkNode
	ReachableWorkloads int
	ReachedByWorkloads int
}

// Workloads returns one profile per workload in a stable order.
func Workloads(state domain.ClusterState, graph *domain.NetworkGraph) []Workload {
	identities := map[string]*Identity{}
	for _, identity := range Identities(state) {
		if identity.Subject.Kind == "ServiceAccount" {
			identities[identity.Subject.Namespace+"/"+identity.Subject.Name] = &identity
		}
	}
	accounts := make(map[string]domain.ServiceAccount, len(state.ServiceAccounts))
	for _, account := range state.ServiceAccounts {
		accounts[account.Metadata.Namespace+"/"+account.Metadata.Name] = account
	}
	nodes := map[string]*domain.NetworkNode{}
	outgoing, incoming := map[string]int{}, map[string]int{}
	if graph != nil {
		for index := range graph.Nodes {
			nodes[graph.Nodes[index].ID] = &graph.Nodes[index]
		}
		for _, edge := range graph.Edges {
			outgoing[edge.From]++
			incoming[edge.To]++
		}
	}
	targets := workloadtarget.Targets(state)
	result := make([]Workload, 0, len(targets))
	for _, target := range targets {
		item := Workload{Resource: target.Ref, TokenMounted: true}
		images := map[string]struct{}{}
		for _, container := range workloadtarget.Containers(target, true) {
			security := container.Value.SecurityContext
			item.Containers++
			images[container.Value.Image] = struct{}{}
			if security.Privileged != nil && *security.Privileged {
				item.Privileged++
			}
			item.AddedCapabilities += len(security.AddedCapabilities)
			item.SecretReferences += len(container.Value.SecretEnvironmentVariables) + len(container.Value.SecretEnvironmentSources)
			nonRoot := security.RunAsNonRoot
			if nonRoot == nil {
				nonRoot = target.Spec.SecurityContext.RunAsNonRoot
			}
			if nonRoot == nil || !*nonRoot {
				item.RootAllowed++
			}
		}
		for name := range images {
			item.Images = append(item.Images, name)
		}
		sort.Strings(item.Images)
		for _, enabled := range []bool{target.Spec.HostNetwork, target.Spec.HostPID, target.Spec.HostIPC} {
			if enabled {
				item.HostNamespaces++
			}
		}
		for _, volume := range target.Spec.Volumes {
			if volume.HostPath != "" {
				item.HostPaths++
			}
			if volume.SecretName != "" {
				item.SecretReferences++
			}
		}
		accountName := target.Spec.ServiceAccountName
		if accountName == "" {
			accountName = "default"
		}
		key := target.Ref.Namespace + "/" + accountName
		if mount := target.Spec.AutomountServiceAccountToken; mount != nil {
			item.TokenMounted = *mount
		} else if account, found := accounts[key]; found && account.AutomountServiceAccountToken != nil {
			item.TokenMounted = *account.AutomountServiceAccountToken
		}
		if item.TokenMounted {
			item.Identity = identities[key]
		}
		id := reach.NodeID(target.Ref)
		item.Network, item.ReachableWorkloads, item.ReachedByWorkloads = nodes[id], outgoing[id], incoming[id]
		result = append(result, item)
	}
	sort.Slice(result, func(left, right int) bool {
		return reach.NodeID(result[left].Resource) < reach.NodeID(result[right].Resource)
	})
	return result
}

// Identities summarizes every bound subject except built-in system identities.
func Identities(state domain.ClusterState) []Identity {
	index := map[string]*Identity{}
	resources := map[string]map[string]struct{}{}
	var order []string
	for _, assignment := range rbac.Build(state).Assignments {
		if !assignment.SubjectValid || !assignment.RoleResolved || strings.HasPrefix(assignment.Subject.Name, "system:") {
			continue
		}
		key := assignment.Subject.Key()
		item, found := index[key]
		if !found {
			item = &Identity{Subject: assignment.Subject, Resource: domain.ResourceReference{Kind: assignment.Subject.Kind, Namespace: assignment.Subject.Namespace, Name: assignment.Subject.Name}}
			index[key], resources[key] = item, map[string]struct{}{}
			order = append(order, key)
		}
		item.Assignments++
		cluster := assignment.Scope == rbac.ScopeCluster
		if cluster {
			item.ClusterScope++
		}
		for _, permission := range assignment.Permissions {
			for _, resource := range permission.Resources {
				resources[key][resource] = struct{}{}
			}
			if permission.HasWildcardVerb() || permission.HasWildcardResource() {
				item.WildcardRules++
			}
			for _, verb := range []string{"create", "update", "patch", "delete"} {
				if permission.AllowsVerb(verb) {
					item.WritePermission++
					break
				}
			}
			if permission.IsFullyWildcard() {
				item.Admin = true
			}
			for _, verb := range []string{"get", "list", "watch"} {
				if permission.Allows("", "secrets", verb) {
					item.SecretRead = true
					item.SecretWildcard = item.SecretWildcard || (cluster && len(permission.ResourceNames) == 0)
				}
			}
			item.Impersonate = item.Impersonate || permission.Allows("", "users", "impersonate") || permission.Allows("", "groups", "impersonate")
			item.WorkloadWrite = item.WorkloadWrite || permission.Allows("", "pods", "create") || permission.Allows("apps", "deployments", "create")
		}
	}
	sort.Strings(order)
	result := make([]Identity, 0, len(order))
	for _, key := range order {
		index[key].Resources = len(resources[key])
		result = append(result, *index[key])
	}
	return result
}
