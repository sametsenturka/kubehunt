// Package reach computes the connections that native NetworkPolicy objects
// permit. The result is policy intent: it does not prove that a CNI enforces
// the policies, that a workload listens, or that traffic occurred.
package reach

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	workloadtarget "github.com/sametsenturka/kubehunt/internal/rules/workload"
)

// MaxEdges bounds the edges kept in a report. TotalEdges always has the count.
const MaxEdges = 20000

var limitations = []string{
	"CNI enforcement, service meshes, and vendor policy resources are not assessed.",
	"Host-network workloads are treated as open because policy handling for them is CNI-specific.",
	"ipBlock rules are applied to external traffic only, because Pod addresses are not part of the inventory.",
	"A permitted connection does not mean that the target listens or that traffic occurred.",
}

// class is a set of Pods from one workload that every policy treats alike.
type class struct {
	node      int
	namespace string
	nsLabels  map[string]string
	labels    map[string]string
	ports     []domain.ContainerPort
	host      bool
	ingress   []domain.NetworkPolicy
	egress    []domain.NetworkPolicy
}

// Build computes the reachability graph for one inventory.
func Build(ctx context.Context, state domain.ClusterState) (*domain.NetworkGraph, error) {
	graph := &domain.NetworkGraph{Limitations: append([]string(nil), limitations...)}
	for _, gap := range state.Gaps {
		switch gap.Kind {
		case domain.KindPods, domain.KindNetworkPolicies:
			graph.NotAssessed = fmt.Sprintf("%s could not be collected (%s).", gap.Kind, gap.Reason)
			return graph, nil
		case domain.KindNamespaces:
			graph.Limitations = append(graph.Limitations, "Namespaces were not collected, so namespaceSelector rules match nothing and permitted connections can be missing.")
		case domain.KindServices, domain.KindIngresses:
			graph.Limitations = append(graph.Limitations, fmt.Sprintf("%s were not collected, so external entry points can be missing.", gap.Kind))
		}
	}
	if len(state.Cluster.NamespaceScope) > 0 {
		graph.Limitations = append(graph.Limitations, "Only the scanned namespaces are included. Connections from other namespaces are not shown.")
	}

	classes := buildClasses(state, graph)
	addExposures(state, graph, classes)

	type pair struct{ from, to int }
	permitted := make(map[pair]portSet)
	reasons := make(map[pair]map[string]struct{})
	for _, from := range classes {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("build network reachability: %w", err)
		}
		for _, to := range classes {
			if from.node == to.node {
				continue
			}
			egress, egressReason := egressPorts(from, to)
			if egress.empty() {
				continue
			}
			ingress, ingressReason := ingressPorts(from, to)
			ports := egress.intersect(ingress)
			if ports.empty() {
				continue
			}
			key := pair{from.node, to.node}
			permitted[key] = permitted[key].union(ports)
			if reasons[key] == nil {
				reasons[key] = make(map[string]struct{})
			}
			reasons[key][egressReason+"; "+ingressReason] = struct{}{}
		}
	}
	keys := make([]pair, 0, len(permitted))
	for key := range permitted {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(left, right int) bool {
		if keys[left].from != keys[right].from {
			return keys[left].from < keys[right].from
		}
		return keys[left].to < keys[right].to
	})
	graph.TotalEdges = len(keys)
	for _, key := range keys {
		if len(graph.Edges) == MaxEdges {
			graph.Truncated = true
			break
		}
		explanations := make([]string, 0, len(reasons[key]))
		for reason := range reasons[key] {
			explanations = append(explanations, reason)
		}
		sort.Strings(explanations)
		graph.Edges = append(graph.Edges, domain.NetworkEdge{From: graph.Nodes[key.from].ID, To: graph.Nodes[key.to].ID, Ports: permitted[key].String(), Reason: strings.Join(explanations, " | ")})
	}
	graph.WorkloadsCount = len(graph.Nodes)
	for _, node := range graph.Nodes {
		if node.IngressIsolated {
			graph.IsolatedCount++
		}
		if node.PubliclyExposed() {
			graph.ExposedCount++
		}
	}
	return graph, nil
}

// NodeID identifies a workload in the graph.
func NodeID(ref domain.ResourceReference) string {
	return ref.Namespace + "/" + ref.Kind + "/" + ref.Name
}

func buildClasses(state domain.ClusterState, graph *domain.NetworkGraph) []class {
	namespaces := make(map[string]map[string]string, len(state.Namespaces))
	for _, namespace := range state.Namespaces {
		labels := map[string]string{"kubernetes.io/metadata.name": namespace.Metadata.Name}
		for key, value := range namespace.Metadata.Labels {
			labels[key] = value
		}
		namespaces[namespace.Metadata.Name] = labels
	}
	selectors := peerSelectors(state.NetworkPolicies)

	type member struct {
		ref    domain.ResourceReference
		spec   domain.PodSpec
		labels map[string]string
		pods   int
	}
	var members []member
	running := make(map[string]struct{})
	for _, pod := range state.Pods {
		if strings.EqualFold(pod.Phase, "Succeeded") || strings.EqualFold(pod.Phase, "Failed") {
			continue
		}
		ref, found := workloadtarget.Owner(pod, state)
		if !found {
			ref = domain.ResourceReference{APIVersion: "v1", Kind: "Pod", Namespace: pod.Metadata.Namespace, Name: pod.Metadata.Name, UID: pod.Metadata.UID}
		}
		running[NodeID(ref)] = struct{}{}
		members = append(members, member{ref: ref, spec: pod.Spec, labels: pod.Metadata.Labels, pods: 1})
	}
	// Controllers without active Pods still describe what will run.
	for _, target := range workloadtarget.Controllers(state) {
		if _, found := running[NodeID(target.Ref)]; !found {
			members = append(members, member{ref: target.Ref, spec: target.Spec, labels: target.Labels})
		}
	}
	sort.SliceStable(members, func(left, right int) bool { return NodeID(members[left].ref) < NodeID(members[right].ref) })

	index := make(map[string]int)
	seen := make(map[string]struct{})
	var classes []class
	for _, item := range members {
		id := NodeID(item.ref)
		node, found := index[id]
		if !found {
			node = len(graph.Nodes)
			index[id] = node
			graph.Nodes = append(graph.Nodes, domain.NetworkNode{ID: id, Resource: item.ref, HostNetwork: item.spec.HostNetwork, IngressIsolated: true, EgressIsolated: true})
		}
		graph.Nodes[node].Pods += item.pods

		candidate := class{node: node, namespace: item.ref.Namespace, nsLabels: namespaces[item.ref.Namespace], labels: item.labels, host: item.spec.HostNetwork}
		for _, container := range append(append([]domain.Container(nil), item.spec.Containers...), item.spec.InitContainers...) {
			candidate.ports = append(candidate.ports, container.Ports...)
		}
		var signature strings.Builder
		fmt.Fprintf(&signature, "%d|%t|%v|", node, candidate.host, candidate.ports)
		for policyIndex, policy := range state.NetworkPolicies {
			if policy.Metadata.Namespace != candidate.namespace || !policy.PodSelector.Matches(candidate.labels) {
				continue
			}
			fmt.Fprintf(&signature, "p%d,", policyIndex)
			if Isolates(policy, "Ingress") {
				candidate.ingress = append(candidate.ingress, policy)
			}
			if Isolates(policy, "Egress") {
				candidate.egress = append(candidate.egress, policy)
			}
		}
		for selectorIndex, selector := range selectors {
			if selector.Matches(candidate.labels) {
				fmt.Fprintf(&signature, "s%d,", selectorIndex)
			}
		}
		graph.Nodes[node].IngressIsolated = graph.Nodes[node].IngressIsolated && !candidate.host && len(candidate.ingress) > 0
		graph.Nodes[node].EgressIsolated = graph.Nodes[node].EgressIsolated && !candidate.host && len(candidate.egress) > 0
		if _, duplicate := seen[signature.String()]; duplicate {
			continue
		}
		seen[signature.String()] = struct{}{}
		graph.Nodes[node].InternetEgress = graph.Nodes[node].InternetEgress || internetEgress(candidate)
		classes = append(classes, candidate)
	}
	return classes
}

func peerSelectors(policies []domain.NetworkPolicy) []domain.LabelSelector {
	var result []domain.LabelSelector
	collect := func(peers []domain.NetworkPolicyPeer) {
		for _, peer := range peers {
			if peer.PodSelector != nil {
				result = append(result, *peer.PodSelector)
			}
		}
	}
	for _, policy := range policies {
		for _, rule := range policy.Ingress {
			collect(rule.From)
		}
		for _, rule := range policy.Egress {
			collect(rule.To)
		}
	}
	return result
}

// Isolates applies the policyTypes defaulting documented by Kubernetes.
func Isolates(policy domain.NetworkPolicy, direction string) bool {
	if len(policy.PolicyTypes) == 0 {
		return direction == "Ingress" || (direction == "Egress" && len(policy.Egress) > 0)
	}
	for _, policyType := range policy.PolicyTypes {
		if policyType == direction {
			return true
		}
	}
	return false
}

func egressPorts(from, to class) (portSet, string) {
	if from.host {
		return allPorts(), "egress: host network"
	}
	if len(from.egress) == 0 {
		return allPorts(), "egress: no isolating policy"
	}
	result := portSet{}
	var names []string
	for _, policy := range from.egress {
		matched := false
		for _, rule := range policy.Egress {
			if peersMatch(rule.To, policy.Metadata.Namespace, to) {
				ports := resolvePorts(rule.Ports, to.ports)
				matched = matched || !ports.empty()
				result = result.union(ports)
			}
		}
		if matched {
			names = append(names, policy.Metadata.Name)
		}
	}
	return result, "egress: allowed by " + strings.Join(names, ", ")
}

func ingressPorts(from, to class) (portSet, string) {
	if to.host {
		return allPorts(), "ingress: host network"
	}
	if len(to.ingress) == 0 {
		return allPorts(), "ingress: no isolating policy"
	}
	result := portSet{}
	var names []string
	for _, policy := range to.ingress {
		matched := false
		for _, rule := range policy.Ingress {
			if peersMatch(rule.From, policy.Metadata.Namespace, from) {
				ports := resolvePorts(rule.Ports, to.ports)
				matched = matched || !ports.empty()
				result = result.union(ports)
			}
		}
		if matched {
			names = append(names, policy.Metadata.Name)
		}
	}
	return result, "ingress: allowed by " + strings.Join(names, ", ")
}

// peersMatch evaluates Pod peers. ipBlock peers are ignored for in-cluster
// traffic because Pod IPs are ephemeral and are not part of the inventory.
func peersMatch(peers []domain.NetworkPolicyPeer, policyNamespace string, other class) bool {
	if len(peers) == 0 {
		return true
	}
	if other.host {
		// Host-network traffic carries a node IP, which selectors never match.
		return false
	}
	for _, peer := range peers {
		if peer.PodSelector == nil && peer.NamespaceSelector == nil {
			continue
		}
		if peer.NamespaceSelector != nil {
			if other.nsLabels == nil || !peer.NamespaceSelector.Matches(other.nsLabels) {
				continue
			}
		} else if other.namespace != policyNamespace {
			continue
		}
		if peer.PodSelector == nil || peer.PodSelector.Matches(other.labels) {
			return true
		}
	}
	return false
}

func internetEgress(item class) bool {
	if item.host || len(item.egress) == 0 {
		return true
	}
	for _, policy := range item.egress {
		for _, rule := range policy.Egress {
			if len(rule.To) == 0 {
				return true
			}
			for _, peer := range rule.To {
				if peer.IPBlock != nil && publicCIDR(peer.IPBlock.CIDR) {
					return true
				}
			}
		}
	}
	return false
}

var privatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("::1/128"),
}

// publicCIDR reports whether a range contains addresses outside private space.
func publicCIDR(value string) bool {
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return false
	}
	for _, private := range privatePrefixes {
		if private.Bits() <= prefix.Bits() && private.Contains(prefix.Addr()) {
			return false
		}
	}
	return true
}

func anyAddress(block domain.IPBlock) bool {
	prefix, err := netip.ParsePrefix(block.CIDR)
	return err == nil && prefix.Bits() == 0 && len(block.Except) == 0
}
