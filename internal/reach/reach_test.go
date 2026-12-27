package reach

import (
	"context"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

func pod(namespace, name string, ports ...domain.ContainerPort) domain.Pod {
	return domain.Pod{
		Metadata: domain.Metadata{Name: name, Namespace: namespace, Labels: map[string]string{"app": name}},
		Phase:    "Running",
		Spec:     domain.PodSpec{Containers: []domain.Container{{Name: name, Ports: ports}}},
	}
}

func appSelector(name string) *domain.LabelSelector {
	return &domain.LabelSelector{MatchLabels: map[string]string{"app": name}}
}

func namespaces(names ...string) []domain.Namespace {
	var result []domain.Namespace
	for _, name := range names {
		result = append(result, domain.Namespace{Metadata: domain.Metadata{Name: name, Labels: map[string]string{"team": name}}})
	}
	return result
}

func build(t *testing.T, state domain.ClusterState) *domain.NetworkGraph {
	t.Helper()
	graph, err := Build(context.Background(), state)
	if err != nil {
		t.Fatal(err)
	}
	return graph
}

func edges(graph *domain.NetworkGraph) map[string]string {
	result := map[string]string{}
	for _, edge := range graph.Edges {
		result[edge.From+">"+edge.To] = edge.Ports
	}
	return result
}

func TestWithoutPoliciesEverythingIsPermitted(t *testing.T) {
	graph := build(t, domain.ClusterState{Namespaces: namespaces("a", "b"), Pods: []domain.Pod{pod("a", "web"), pod("b", "db")}})
	got := edges(graph)
	if len(got) != 2 || got["a/Pod/web>b/Pod/db"] != "all ports" {
		t.Fatalf("edges = %v", got)
	}
	if !graph.Nodes[0].InternetEgress || graph.Nodes[0].IngressIsolated {
		t.Fatalf("node = %+v", graph.Nodes[0])
	}
}

func TestConnectionNeedsBothEgressAndIngress(t *testing.T) {
	state := domain.ClusterState{
		Namespaces: namespaces("a"),
		Pods:       []domain.Pod{pod("a", "web"), pod("a", "db", domain.ContainerPort{Name: "pg", Protocol: "TCP", Port: 5432}), pod("a", "other")},
		NetworkPolicies: []domain.NetworkPolicy{
			{Metadata: domain.Metadata{Name: "db-in", Namespace: "a"}, PodSelector: *appSelector("db"), PolicyTypes: []string{"Ingress"},
				Ingress: []domain.NetworkPolicyIngressRule{{From: []domain.NetworkPolicyPeer{{PodSelector: appSelector("web")}}, Ports: []domain.NetworkPolicyPort{{Protocol: "TCP", Port: "pg"}}}}},
			{Metadata: domain.Metadata{Name: "web-out", Namespace: "a"}, PodSelector: *appSelector("web"), PolicyTypes: []string{"Egress"},
				Egress: []domain.NetworkPolicyEgressRule{{To: []domain.NetworkPolicyPeer{{PodSelector: appSelector("db")}}, Ports: []domain.NetworkPolicyPort{{Port: "5000", EndPort: ptr(6000)}}}}},
		},
	}
	got := edges(build(t, state))
	if got["a/Pod/web>a/Pod/db"] != "TCP/5432" {
		t.Fatalf("web to db = %q, all %v", got["a/Pod/web>a/Pod/db"], got)
	}
	for _, denied := range []string{"a/Pod/other>a/Pod/db", "a/Pod/web>a/Pod/other"} {
		if _, found := got[denied]; found {
			t.Errorf("%s must be denied", denied)
		}
	}
	if _, found := got["a/Pod/other>a/Pod/web"]; !found {
		t.Error("egress policy must not isolate ingress")
	}
}

func TestNamespaceSelectorCombinesWithPodSelector(t *testing.T) {
	state := domain.ClusterState{
		Namespaces: namespaces("a", "b", "c"),
		Pods:       []domain.Pod{pod("a", "db"), pod("b", "web"), pod("b", "job"), pod("c", "web")},
		NetworkPolicies: []domain.NetworkPolicy{{Metadata: domain.Metadata{Name: "in", Namespace: "a"},
			Ingress: []domain.NetworkPolicyIngressRule{{From: []domain.NetworkPolicyPeer{{NamespaceSelector: &domain.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "b"}}, PodSelector: appSelector("web")}}}}}},
	}
	got := edges(build(t, state))
	if _, found := got["b/Pod/web>a/Pod/db"]; !found {
		t.Errorf("selected peer denied: %v", got)
	}
	for _, denied := range []string{"b/Pod/job>a/Pod/db", "c/Pod/web>a/Pod/db"} {
		if _, found := got[denied]; found {
			t.Errorf("%s must be denied", denied)
		}
	}
}

func TestExposureFollowsPolicy(t *testing.T) {
	service := domain.Service{Metadata: domain.Metadata{Name: "web", Namespace: "a"}, Type: "LoadBalancer", Selector: map[string]string{"app": "web"}, Ports: []domain.ServicePort{{Protocol: "TCP", Port: 443, TargetPort: "https"}}}
	state := domain.ClusterState{Namespaces: namespaces("a"), Pods: []domain.Pod{pod("a", "web", domain.ContainerPort{Name: "https", Protocol: "TCP", Port: 8443})}, Services: []domain.Service{service}}
	policy := func(peers ...domain.NetworkPolicyPeer) []domain.NetworkPolicy {
		return []domain.NetworkPolicy{{Metadata: domain.Metadata{Name: "in", Namespace: "a"}, Ingress: []domain.NetworkPolicyIngressRule{{From: peers}}}}
	}
	block := func(cidr string) domain.NetworkPolicyPeer {
		return domain.NetworkPolicyPeer{IPBlock: &domain.IPBlock{CIDR: cidr}}
	}
	for name, test := range map[string]struct {
		policies []domain.NetworkPolicy
		want     domain.ExposureStatus
	}{
		"no policy":     {nil, domain.ExposureOpen},
		"any address":   {policy(block("0.0.0.0/0")), domain.ExposureOpen},
		"public range":  {policy(block("203.0.113.0/24")), domain.ExposureRestricted},
		"private range": {policy(block("10.0.0.0/8")), domain.ExposureBlocked},
		"pods only":     {policy(domain.NetworkPolicyPeer{PodSelector: &domain.LabelSelector{}}), domain.ExposureBlocked},
	} {
		state.NetworkPolicies = test.policies
		exposures := build(t, state).Nodes[0].Exposures
		if len(exposures) != 1 || exposures[0].Status != test.want || exposures[0].Ports != "TCP/8443" {
			t.Errorf("%s: exposures = %+v, want %s", name, exposures, test.want)
		}
	}
	state.NetworkPolicies = nil
	state.Services[0].Metadata.Annotations = map[string]string{"service.beta.kubernetes.io/aws-load-balancer-scheme": "internal"}
	if node := build(t, state).Nodes[0]; node.PubliclyExposed() {
		t.Errorf("internal load balancer counted as public: %+v", node)
	}
}

func TestMissingPoliciesAreNotAssessedInsteadOfOpen(t *testing.T) {
	graph := build(t, domain.ClusterState{Pods: []domain.Pod{pod("a", "web"), pod("a", "db")}, Gaps: []domain.CollectionGap{{Kind: domain.KindNetworkPolicies, Reason: "forbidden"}}})
	if graph.NotAssessed == "" || len(graph.Edges) != 0 {
		t.Fatalf("graph = %+v", graph)
	}
}

func TestReplicasCollapseIntoOneWorkload(t *testing.T) {
	first, second := pod("a", "web"), pod("a", "web")
	first.Metadata.Name, second.Metadata.Name = "web-0", "web-1"
	owner := []domain.OwnerReference{{Kind: "StatefulSet", Name: "web", Controller: true}}
	first.Metadata.Owners, second.Metadata.Owners = owner, owner
	graph := build(t, domain.ClusterState{Namespaces: namespaces("a"), Pods: []domain.Pod{first, second}, StatefulSets: []domain.Workload{{Metadata: domain.Metadata{Name: "web", Namespace: "a"}}}})
	if len(graph.Nodes) != 1 || graph.Nodes[0].Pods != 2 || graph.Nodes[0].Resource.Kind != "StatefulSet" {
		t.Fatalf("nodes = %+v", graph.Nodes)
	}
}

func ptr(value int32) *int32 { return &value }
