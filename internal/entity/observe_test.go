package entity

import (
	"slices"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/store"
)

func shopResult() domain.ScanResult {
	web := domain.PodSpec{NodeName: "worker-1", ServiceAccountName: "web", Containers: []domain.Container{{Name: "app", Image: "registry.test/shop/web:1.2"}}}
	return domain.ScanResult{
		State: domain.ClusterState{
			Namespaces:      []domain.Namespace{{Metadata: domain.Metadata{Name: "shop", Labels: map[string]string{"environment": "Production", "team": "store"}}}, {Metadata: domain.Metadata{Name: "test"}}},
			ServiceAccounts: []domain.ServiceAccount{{Metadata: domain.Metadata{Namespace: "shop", Name: "web"}}},
			Deployments:     []domain.Workload{{Metadata: domain.Metadata{Namespace: "shop", Name: "web", Labels: map[string]string{ownership.CriticalityLabel: "high"}}, Template: domain.PodTemplate{Spec: domain.PodSpec{ServiceAccountName: "web", Containers: web.Containers}}}},
			ReplicaSets:     []domain.Workload{{Metadata: domain.Metadata{Namespace: "shop", Name: "web-1", Owners: []domain.OwnerReference{{Kind: "Deployment", Name: "web", Controller: true}}}}},
			Pods: []domain.Pod{
				{Metadata: domain.Metadata{Namespace: "shop", Name: "web-1-a", Owners: []domain.OwnerReference{{Kind: "ReplicaSet", Name: "web-1", Controller: true}}}, Spec: web},
				{Metadata: domain.Metadata{Namespace: "test", Name: "tool"}, Spec: domain.PodSpec{NodeName: "worker-2"}},
			},
			ClusterRoles:        []domain.Role{{Metadata: domain.Metadata{Name: "everything"}, Rules: []domain.PolicyRule{{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}}}},
			ClusterRoleBindings: []domain.RoleBinding{{Metadata: domain.Metadata{Name: "web"}, RoleRef: domain.RoleReference{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "everything"}, Subjects: []domain.Subject{{Kind: "ServiceAccount", Namespace: "shop", Name: "web"}, {APIGroup: "rbac.authorization.k8s.io", Kind: "User", Name: "dana"}}}},
		},
		Coverage: []domain.CategoryCoverage{{Rules: []domain.RuleCoverage{
			{RuleID: "KSCAN-K01-001", Status: domain.CoverageEvaluated},
			{RuleID: "KSCAN-K02-001", Status: domain.CoveragePartial, Reason: "roles could not be read"},
		}}},
	}
}

func TestEntitiesOfAScan(t *testing.T) {
	result := shopResult()
	result.Images = &domain.ImageScan{Images: []domain.ImageReport{{Reference: "registry.test/shop/web:1.2", Error: "The registry did not answer.", Workloads: []domain.ResourceReference{{Kind: "Deployment", Namespace: "shop", Name: "web"}}}}}
	index := New(result, ownership.New(result.State, ownership.Settings{}))
	want := []string{"Cluster/cluster", "ClusterRole/everything", "Deployment/shop/web", "Image/shop/registry.test/shop/web", "Namespace/shop", "Namespace/test", "Node/worker-1", "Node/worker-2", "Pod/test/tool", "ServiceAccount/shop/web", "User/dana"}
	var objects []string
	for object := range index.entities {
		objects = append(objects, object)
	}
	slices.Sort(objects)
	if !slices.Equal(objects, want) {
		t.Fatalf("%v", objects)
	}
	signals := func(object string) string {
		var names []string
		for _, signal := range index.entities[object].Signals {
			names = append(names, signal.Name)
		}
		return strings.Join(names, " ")
	}
	for object, expected := range map[string]string{"Deployment/shop/web": "admin secrets production", "ServiceAccount/shop/web": "admin secrets production", "User/dana": "admin secrets", "Namespace/shop": "production", "Pod/test/tool": "", "Node/worker-1": ""} {
		if got := signals(object); got != expected {
			t.Errorf("%s has the signals %q", object, got)
		}
	}
	web, account := index.entities["Deployment/shop/web"], index.entities["ServiceAccount/shop/web"]
	if !web.Labeled || Candidate(*web) || web.Team != "store" || !Candidate(*account) || Candidate(*index.entities["Namespace/shop"]) {
		t.Errorf("wrong marks: %+v %+v", web, account)
	}
	account.Mark = store.MarkRejected
	if Candidate(*account) {
		t.Error("a rejected asset is suggested again")
	}
	if len(web.Missing) != 1 || !strings.Contains(web.Missing[0], "did not answer") || len(account.Missing) != 1 || !strings.Contains(account.Missing[0], "K02-001: roles could not be read") || len(index.entities["Pod/test/tool"].Missing) != 0 {
		t.Errorf("not assessed: %q %q", web.Missing, account.Missing)
	}
}

func TestFindingsCountOnEveryEntityTheyConcern(t *testing.T) {
	result := shopResult()
	index := New(result, ownership.New(result.State, ownership.Settings{}))
	pod := domain.ResourceReference{Kind: "Pod", Namespace: "shop", Name: "web-1-a"}
	check := func(name string, got []string, want ...string) {
		t.Helper()
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s counts on %v", name, got)
		}
	}
	check("a finding on a managed Pod", index.Finding(domain.Finding{RuleID: "KSCAN-K01-010", Resource: pod}), "Deployment/shop/web", "Namespace/shop")
	check("an escape to the node", index.Finding(domain.Finding{RuleID: "KSCAN-K01-001", Resource: pod}), "Deployment/shop/web", "Namespace/shop", "Node/worker-1")
	binding := domain.Finding{RuleID: "KSCAN-K02-001", Resource: domain.ResourceReference{Kind: "ClusterRoleBinding", Name: "web"}, Evidence: []domain.Evidence{{Field: "subjects[kind=ServiceAccount,name=web]", Value: "/ServiceAccount/shop/web"}, {Field: "roleRef", Value: "ClusterRole/everything"}}}
	check("a role", index.Finding(binding), "ServiceAccount/shop/web")
	binding.Evidence = []domain.Evidence{{Field: "subjects[kind=Group,name=system:masters]", Value: "ClusterRole/everything"}}
	check("a group that no binding of the scan names", index.Finding(binding), "Group/system:masters")
	secret := domain.ResourceReference{Kind: "Secret", Namespace: "shop", Name: "key"}
	account := domain.ResourceReference{Kind: "ServiceAccount", Namespace: "shop", Name: "web"}
	path := domain.Finding{RuleID: "KSCAN-PATH-001", Resource: pod, AttackPath: []domain.AttackPathStep{{From: domain.AttackPathNode{Resource: &pod}, To: domain.AttackPathNode{Resource: &account}}, {From: domain.AttackPathNode{Resource: &account}, To: domain.AttackPathNode{Resource: &secret}}}}
	check("an attack path", index.Finding(path), "Deployment/shop/web", "Namespace/shop", "ServiceAccount/shop/web")
	check("a vulnerability", index.Image("shop", "registry.test/shop/web", []domain.ResourceReference{pod}), "Deployment/shop/web", "Image/shop/registry.test/shop/web", "Namespace/shop")
}
