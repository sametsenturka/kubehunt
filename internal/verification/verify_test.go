package verification

import (
	"github.com/sametsenturka/kubehunt/internal/ai"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"testing"
)

func TestPermissionVerificationPreservesScopeAndNames(t *testing.T) {
	for _, test := range []struct {
		name, namespace string
		names           []string
		want            string
	}{
		{"allowed", "prod", nil, "SUPPORTED"},
		{"other namespace", "dev", nil, "NOT_OBSERVED"},
		{"named secret only", "prod", []string{"only-this"}, "NOT_OBSERVED"},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := domain.ClusterState{
				Namespaces:      []domain.Namespace{{Metadata: domain.Metadata{Name: "prod"}}, {Metadata: domain.Metadata{Name: "dev"}}},
				ServiceAccounts: []domain.ServiceAccount{{Metadata: domain.Metadata{Name: "app", Namespace: "prod"}}},
				Roles:           []domain.Role{{Metadata: domain.Metadata{Name: "reader", Namespace: "prod"}, Rules: []domain.PolicyRule{{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}, ResourceNames: test.names}}}},
				RoleBindings:    []domain.RoleBinding{{Metadata: domain.Metadata{Name: "reader", Namespace: "prod"}, RoleRef: domain.RoleReference{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "reader"}, Subjects: []domain.Subject{{Kind: "ServiceAccount", Name: "app", Namespace: "prod"}}}},
			}
			result, err := Verify(ai.AttackPath{Steps: []ai.Step{{From: "ServiceAccount/prod/app", Relationship: "read_secrets", To: "Namespace/" + test.namespace}}}, state)
			if err != nil {
				t.Fatal(err)
			}
			if result.Steps[0].Status != test.want {
				t.Fatalf("result = %+v", result)
			}
		})
	}
}

func TestFreshRelationships(t *testing.T) {
	state := domain.ClusterState{
		Pods:            []domain.Pod{{Metadata: domain.Metadata{Name: "app", Namespace: "prod"}, Spec: domain.PodSpec{ServiceAccountName: "app"}}},
		ServiceAccounts: []domain.ServiceAccount{{Metadata: domain.Metadata{Name: "app", Namespace: "prod"}}},
	}
	for _, test := range []struct{ name, from, rel, to, want string }{
		{"observed", "Pod/prod/app", "uses", "ServiceAccount/prod/app", "SUPPORTED"},
		{"wrong namespace", "Pod/prod/app", "uses", "ServiceAccount/dev/app", "NOT_ASSESSED"},
		{"ambiguous", "Pod/app", "uses", "ServiceAccount/prod/app", "NOT_ASSESSED"},
		{"exploit narrative", "Pod/prod/app", "compromises", "ServiceAccount/prod/app", "NOT_ASSESSED"},
		{"reversed", "ServiceAccount/prod/app", "uses", "Pod/prod/app", "NOT_OBSERVED"},
	} {
		t.Run(test.name, func(t *testing.T) {
			result, err := Verify(ai.AttackPath{Steps: []ai.Step{{From: test.from, Relationship: test.rel, To: test.to}}}, state)
			if err != nil {
				t.Fatal(err)
			}
			if result.Steps[0].Status != test.want {
				t.Fatalf("got %+v", result)
			}
			if test.want == "SUPPORTED" && len(result.Steps[0].Evidence) == 0 {
				t.Fatal("missing evidence")
			}
		})
	}
	state.ServiceAccounts = nil
	result, err := Verify(ai.AttackPath{Steps: []ai.Step{{From: "Pod/prod/app", Relationship: "uses", To: "ServiceAccount/prod/app"}}}, state)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status == "CONFIGURATION_SUPPORTED" {
		t.Fatal("dangling reference verified")
	}
}
