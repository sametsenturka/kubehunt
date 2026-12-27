package inventory

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/store"
)

type recorder struct {
	*testing.T
	database *store.Store
	scan     int64
}

func newRecorder(t *testing.T) *recorder {
	t.Helper()
	database, err := store.Open(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return &recorder{T: t, database: database}
}

// record stores a state and returns its changes as "type object field=before>after".
func (recorder *recorder) record(state domain.ClusterState) []string {
	recorder.Helper()
	recorder.scan++
	if err := recorder.database.Write(recorder.Context(), func(tx *store.Tx) error {
		cluster, err := tx.SaveCluster("uid", "", domain.ClusterMetadata{Name: "prod"})
		if err != nil {
			return err
		}
		return Record(tx, recorder.scan, cluster, state, ownership.New(state, ownership.Settings{}))
	}); err != nil {
		recorder.Fatal(err)
	}
	changes, err := recorder.database.ResourceChanges(recorder.Context(), store.ChangeFilter{Access: store.Everything, Scans: []int64{recorder.scan}})
	if err != nil {
		recorder.Fatal(err)
	}
	var result []string
	for index := len(changes) - 1; index >= 0; index-- {
		text := changes[index].Type + " " + changes[index].Object
		if changes[index].Type == store.ChangeModified {
			for _, field := range changes[index].Fields {
				text += " " + field.Field + "=" + field.Before + ">" + field.After
			}
		}
		result = append(result, text)
	}
	return result
}

func pointer[T any](value T) *T { return &value }

func workload(name string, container domain.ContainerSecurityContext) domain.Workload {
	return domain.Workload{Metadata: domain.Metadata{Name: name, Namespace: "shop", ResourceVersion: time.Now().String()}, Template: domain.PodTemplate{Spec: domain.PodSpec{Containers: []domain.Container{{Name: "app", Image: "web:1", SecurityContext: container}}}}}
}

func namedRole(rules ...domain.PolicyRule) domain.Role {
	return domain.Role{Metadata: domain.Metadata{Name: "reader", Namespace: "shop"}, Rules: rules}
}

func check(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got)+len(want) > 0 && !reflect.DeepEqual(got, want) {
		t.Errorf("changes = %q\nwant %q", got, want)
	}
}

func TestOnlyRealChangesAreRecorded(t *testing.T) {
	recorder := newRecorder(t)
	pods := domain.PolicyRule{Verbs: []string{"get", "list"}, APIGroups: []string{""}, Resources: []string{"pods", "services"}}
	nodes := domain.PolicyRule{Verbs: []string{"get"}, Resources: []string{"nodes"}}
	state := domain.ClusterState{Deployments: []domain.Workload{workload("web", domain.ContainerSecurityContext{})}, Roles: []domain.Role{namedRole(pods, nodes)}}
	check(t, recorder.record(state)) // The first scan is the baseline.

	pods.Verbs, pods.Resources = []string{"list", "get"}, []string{"services", "pods"}
	state.Roles = []domain.Role{namedRole(nodes, pods)}
	state.Deployments = []domain.Workload{workload("web", domain.ContainerSecurityContext{Privileged: pointer(false), AllowPrivilegeEscalation: pointer(true)})}
	state.Deployments[0].Replicas = pointer(int32(1))
	check(t, recorder.record(state)) // Order, defaults, and versions mean nothing.

	state.Deployments = []domain.Workload{workload("web", domain.ContainerSecurityContext{Privileged: pointer(true)}), workload("api", domain.ContainerSecurityContext{})}
	state.Roles = nil
	check(t, recorder.record(state), "added Deployment/shop/api", "changed Deployment/shop/web containers[app].privileged=>true", "removed Role/shop/reader")

	state.Roles = []domain.Role{namedRole(nodes)}
	check(t, recorder.record(state), "added Role/shop/reader")
}

func TestUnreadableObjectsAreNotRemoved(t *testing.T) {
	recorder := newRecorder(t)
	state := domain.ClusterState{Roles: []domain.Role{namedRole()}, Services: []domain.Service{{Metadata: domain.Metadata{Name: "web", Namespace: "shop"}}}, Namespaces: []domain.Namespace{{Metadata: domain.Metadata{Name: "shop"}}}}
	check(t, recorder.record(state))
	check(t, recorder.record(domain.ClusterState{Services: state.Services, Namespaces: state.Namespaces, Gaps: []domain.CollectionGap{{Kind: domain.KindRoles, Reason: "forbidden"}}}))
	check(t, recorder.record(domain.ClusterState{Cluster: domain.ClusterMetadata{NamespaceScope: []string{"other"}}}))
	check(t, recorder.record(domain.ClusterState{Cluster: domain.ClusterMetadata{NamespaceScope: []string{"shop"}}, Services: state.Services}), "removed Role/shop/reader")
}

func TestNewlyReadableObjectsAreNotAdded(t *testing.T) {
	recorder := newRecorder(t)
	service := func(namespace string) domain.Service {
		return domain.Service{Metadata: domain.Metadata{Name: "web", Namespace: namespace}}
	}
	check(t, recorder.record(domain.ClusterState{Cluster: domain.ClusterMetadata{NamespaceScope: []string{"shop"}}, Services: []domain.Service{service("shop")}, Gaps: []domain.CollectionGap{{Kind: domain.KindRoles}}}))
	everything := domain.ClusterState{Services: []domain.Service{service("shop"), service("bank")}, Roles: []domain.Role{namedRole()}}
	check(t, recorder.record(everything))
	everything.Services = append(everything.Services, service("mail"))
	check(t, recorder.record(everything), "added Service/mail/web")
}

func TestSecretReferencesHoldNoValues(t *testing.T) {
	item := workload("web", domain.ContainerSecurityContext{})
	container := &item.Template.Spec.Containers[0]
	container.SecretEnvironmentVariables = []domain.SecretEnvironmentVariable{{Name: "PASSWORD", SecretName: "db", SecretKey: "hunter2"}}
	container.ClusterComponent = &domain.ClusterComponentConfiguration{Name: "kube-apiserver", Flags: map[string]string{"token": "hunter2"}}
	data, err := json.Marshal(describe(domain.ClusterState{Deployments: []domain.Workload{item}}, ownership.From(nil, ownership.Settings{})))
	if err != nil || strings.Contains(string(data), "hunter2") {
		t.Errorf("%s, %v", data, err)
	}
}
