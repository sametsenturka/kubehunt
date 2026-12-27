package ownership

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

var web = domain.ResourceReference{Kind: "Deployment", Namespace: "shop", Name: "web"}

func table(t *testing.T, text string) *Table {
	t.Helper()
	result, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// TestTheOrderOfOwners removes the strongest source again and again.
func TestTheOrderOfOwners(t *testing.T) {
	workload, namespace := map[string]string{"team": "own", "environment": "test"}, map[string]string{"owner": "namespace", "environment": "production"}
	state := func() domain.ClusterState {
		return domain.ClusterState{
			Namespaces:  []domain.Namespace{{Metadata: domain.Metadata{Name: "shop", Labels: namespace}}},
			Deployments: []domain.Workload{{Metadata: domain.Metadata{Namespace: "shop", Name: "web", Annotations: workload}}},
		}
	}
	settings := Settings{Cluster: "production", Manual: map[string]string{"Deployment/shop/web": "person", "Namespace/shop": "person of the namespace"}, Table: table(t, "namespace,team,environment\nshop,table,staging\n")}
	for _, step := range []struct {
		owner       Owner
		environment Value
		remove      func()
	}{
		{Owner{"person", SourceManual}, Value{"test", SourceWorkload}, func() { delete(settings.Manual, "Deployment/shop/web") }},
		{Owner{"own", SourceWorkload}, Value{"test", SourceWorkload}, func() { workload = nil }},
		{Owner{"person of the namespace", SourceNamespaceOwner}, Value{"production", SourceNamespace}, func() { settings.Manual = nil }},
		{Owner{"namespace", SourceNamespace}, Value{"production", SourceNamespace}, func() { namespace = nil }},
		{Owner{"table", SourceTable}, Value{"staging", SourceTable}, func() { settings.Table = nil }},
		{Owner{"", SourceNone}, Value{"", SourceNone}, func() {}},
	} {
		index := New(state(), settings)
		if owner := index.Of(web); owner != step.owner {
			t.Errorf("the owner is %+v, not %+v", owner, step.owner)
		}
		if environment := index.Environment(web); environment != step.environment {
			t.Errorf("the environment is %+v, not %+v", environment, step.environment)
		}
		step.remove()
	}
}

func TestConfiguredLabelNames(t *testing.T) {
	labels := map[string]string{"team": "usual", "squad": "ours", "tribe": strings.Repeat("x", longestTeam+1)}
	state := domain.ClusterState{Deployments: []domain.Workload{{Metadata: domain.Metadata{Namespace: "shop", Name: "web", Labels: labels}}}}
	if owner := New(state, Settings{Labels: []string{"tribe", "squad"}}).Of(web); owner.Team != "ours" {
		t.Errorf("%+v", owner)
	}
	if owner := New(state, Settings{Labels: []string{"nothing"}}).Of(web); owner.Team != "" {
		t.Errorf("%+v", owner)
	}
}

func TestAnImageBelongsToItsWorkload(t *testing.T) {
	image := domain.ResourceReference{Kind: "Image", Namespace: "shop", Name: "registry.test/web"}
	settings := Settings{Manual: map[string]string{}, Table: table(t, "namespace,kind,team\nshop,Deployment,store\n")}
	if owner := From(nil, settings).OfImage(image, []domain.ResourceReference{web}); owner != (Owner{"store", SourceUser}) {
		t.Errorf("%+v", owner)
	}
	settings.Manual["Image/shop/registry.test/web"] = "builders"
	if owner := From(nil, settings).OfImage(image, []domain.ResourceReference{web}); owner != (Owner{"builders", SourceManual}) {
		t.Errorf("%+v", owner)
	}
}

func TestTheMostSpecificRowWins(t *testing.T) {
	rows := table(t, "\ufeffcluster;namespace;kind;name;team;criticality\n;;;;everyone;low\nproduction;;;;cluster;\n;shop;;;namespace;\n;shop;Deployment;;kind;high\n;shop;Deployment;web;name;\nproduction;shop;Deployment;web;exact;\n")
	for _, item := range []struct{ cluster, kind, namespace, name, team, criticality string }{
		{"production", "Deployment", "shop", "web", "exact", "high"},
		{"staging", "Deployment", "shop", "web", "name", "high"},
		{"staging", "Deployment", "shop", "api", "kind", "high"},
		{"staging", "Service", "shop", "web", "namespace", "low"},
		{"production", "Service", "bank", "web", "cluster", "low"},
		{"staging", "Service", "bank", "web", "everyone", "low"},
		{"staging", "Namespace", "", "shop", "namespace", "low"},
	} {
		index := From(nil, Settings{Cluster: item.cluster, Table: rows})
		object := domain.ResourceReference{Kind: item.kind, Namespace: item.namespace, Name: item.name}
		if owner, criticality := index.Of(object), index.Criticality(object); owner.Team != item.team || criticality.Text != item.criticality {
			t.Errorf("%+v belongs to %+v and is %+v", item, owner, criticality)
		}
	}
	unused := rows.Unused(func(yield func(string, domain.ResourceReference) bool) { yield("staging", web) })
	if len(unused) != 2 || unused[0].Line != 3 || unused[1].Line != 7 {
		t.Errorf("unused rows: %+v", unused)
	}
}

func TestWrongTablesNameTheirLines(t *testing.T) {
	_, err := Parse([]byte("cluster,namespace,kind,name,team,environment,criticality\n,shop,,,store,,\n,shop,Pet,,store,,\n,bank,,,,,\n,bank,,,b,,huge\n,shop,,,other,,\n"))
	var invalid *InvalidError
	if !errors.As(err, &invalid) || invalid.Total != 4 {
		t.Fatalf("%v", err)
	}
	for index, line := range []int{3, 4, 5, 6} {
		if invalid.Problems[index].Line != line {
			t.Errorf("%+v is not on line %d", invalid.Problems[index], line)
		}
	}
	for _, text := range []string{"", "namespace,team\n", "namespace,pet\nshop,store\n", "namespace,team,team\nshop,a,b\n", "namespace\nshop\n", "namespace,team\n\"shop,store\n", "namespace,team\nshop\n", "namespace,team\nshop,\xff\n"} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%q is accepted", text)
		}
	}
	large := strings.Builder{}
	large.WriteString("name,team\n")
	for index := range MostRows + 1 {
		fmt.Fprintf(&large, "n%d,store\n", index)
	}
	if _, err := Parse([]byte(large.String())); err == nil {
		t.Error("a table with too many rows is accepted")
	}
	if _, err := Parse(make([]byte, LargestTable+1)); err == nil {
		t.Error("a file that is too large is accepted")
	}
}

func TestTablesAreReadOnce(t *testing.T) {
	loads := 0
	load := func(int64) (store.OwnershipTable, error) {
		loads++
		return store.OwnershipTable{Content: []byte("namespace,team\nshop,store\n")}, nil
	}
	var tables Tables
	for _, id := range []int64{0, 1, 1, 2} {
		settings, err := tables.Settings(store.Ownership{Table: id}, load)
		if err != nil || (settings.Table != nil) != (id != 0) {
			t.Fatal(settings, err)
		}
	}
	if loads != 2 {
		t.Errorf("%d loads", loads)
	}
}
