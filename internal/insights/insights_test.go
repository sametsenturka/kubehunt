package insights

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

func cluster(count int) domain.ClusterState {
	var state domain.ClusterState
	for index := range count {
		state.Deployments = append(state.Deployments, domain.Workload{
			Metadata: domain.Metadata{Namespace: "shop", Name: fmt.Sprintf("app-%02d", index)},
			Template: domain.PodTemplate{Spec: domain.PodSpec{Containers: []domain.Container{{Name: "app", Image: "app"}}}},
		})
	}
	return state
}

func TestAnalyzeReportsTheOutlierWithItsReasons(t *testing.T) {
	state := cluster(20)
	privileged := true
	spec := &state.Deployments[7].Template.Spec
	spec.HostNetwork, spec.HostPID = true, true
	spec.Volumes = []domain.Volume{{HostPath: "/"}, {HostPath: "/etc"}}
	spec.Containers[0].SecurityContext = domain.ContainerSecurityContext{Privileged: &privileged, AddedCapabilities: []string{"SYS_ADMIN", "NET_ADMIN"}}

	report := Analyze(state, nil)
	if len(report.Insights) != 1 || report.Insights[0].Resource.Name != "app-07" {
		t.Fatalf("insights = %+v, want only app-07", report.Insights)
	}
	insight := report.Insights[0]
	if insight.Score < Threshold || len(insight.Drivers) != maxDrivers {
		t.Errorf("insight = %+v", insight)
	}
	for _, driver := range insight.Drivers {
		if driver.Value <= driver.Typical {
			t.Errorf("driver %+v does not explain an unusual value", driver)
		}
	}
	for range 3 {
		if again := Analyze(state, nil); !reflect.DeepEqual(again, report) {
			t.Fatal("the same cluster gave a different result")
		}
	}
}

func TestAnalyzeNeedsEnoughSamples(t *testing.T) {
	report := Analyze(cluster(MinimumSamples-1), nil)
	for _, population := range report.Populations {
		if population.Trained || population.Reason == "" {
			t.Errorf("population = %+v, want an untrained model with a reason", population)
		}
	}
	if len(report.Insights) != 0 {
		t.Errorf("insights = %+v", report.Insights)
	}
}

func TestAnalyzeIsQuietForUniformClusters(t *testing.T) {
	report := Analyze(cluster(30), nil)
	if len(report.Insights) != 0 {
		t.Errorf("insights = %+v, want none", report.Insights)
	}
}
