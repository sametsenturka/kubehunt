// Package insights finds configuration that is unusual within one cluster. The
// model is trained locally for each scan, and its output never changes a
// finding, a severity, or an exit status.
package insights

import (
	"fmt"
	"math"
	"sort"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/profile"
	"github.com/sametsenturka/kubehunt/internal/reach"
)

const (
	// Model identifies the algorithm and its features.
	Model = "isolation-forest/v1"
	// MinimumSamples is the smallest population the model accepts.
	MinimumSamples = 8
	// Threshold is the score above which an item is reported.
	Threshold = 0.6

	maxInsights = 20
	maxDrivers  = 3
	// minDeviation is the smallest robust z-score that explains an insight.
	minDeviation = 3.0
)

type sample struct {
	resource domain.ResourceReference
	values   []float64
}

// Analyze trains one model for workloads and one for RBAC identities.
func Analyze(state domain.ClusterState, graph *domain.NetworkGraph) *domain.InsightReport {
	report := &domain.InsightReport{Model: Model}
	networkKnown := graph != nil && graph.NotAssessed == ""

	features := []string{"Privileged containers", "Added capabilities", "Host namespaces", "hostPath volumes", "Containers that may run as root", "Secret references", "API resources its identity can use", "API write rules of its identity"}
	if networkKnown {
		features = append(features, "Workloads it can reach", "Workloads that can reach it", "External entry points")
	}
	var workloads []sample
	for _, item := range profile.Workloads(state, graph) {
		values := []float64{float64(item.Privileged), float64(item.AddedCapabilities), float64(item.HostNamespaces), float64(item.HostPaths), float64(item.RootAllowed), float64(item.SecretReferences), 0, 0}
		if item.Identity != nil {
			values[6], values[7] = float64(item.Identity.Resources), float64(item.Identity.WritePermission)
		}
		if networkKnown {
			exposures := 0
			if item.Network != nil {
				exposures = len(item.Network.Exposures)
			}
			values = append(values, float64(item.ReachableWorkloads), float64(item.ReachedByWorkloads), float64(exposures))
		}
		workloads = append(workloads, sample{item.Resource, values})
	}
	analyze(report, "Workloads", features, workloads)

	var identities []sample
	for _, item := range profile.Identities(state) {
		identities = append(identities, sample{item.Resource, []float64{
			float64(item.Assignments), float64(item.ClusterScope), float64(item.Resources), float64(item.WildcardRules), float64(item.WritePermission),
			flag(item.SecretRead), flag(item.Admin), flag(item.Impersonate), flag(item.WorkloadWrite),
		}})
	}
	analyze(report, "RBAC identities", []string{"Role bindings", "Cluster-wide bindings", "API resources", "Wildcard rules", "Write rules", "Can read Secrets", "Unrestricted access", "Can impersonate users", "Can create workloads"}, identities)
	return report
}

func flag(value bool) float64 {
	if value {
		return 1
	}
	return 0
}

func analyze(report *domain.InsightReport, name string, features []string, samples []sample) {
	population := domain.InsightPopulation{Name: name, Samples: len(samples), Threshold: Threshold, FeatureList: features}
	if len(samples) < MinimumSamples {
		population.Reason = fmt.Sprintf("The model needs at least %d samples, and this scan has %d.", MinimumSamples, len(samples))
		report.Populations = append(report.Populations, population)
		return
	}
	population.Trained = true
	report.Populations = append(report.Populations, population)

	// Counts are heavy tailed. The logarithm keeps one large value from hiding
	// every other difference.
	matrix := make([][]float64, len(samples))
	for index, item := range samples {
		matrix[index] = make([]float64, len(features))
		for feature, value := range item.values {
			matrix[index][feature] = math.Log1p(value)
		}
	}
	model := train(matrix)
	typical, spread := make([]float64, len(features)), make([]float64, len(features))
	for feature := range features {
		column := make([]float64, len(samples))
		for index := range samples {
			column[index] = matrix[index][feature]
		}
		typical[feature] = median(column)
		for index := range column {
			column[index] = math.Abs(column[index] - typical[feature])
		}
		// 1.4826 scales the MAD to a standard deviation. The floor covers
		// features that are identical for most samples.
		spread[feature] = max(1.4826*median(column), 0.15)
	}

	var found []domain.Insight
	for index, item := range samples {
		score := model.score(matrix[index])
		if score < Threshold {
			continue
		}
		insight := domain.Insight{Population: name, Resource: item.resource, Score: math.Round(score*100) / 100}
		for feature, label := range features {
			deviation := (matrix[index][feature] - typical[feature]) / spread[feature]
			// Only values above the typical one are a security observation.
			if deviation >= minDeviation {
				insight.Drivers = append(insight.Drivers, domain.InsightDriver{Feature: label, Value: item.values[feature], Typical: math.Round(math.Expm1(typical[feature])*10) / 10, Deviation: math.Round(deviation*10) / 10})
			}
		}
		if len(insight.Drivers) == 0 {
			continue
		}
		sort.SliceStable(insight.Drivers, func(left, right int) bool {
			return insight.Drivers[left].Deviation > insight.Drivers[right].Deviation
		})
		insight.Drivers = insight.Drivers[:min(maxDrivers, len(insight.Drivers))]
		found = append(found, insight)
	}
	sort.SliceStable(found, func(left, right int) bool {
		if found[left].Score != found[right].Score {
			return found[left].Score > found[right].Score
		}
		return reach.NodeID(found[left].Resource) < reach.NodeID(found[right].Resource)
	})
	report.Insights = append(report.Insights, found[:min(maxInsights, len(found))]...)
}
