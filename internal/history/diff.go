package history

import (
	"slices"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/ownership"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// Findings returns the findings of a stored result with their lasting IDs, the
// most severe first.
func Findings(cluster string, result domain.ScanResult) []store.Finding {
	found := observe(result, ownership.New(result.State, ownership.Settings{}))
	items := make([]store.Finding, len(found))
	for index := range items {
		items[index] = found[index].Finding
		items[index].ClusterID, items[index].ID = cluster, findingID(cluster, items[index].Key)
	}
	slices.SortStableFunc(items, func(left, right store.Finding) int {
		if order := right.SeverityRank - left.SeverityRank; order != 0 {
			return order
		}
		return right.Risk - left.Risk
	})
	return items
}

// Difference compares two scans of one cluster.
type Difference struct {
	Opened, Resolved, Continuing []store.Finding
	// Unchecked findings are missing in the newer scan, which did not prove
	// that they are gone.
	Unchecked []store.Finding
}

// Compare uses the same rules as the recording of a scan.
func Compare(cluster string, older, newer domain.ScanResult) Difference {
	var result Difference
	before := map[string]bool{}
	previous := Findings(cluster, older)
	for _, item := range previous {
		before[item.ID] = true
	}
	now := map[string]bool{}
	for _, item := range Findings(cluster, newer) {
		now[item.ID] = true
		if before[item.ID] {
			result.Continuing = append(result.Continuing, item)
		} else {
			result.Opened = append(result.Opened, item)
		}
	}
	facts := newEvidence(newer)
	for _, item := range previous {
		if now[item.ID] {
			continue
		}
		if facts.judge(item) == resolved {
			result.Resolved = append(result.Resolved, item)
		} else {
			result.Unchecked = append(result.Unchecked, item)
		}
	}
	return result
}
