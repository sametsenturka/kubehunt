package catalog

import (
	"slices"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/attack"
)

// A technique that MITRE renamed or removed must stop the build.
func TestTechniquesAreInTheMatrix(t *testing.T) {
	without := []string{"KSCAN-K01-010", "KSCAN-K01-011", "KSCAN-K01-014", "KSCAN-EKS-601", "KSCAN-EKS-603"}
	for _, rule := range Rules() {
		metadata := rule.Metadata()
		if (len(metadata.Techniques) == 0) != slices.Contains(without, metadata.ID) {
			t.Errorf("%s has the techniques %v", metadata.ID, metadata.Techniques)
		}
		if !slices.IsSorted(metadata.Techniques) || len(slices.Compact(slices.Clone(metadata.Techniques))) != len(metadata.Techniques) {
			t.Errorf("%s has the techniques in a wrong order: %v", metadata.ID, metadata.Techniques)
		}
		for _, id := range metadata.Techniques {
			if _, found := attack.Containers.Technique(id); !found {
				t.Errorf("%s names %s, which is not in the matrix", metadata.ID, id)
			}
		}
	}
}
