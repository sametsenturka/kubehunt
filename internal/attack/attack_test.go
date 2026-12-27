package attack

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestMatrixIsComplete(t *testing.T) {
	matrix := Containers
	if matrix.Major() != "20" || len(matrix.Tactics) != 10 || len(matrix.Techniques) < 40 {
		t.Fatalf("version %s with %d tactics and %d techniques", matrix.Version, len(matrix.Tactics), len(matrix.Techniques))
	}
	used := map[string]bool{}
	for index, item := range matrix.Techniques {
		if index > 0 && matrix.Techniques[index-1].ID >= item.ID {
			t.Errorf("%s is not in order", item.ID)
		}
		if item.Name == "" || len(item.Tactics) == 0 {
			t.Errorf("%s is empty", item.ID)
		}
		for _, short := range item.Tactics {
			used[short] = true
			if !slices.ContainsFunc(matrix.Tactics, func(tactic Tactic) bool { return tactic.Short == short }) {
				t.Errorf("%s has the unknown tactic %s", item.ID, short)
			}
		}
		if parent := item.Parent(); parent != "" {
			above, found := matrix.Technique(parent)
			if !found {
				t.Errorf("%s has no parent", item.ID)
			}
			for _, short := range item.Tactics {
				if !slices.Contains(above.Tactics, short) {
					t.Errorf("%s is not under its parent in %s", item.ID, short)
				}
			}
		}
	}
	if len(used) != len(matrix.Tactics) {
		t.Errorf("a tactic has no technique: %v", used)
	}
	item, found := matrix.Technique("T1552.007")
	if !found || item.URL() != "https://attack.mitre.org/techniques/T1552/007/" {
		t.Errorf("%+v %v", item, found)
	}
	if _, found := matrix.Technique("T9999"); found {
		t.Error("found a technique that does not exist")
	}
	if !strings.Contains(License, "non-exclusive, royalty-free license") {
		t.Error("the license is missing")
	}
}

// The Navigator refuses a layer without these fields.
func TestLayerFollowsTheFormat(t *testing.T) {
	score := 7
	data, err := json.Marshal(Containers.Layer("Example", "", []LayerTechnique{{ID: "T1611", Score: &score, Enabled: true, Metadata: []LayerFact{}}, {ID: "T1610", Enabled: true, Metadata: []LayerFact{}}}))
	if err != nil {
		t.Fatal(err)
	}
	var layer struct {
		Name, Domain string
		Versions     map[string]string
		Techniques   []map[string]any
		Gradient     struct {
			Colors             []string
			MinValue, MaxValue float64
		}
		LegendItems, Metadata []any
	}
	if err := json.Unmarshal(data, &layer); err != nil {
		t.Fatal(err)
	}
	if layer.Name != "Example" || layer.Domain != "enterprise-attack" || layer.Versions["layer"] != "4.5" || layer.Versions["attack"] != "20" || layer.Versions["navigator"] == "" {
		t.Errorf("%s", data)
	}
	if layer.Gradient.MaxValue != 7 || layer.Gradient.MaxValue <= layer.Gradient.MinValue || len(layer.Gradient.Colors) < 2 || layer.LegendItems == nil || layer.Metadata == nil {
		t.Errorf("gradient = %+v", layer.Gradient)
	}
	if _, found := layer.Techniques[1]["score"]; found || layer.Techniques[0]["techniqueID"] != "T1611" {
		t.Errorf("techniques = %v", layer.Techniques)
	}
}
