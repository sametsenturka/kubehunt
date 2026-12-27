package attack

// The versions of the layer format and of the Navigator that reads it. See
// https://github.com/mitre-attack/attack-navigator/tree/master/layers/spec.
const (
	layerVersion     = "4.5"
	navigatorVersion = "5.3.2"
)

// Layer is a file that the ATT&CK Navigator opens.
type Layer struct {
	Name        string           `json:"name"`
	Versions    LayerVersions    `json:"versions"`
	Domain      string           `json:"domain"`
	Description string           `json:"description"`
	Filters     LayerFilters     `json:"filters"`
	Sorting     int              `json:"sorting"`
	Layout      LayerLayout      `json:"layout"`
	Techniques  []LayerTechnique `json:"techniques"`
	Gradient    LayerGradient    `json:"gradient"`
	Legend      []LayerLegend    `json:"legendItems"`
	Metadata    []LayerFact      `json:"metadata"`
}

type LayerVersions struct {
	Attack    string `json:"attack"`
	Navigator string `json:"navigator"`
	Layer     string `json:"layer"`
}

type LayerFilters struct {
	Platforms []string `json:"platforms"`
}

type LayerLayout struct {
	Layout        string `json:"layout"`
	ShowName      bool   `json:"showName"`
	ShowID        bool   `json:"showID"`
	Subtechniques string `json:"expandedSubtechniques"`
}

// LayerTechnique colors one technique. Without a score it stays blank.
type LayerTechnique struct {
	ID       string      `json:"techniqueID"`
	Score    *int        `json:"score,omitempty"`
	Color    string      `json:"color,omitempty"`
	Comment  string      `json:"comment"`
	Enabled  bool        `json:"enabled"`
	Metadata []LayerFact `json:"metadata"`
}

type LayerGradient struct {
	Colors  []string `json:"colors"`
	Minimum int      `json:"minValue"`
	Maximum int      `json:"maxValue"`
}

type LayerLegend struct {
	Label string `json:"label"`
	Color string `json:"color"`
}

type LayerFact struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Layer starts a layer for the matrix. The gradient fits the scores.
func (matrix Matrix) Layer(name, description string, techniques []LayerTechnique) Layer {
	largest := 1
	for _, item := range techniques {
		if item.Score != nil {
			largest = max(largest, *item.Score)
		}
	}
	return Layer{
		Name: name, Description: description, Domain: "enterprise-attack", Techniques: techniques,
		Versions: LayerVersions{Attack: matrix.Major(), Navigator: navigatorVersion, Layer: layerVersion},
		Filters:  LayerFilters{Platforms: []string{"Containers"}},
		Layout:   LayerLayout{Layout: "side", ShowName: true, ShowID: true, Subtechniques: "all"},
		Gradient: LayerGradient{Colors: []string{"#ffffff", "#cce3fd", "#1757ac"}, Maximum: largest},
		Legend:   []LayerLegend{}, Metadata: []LayerFact{},
	}
}
