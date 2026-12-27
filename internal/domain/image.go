package domain

import (
	"cmp"
	"strings"
)

// Repository removes the tag and the digest from an image reference. A new tag
// of the same image is the same object.
func Repository(reference string) string {
	name, _, _ := strings.Cut(reference, "@")
	if colon := strings.LastIndex(name, ":"); colon > strings.LastIndex(name, "/") {
		name = name[:colon]
	}
	return name
}

// ImageInventory is what an image is made of. A software bill of materials is
// written from it.
type ImageInventory struct {
	// Digest names the manifest that was read. A reference of a cluster can name
	// an index with several of them.
	Digest string `json:"digest"`
	// System and Release identify the distribution, for example debian and 12.
	System     string       `json:"system,omitempty"`
	Release    string       `json:"release,omitempty"`
	Components []Component  `json:"components,omitempty"`
	Layers     []ImageLayer `json:"layers,omitempty"`
	// NotAssessed says which content was found but not read.
	NotAssessed []string `json:"notAssessed,omitempty"`
	// Unmatched names the ecosystems that no advisory data was found for, so
	// their packages can have vulnerabilities that nobody looked for.
	Unmatched []string `json:"-"`
}

// Affected finds the components that a vulnerability is about. A report names
// the source package, and then in brackets what is installed from it.
func (inventory *ImageInventory) Affected(item Vulnerability) []int {
	source, _, _ := strings.Cut(item.Package, " (")
	var result []int
	for index, component := range inventory.Components {
		if component.Ecosystem == item.Ecosystem && cmp.Or(component.Source, component.Name) == source && cmp.Or(component.SourceVersion, component.Version) == item.Version {
			result = append(result, index)
		}
	}
	return result
}

// Component is one installed package.
type Component struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	// Source and SourceVersion are the name and the version that advisories use,
	// if they differ. For an OS package they are those of the source package.
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"sourceVersion,omitempty"`
	PURL          string `json:"purl"`
	Path          string `json:"path,omitempty"`
}

// ImageLayer is one layer, the lowest first.
type ImageLayer struct {
	DiffID string `json:"diffId,omitempty"`
	Files  int    `json:"files"`
	// Packages is set if the layer has a package list that KubeHunt can read.
	Packages bool `json:"packages"`
}

// Unknown is set for a layer with files that belong to no known package list.
func (layer ImageLayer) Unknown() bool { return layer.Files > 0 && !layer.Packages }
