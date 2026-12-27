package sbom

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/version"
)

type cdxDocument struct {
	Schema          string             `json:"$schema"`
	Format          string             `json:"bomFormat"`
	SpecVersion     string             `json:"specVersion"`
	SerialNumber    string             `json:"serialNumber"`
	Version         int                `json:"version"`
	Metadata        cdxMetadata        `json:"metadata"`
	Components      []cdxComponent     `json:"components"`
	Dependencies    []cdxDependency    `json:"dependencies"`
	Compositions    []cdxComposition   `json:"compositions"`
	Vulnerabilities []cdxVulnerability `json:"vulnerabilities,omitempty"`
}

type cdxMetadata struct {
	Timestamp string `json:"timestamp"`
	Tools     struct {
		Components []cdxComponent `json:"components"`
	} `json:"tools"`
	Component  cdxComponent  `json:"component"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxComponent struct {
	Type       string        `json:"type"`
	Ref        string        `json:"bom-ref,omitempty"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Properties []cdxProperty `json:"properties,omitempty"`
}

type cdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type cdxDependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

type cdxComposition struct {
	Aggregate  string   `json:"aggregate"`
	Assemblies []string `json:"assemblies"`
}

type cdxSource struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

type cdxReference struct {
	ID     string    `json:"id"`
	Source cdxSource `json:"source"`
}

type cdxRating struct {
	Source   cdxSource `json:"source"`
	Score    float64   `json:"score,omitempty"`
	Severity string    `json:"severity"`
	Method   string    `json:"method,omitempty"`
	Vector   string    `json:"vector,omitempty"`
}

type cdxAffected struct {
	Ref string `json:"ref"`
}

type cdxVulnerability struct {
	Ref            string         `json:"bom-ref"`
	ID             string         `json:"id"`
	Source         cdxSource      `json:"source"`
	References     []cdxReference `json:"references,omitempty"`
	Ratings        []cdxRating    `json:"ratings"`
	Description    string         `json:"description,omitempty"`
	Recommendation string         `json:"recommendation"`
	Affects        []cdxAffected  `json:"affects"`
	Properties     []cdxProperty  `json:"properties,omitempty"`
}

func (document Document) cycloneDX() cdxDocument {
	sum := document.fingerprint(CycloneDX)
	// The document number comes from the content, so it is a version 8 UUID.
	number := fmt.Sprintf("%s-%s-8%s-a%s-%s", sum[:8], sum[8:12], sum[13:16], sum[17:20], sum[20:32])
	result := cdxDocument{
		Schema: "http://cyclonedx.org/schema/bom-1.6.schema.json", Format: "CycloneDX", SpecVersion: "1.6", SerialNumber: "urn:uuid:" + number, Version: 1,
		Components: []cdxComponent{}, Dependencies: []cdxDependency{}, Compositions: []cdxComposition{},
	}
	result.Metadata.Timestamp = document.time()
	result.Metadata.Tools.Components = []cdxComponent{{Type: "application", Name: "kubehunt", Version: version.Version}}
	if document.Vulnerabilities {
		result.Metadata.Properties = document.databaseProperties()
	}
	root := cdxComponent{Type: "platform", Ref: "cluster", Name: document.Name}
	var roots []string
	for index, image := range document.Images {
		ref := fmt.Sprintf("image-%d", index+1)
		container := document.container(ref, image)
		if document.Cluster {
			result.Components = append(result.Components, container)
			roots = append(roots, ref)
		} else {
			root = container
		}
		aggregate := "unknown" // Nobody can prove that a package list is complete.
		if !complete(image) {
			aggregate = "incomplete"
		}
		result.Compositions = append(result.Compositions, cdxComposition{Aggregate: aggregate, Assemblies: []string{ref}})
		dependency := cdxDependency{Ref: ref}
		if image.Inventory == nil {
			result.Dependencies = append(result.Dependencies, dependency)
			continue
		}
		if image.Inventory.System != "" {
			system := ref + "-system"
			result.Components = append(result.Components, cdxComponent{Type: "operating-system", Ref: system, Name: image.Inventory.System, Version: image.Inventory.Release})
			dependency.DependsOn = append(dependency.DependsOn, system)
		}
		refs := make([]string, len(image.Inventory.Components))
		for position, component := range image.Inventory.Components {
			refs[position] = fmt.Sprintf("%s-package-%d", ref, position+1)
			item := cdxComponent{Type: "library", Ref: refs[position], Name: component.Name, Version: component.Version, PURL: component.PURL}
			for _, property := range []cdxProperty{{"kubehunt:type", component.Ecosystem}, {"kubehunt:path", component.Path}} {
				if property.Value != "" {
					item.Properties = append(item.Properties, property)
				}
			}
			result.Components = append(result.Components, item)
		}
		dependency.DependsOn = append(dependency.DependsOn, refs...)
		result.Dependencies = append(result.Dependencies, dependency)
		if document.Vulnerabilities {
			for position, item := range image.Vulnerabilities {
				entry := document.cdxVulnerability(fmt.Sprintf("%s-vulnerability-%d", ref, position+1), item)
				for _, component := range image.Inventory.Affected(item) {
					entry.Affects = append(entry.Affects, cdxAffected{Ref: refs[component]})
				}
				if entry.Affects == nil {
					entry.Affects = []cdxAffected{{Ref: ref}}
				}
				result.Vulnerabilities = append(result.Vulnerabilities, entry)
			}
		}
	}
	if document.Cluster {
		result.Dependencies = append(result.Dependencies, cdxDependency{Ref: root.Ref, DependsOn: roots})
	}
	result.Metadata.Component = root
	return result
}

func (document Document) container(ref string, image domain.ImageReport) cdxComponent {
	result := cdxComponent{Type: "container", Ref: ref, Name: cmp.Or(domain.Repository(image.Reference), image.Reference), Version: manifest(image), PURL: imageURL(image)}
	add := func(name, value string) {
		if value != "" {
			result.Properties = append(result.Properties, cdxProperty{"kubehunt:" + name, value})
		}
	}
	add("reference", image.Reference)
	if image.Digest != manifest(image) {
		add("referenced-digest", image.Digest)
	}
	if image.Inventory != nil {
		for number, layer := range image.Inventory.Layers {
			add(fmt.Sprintf("layer:%d", number+1), layerText(layer))
		}
	}
	for _, workload := range image.Workloads {
		add("workload", strings.Trim(workload.Namespace+"/"+workload.Kind+"/"+workload.Name, "/"))
	}
	for _, note := range document.missing(image) {
		add("not-assessed", note)
	}
	return result
}

// layerText says whether a layer has a package list. Software in a layer without
// one is missing in the document.
func layerText(layer domain.ImageLayer) string {
	state := "has a package list"
	if layer.Unknown() {
		state = "unknown content without a package list"
	} else if layer.Files == 0 {
		state = "empty"
	}
	return strings.TrimSpace(fmt.Sprintf("%s %s, files: %d", layer.DiffID, state, layer.Files))
}

func (document Document) databaseProperties() []cdxProperty {
	database := document.Database
	result := []cdxProperty{{"kubehunt:advisories", database.Source + ", downloaded on " + database.UpdatedAt.UTC().Format("2006-01-02")}}
	if database.KEV {
		result = append(result, cdxProperty{"kubehunt:kev", "CISA KEV of " + database.KEVDate})
	}
	if database.EPSS {
		result = append(result, cdxProperty{"kubehunt:epss", "EPSS of " + database.EPSSDate})
	}
	for _, warning := range database.Warnings {
		result = append(result, cdxProperty{"kubehunt:warning", warning})
	}
	return result
}

func (document Document) cdxVulnerability(ref string, item domain.Vulnerability) cdxVulnerability {
	source := cdxSource{Name: cmp.Or(document.Database.Source, "OSV"), URL: item.URL}
	result := cdxVulnerability{Ref: ref, ID: item.ID, Source: source, Description: item.Summary, Recommendation: "No fixed version is published."}
	if item.FixedVersion != "" {
		result.Recommendation = "Update to " + item.FixedVersion + " or later."
	}
	severity := string(item.Severity)
	if severity == "" {
		severity = string(domain.SeverityUnknown)
	}
	rating := cdxRating{Source: cdxSource{Name: source.Name}, Severity: strings.ToLower(severity)}
	if item.CVSSVector != "" {
		rating.Score, rating.Vector = item.CVSS, item.CVSSVector
		rating.Method = "other"
		for prefix, method := range map[string]string{"CVSS:3.0/": "CVSSv3", "CVSS:3.1/": "CVSSv31", "CVSS:4.0/": "CVSSv4"} {
			if strings.HasPrefix(item.CVSSVector, prefix) {
				rating.Method = method
			}
		}
	}
	result.Ratings = []cdxRating{rating}
	for _, alias := range item.Aliases {
		result.References = append(result.References, cdxReference{ID: alias, Source: cdxSource{Name: source.Name, URL: "https://osv.dev/vulnerability/" + alias}})
	}
	kev, epss := document.exploitation(item)
	for _, property := range []cdxProperty{{"kubehunt:kev", kev}, {"kubehunt:epss", epss}} {
		if property.Value != "" {
			result.Properties = append(result.Properties, property)
		}
	}
	return result
}
