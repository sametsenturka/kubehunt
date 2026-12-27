package sbom

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/version"
)

const noAssertion = "NOASSERTION"

type spdxDocument struct {
	Version       string             `json:"spdxVersion"`
	DataLicense   string             `json:"dataLicense"`
	ID            string             `json:"SPDXID"`
	Name          string             `json:"name"`
	Namespace     string             `json:"documentNamespace"`
	Creation      spdxCreation       `json:"creationInfo"`
	Comment       string             `json:"comment,omitempty"`
	Packages      []spdxPackage      `json:"packages"`
	Relationships []spdxRelationship `json:"relationships"`
}

type spdxCreation struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type spdxPackage struct {
	ID               string          `json:"SPDXID"`
	Name             string          `json:"name"`
	Version          string          `json:"versionInfo,omitempty"`
	Purpose          string          `json:"primaryPackagePurpose"`
	Supplier         string          `json:"supplier"`
	DownloadLocation string          `json:"downloadLocation"`
	FilesAnalyzed    bool            `json:"filesAnalyzed"`
	Checksums        []spdxChecksum  `json:"checksums,omitempty"`
	SourceInfo       string          `json:"sourceInfo,omitempty"`
	LicenseConcluded string          `json:"licenseConcluded"`
	LicenseDeclared  string          `json:"licenseDeclared"`
	Copyright        string          `json:"copyrightText"`
	Comment          string          `json:"comment,omitempty"`
	References       []spdxReference `json:"externalRefs,omitempty"`
}

type spdxChecksum struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"checksumValue"`
}

type spdxReference struct {
	Category string `json:"referenceCategory"`
	Type     string `json:"referenceType"`
	Locator  string `json:"referenceLocator"`
	Comment  string `json:"comment,omitempty"`
}

type spdxRelationship struct {
	Element string `json:"spdxElementId"`
	Related string `json:"relatedSpdxElement"`
	Type    string `json:"relationshipType"`
}

func spdxItem(id, name, versionText, purpose, address string) spdxPackage {
	result := spdxPackage{
		ID: "SPDXRef-" + id, Name: name, Version: versionText, Purpose: purpose, Supplier: noAssertion, DownloadLocation: noAssertion,
		LicenseConcluded: noAssertion, LicenseDeclared: noAssertion, Copyright: noAssertion,
	}
	if address != "" {
		result.References = []spdxReference{{Category: "PACKAGE-MANAGER", Type: "purl", Locator: address}}
	}
	return result
}

func (document Document) spdx() spdxDocument {
	result := spdxDocument{
		Version: "SPDX-2.3", DataLicense: "CC0-1.0", ID: "SPDXRef-DOCUMENT", Name: document.Name,
		Namespace: website + "/sbom/" + document.fingerprint(SPDX),
		Creation:  spdxCreation{Created: document.time(), Creators: []string{"Tool: kubehunt-" + version.Version}},
		Packages:  []spdxPackage{}, Relationships: []spdxRelationship{},
	}
	if document.Vulnerabilities {
		var lines []string
		for _, property := range document.databaseProperties() {
			lines = append(lines, property.Value)
		}
		result.Comment = strings.Join(lines, "\n")
	}
	relate := func(element, kind, related string) {
		result.Relationships = append(result.Relationships, spdxRelationship{Element: element, Related: related, Type: kind})
	}
	for index, image := range document.Images {
		id := fmt.Sprintf("Image-%d", index+1)
		container := spdxItem(id, cmp.Or(domain.Repository(image.Reference), image.Reference), manifest(image), "CONTAINER", imageURL(image))
		if _, value := digest(manifest(image)); value != "" {
			container.Checksums = []spdxChecksum{{Algorithm: "SHA256", Value: value}}
		}
		container.Comment = document.spdxComment(image)
		self := len(result.Packages)
		result.Packages = append(result.Packages, container)
		relate(result.ID, "DESCRIBES", container.ID)
		if image.Inventory == nil {
			continue
		}
		if image.Inventory.System != "" {
			system := spdxItem(id+"-System", image.Inventory.System, image.Inventory.Release, "OPERATING_SYSTEM", "")
			result.Packages = append(result.Packages, system)
			relate(container.ID, "CONTAINS", system.ID)
		}
		first := len(result.Packages)
		for position, component := range image.Inventory.Components {
			item := spdxItem(fmt.Sprintf("%s-Package-%d", id, position+1), component.Name, component.Version, "LIBRARY", component.PURL)
			if component.Path != "" {
				item.SourceInfo = "Found in " + component.Path
			}
			result.Packages = append(result.Packages, item)
			relate(container.ID, "CONTAINS", item.ID)
		}
		if !document.Vulnerabilities {
			continue
		}
		for _, item := range image.Vulnerabilities {
			reference := document.spdxAdvisory(item)
			positions := image.Inventory.Affected(item)
			for _, position := range positions {
				target := &result.Packages[first+position]
				target.References = append(target.References, reference)
			}
			if len(positions) == 0 {
				target := &result.Packages[self]
				target.References = append(target.References, reference)
			}
		}
	}
	return result
}

func (document Document) spdxComment(image domain.ImageReport) string {
	lines := []string{"Reference: " + image.Reference}
	if image.Digest != manifest(image) && image.Digest != "" {
		lines = append(lines, "Referenced digest: "+image.Digest)
	}
	if image.Inventory != nil {
		for number, layer := range image.Inventory.Layers {
			lines = append(lines, fmt.Sprintf("Layer %d: %s", number+1, layerText(layer)))
		}
	}
	for _, workload := range image.Workloads {
		lines = append(lines, "Used by: "+strings.Trim(workload.Namespace+"/"+workload.Kind+"/"+workload.Name, "/"))
	}
	for _, note := range document.missing(image) {
		lines = append(lines, "Not assessed: "+note)
	}
	return strings.Join(lines, "\n")
}

func (document Document) spdxAdvisory(item domain.Vulnerability) spdxReference {
	parts := []string{item.ID, "severity " + string(item.Severity)}
	if item.CVSSVector != "" {
		parts = append(parts, fmt.Sprintf("CVSS %.1f %s", item.CVSS, item.CVSSVector))
	}
	if item.FixedVersion != "" {
		parts = append(parts, "fixed in "+item.FixedVersion)
	}
	kev, epss := document.exploitation(item)
	if kev != "" {
		parts = append(parts, "CISA KEV: "+kev)
	}
	if epss != "" {
		parts = append(parts, "EPSS: "+epss)
	}
	return spdxReference{Category: "SECURITY", Type: "advisory", Locator: item.URL, Comment: strings.Join(parts, ", ")}
}
