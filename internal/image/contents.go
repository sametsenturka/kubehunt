package image

import (
	"cmp"
	"net/url"
	"slices"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

// contents describes the packages for a bill of materials.
func contents(release map[string]string, packages []Package) domain.ImageInventory {
	result := domain.ImageInventory{System: release["ID"], Release: release["VERSION_ID"]}
	for _, item := range packages {
		component := domain.Component{Ecosystem: item.Ecosystem, Name: item.Installed, Version: cmp.Or(item.Binary, item.Version), PURL: packageURL(release, item), Path: item.Path}
		if osPackage(item) {
			// These packages are listed also for a distribution without advisories.
			component.Ecosystem = cmp.Or(systemNames[result.System], result.System, "Unknown system")
		}
		if item.Name != item.Installed {
			component.Source = item.Name
		}
		if item.Version != component.Version {
			component.SourceVersion = item.Version
		}
		result.Components = append(result.Components, component)
	}
	slices.SortFunc(result.Components, func(left, right domain.Component) int {
		return cmp.Or(cmp.Compare(left.PURL, right.PURL), cmp.Compare(left.Path, right.Path), cmp.Compare(left.Ecosystem, right.Ecosystem))
	})
	result.Components = slices.Compact(result.Components)
	return result
}

var systemNames = map[string]string{"alpine": EcosystemAlpine, "debian": EcosystemDebian, "ubuntu": "Ubuntu", "wolfi": "Wolfi", "chainguard": "Chainguard"}

func osPackage(item Package) bool { return item.Binary != "" }

// packageURL follows ECMA-427, the specification of the package URL.
func packageURL(release map[string]string, item Package) string {
	kind, name, version := "", item.Name, item.Version
	qualifiers := ""
	switch {
	case osPackage(item):
		kind, name, version = "deb", item.Installed, item.Binary
		if strings.Contains(item.Path, "apk/") {
			kind = "apk"
		}
		name = strings.ToLower(name)
		var parts []string // In the order of their names.
		if item.Architecture != "" {
			parts = append(parts, "arch="+escape(item.Architecture))
		}
		if system := release["ID"]; system != "" {
			name = strings.ToLower(system) + "/" + name
			if release["VERSION_ID"] != "" {
				system += "-" + release["VERSION_ID"]
			}
			parts = append(parts, "distro="+escape(system))
		}
		if item.Name != item.Installed {
			source := item.Name
			if item.Version != item.Binary {
				source += "@" + item.Version
			}
			parts = append(parts, "upstream="+escape(source))
		}
		if len(parts) > 0 {
			qualifiers = "?" + strings.Join(parts, "&")
		}
	case item.Ecosystem == EcosystemGo:
		kind, name = "golang", strings.ToLower(name)
		if name != "stdlib" {
			version = "v" + version
		}
	case item.Ecosystem == EcosystemNPM:
		kind = "npm"
	case item.Ecosystem == EcosystemPyPI:
		kind = "pypi"
	default:
		kind = "generic"
	}
	segments := strings.Split(strings.Trim(name, "/"), "/")
	for index, segment := range segments {
		segments[index] = escape(segment)
	}
	return "pkg:" + kind + "/" + strings.Join(segments, "/") + "@" + escape(version) + qualifiers
}

// escape encodes everything except letters, digits, and the characters .-_~:
func escape(text string) string {
	return strings.NewReplacer("+", "%20", "%3A", ":").Replace(url.QueryEscape(text))
}
