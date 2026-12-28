package version

import (
	"strconv"
	"strings"
)

// K8SVersion is a parsed major/minor/patch Kubernetes version.
type K8SVersion struct {
	Major, Minor, Patch int
}

// MinorString formats "major.minor", e.g. "1.35".
func (v K8SVersion) MinorString() string {
	return strconv.Itoa(v.Major) + "." + strconv.Itoa(v.Minor)
}

// ParseKubernetesVersion parses provider gitVersion strings such as
// "v1.35.2-eks-49d8fe8", "v1.31.4-gke.1203000", "v1.35.12+k3s1", "v1.32.6-azure.2",
// or "1.35". Returns false when no numeric major.minor prefix is present.
func ParseKubernetesVersion(text string) (K8SVersion, bool) {
	text = strings.TrimSpace(text)
	text = strings.TrimPrefix(text, "v")
	if text == "" {
		return K8SVersion{}, false
	}
	// Cut at first non-version character ('-', '+', space).
	if idx := strings.IndexAny(text, "-+ "); idx >= 0 {
		text = text[:idx]
	}
	parts := strings.Split(text, ".")
	if len(parts) < 2 {
		return K8SVersion{}, false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	patch := 0
	if len(parts) > 2 {
		if parsed, perr := strconv.Atoi(parts[2]); perr == nil {
			patch = parsed
		}
	}
	if err1 != nil || err2 != nil || major < 0 || minor < 0 {
		return K8SVersion{}, false
	}
	return K8SVersion{Major: major, Minor: minor, Patch: patch}, true
}
