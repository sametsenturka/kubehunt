package vulndb

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"

	pep440 "github.com/aquasecurity/go-pep440-version"
	apk "github.com/knqyf263/go-apk-version"
	deb "github.com/knqyf263/go-deb-version"
	"golang.org/x/mod/semver"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/image"
)

// Match compares an inventory with the loaded advisories. Records that share a
// CVE are merged, because GitHub and language databases describe the same
// issue. The second result counts packages whose version could not be compared.
func (database *Database) Match(packages []image.Package) ([]domain.Vulnerability, int) {
	type group struct {
		packageKey string
		sample     image.Package
		installed  []string
		paths      []string
	}
	groups := map[string]*group{}
	var order []string
	for _, item := range packages {
		key := strings.Join([]string{item.Ecosystem, item.Release, item.Name, item.Version}, "\x00")
		current, found := groups[key]
		if !found {
			current = &group{packageKey: key, sample: item}
			groups[key] = current
			order = append(order, key)
		}
		current.installed = appendUnique(current.installed, item.Installed)
		current.paths = appendUnique(current.paths, item.Path)
	}

	var result []domain.Vulnerability
	incomparable := 0
	for _, key := range order {
		current := groups[key]
		index := database.indexes[current.sample.Ecosystem]
		if index == nil || kernelHeaders(current.sample) {
			continue
		}
		installed, err := parse(current.sample.Ecosystem, current.sample.Version)
		if err != nil {
			incomparable++
			continue
		}
		name := current.sample.Name
		if len(current.installed) > 1 || current.installed[0] != name {
			name += " (" + shorten(current.installed) + ")"
		}
		merged := map[string]*domain.Vulnerability{}
		for _, affected := range index.Packages[current.sample.Name] {
			if affected.Release != "" && affected.Release != current.sample.Release {
				continue
			}
			matched, fixed := affected.contains(current.sample.Version, installed)
			if !matched {
				continue
			}
			candidate := database.vulnerability(index.Advisories[affected.Advisory], affected)
			candidate.Package, candidate.Version, candidate.Ecosystem = name, current.sample.Version, current.sample.Ecosystem
			candidate.Path, candidate.FixedVersion = shorten(current.paths), fixed
			if existing := merged[candidate.ID]; existing != nil {
				merge(existing, candidate)
			} else {
				merged[candidate.ID] = &candidate
			}
		}
		for _, item := range merged {
			item.Priority = priority(*item)
			result = append(result, *item)
		}
	}
	sort.Slice(result, func(left, right int) bool { return Less(result[left], result[right]) })
	return result, incomparable
}

// Notes states which distribution releases the advisories do not fully cover.
func (database *Database) Notes(packages []image.Package) []string {
	var result []string
	for _, item := range packages {
		index := database.indexes[item.Ecosystem]
		if item.Release == "" || index == nil {
			continue
		}
		complete, known := index.Releases[item.Release]
		switch {
		case !known:
			result = appendUnique(result, fmt.Sprintf("The advisory data does not cover %s %s, so its system packages were not matched.", item.Ecosystem, item.Release))
		case !complete:
			result = appendUnique(result, fmt.Sprintf("%s %s is out of support. Only vulnerabilities that received a fix are listed.", item.Ecosystem, item.Release))
		}
	}
	return result
}

// Covers reports whether the loaded data knows the ecosystem and the release of
// a package.
func (database *Database) Covers(item image.Package) bool {
	index := database.indexes[item.Ecosystem]
	if index == nil || item.Release == "" {
		return index != nil
	}
	_, known := index.Releases[item.Release]
	return known
}

// Less orders by priority, then by stable identifiers.
func Less(left, right domain.Vulnerability) bool {
	return cmp.Or(cmp.Compare(right.Priority, left.Priority), cmp.Compare(right.CVSS, left.CVSS), cmp.Compare(left.ID, right.ID), cmp.Compare(left.Package, right.Package), cmp.Compare(left.Version, right.Version), cmp.Compare(left.Path, right.Path)) < 0
}

// kernelHeaders reports packages built from the kernel source. A container
// runs on the node's kernel, so kernel CVEs do not apply to the image.
func kernelHeaders(item image.Package) bool {
	return (item.Ecosystem == image.EcosystemDebian && item.Name == "linux") || (item.Ecosystem == image.EcosystemAlpine && item.Name == "linux-headers")
}

func (database *Database) vulnerability(record Advisory, affected Affected) domain.Vulnerability {
	result := domain.Vulnerability{ID: record.ID, Summary: record.Summary, Severity: record.Severity, CVSS: record.CVSS, CVSSVector: record.Vector}
	names := append([]string{record.ID}, record.Aliases...)
	for _, name := range names {
		if strings.HasPrefix(name, "CVE-") {
			result.ID = name
			break
		}
	}
	for _, name := range names {
		if name != result.ID {
			result.Aliases = append(result.Aliases, name)
		}
	}
	if affected.Unimportant && result.Severity != domain.SeverityInfo {
		result.Severity = domain.SeverityLow
	}
	result.URL = "https://osv.dev/vulnerability/" + record.ID
	for _, name := range names {
		if _, exploited := database.kev[name]; exploited {
			result.KnownExploited = true
		}
		result.EPSS = max(result.EPSS, database.epss[name])
	}
	return result
}

func merge(target *domain.Vulnerability, other domain.Vulnerability) {
	for _, alias := range other.Aliases {
		target.Aliases = appendUnique(target.Aliases, alias)
	}
	sort.Strings(target.Aliases)
	if target.Summary == "" {
		target.Summary = other.Summary
	}
	if other.CVSS > target.CVSS || (target.CVSSVector == "" && other.Severity.Rank() > target.Severity.Rank()) {
		target.CVSS, target.CVSSVector, target.Severity = other.CVSS, other.CVSSVector, other.Severity
	}
	if target.FixedVersion == "" {
		target.FixedVersion = other.FixedVersion
	}
	target.KnownExploited = target.KnownExploited || other.KnownExploited
	target.EPSS = max(target.EPSS, other.EPSS)
}

// priority orders work. Exploitation evidence raises priority, not severity.
func priority(item domain.Vulnerability) int {
	base := map[domain.Severity]int{domain.SeverityCritical: 60, domain.SeverityHigh: 45, domain.SeverityMedium: 25, domain.SeverityLow: 10, domain.SeverityInfo: 5, domain.SeverityUnknown: 20}[item.Severity]
	if item.KnownExploited {
		base += 30
	}
	return base + int(item.EPSS*10+0.5)
}

type comparator func(other string) (int, error)

func parse(ecosystem, version string) (comparator, error) {
	switch ecosystem {
	case image.EcosystemAlpine:
		installed, err := apk.NewVersion(version)
		return func(other string) (int, error) {
			parsed, err := apk.NewVersion(other)
			if err != nil {
				return 0, err
			}
			return installed.Compare(parsed), nil
		}, err
	case image.EcosystemDebian:
		installed, err := deb.NewVersion(version)
		return func(other string) (int, error) {
			parsed, err := deb.NewVersion(other)
			if err != nil {
				return 0, err
			}
			return installed.Compare(parsed), nil
		}, err
	case image.EcosystemPyPI:
		installed, err := pep440.Parse(version)
		return func(other string) (int, error) {
			parsed, err := pep440.Parse(other)
			if err != nil {
				return 0, err
			}
			return installed.Compare(parsed), nil
		}, err
	default:
		installed := "v" + strings.TrimPrefix(version, "v")
		if !semver.IsValid(installed) {
			return nil, fmt.Errorf("invalid semantic version %q", version)
		}
		return func(other string) (int, error) {
			candidate := "v" + strings.TrimPrefix(other, "v")
			if !semver.IsValid(candidate) {
				return 0, fmt.Errorf("invalid semantic version %q", other)
			}
			return semver.Compare(installed, candidate), nil
		}, nil
	}
}

func (affected Affected) contains(version string, installed comparator) (bool, string) {
	if slices.Contains(affected.Versions, version) {
		return true, ""
	}
	for _, item := range affected.Intervals {
		if item.Introduced != "0" && item.Introduced != "" {
			if order, err := installed(item.Introduced); err != nil || order < 0 {
				continue
			}
		}
		if item.Fixed != "" {
			if order, err := installed(item.Fixed); err != nil || order >= 0 {
				continue
			}
		}
		if item.LastAffected != "" {
			if order, err := installed(item.LastAffected); err != nil || order > 0 {
				continue
			}
		}
		return true, item.Fixed
	}
	return false, ""
}

func appendUnique(values []string, value string) []string {
	if slices.Contains(values, value) {
		return values
	}
	return append(values, value)
}

func shorten(values []string) string {
	const limit = 3
	if len(values) <= limit {
		return strings.Join(values, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(values[:limit], ", "), len(values)-limit)
}
