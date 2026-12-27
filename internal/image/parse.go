package image

import (
	"bufio"
	"bytes"
	"regexp"
	"strings"
)

func scanner(content []byte) *bufio.Scanner {
	result := bufio.NewScanner(bytes.NewReader(content))
	result.Buffer(make([]byte, 64<<10), maxMetadataBytes)
	return result
}

// parseAPK reads the Alpine database. Advisories are keyed by origin, the
// source package that produced a binary package.
func parseAPK(content []byte, file string) []Package {
	var result []Package
	var name, version, origin, architecture string
	flush := func() {
		if name != "" && version != "" {
			if origin == "" {
				origin = name
			}
			result = append(result, Package{Name: origin, Installed: name, Version: version, Path: file, Architecture: architecture, Binary: version})
		}
		name, version, origin, architecture = "", "", "", ""
	}
	lines := scanner(content)
	for lines.Scan() {
		line := lines.Text()
		if line == "" {
			flush()
			continue
		}
		key, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		switch key {
		case "P":
			name = value
		case "V":
			version = value
		case "o":
			origin = value
		case "A":
			architecture = value
		}
	}
	flush()
	return result
}

// parseDPKG reads Debian status stanzas. A Source field can carry its own
// version, for example "Source: glibc (2.36-9)".
func parseDPKG(content []byte, file string) []Package {
	var result []Package
	fields := map[string]string{}
	flush := func() {
		status := strings.Fields(fields["Status"])
		removed := len(status) > 0 && status[len(status)-1] != "installed"
		if fields["Package"] != "" && fields["Version"] != "" && !removed {
			source, version := fields["Package"], fields["Version"]
			if declared := fields["Source"]; declared != "" {
				name, rest, versioned := strings.Cut(declared, " (")
				source = strings.TrimSpace(name)
				if versioned {
					version = strings.TrimSuffix(rest, ")")
				}
			}
			result = append(result, Package{Name: source, Installed: fields["Package"], Version: version, Path: file, Architecture: fields["Architecture"], Binary: fields["Version"]})
		}
		fields = map[string]string{}
	}
	lines := scanner(content)
	for lines.Scan() {
		line := lines.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue
		}
		if key, value, found := strings.Cut(line, ":"); found {
			fields[key] = strings.TrimSpace(value)
		}
	}
	flush()
	return result
}

// firstStanza reads RFC 822 style headers up to the first blank line.
func firstStanza(content []byte) map[string]string {
	result := map[string]string{}
	lines := scanner(content)
	for lines.Scan() {
		line := lines.Text()
		if strings.TrimSpace(line) == "" {
			break
		}
		if key, value, found := strings.Cut(line, ":"); found && line[0] != ' ' && line[0] != '\t' {
			if _, exists := result[key]; !exists {
				result[key] = strings.TrimSpace(value)
			}
		}
	}
	return result
}

func keyValues(content []byte) map[string]string {
	result := map[string]string{}
	lines := scanner(content)
	for lines.Scan() {
		if key, value, found := strings.Cut(strings.TrimSpace(lines.Text()), "="); found {
			result[key] = strings.Trim(value, `"'`)
		}
	}
	return result
}

var pythonSeparators = regexp.MustCompile(`[-_.]+`)

// NormalizePython applies the PEP 503 name normalization used by advisories.
func NormalizePython(name string) string {
	return strings.ToLower(pythonSeparators.ReplaceAllString(name, "-"))
}
