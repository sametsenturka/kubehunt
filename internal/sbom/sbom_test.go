package sbom

import (
	"bytes"
	"encoding/json"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const (
	manifestDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	indexDigest    = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
)

func example() Document {
	return Document{
		Name: "production", Cluster: true, Time: time.Date(2026, 12, 27, 10, 0, 0, 5, time.UTC),
		Images: []domain.ImageReport{
			{Reference: "registry.example.com/shop/web:1.2", Digest: indexDigest, Workloads: []domain.ResourceReference{{Kind: "Deployment", Namespace: "shop", Name: "web"}},
				Inventory: &domain.ImageInventory{Digest: manifestDigest, System: "debian", Release: "12",
					Components: []domain.Component{
						{Ecosystem: "Debian", Name: "libc6", Version: "2.36-9+deb12u1", Source: "glibc", SourceVersion: "2.36-9", PURL: "pkg:deb/debian/libc6@2.36-9%2Bdeb12u1?arch=amd64&distro=debian-12&upstream=glibc%402.36-9", Path: "var/lib/dpkg/status"},
						{Ecosystem: "npm", Name: "@babel/core", Version: "7.0.0", PURL: "pkg:npm/%40babel/core@7.0.0", Path: "app/node_modules/@babel/core/package.json"},
					},
					Layers: []domain.ImageLayer{{DiffID: manifestDigest, Files: 90, Packages: true}, {DiffID: indexDigest, Files: 3}}},
				Vulnerabilities: []domain.Vulnerability{
					{ID: "CVE-2024-5", Aliases: []string{"DEBIAN-CVE-2024-5"}, Summary: "glibc <issue>", Severity: domain.SeverityCritical, CVSS: 9.8, CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Package: "glibc (libc6)", Version: "2.36-9", Ecosystem: "Debian", FixedVersion: "2.36-9+deb12u7", KnownExploited: true, EPSS: 0.42, URL: "https://osv.dev/vulnerability/DEBIAN-CVE-2024-5"},
					{ID: "GHSA-1", Severity: domain.SeverityUnknown, Package: "elsewhere", Version: "1", Ecosystem: "npm", URL: "https://osv.dev/vulnerability/GHSA-1"},
				}},
			{Reference: "broken:1", Error: "pull image: unauthorized"},
		},
		Database: domain.VulnerabilityDatabase{Source: "OSV", UpdatedAt: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC), KEV: true, EPSS: true, KEVDate: "2026-12-23", EPSSDate: "2026-12-25"},
	}
}

func schema(t *testing.T, file string) *jsonschema.Resolved {
	t.Helper()
	read := func(name string) (*jsonschema.Schema, error) {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			return nil, err
		}
		result := &jsonschema.Schema{}
		return result, json.Unmarshal(data, result)
	}
	root, err := read(file)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := root.Resolve(&jsonschema.ResolveOptions{Loader: func(address *url.URL) (*jsonschema.Schema, error) { return read(path.Base(address.Path)) }})
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func write(t *testing.T, document Document, format string) string {
	t.Helper()
	var output bytes.Buffer
	if err := document.Write(&output, format); err != nil {
		t.Fatal(err)
	}
	return output.String()
}

func TestDocumentsFollowTheOfficialSchemas(t *testing.T) {
	single := example()
	single.Cluster, single.Name, single.Images = false, single.Images[0].Reference, single.Images[:1]
	detailed := example()
	detailed.Vulnerabilities = true
	for format, file := range map[string]string{CycloneDX: "bom-1.6.schema.json", SPDX: "spdx-2.3.schema.json"} {
		rules := schema(t, file)
		for name, document := range map[string]Document{"image": single, "cluster": example(), "vulnerabilities": detailed, "nothing": {Name: "empty", Cluster: true}} {
			var value map[string]any
			text := write(t, document, format)
			if err := json.Unmarshal([]byte(text), &value); err != nil {
				t.Fatal(err)
			}
			if err := rules.Validate(value); err != nil {
				t.Errorf("%s of %s: %v", format, name, err)
			}
			// Every reference has to lead somewhere, which a schema cannot check.
			for _, pattern := range []string{`"(?:ref|relatedSpdxElement|spdxElementId)": "([^"]+)"`, `"(?:dependsOn|assemblies)": \[([^\]]+)\]`} {
				for _, match := range regexp.MustCompile(pattern).FindAllStringSubmatch(text, -1) {
					for _, ref := range regexp.MustCompile(`[A-Za-z0-9-]+`).FindAllString(match[1], -1) {
						if !strings.Contains(text, `"bom-ref": "`+ref+`"`) && !strings.Contains(text, `"SPDXID": "`+ref+`"`) {
							t.Errorf("%s of %s: %s names nothing", format, name, ref)
						}
					}
				}
			}
		}
		// The check itself has to find a mistake.
		if err := rules.Validate(map[string]any{"specVersion": 7, "SPDXID": 7}); err == nil {
			t.Errorf("the schema of %s accepts everything", format)
		}
	}
}

func TestDocumentsSayWhatTheyContain(t *testing.T) {
	document := example()
	document.Vulnerabilities = true
	for format, wants := range map[string][]string{
		CycloneDX: {`"version": "` + manifestDigest, `"timestamp": "2026-12-27T10:00:00Z"`, `"name": "kubehunt"`, "pkg:npm/%40babel/core@7.0.0", "unknown content without a package list", `"aggregate": "incomplete"`,
			"The image was not read: pull image: unauthorized", "listed on 2026-12-23", "0.42 on 2026-12-25", `"ref": "image-2-package-1"`, "Update to 2.36-9+deb12u7 or later.", `"method": "CVSSv31"`, "pkg:oci/web@" + manifestDigest + "?repository_url=registry.example.com%2Fshop%2Fweb", "shop/Deployment/web"},
		SPDX: {`"versionInfo": "` + manifestDigest, `"created": "2026-12-27T10:00:00Z"`, `"Tool: kubehunt-`, "pkg:npm/%40babel/core@7.0.0", "unknown content without a package list", "The image was not read: pull image: unauthorized", "CISA KEV: listed on 2026-12-23", "EPSS: 0.42 on 2026-12-25", "fixed in 2.36-9+deb12u7"},
	} {
		text := write(t, document, format)
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("%s does not have %q", format, want)
			}
		}
		if plain := write(t, example(), format); strings.Contains(plain, "CVE-2024-5") || strings.Contains(plain, "KEV") {
			t.Errorf("%s has vulnerabilities that nobody asked for", format)
		}
	}
	if err := document.Write(&bytes.Buffer{}, "xml"); err == nil {
		t.Error("an unknown format was written")
	}
}

func TestTheSameImagesGiveTheSameBytes(t *testing.T) {
	stamp := regexp.MustCompile(`"(timestamp|created)": "[^"]+"`)
	for _, format := range Formats {
		first, second := example(), example()
		second.Time = second.Time.Add(time.Hour)
		slices.Reverse(second.Images)
		left, right := write(t, first, format), write(t, second, format)
		if left == right {
			t.Errorf("%s has no time", format)
		}
		if stamp.ReplaceAllString(left, "") != stamp.ReplaceAllString(right, "") {
			t.Errorf("%s differs in more than the time", format)
		}
		second.Images[1].Inventory.Components[0].Version = "3"
		if number := regexp.MustCompile(`"(serialNumber|documentNamespace)": "[^"]+"`); number.FindString(left) == number.FindString(write(t, second, format)) {
			t.Errorf("%s has the same number for other content", format)
		}
	}
}
