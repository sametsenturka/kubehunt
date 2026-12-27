// Package sbom writes a software bill of materials for container images.
package sbom

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/version"
)

// The supported formats.
const (
	CycloneDX = "cyclonedx"
	SPDX      = "spdx"
)

// Formats lists them, the default first.
var Formats = []string{CycloneDX, SPDX}

const website = "https://github.com/sametsenturka/kubehunt"

// Document describes one image, or the images of a whole cluster.
type Document struct {
	// Name is the image reference or the name of the cluster.
	Name    string
	Cluster bool
	Images  []domain.ImageReport
	// Vulnerabilities adds the known vulnerabilities, with the state of Database.
	Vulnerabilities bool
	Database        domain.VulnerabilityDatabase
	// Time is the only part that differs between two documents of one image.
	Time time.Time
}

// Write renders the document. The same images with the same version of KubeHunt
// give the same bytes, except the time.
func (document Document) Write(writer io.Writer, format string) error {
	images := slices.Clone(document.Images)
	slices.SortStableFunc(images, func(left, right domain.ImageReport) int {
		return strings.Compare(left.Reference+"\x00"+left.Digest, right.Reference+"\x00"+right.Digest)
	})
	document.Images = images
	var content any
	switch format {
	case CycloneDX:
		content = document.cycloneDX()
	case SPDX:
		content = document.spdx()
	default:
		return fmt.Errorf("unsupported format %q: use %s", format, strings.Join(Formats, " or "))
	}
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(content); err != nil {
		return fmt.Errorf("write the bill of materials: %w", err)
	}
	return nil
}

// fingerprint identifies the content, and never the time.
func (document Document) fingerprint(format string) string {
	sum := sha256.New()
	encoder := json.NewEncoder(sum)
	_ = encoder.Encode([]any{format, version.Version, document.Name, document.Cluster, document.Vulnerabilities, document.Database.KEVDate, document.Database.EPSSDate}) // Plain data always encodes.
	for _, image := range document.Images {
		_ = encoder.Encode([]any{image.Reference, image.Digest, image.Inventory, image.Error})
		if document.Vulnerabilities {
			_ = encoder.Encode([]any{image.Vulnerabilities, image.Hidden, image.NotAssessed})
		}
	}
	return hex.EncodeToString(sum.Sum(nil))
}

func (document Document) time() string { return document.Time.UTC().Format(time.RFC3339) }

// missing says what the document does not list.
func (document Document) missing(image domain.ImageReport) []string {
	if image.Inventory == nil {
		reason := image.Error
		if reason == "" {
			reason = "The packages were not read."
		}
		return []string{"The image was not read: " + reason}
	}
	result := slices.Clone(image.Inventory.NotAssessed)
	if document.Vulnerabilities {
		for _, note := range image.NotAssessed {
			if !slices.Contains(result, note) {
				result = append(result, note)
			}
		}
		if image.Hidden > 0 {
			result = append(result, strconv.Itoa(image.Hidden)+" vulnerabilities without a fixed version are not listed.")
		}
	}
	return result
}

// complete is true if nothing is known to be missing. A layer without a package
// list can hold software that nobody can name.
func complete(image domain.ImageReport) bool {
	return image.Inventory != nil && len(image.Inventory.NotAssessed) == 0 && !slices.ContainsFunc(image.Inventory.Layers, domain.ImageLayer.Unknown)
}

// digest splits an image digest into the algorithm and the value.
func digest(text string) (algorithm, value string) {
	algorithm, value, found := strings.Cut(text, ":")
	if _, err := hex.DecodeString(value); !found || err != nil || algorithm != "sha256" || len(value) != 64 {
		return "", ""
	}
	return algorithm, value
}

// imageURL is the package URL of a container image.
func imageURL(image domain.ImageReport) string {
	_, value := digest(manifest(image))
	if value == "" {
		return ""
	}
	repository := strings.ToLower(domain.Repository(image.Reference))
	name := repository[strings.LastIndex(repository, "/")+1:]
	escape := func(text string) string { return strings.NewReplacer("/", "%2F", "@", "%40", "+", "%2B").Replace(text) }
	return "pkg:oci/" + escape(name) + "@sha256:" + value + "?repository_url=" + escape(repository)
}

// manifest is the digest of what was read, which can be one part of the index
// that the reference names.
func manifest(image domain.ImageReport) string {
	if image.Inventory != nil && image.Inventory.Digest != "" {
		return image.Inventory.Digest
	}
	return image.Digest
}

// exploitation returns what the sources say about attacks, with their days.
func (document Document) exploitation(item domain.Vulnerability) (kev, epss string) {
	if document.Database.KEV {
		kev = "not listed"
		if item.KnownExploited {
			kev = "listed"
		}
		kev += " on " + document.Database.KEVDate
	}
	if document.Database.EPSS && item.EPSS > 0 {
		epss = strconv.FormatFloat(item.EPSS, 'f', -1, 64) + " on " + document.Database.EPSSDate
	}
	return kev, epss
}
