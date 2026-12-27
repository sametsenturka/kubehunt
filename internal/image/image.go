// Package image builds a package inventory from a container image without
// running it or extracting it to disk.
package image

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"runtime"
	"slices"
	"sort"
	"strings"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

// Ecosystem names follow the OSV schema.
const (
	EcosystemAlpine = "Alpine"
	EcosystemDebian = "Debian"
	EcosystemGo     = "Go"
	EcosystemNPM    = "npm"
	EcosystemPyPI   = "PyPI"
)

const (
	maxLayers        = 512
	maxEntries       = 2_000_000
	maxMetadataBytes = 32 << 20
	maxBinaryBytes   = 256 << 20
	maxImageBytes    = 16 << 30
)

// Package is one installed component. Name is the identifier used by the
// advisory source, which is the source package for OS packages.
type Package struct {
	Ecosystem string
	Release   string
	Name      string
	Installed string
	Version   string
	Path      string
	// Architecture and Binary, the version of the binary package, are known only
	// for OS packages. Advisories use the version of the source package.
	Architecture string
	Binary       string
}

// Inventory is the package list of one image.
type Inventory struct {
	Digest   string
	OS       string
	Packages []Package
	// NotAssessed names content that was found but cannot be matched, so an
	// empty vulnerability list is not mistaken for a clean image.
	NotAssessed []string
	// Contents lists every package, also from a distribution without advisories.
	Contents domain.ImageInventory
}

// Source opens an image by reference.
type Source interface {
	Open(ctx context.Context, reference string) (v1.Image, error)
}

// Registry pulls from a registry with the local Docker credential store.
type Registry struct{}

func (Registry) Open(ctx context.Context, reference string) (v1.Image, error) {
	parsed, err := name.ParseReference(reference)
	if err != nil {
		return nil, fmt.Errorf("parse image reference: %w", err)
	}
	architecture := runtime.GOARCH
	if architecture != "arm64" {
		architecture = "amd64"
	}
	open := func(architecture string) (v1.Image, error) {
		return remote.Image(parsed, remote.WithContext(ctx), remote.WithAuthFromKeychain(authn.DefaultKeychain),
			remote.WithUserAgent("kubehunt"), remote.WithPlatform(v1.Platform{OS: "linux", Architecture: architecture}))
	}
	image, err := open(architecture)
	if err != nil && architecture != "amd64" && ctx.Err() == nil {
		image, err = open("amd64")
	}
	if err != nil {
		return nil, fmt.Errorf("pull image: %w", err)
	}
	return image, nil
}

// Archive reads a file written by "docker save".
type Archive struct{ Path string }

func (archive Archive) Open(context.Context, string) (v1.Image, error) {
	image, err := tarball.ImageFromPath(archive.Path, nil)
	if err != nil {
		return nil, fmt.Errorf("open image archive: %w", err)
	}
	return image, nil
}

// Inspect reads the layers from newest to oldest and applies whiteouts, so a
// file removed or replaced by a later layer is not reported.
func Inspect(ctx context.Context, image v1.Image) (Inventory, error) {
	layers, err := image.Layers()
	if err != nil {
		return Inventory{}, fmt.Errorf("read image layers: %w", err)
	}
	if len(layers) > maxLayers {
		return Inventory{}, fmt.Errorf("image has %d layers, the limit is %d", len(layers), maxLayers)
	}
	collected := &collector{files: map[string][]byte{}, seen: map[string]struct{}{}, removed: map[string]struct{}{}, notes: map[string]struct{}{}}
	contents := make([]domain.ImageLayer, len(layers))
	for index := len(layers) - 1; index >= 0; index-- {
		collected.current = &contents[index]
		if id, err := layers[index].DiffID(); err == nil {
			contents[index].DiffID = id.String()
		}
		if err := collected.layer(ctx, layers[index]); err != nil {
			return Inventory{}, err
		}
	}
	inventory := collected.inventory()
	if digest, err := image.Digest(); err == nil {
		inventory.Digest = digest.String()
	}
	inventory.Contents.Digest, inventory.Contents.Layers = inventory.Digest, contents
	return inventory, nil
}

type collector struct {
	files    map[string][]byte
	packages []Package
	seen     map[string]struct{}
	removed  map[string]struct{}
	notes    map[string]struct{}
	current  *domain.ImageLayer
	entries  int
	bytes    int64
}

func (collected *collector) layer(ctx context.Context, layer v1.Layer) error {
	reader, err := layer.Uncompressed()
	if err != nil {
		return fmt.Errorf("read image layer: %w", err)
	}
	defer reader.Close()
	archive := tar.NewReader(&countingReader{ctx: ctx, reader: reader, total: &collected.bytes})
	// Whiteouts hide lower layers only, so they apply after this layer.
	var pending []string
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read image layer: %w", err)
		}
		if collected.entries++; collected.entries > maxEntries {
			return fmt.Errorf("image has more than %d files", maxEntries)
		}
		file := strings.TrimPrefix(path.Clean("/"+header.Name), "/")
		base := path.Base(file)
		if base == ".wh..wh..opq" {
			pending = append(pending, path.Dir(file)+"/")
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			target := path.Join(path.Dir(file), strings.TrimPrefix(base, ".wh."))
			pending = append(pending, target, target+"/")
			continue
		}
		if header.Typeflag == tar.TypeDir {
			continue
		}
		if header.Typeflag == tar.TypeReg {
			collected.current.Files++
			// A later layer can replace the list, but this one still had it.
			if packageList(file) {
				collected.current.Packages = true
			}
		}
		if _, replaced := collected.seen[file]; replaced || collected.hidden(file) {
			continue
		}
		if header.Typeflag != tar.TypeReg {
			if interesting(file) {
				collected.seen[file] = struct{}{}
			}
			continue
		}
		if err := collected.file(file, header, archive); err != nil {
			return err
		}
	}
	for _, target := range pending {
		collected.removed[target] = struct{}{}
	}
	return nil
}

func (collected *collector) hidden(file string) bool {
	if len(collected.removed) == 0 {
		return false
	}
	if _, found := collected.removed[file]; found {
		return true
	}
	for directory := path.Dir(file); ; directory = path.Dir(directory) {
		if _, found := collected.removed[directory+"/"]; found {
			return true
		}
		if directory == "." || directory == "/" {
			return false
		}
	}
}

func (collected *collector) file(file string, header *tar.Header, reader io.Reader) error {
	executable := header.FileInfo().Mode()&0o111 != 0 && header.Size > 4096
	wanted := interesting(file)
	if !executable && !wanted {
		return nil
	}
	collected.seen[file] = struct{}{}
	if wanted {
		if header.Size > maxMetadataBytes {
			collected.notes[fmt.Sprintf("%s is larger than the metadata limit.", file)] = struct{}{}
			return nil
		}
		content, err := io.ReadAll(reader)
		if err != nil {
			return fmt.Errorf("read %s: %w", file, err)
		}
		collected.metadata(file, content)
		return nil
	}
	buffered := bufio.NewReader(reader)
	magic, err := buffered.Peek(4)
	if err != nil || !bytes.Equal(magic, []byte("\x7fELF")) {
		return nil
	}
	if header.Size > maxBinaryBytes {
		collected.notes[fmt.Sprintf("%s is larger than the binary limit.", file)] = struct{}{}
		return nil
	}
	content, err := io.ReadAll(buffered)
	if err != nil {
		return fmt.Errorf("read %s: %w", file, err)
	}
	collected.goBinary(file, content)
	return nil
}

func interesting(file string) bool {
	switch file {
	case "etc/os-release", "usr/lib/os-release", "lib/apk/db/installed", "usr/lib/apk/db/installed", "var/lib/dpkg/status",
		"var/lib/rpm/Packages", "var/lib/rpm/Packages.db", "var/lib/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/rpmdb.sqlite", "usr/lib/sysimage/rpm/Packages.db":
		return true
	}
	if strings.HasPrefix(file, "var/lib/dpkg/status.d/") {
		return !strings.HasSuffix(file, ".md5sums")
	}
	switch path.Base(file) {
	case "package.json":
		// Only installed modules, not an application's own manifest.
		parent := path.Dir(path.Dir(file))
		return path.Base(parent) == "node_modules" || (strings.HasPrefix(path.Base(parent), "@") && path.Base(path.Dir(parent)) == "node_modules")
	case "METADATA":
		return strings.HasSuffix(path.Dir(file), ".dist-info")
	case "PKG-INFO":
		return strings.HasSuffix(path.Dir(file), ".egg-info")
	}
	return false
}

// unreadable is true for a package list that KubeHunt finds but cannot read.
func unreadable(file string) bool {
	return strings.Contains(file, "lib/rpm/") || strings.Contains(file, "sysimage/rpm/")
}

func packageList(file string) bool {
	return interesting(file) && !unreadable(file) && path.Base(file) != "os-release"
}

func (collected *collector) metadata(file string, content []byte) {
	switch base := path.Base(file); {
	case unreadable(file):
		collected.notes["RPM packages are present but are not supported."] = struct{}{}
	case base == "package.json":
		var manifest struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(content, &manifest) == nil && manifest.Name != "" && manifest.Version != "" {
			collected.packages = append(collected.packages, Package{Ecosystem: EcosystemNPM, Name: manifest.Name, Installed: manifest.Name, Version: manifest.Version, Path: file})
		}
	case base == "METADATA" || base == "PKG-INFO":
		fields := firstStanza(content)
		if fields["Name"] != "" && fields["Version"] != "" {
			collected.packages = append(collected.packages, Package{Ecosystem: EcosystemPyPI, Name: NormalizePython(fields["Name"]), Installed: fields["Name"], Version: fields["Version"], Path: file})
		}
	default:
		collected.files[file] = content
	}
}

func (collected *collector) goBinary(file string, content []byte) {
	info, err := buildinfo.Read(bytes.NewReader(content))
	if err != nil {
		return
	}
	collected.current.Packages = true
	if version := strings.TrimPrefix(info.GoVersion, "go"); version != info.GoVersion {
		version, _, _ = strings.Cut(version, " ")
		collected.packages = append(collected.packages, Package{Ecosystem: EcosystemGo, Name: "stdlib", Installed: "stdlib", Version: goToolchainVersion(version), Path: file})
	}
	for _, dependency := range info.Deps {
		if dependency.Replace != nil {
			dependency = dependency.Replace
		}
		if !strings.HasPrefix(dependency.Version, "v") {
			continue
		}
		collected.packages = append(collected.packages, Package{Ecosystem: EcosystemGo, Name: dependency.Path, Installed: dependency.Path, Version: strings.TrimPrefix(dependency.Version, "v"), Path: file})
	}
}

// goToolchainVersion converts "1.22rc1" and "1.22" to semantic versions.
func goToolchainVersion(version string) string {
	release, suffix := version, ""
	for _, marker := range []string{"rc", "beta"} {
		if before, after, found := strings.Cut(version, marker); found {
			release, suffix = before, "-"+marker+"."+after
			break
		}
	}
	for strings.Count(release, ".") < 2 {
		release += ".0"
	}
	return release + suffix
}

func (collected *collector) inventory() Inventory {
	release := keyValues(collected.files["etc/os-release"])
	if len(release) == 0 {
		release = keyValues(collected.files["usr/lib/os-release"])
	}
	inventory := Inventory{OS: strings.TrimSpace(release["ID"] + " " + release["VERSION_ID"]), Packages: collected.packages}

	var installed []Package
	// A bill of materials lists these packages, so only advisories miss them.
	unmatched := ""
	for _, database := range []string{"lib/apk/db/installed", "usr/lib/apk/db/installed"} {
		installed = append(installed, parseAPK(collected.files[database], database)...)
	}
	for file, content := range collected.files {
		if file == "var/lib/dpkg/status" || strings.HasPrefix(file, "var/lib/dpkg/status.d/") {
			installed = append(installed, parseDPKG(content, file)...)
		}
	}
	if len(installed) > 0 {
		ecosystem, version, supported := distribution(release)
		if !supported {
			label := inventory.OS
			if label == "" {
				label = "an unidentified distribution"
			}
			unmatched = fmt.Sprintf("%d OS packages from %s are not supported by the advisory source.", len(installed), label)
		} else {
			for index := range installed {
				installed[index].Ecosystem, installed[index].Release = ecosystem, version
			}
			inventory.Packages = append(inventory.Packages, installed...)
		}
	}
	inventory.Contents = contents(release, append(slices.Clone(collected.packages), installed...))
	inventory.Packages = unique(inventory.Packages)
	if len(inventory.Packages) == 0 && len(collected.notes) == 0 && unmatched == "" {
		collected.notes["No supported package metadata was found."] = struct{}{}
	}
	for note := range collected.notes {
		inventory.NotAssessed = append(inventory.NotAssessed, note)
	}
	sort.Strings(inventory.NotAssessed)
	inventory.Contents.NotAssessed = slices.Clone(inventory.NotAssessed)
	if unmatched != "" {
		inventory.NotAssessed = append(inventory.NotAssessed, unmatched)
		sort.Strings(inventory.NotAssessed)
	}
	return inventory
}

// distribution maps os-release to an OSV ecosystem. Derivatives are rejected
// because their package versions do not match the upstream advisories.
func distribution(release map[string]string) (string, string, bool) {
	version := release["VERSION_ID"]
	switch release["ID"] {
	case "alpine":
		parts := strings.Split(version, ".")
		if len(parts) < 2 {
			return "", "", false
		}
		return EcosystemAlpine, "v" + parts[0] + "." + parts[1], true
	case "debian":
		major, _, _ := strings.Cut(version, ".")
		return EcosystemDebian, major, major != ""
	}
	return "", "", false
}

func unique(packages []Package) []Package {
	sort.Slice(packages, func(left, right int) bool { return packages[left].key() < packages[right].key() })
	result := packages[:0]
	for index, item := range packages {
		if index == 0 || item.key() != packages[index-1].key() {
			result = append(result, item)
		}
	}
	return result
}

func (item Package) key() string {
	return strings.Join([]string{item.Ecosystem, item.Name, item.Installed, item.Version, item.Path}, "\x00")
}

type countingReader struct {
	ctx    context.Context
	reader io.Reader
	total  *int64
}

func (counting *countingReader) Read(buffer []byte) (int, error) {
	if err := counting.ctx.Err(); err != nil {
		return 0, err
	}
	count, err := counting.reader.Read(buffer)
	if *counting.total += int64(count); *counting.total > maxImageBytes {
		return count, fmt.Errorf("image content exceeds %d GiB", maxImageBytes>>30)
	}
	return count, err
}
