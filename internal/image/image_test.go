package image

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

type entry struct {
	name, content string
	mode          int64
}

func buildImage(t *testing.T, layers ...[]entry) v1.Image {
	t.Helper()
	result := empty.Image
	for _, entries := range layers {
		var buffer bytes.Buffer
		writer := tar.NewWriter(&buffer)
		for _, item := range entries {
			mode := item.mode
			if mode == 0 {
				mode = 0o644
			}
			if err := writer.WriteHeader(&tar.Header{Name: item.name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(item.content))}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(writer, item.content); err != nil {
				t.Fatal(err)
			}
		}
		writer.Close()
		layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(buffer.Bytes())), nil })
		if err != nil {
			t.Fatal(err)
		}
		if result, err = mutate.AppendLayers(result, layer); err != nil {
			t.Fatal(err)
		}
	}
	return result
}

func inspect(t *testing.T, layers ...[]entry) (Inventory, map[string]string) {
	t.Helper()
	inventory, err := Inspect(context.Background(), buildImage(t, layers...))
	if err != nil {
		t.Fatal(err)
	}
	versions := map[string]string{}
	for _, item := range inventory.Packages {
		versions[item.Ecosystem+":"+item.Release+"/"+item.Name+"/"+item.Installed] = item.Version
	}
	return inventory, versions
}

func TestInspectReadsEverySupportedSource(t *testing.T) {
	_, versions := inspect(t, []entry{
		{name: "etc/os-release", content: "ID=debian\nVERSION_ID=\"12\"\n"},
		{name: "var/lib/dpkg/status", content: "Package: libc6\nStatus: install ok installed\nSource: glibc (2.36-9)\nVersion: 2.36-9+deb12u1\nDescription: x\n Package: fake\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n"},
		{name: "var/lib/dpkg/status.d/tzdata", content: "Package: tzdata\nVersion: 2024a-0+deb12u1\n"},
		{name: "app/node_modules/lodash/package.json", content: `{"name":"lodash","version":"4.17.15"}`},
		{name: "app/node_modules/@babel/core/package.json", content: `{"name":"@babel/core","version":"7.0.0"}`},
		{name: "app/package.json", content: `{"name":"my-app","version":"1.0.0"}`},
		{name: "usr/lib/python3/dist-packages/Jinja2-2.10.dist-info/METADATA", content: "Metadata-Version: 2.1\nName: Jinja2\nVersion: 2.10\n\nVersion: 9\n"},
	})
	want := map[string]string{
		"Debian:12/glibc/libc6": "2.36-9", "Debian:12/tzdata/tzdata": "2024a-0+deb12u1",
		"npm:/lodash/lodash": "4.17.15", "npm:/@babel/core/@babel/core": "7.0.0", "PyPI:/jinja2/Jinja2": "2.10",
	}
	if len(versions) != len(want) {
		t.Errorf("packages = %v", versions)
	}
	for key, version := range want {
		if versions[key] != version {
			t.Errorf("%s = %q, want %q", key, versions[key], version)
		}
	}
}

func TestContentsNameEveryPackage(t *testing.T) {
	inventory, _ := inspect(t,
		[]entry{
			{name: "etc/os-release", content: "ID=ubuntu\nVERSION_ID=\"24.04\"\n"},
			{name: "var/lib/dpkg/status", content: "Package: libstdc++6\nArchitecture: amd64\nSource: gcc-14 (14.2.0-4)\nVersion: 1:14.2.0-4+b1\n\nPackage: tzdata\nArchitecture: all\nVersion: 2024a\n"},
		},
		[]entry{{name: "app/node_modules/@babel/core/package.json", content: `{"name":"@babel/core","version":"7.0.0"}`}, {name: "py/Jinja2-2.10.dist-info/METADATA", content: "Name: Jinja2\nVersion: 2.10\n"}},
		[]entry{{name: "app/server.jar", content: "x"}},
		[]entry{{name: "app/.wh.nothing"}},
	)
	var got []string
	for _, item := range inventory.Contents.Components {
		got = append(got, strings.TrimSpace(item.PURL+" "+item.Source+" "+item.SourceVersion))
	}
	want := []string{
		"pkg:deb/ubuntu/libstdc%2B%2B6@1:14.2.0-4%2Bb1?arch=amd64&distro=ubuntu-24.04&upstream=gcc-14%4014.2.0-4 gcc-14 14.2.0-4",
		"pkg:deb/ubuntu/tzdata@2024a?arch=all&distro=ubuntu-24.04",
		"pkg:npm/%40babel/core@7.0.0", "pkg:pypi/jinja2@2.10 jinja2",
	}
	if !slices.Equal(got, want) {
		t.Errorf("components = %q, want %q", got, want)
	}
	var unknown []bool
	for _, layer := range inventory.Contents.Layers {
		unknown = append(unknown, layer.Unknown())
		if !strings.HasPrefix(layer.DiffID, "sha256:") {
			t.Errorf("layer = %+v", layer)
		}
	}
	if !slices.Equal(unknown, []bool{false, false, true, false}) || inventory.Contents.Digest == "" || inventory.Contents.Release != "24.04" {
		t.Errorf("contents = %+v", inventory.Contents)
	}
	if len(inventory.Packages) != 2 || len(inventory.NotAssessed) != 1 || len(inventory.Contents.NotAssessed) != 0 {
		t.Errorf("Ubuntu has no advisories here: %+v", inventory)
	}
}

func TestLaterLayersReplaceAndRemoveFiles(t *testing.T) {
	apk := "P:libssl3\nV:%s\no:openssl\n\n"
	_, versions := inspect(t,
		[]entry{
			{name: "etc/os-release", content: "ID=alpine\nVERSION_ID=3.19.1\n"},
			{name: "lib/apk/db/installed", content: strings.Replace(apk, "%s", "3.1.0-r0", 1)},
			{name: "a/node_modules/removed/package.json", content: `{"name":"removed","version":"1.0.0"}`},
			{name: "b/node_modules/opaque/package.json", content: `{"name":"opaque","version":"1.0.0"}`},
		},
		[]entry{
			{name: "lib/apk/db/installed", content: strings.Replace(apk, "%s", "3.1.4-r5", 1)},
			{name: "a/node_modules/.wh.removed"},
			{name: "b/.wh..wh..opq"},
			{name: "b/node_modules/kept/package.json", content: `{"name":"kept","version":"2.0.0"}`},
		},
	)
	if len(versions) != 2 || versions["Alpine:v3.19/openssl/libssl3"] != "3.1.4-r5" || versions["npm:/kept/kept"] != "2.0.0" {
		t.Fatalf("packages = %v", versions)
	}
}

func TestUnsupportedContentIsNotAssessed(t *testing.T) {
	inventory, _ := inspect(t, []entry{{name: "etc/os-release", content: "ID=ubuntu\nVERSION_ID=24.04\n"}, {name: "var/lib/dpkg/status", content: "Package: bash\nStatus: install ok installed\nVersion: 5\n"}, {name: "var/lib/rpm/rpmdb.sqlite", content: "x"}})
	if len(inventory.Packages) != 0 || len(inventory.NotAssessed) != 2 {
		t.Fatalf("inventory = %+v", inventory)
	}
	if inventory, _ = inspect(t, []entry{{name: "hello", content: "x"}}); len(inventory.NotAssessed) != 1 {
		t.Fatalf("an image without metadata must not look clean: %+v", inventory)
	}
}

func TestGoBinaryModulesAreRead(t *testing.T) {
	// A test binary does not list its modules in every Go version, so the test
	// builds a program.
	directory := t.TempDir()
	source, binary := filepath.Join(directory, "main.go"), filepath.Join(directory, "tool")
	program := "package main\n\nimport version \"github.com/knqyf263/go-apk-version\"\n\nfunc main() { println(version.Valid(\"1\")) }\n"
	if err := os.WriteFile(source, []byte(program), 0o600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("go", "build", "-o", binary, source)
	command.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build test program: %v\n%s", err, output)
	}
	content, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	_, versions := inspect(t, []entry{{name: "usr/bin/tool", content: string(content), mode: 0o755}})
	if versions["Go:/stdlib/stdlib"] == "" || versions["Go:/github.com/knqyf263/go-apk-version/github.com/knqyf263/go-apk-version"] == "" {
		t.Fatalf("packages = %v", versions)
	}
}

func TestToolchainVersion(t *testing.T) {
	for input, want := range map[string]string{"1.22": "1.22.0", "1.22.3": "1.22.3", "1.22rc1": "1.22.0-rc.1"} {
		if got := goToolchainVersion(input); got != want {
			t.Errorf("%s = %s, want %s", input, got, want)
		}
	}
}
