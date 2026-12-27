package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/tarball"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
)

type clusterOf func() (domain.ScanResult, error)

func (cluster clusterOf) Scan(context.Context, app.ScanOptions) (domain.ScanResult, error) {
	return cluster()
}

// execute runs the program and returns its exit code, output, and error.
func execute(t *testing.T, scanner app.ClusterScanner, arguments ...string) (int, string, string) {
	t.Helper()
	var output bytes.Buffer
	command := newRootCommand(scanner, &output)
	command.SetErr(io.Discard)
	command.SetArgs(arguments)
	err := command.ExecuteContext(t.Context())
	text := ""
	if err != nil {
		text = err.Error()
	}
	return ExitCode(err), output.String(), text
}

func TestGateCommand(t *testing.T) {
	directory := t.TempDir()
	path := func(name string) string { return filepath.Join(directory, name) }
	write := func(name, text string) {
		if err := os.WriteFile(path(name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(path("src"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_STEP_SUMMARY", path("summary.md"))
	const program = "package main\n\nimport \"crypto/md5\"\n\nfunc main() { _ = md5.New() }\n"
	write("src/a.go", program)
	scan := func(report string) {
		if code, _, text := execute(t, nil, "scan", "code", path("src"), "--output", "json", "--output-file", path(report)); code != 0 {
			t.Fatal(text)
		}
	}
	scan("main.json")
	if code, output, _ := execute(t, nil, "baseline", "create", "--from", path("main.json"), "--out", path("baseline.json")); code != 0 || !strings.Contains(output, "accepts 1 finding.") {
		t.Fatalf("baseline = %d %s", code, output)
	}
	write("gate.yaml", "version: 1\nrules:\n  - name: New\n    new_only: true\n    severity: low\n")
	write("observe.yaml", "version: 1\nmode: observe\nrules:\n  - name: New\n    new_only: true\n    severity: low\n")
	write("broken.yaml", "version: 1\nrulez: []\n")
	scan("same.json")
	write("src/b.go", strings.ReplaceAll(strings.ReplaceAll(program, "md5", "sha1"), "main()", "other()"))
	scan("worse.json")
	gate := func(baseline, current, policy string, more ...string) []string {
		return append([]string{"gate", "--baseline", path(baseline), "--current", path(current), "--policy", path(policy)}, more...)
	}
	for _, test := range []struct {
		name      string
		arguments []string
		code      int
		output    string
		problem   string
	}{
		{"nothing new", gate("baseline.json", "same.json", "gate.yaml"), 0, "The gate is open", ""},
		{"a full report as the baseline", gate("main.json", "same.json", "gate.yaml"), 0, "The gate is open", ""},
		{"a new problem", gate("baseline.json", "worse.json", "gate.yaml"), 1, "b.go:5 (new)", "The gate is closed"},
		{"observe", gate("baseline.json", "worse.json", "observe.yaml"), 0, "Would be blocked", ""},
		{"no baseline file", gate("none.json", "same.json", "gate.yaml"), 3, "none.json does not exist", "no answer"},
		{"no scan file", gate("baseline.json", "none.json", "gate.yaml"), 3, "", "read the scan"},
		{"no scan file while observing", gate("baseline.json", "none.json", "observe.yaml"), 0, "no answer", ""},
		{"a broken policy", gate("baseline.json", "same.json", "broken.yaml"), 2, "", "rulez"},
		{"a report that is none", gate("baseline.json", "gate.yaml", "gate.yaml"), 2, "", "gate.yaml"},
		{"an unknown flag", gate("baseline.json", "same.json", "gate.yaml", "--strict"), 2, "", "--strict"},
		{"an unknown format", gate("baseline.json", "same.json", "gate.yaml", "-o", "xml"), 2, "", "xml"},
		{"an argument", gate("baseline.json", "same.json", "gate.yaml", "extra"), 2, "", "extra"},
		{"no policy", []string{"gate", "--current", path("same.json")}, 2, "", "--policy is missing"},
		{"a baseline from nothing", []string{"baseline", "create"}, 2, "", "--from is missing"},
	} {
		code, output, problem := execute(t, nil, test.arguments...)
		if code != test.code || !strings.Contains(output, test.output) || !strings.Contains(problem, test.problem) {
			t.Errorf("%s = %d %q %q", test.name, code, output, problem)
		}
	}
	summary, err := os.ReadFile(path("summary.md"))
	if err != nil || strings.Count(string(summary), "## KubeHunt gate") != 5 {
		t.Errorf("summary = %s %v", summary, err)
	}
	if code, output, _ := execute(t, nil, gate("baseline.json", "worse.json", "gate.yaml", "-o", "json", "--output-file", path("decision.json"))...); code != 1 || output != "" {
		t.Errorf("a file = %d %q", code, output)
	}
	var decision struct{ Status string }
	if data, err := os.ReadFile(path("decision.json")); err != nil || json.Unmarshal(data, &decision) != nil || decision.Status != "failed" {
		t.Errorf("decision = %+v %v", decision, err)
	}
}

func TestSBOMCommand(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1700000000")
	archive := filepath.Join(t.TempDir(), "image.tar")
	tag, err := name.NewTag("web:1")
	if err != nil {
		t.Fatal(err)
	}
	if err := tarball.WriteToFile(archive, tag, empty.Image); err != nil {
		t.Fatal(err)
	}
	for format, want := range map[string]string{"cyclonedx": `"specVersion": "1.6"`, "spdx": `"spdxVersion": "SPDX-2.3"`} {
		code, output, problem := execute(t, nil, "sbom", "--input", archive, "--format", format)
		if code != 0 || !strings.Contains(output, want) || !strings.Contains(output, "2023-11-14T22:13:20Z") || !strings.Contains(output, "image.tar") {
			t.Errorf("%s = %d %s %s", format, code, output, problem)
		}
		if _, again, _ := execute(t, nil, "sbom", "--input", archive, "--format", format); again != output {
			t.Errorf("%s differs the second time", format)
		}
	}
	// Nothing listens on this port.
	const nowhere = "127.0.0.1:1/shop/web:1"
	if code, output, problem := execute(t, nil, "sbom", "--image", nowhere); code != 3 || output != "" || !strings.Contains(problem, nowhere+": pull image") {
		t.Errorf("no registry = %d %q %q", code, output, problem)
	}
	cluster := clusterOf(func() (domain.ScanResult, error) {
		var result domain.ScanResult
		result.State.Cluster = domain.ClusterMetadata{Name: "production", StartedAt: time.Now()}
		web := domain.Workload{Metadata: domain.Metadata{Namespace: "shop", Name: "web"}}
		web.Template.Spec.Containers = []domain.Container{{Name: "web", Image: nowhere}}
		result.State.Deployments = []domain.Workload{web}
		return result, nil
	})
	if code, output, problem := execute(t, cluster, "sbom", "--cluster", "--format", "spdx"); code != 3 || !strings.Contains(output, "The image was not read") || !strings.Contains(output, "shop/Deployment/web") || !strings.Contains(problem, "not complete") {
		t.Errorf("cluster = %d %s %s", code, output, problem)
	}
	for _, arguments := range [][]string{{"sbom"}, {"sbom", "--cluster", "--image", "x"}, {"sbom", "--image", "x", "--format", "xml"}, {"sbom", "--nothing"}} {
		if code, _, _ := execute(t, nil, arguments...); code != 2 {
			t.Errorf("%v = %d", arguments, code)
		}
	}
	t.Setenv("SOURCE_DATE_EPOCH", "yesterday")
	if code, _, _ := execute(t, nil, "sbom", "--input", archive); code != 2 {
		t.Errorf("a wrong time = %d", code)
	}
}
