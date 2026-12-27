package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

func run(t *testing.T, scanner *recordingScanner, arguments ...string) (string, error) {
	t.Helper()
	var output bytes.Buffer
	command := newRootCommand(scanner, &output)
	command.SetArgs(arguments)
	err := command.Execute()
	return output.String(), err
}

func TestFailOnSeparatesFindingsFromFailures(t *testing.T) {
	result := domain.ScanResult{
		Findings: []domain.Finding{{Severity: domain.SeverityMedium}},
		Images:   &domain.ImageScan{Images: []domain.ImageReport{{Vulnerabilities: []domain.Vulnerability{{Severity: domain.SeverityHigh}, {Severity: domain.SeverityUnknown}}}}},
	}
	tests := []struct {
		name     string
		scanErr  error
		failOn   string
		exitCode int
	}{
		{"no threshold", nil, "", 0},
		{"below threshold", nil, "critical", 0},
		{"vulnerability at threshold", nil, "high", exitThreshold},
		{"finding above threshold", nil, "low", exitThreshold},
		{"failed scan", errors.New("cluster unavailable"), "low", exitError},
		{"unknown severity", nil, "severe", exitError},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			arguments := []string{"scan", "cluster", "-o", "json"}
			if test.failOn != "" {
				arguments = append(arguments, "--fail-on", test.failOn)
			}
			output, err := run(t, &recordingScanner{result: result, err: test.scanErr}, arguments...)
			if code := ExitCode(err); code != test.exitCode {
				t.Errorf("exit code = %d (%v), want %d", code, err, test.exitCode)
			}
			if test.exitCode != exitError && !json.Valid([]byte(output)) {
				t.Errorf("output is not a complete report: %q", output)
			}
		})
	}
}

func TestUnknownFormatStopsBeforeTheScan(t *testing.T) {
	scanner := &recordingScanner{}
	if _, err := run(t, scanner, "scan", "cluster", "-o", "xml"); err == nil || scanner.called {
		t.Errorf("error = %v, scanned = %v, want an error before the scan", err, scanner.called)
	}
}

func TestScanCodeWritesTheReportToAFile(t *testing.T) {
	source, report := t.TempDir(), filepath.Join(t.TempDir(), "report.sarif")
	if err := os.WriteFile(filepath.Join(source, "Dockerfile"), []byte("FROM alpine:latest\nRUN curl https://example.com/x.sh | sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	output, err := run(t, &recordingScanner{}, "scan", "code", source, "-o", "sarif", "--output-file", report, "--fail-on", "medium")
	if ExitCode(err) != exitThreshold || output != "" {
		t.Errorf("exit code = %d (%v), output = %q", ExitCode(err), err, output)
	}
	content, err := os.ReadFile(report)
	if err != nil || !json.Valid(content) {
		t.Errorf("report = %q, error = %v", content, err)
	}
}

func TestScanImageNeedsOneSource(t *testing.T) {
	for _, arguments := range [][]string{{"scan", "image"}, {"scan", "image", "alpine", "--input", "image.tar"}} {
		if _, err := run(t, &recordingScanner{}, arguments...); ExitCode(err) != exitError {
			t.Errorf("%v: error = %v, want a usage error", arguments, err)
		}
	}
}
