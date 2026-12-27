package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/spf13/cobra"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/report/machine"
	"github.com/sametsenturka/kubehunt/internal/report/terminal"
)

const (
	exitError     = 1
	exitThreshold = 2
)

// ThresholdError reports that a scan worked and found issues at or above the
// level given with --fail-on.
type ThresholdError struct {
	Threshold domain.Severity
	Count     int
}

func (err ThresholdError) Error() string {
	noun := "issues"
	if err.Count == 1 {
		noun = "issue"
	}
	return fmt.Sprintf("found %d %s at or above %s severity", err.Count, noun, err.Threshold)
}

// ExitCode separates "the scan found issues" from "the scan failed".
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	if errors.As(err, &ThresholdError{}) {
		return exitThreshold
	}
	var status StatusError
	if errors.As(err, &status) {
		return status.Code
	}
	return exitError
}

type outputOptions struct {
	format string
	file   string
	failOn string
}

func (options *outputOptions) bind(command *cobra.Command) {
	command.Flags().StringVarP(&options.format, "output", "o", "table", "report format: table, json, or sarif")
	command.Flags().StringVar(&options.file, "output-file", "", "write the report to this file instead of standard output")
	command.Flags().StringVar(&options.failOn, "fail-on", "", "exit with status 2 when an issue has this severity or higher: low, medium, high, or critical")
}

// validate runs before the scan, so a typing error does not waste a scan.
func (options *outputOptions) validate() error {
	if !slices.Contains([]string{"table", "json", "sarif"}, options.format) {
		return fmt.Errorf("unsupported output format %q: use table, json, or sarif", options.format)
	}
	if options.failOn != "" && !slices.Contains([]string{"low", "medium", "high", "critical"}, options.failOn) {
		return fmt.Errorf("unsupported severity %q for --fail-on: use low, medium, high, or critical", options.failOn)
	}
	return nil
}

func (options *outputOptions) render(output io.Writer, result domain.ScanResult) (err error) {
	if options.file != "" {
		file, err := os.OpenFile(filepath.Clean(options.file), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return fmt.Errorf("write report: %w", err)
		}
		defer func() {
			if closeErr := file.Close(); err == nil && closeErr != nil {
				err = fmt.Errorf("write report: %w", closeErr)
			}
		}()
		output = file
	}
	switch options.format {
	case "json":
		return machine.JSON{}.Render(output, result)
	case "sarif":
		return machine.SARIF{}.Render(output, result)
	default:
		return terminal.ScanReporter{}.Render(output, result)
	}
}

// finish renders the report and then applies the threshold, so a failing CI
// job still has its report.
func (options *outputOptions) finish(output io.Writer, result domain.ScanResult) error {
	if err := options.render(output, result); err != nil {
		return err
	}
	if options.failOn == "" {
		return nil
	}
	threshold := domain.Severity(options.failOn)
	count := 0
	add := func(severity domain.Severity) {
		if severity.Rank() >= threshold.Rank() {
			count++
		}
	}
	for _, finding := range result.Findings {
		add(finding.Severity)
	}
	if result.Images != nil {
		for _, image := range result.Images.Images {
			for _, vulnerability := range image.Vulnerabilities {
				add(vulnerability.Severity)
			}
		}
	}
	if result.Code != nil {
		for _, finding := range result.Code.Findings {
			add(finding.Severity)
		}
	}
	if count > 0 {
		return ThresholdError{Threshold: threshold, Count: count}
	}
	return nil
}
