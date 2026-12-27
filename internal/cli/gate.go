package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sametsenturka/kubehunt/internal/gate"
)

// StatusError ends the program with an exit code of its own.
type StatusError struct {
	Code int
	Err  error
}

func (err StatusError) Error() string { return err.Err.Error() }
func (err StatusError) Unwrap() error { return err.Err }

// usage marks every error of a command that has no code yet as a wrong use, so
// that a job can tell it from a closed gate.
func usage(command *cobra.Command) {
	wrap := func(err error) error {
		if err == nil || errors.As(err, &StatusError{}) {
			return err
		}
		return StatusError{Code: gate.ExitUsage, Err: err}
	}
	command.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return wrap(err) })
	arguments, run := command.Args, command.RunE
	command.Args = func(command *cobra.Command, values []string) error {
		if arguments == nil {
			return nil
		}
		return wrap(arguments(command, values))
	}
	command.RunE = func(command *cobra.Command, values []string) error { return wrap(run(command, values)) }
}

func newGateCommand(output io.Writer) *cobra.Command {
	var baselineFile, currentFile, policyFile, format, file, summary string
	command := &cobra.Command{
		Use:   "gate",
		Short: "Decide if a change may go in, from the reports of two scans",
		Long: `Compare the JSON report of a scan with the accepted state, and apply a policy.

Exit codes: 0 the gate is open, 1 a finding breaks the policy, 2 wrong use or a
policy that is not valid, 3 the scan did not check everything. A policy with
"mode: observe" always gives 0 for a decision, and says what it would block.`,
		Example: `  kubehunt scan code . --output json --output-file pr.json
  kubehunt gate --baseline main.json --current pr.json --policy gate.yaml`,
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if !slices.Contains(gate.Formats, format) {
				return fmt.Errorf("unsupported output format %q: use %s", format, strings.Join(gate.Formats, ", "))
			}
			for name, value := range map[string]string{"--current": currentFile, "--policy": policyFile} {
				if value == "" {
					return fmt.Errorf("%s is missing", name)
				}
			}
			data, err := os.ReadFile(filepath.Clean(policyFile))
			if err != nil {
				return fmt.Errorf("read the policy: %w", err)
			}
			policy, err := gate.ReadPolicy(data)
			if err != nil {
				return err
			}
			now := time.Now()
			scan, err := readScan(currentFile)
			if errors.Is(err, os.ErrNotExist) {
				// The scan before this step failed, so nothing was checked.
				if policy.Mode == gate.Observe {
					_, err := fmt.Fprintf(output, "The gate has no answer: %v. The policy only observes, so nothing is blocked.\n", err)
					return err
				}
				return StatusError{Code: gate.ExitIncomplete, Err: err}
			}
			if err != nil {
				return err
			}
			baseline, missing, err := readBaseline(baselineFile, now)
			if err != nil {
				return err
			}
			decision, err := gate.Decide(command.Context(), policy, baseline, missing, scan, now)
			if err != nil {
				return err
			}
			var text bytes.Buffer
			if err := decision.Render(&text, format); err != nil {
				return err
			}
			if file == "" {
				_, err = output.Write(text.Bytes())
			} else {
				err = os.WriteFile(filepath.Clean(file), text.Bytes(), 0o600)
			}
			if err != nil {
				return fmt.Errorf("write the decision: %w", err)
			}
			if summary != "" {
				if err := appendSummary(summary, decision); err != nil {
					return err
				}
			}
			if decision.ExitCode != gate.ExitPassed {
				return StatusError{Code: decision.ExitCode, Err: errors.New(decision.Headline())}
			}
			return nil
		},
	}
	command.Flags().StringVar(&baselineFile, "baseline", "", "the accepted state: a file of kubehunt baseline create, or the JSON report of a scan")
	command.Flags().StringVar(&currentFile, "current", "", "the JSON report of the scan to decide about")
	command.Flags().StringVar(&policyFile, "policy", "", "the policy file")
	command.Flags().StringVarP(&format, "output", "o", gate.Formats[0], "output format: "+strings.Join(gate.Formats, ", "))
	command.Flags().StringVar(&file, "output-file", "", "write the decision to this file instead of standard output")
	command.Flags().StringVar(&summary, "summary-file", os.Getenv("GITHUB_STEP_SUMMARY"), "add the decision as Markdown to this file (defaults to the job summary in GitHub Actions)")
	command.Flags().Lookup("summary-file").DefValue = ""
	usage(command)
	return command
}

// appendSummary adds to the file, because other steps of a job write there too.
func appendSummary(path string, decision gate.Decision) error {
	file, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("write the job summary: %w", err)
	}
	return errors.Join(decision.Render(file, "markdown"), file.Close())
}

func readScan(path string) (gate.Scan, error) {
	file, err := os.Open(filepath.Clean(path))
	if err != nil {
		return gate.Scan{}, fmt.Errorf("read the scan: %w", err)
	}
	defer file.Close()
	scan, err := gate.ReadScan(file)
	if err != nil {
		return gate.Scan{}, fmt.Errorf("%s: %w", path, err)
	}
	return scan, nil
}

// readBaseline says why there is no baseline. The gate then has no answer for
// rules about new findings, and never takes everything for old.
func readBaseline(path string, now time.Time) (*gate.Baseline, string, error) {
	if path == "" {
		return nil, "No baseline was given with --baseline.", nil
	}
	file, err := os.Open(filepath.Clean(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, "The baseline " + path + " does not exist.", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("read the baseline: %w", err)
	}
	defer file.Close()
	baseline, err := gate.ReadBaseline(file, now)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", path, err)
	}
	return &baseline, "", nil
}

func newBaselineCommand(output io.Writer) *cobra.Command {
	command := &cobra.Command{Use: "baseline", Short: "Manage the accepted state for the gate"}
	var from, out string
	create := &cobra.Command{
		Use:     "create",
		Short:   "Accept what a scan found, so that the gate reports only new findings",
		Example: "  kubehunt baseline create --from result.json --out baseline.json",
		Args:    cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if from == "" {
				return errors.New("--from is missing")
			}
			scan, err := readScan(from)
			if err != nil {
				return err
			}
			baseline := scan.Baseline(time.Now())
			var text bytes.Buffer
			if err := baseline.Write(&text); err != nil {
				return err
			}
			if out == "" {
				_, err := output.Write(text.Bytes())
				return err
			}
			if err := os.WriteFile(filepath.Clean(out), text.Bytes(), 0o644); err != nil {
				return fmt.Errorf("write the baseline: %w", err)
			}
			_, err = fmt.Fprintf(output, "The baseline in %s accepts %s.\n", out, countFindings(len(baseline.Findings)))
			return err
		},
	}
	create.Flags().StringVar(&from, "from", "", "the JSON report of a scan")
	create.Flags().StringVar(&out, "out", "", "write the baseline to this file instead of standard output")
	usage(create)
	command.AddCommand(create)
	return command
}

func countFindings(count int) string {
	if count == 1 {
		return "1 finding"
	}
	return fmt.Sprintf("%d findings", count)
}
