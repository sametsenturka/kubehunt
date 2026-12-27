package cli

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/version"
	"github.com/sametsenturka/kubehunt/internal/web"
)

type WebServer interface {
	Run(context.Context, web.Options) error
}

func NewRootCommand() *cobra.Command {
	scanner := app.NewScanner()
	return newRootCommandWithWeb(scanner, web.NewServer(scanner, os.Stdout), os.Stdout)
}

func newRootCommand(scanner app.ClusterScanner, output io.Writer) *cobra.Command {
	return newRootCommandWithWeb(scanner, web.NewServer(scanner, output), output)
}

func newRootCommandWithWeb(scanner app.ClusterScanner, webServer WebServer, output io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:           "kubehunt",
		Short:         "Kubernetes security posture scanner",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	root.SetOut(output)
	root.AddCommand(newScanCommand(scanner, output))
	root.AddCommand(newServeCommand(webServer))
	root.AddCommand(newRulesCommand(output))
	root.AddCommand(newUserCommand(output))
	root.AddCommand(newAuditCommand(output))
	root.AddCommand(newAuditLogCommand(output))
	root.AddCommand(newMCPCommand(os.Stdin, output))
	root.AddCommand(newDatabaseCommand(output))
	root.AddCommand(newGateCommand(output))
	root.AddCommand(newBaselineCommand(output))
	root.AddCommand(newSBOMCommand(scanner, output))
	root.AddCommand(newVersionCommand(output))
	return root
}

func newScanCommand(scanner app.ClusterScanner, output io.Writer) *cobra.Command {
	command := &cobra.Command{
		Use:   "scan",
		Short: "Scan a cluster, container images, or source code",
	}
	command.AddCommand(newScanClusterCommand(scanner, output), newScanImageCommand(output), newScanCodeCommand(output))
	return command
}

func newScanClusterCommand(scanner app.ClusterScanner, output io.Writer) *cobra.Command {
	var options app.ScanOptions
	var report outputOptions
	var rules string
	command := &cobra.Command{
		Use:   "cluster",
		Short: "Assess the selected Kubernetes cluster",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if scanner == nil {
				return fmt.Errorf("scan cluster: scanner is not configured")
			}
			if err := report.validate(); err != nil {
				return err
			}
			if rules != "" {
				var err error
				if options.Rules, err = scanRules(command.Context(), rules); err != nil {
					return err
				}
			}
			result, err := scanner.Scan(command.Context(), options)
			if err != nil {
				return err
			}
			return report.finish(output, result)
		},
	}
	bindScanFlags(command, &options, true)
	command.Flags().StringVar(&rules, "rules", "", "also check the rules that your organization wrote in this folder or file")
	report.bind(command)
	return command
}

// bindScanFlags adds the flags of a cluster scan. The web console scans several
// contexts, so it has its own context flag.
func bindScanFlags(command *cobra.Command, options *app.ScanOptions, context bool) {
	command.Flags().StringVar(&options.Kubeconfig, "kubeconfig", "", "path to the kubeconfig file")
	if context {
		command.Flags().StringVar(&options.Context, "context", "", "kubeconfig context to use (defaults to the current context)")
	}
	command.Flags().StringSliceVarP(&options.Namespaces, "namespace", "n", nil, "namespace to scan (repeat or comma-separate for multiple namespaces)")
	command.Flags().BoolVar(&options.AllowExecCredential, "allow-exec-credential", false, "allow trusted kubeconfig exec or auth-provider credentials")
	command.Flags().BoolVar(&options.AllowPartial, "allow-partial", false, "continue when some resource kinds cannot be read, and report them as not assessed")
	command.Flags().BoolVar(&options.Images.Enabled, "images", false, "pull the images used by workloads and find known vulnerabilities")
	command.Flags().StringVar(&options.CodePath, "code", "", "also scan this source code directory")
	bindDatabaseFlags(command, &options.Images)
}

func newVersionCommand(output io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if _, err := fmt.Fprintln(output, version.String()); err != nil {
				return fmt.Errorf("print version: %w", err)
			}
			return nil
		},
	}
}
