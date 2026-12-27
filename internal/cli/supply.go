package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/image"
	"github.com/sametsenturka/kubehunt/internal/sast"
	"github.com/sametsenturka/kubehunt/internal/supply"
	"github.com/sametsenturka/kubehunt/internal/vulndb"
)

func newScanImageCommand(output io.Writer) *cobra.Command {
	var options app.ImageOptions
	var report outputOptions
	var archive string
	command := &cobra.Command{
		Use:   "image [REFERENCE...]",
		Short: "Find known vulnerabilities in container images",
		Example: `  kubehunt scan image nginx:1.27
  kubehunt scan image --input image.tar --fail-on critical`,
		RunE: func(command *cobra.Command, references []string) error {
			if err := report.validate(); err != nil {
				return err
			}
			var source image.Source = image.Registry{}
			if archive != "" {
				if len(references) > 0 {
					return errors.New("use either image references or --input")
				}
				source, references = image.Archive{Path: archive}, []string{archive}
			}
			if len(references) == 0 {
				return errors.New("name at least one image, or pass --input with an image archive")
			}
			requests := make([]supply.Request, 0, len(references))
			for _, reference := range references {
				requests = append(requests, supply.Request{Reference: reference})
			}
			scan, err := app.ScanImageSource(command.Context(), options, source, requests, progress(command))
			if err != nil {
				return err
			}
			if err := report.finish(output, domain.ScanResult{Images: scan}); err != nil {
				return err
			}
			// A named image that cannot be read is an error, unlike in a cluster scan.
			for _, item := range scan.Images {
				if item.Error != "" {
					return fmt.Errorf("scan image %s: %s", item.Reference, item.Error)
				}
			}
			return nil
		},
	}
	command.Flags().StringVar(&archive, "input", "", "scan an archive written by docker save")
	bindDatabaseFlags(command, &options)
	report.bind(command)
	return command
}

func newScanCodeCommand(output io.Writer) *cobra.Command {
	var report outputOptions
	command := &cobra.Command{
		Use:   "code [PATH]",
		Short: "Find security issues in source code, Dockerfiles, and Kubernetes manifests",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(command *cobra.Command, arguments []string) error {
			if err := report.validate(); err != nil {
				return err
			}
			path := "."
			if len(arguments) == 1 {
				path = arguments[0]
			}
			scan, err := sast.Scan(command.Context(), path)
			if err != nil {
				return err
			}
			return report.finish(output, domain.ScanResult{Code: scan})
		},
	}
	report.bind(command)
	return command
}

func newDatabaseCommand(output io.Writer) *cobra.Command {
	command := &cobra.Command{Use: "db", Short: "Manage the local vulnerability database"}
	var directory string
	update := &cobra.Command{
		Use:   "update",
		Short: "Download the vulnerability database for offline use",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			database, err := vulndb.New(directory)
			if err != nil {
				return err
			}
			database.Progress = progress(command)
			if err := database.Update(command.Context(), vulndb.Ecosystems); err != nil {
				return err
			}
			for _, warning := range database.Status().Warnings {
				fmt.Fprintln(command.ErrOrStderr(), "Warning:", warning)
			}
			_, err = fmt.Fprintf(output, "The vulnerability database is up to date in %s\n", database.Dir)
			return err
		},
	}
	update.Flags().StringVar(&directory, "db-dir", "", "directory of the vulnerability database (defaults to the user cache directory)")
	command.AddCommand(update)
	return command
}

func bindDatabaseFlags(command *cobra.Command, options *app.ImageOptions) {
	command.Flags().StringVar(&options.DatabaseDir, "db-dir", "", "directory of the vulnerability database (defaults to the user cache directory)")
	command.Flags().BoolVar(&options.Offline, "offline", false, "use the local vulnerability database without downloading updates")
	command.Flags().BoolVar(&options.IgnoreUnfixed, "ignore-unfixed", false, "hide vulnerabilities that have no fixed version")
}

func progress(command *cobra.Command) func(string) {
	return func(message string) { fmt.Fprintln(command.ErrOrStderr(), message) }
}
