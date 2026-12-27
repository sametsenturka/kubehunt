package cli

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/sametsenturka/kubehunt/internal/app"
	"github.com/sametsenturka/kubehunt/internal/gate"
	"github.com/sametsenturka/kubehunt/internal/image"
	"github.com/sametsenturka/kubehunt/internal/sbom"
	"github.com/sametsenturka/kubehunt/internal/supply"
)

func newSBOMCommand(scanner app.ClusterScanner, output io.Writer) *cobra.Command {
	var options app.ScanOptions
	var reference, archive, format, file string
	var cluster, vulnerabilities bool
	command := &cobra.Command{
		Use:   "sbom",
		Short: "Write a software bill of materials for an image, or for all images of a cluster",
		Long: `List the packages of a container image, or of every image that the workloads of
a cluster use, as CycloneDX 1.6 or SPDX 2.3.

Exit codes: 0 done, 2 wrong use, 3 an image could not be read. A cluster still
gets a document then, and it names the images that are missing.

The same image and version of KubeHunt give the same document, except for the
time. Set SOURCE_DATE_EPOCH to fix the time too.`,
		Example: `  kubehunt sbom --image nginx:1.27 --format cyclonedx
  kubehunt sbom --cluster --format spdx --output-file cluster.spdx.json`,
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			if !slices.Contains(sbom.Formats, format) {
				return fmt.Errorf("unsupported format %q: use %s", format, strings.Join(sbom.Formats, " or "))
			}
			chosen := 0
			for _, given := range []bool{reference != "", archive != "", cluster} {
				if given {
					chosen++
				}
			}
			if chosen != 1 {
				return errors.New("use one of --image, --input, and --cluster")
			}
			at, err := documentTime()
			if err != nil {
				return err
			}
			incomplete := func(err error) error { return StatusError{Code: gate.ExitIncomplete, Err: err} }
			ctx := command.Context()
			document := sbom.Document{Name: cmp.Or(reference, archive), Cluster: cluster, Vulnerabilities: vulnerabilities, Time: at}
			var source image.Source = image.Registry{}
			requests := []supply.Request{{Reference: reference}}
			var missing []string
			if archive != "" {
				source, requests = image.Archive{Path: archive}, []supply.Request{{Reference: filepath.Base(archive)}}
				document.Name = filepath.Base(archive)
			}
			if cluster {
				result, err := scanner.Scan(ctx, options)
				if err != nil {
					return incomplete(err)
				}
				requests, document.Name = supply.Requests(result.State), cmp.Or(result.State.Cluster.Name, result.State.Cluster.Context, "cluster")
				for _, gap := range result.State.Gaps {
					missing = append(missing, fmt.Sprintf("%s: %s", gap.Kind, gap.Reason))
				}
			}
			if vulnerabilities {
				scan, err := app.ScanImageSource(ctx, options.Images, source, requests, progress(command))
				if err != nil {
					return incomplete(err)
				}
				document.Images, document.Database = scan.Images, scan.Database
			} else if document.Images, err = app.ImageContents(ctx, source, requests); err != nil {
				return incomplete(err)
			}
			for _, item := range document.Images {
				if item.Error != "" {
					missing = append(missing, item.Reference+": "+item.Error)
				}
			}
			if len(missing) > 0 && !cluster {
				// There is nothing to write about an image that nobody read.
				return incomplete(errors.New(missing[0]))
			}
			var text bytes.Buffer
			if err := document.Write(&text, format); err != nil {
				return err
			}
			if file == "" {
				_, err = output.Write(text.Bytes())
			} else {
				err = os.WriteFile(filepath.Clean(file), text.Bytes(), 0o600)
			}
			if err != nil {
				return fmt.Errorf("write the bill of materials: %w", err)
			}
			if len(missing) > 0 {
				return incomplete(fmt.Errorf("the bill of materials is not complete:\n%s", strings.Join(missing, "\n")))
			}
			return nil
		},
	}
	command.Flags().StringVar(&reference, "image", "", "the image to read from its registry")
	command.Flags().StringVar(&archive, "input", "", "read an archive written by docker save")
	command.Flags().BoolVar(&cluster, "cluster", false, "read every image that the workloads of the cluster use")
	command.Flags().StringVar(&format, "format", sbom.Formats[0], "format: "+strings.Join(sbom.Formats, " or "))
	command.Flags().StringVar(&file, "output-file", "", "write the document to this file instead of standard output")
	command.Flags().BoolVar(&vulnerabilities, "vulnerabilities", false, "add the known vulnerabilities, with KEV and EPSS and the day of their data")
	command.Flags().StringVar(&options.Kubeconfig, "kubeconfig", "", "path to the kubeconfig file")
	command.Flags().StringVar(&options.Context, "context", "", "kubeconfig context to use (defaults to the current context)")
	command.Flags().StringSliceVarP(&options.Namespaces, "namespace", "n", nil, "namespace to read (repeat or comma-separate for multiple namespaces)")
	command.Flags().BoolVar(&options.AllowExecCredential, "allow-exec-credential", false, "allow trusted kubeconfig exec or auth-provider credentials")
	command.Flags().BoolVar(&options.AllowPartial, "allow-partial", false, "continue when some resource kinds cannot be read")
	bindDatabaseFlags(command, &options.Images)
	usage(command)
	return command
}

// documentTime honors the convention of reproducible builds.
func documentTime() (time.Time, error) {
	text := os.Getenv("SOURCE_DATE_EPOCH")
	if text == "" {
		return time.Now(), nil
	}
	seconds, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return time.Time{}, errors.New("SOURCE_DATE_EPOCH must be a number of seconds")
	}
	return time.Unix(seconds, 0), nil
}
