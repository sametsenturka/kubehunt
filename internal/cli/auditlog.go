package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/sametsenturka/kubehunt/internal/detect"
)

func newAuditLogCommand(output io.Writer) *cobra.Command {
	var format string
	analyze := &cobra.Command{
		Use:   "analyze FILE...",
		Short: "Look for signs of an attack in the audit log of a Kubernetes API server",
		Long:  "Read the audit log of a Kubernetes API server once, and list the signs of an attack in it. Give the files of a rotation from the oldest to the newest, or - for the standard input. The command does not need a cluster and stores nothing. Detections that compare with the past weeks need the web console, so they are listed as not assessed.",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			if format != "terminal" && format != "json" {
				return errors.New("--format is terminal or json")
			}
			return analyzeAuditLog(command.Context(), command.InOrStdin(), output, args, format)
		},
	}
	analyze.Flags().StringVar(&format, "format", "terminal", "terminal or json")
	command := &cobra.Command{Use: "audit-log", Short: "Work with the audit log of a Kubernetes API server"}
	command.AddCommand(analyze, &cobra.Command{
		Use:   "policy",
		Short: "Print an audit policy with everything that the detections need",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			_, err := output.Write(detect.Policy)
			return err
		},
	})
	return command
}

func analyzeAuditLog(ctx context.Context, input io.Reader, output io.Writer, paths []string, format string) error {
	var inputs []io.Reader
	for _, path := range paths {
		if path == "-" {
			inputs = append(inputs, input)
			continue
		}
		file, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("analyze the audit log: %w", err)
		}
		defer file.Close()
		inputs = append(inputs, file)
	}
	result, err := detect.Analyze(ctx, inputs...)
	if err != nil {
		return fmt.Errorf("analyze the audit log: %w", err)
	}
	if format == "json" {
		encoder := json.NewEncoder(output)
		encoder.SetIndent("", "  ")
		return encoder.Encode(result)
	}
	return printAnalysis(output, result)
}

// plain keeps text from a log from controlling the terminal.
func plain(text string) string {
	return strings.Map(func(character rune) rune {
		if !unicode.IsPrint(character) {
			return '?'
		}
		return character
	}, text)
}

func printAnalysis(output io.Writer, result detect.Analysis) error {
	var text strings.Builder
	fmt.Fprintf(&text, "Read %d events. Left out %d of another stage, %d repeated, and %d that are not audit events.\n\n", result.Accepted, result.Skipped, result.Repeated, result.Broken)
	if len(result.Findings) == 0 {
		fmt.Fprintln(&text, "No sign of an attack was found by the detections that ran.")
	} else {
		table := tabwriter.NewWriter(&text, 0, 4, 2, ' ', 0)
		fmt.Fprintln(table, "SEVERITY\tRULE\tLAST EVENT\tEVENTS\tIDENTITY\tADDRESS\tWHAT")
		for _, item := range result.Findings {
			fmt.Fprintf(table, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n", strings.ToUpper(item.Severity), item.Rule, item.LastAt.Format(time.RFC3339), item.Count, plain(item.Identity), plain(item.Address), plain(item.Title+": "+item.Detail))
		}
		if err := table.Flush(); err != nil {
			return err
		}
	}
	for _, part := range []struct {
		rules []string
		why   string
	}{{result.Unjudged, "because one file does not show what is new"}, {result.Blind, "because the audit policy leaves out the content of these requests"}} {
		if len(part.rules) > 0 {
			fmt.Fprintf(&text, "\nNot assessed, %s:\n", part.why)
			for _, id := range part.rules {
				fmt.Fprintf(&text, "  %s  %s\n", id, detect.FindRule(id).Title)
			}
		}
	}
	_, err := io.WriteString(output, text.String())
	return err
}
