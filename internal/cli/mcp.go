package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/sametsenturka/kubehunt/internal/web"
)

func newMCPCommand(input io.Reader, output io.Writer) *cobra.Command {
	var directory string
	command := &cobra.Command{
		Use:   "mcp",
		Short: "Offer the data of the web console to an AI tool on this computer",
		Long:  "Answer questions about findings, assets, attack paths, and scans over the standard input and output, with the Model Context Protocol. An AI tool starts this command by itself. The tools only read, and see everything in the data directory. For a console on another computer, use its address /mcp with an API key.",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			path, err := dataDirectory(directory)
			if err != nil {
				return err
			}
			// Opening a missing database would create an empty one, which looks
			// like a cluster without problems.
			if _, err := os.Stat(path); err != nil {
				return fmt.Errorf("read the data of the web console: %w", err)
			}
			return web.ServeMCP(command.Context(), path, input, output)
		},
	}
	bindData(command, &directory)
	return command
}
