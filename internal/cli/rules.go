package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/sametsenturka/kubehunt/internal/custom"
)

func newRulesCommand(output io.Writer) *cobra.Command {
	command := &cobra.Command{Use: "rules", Short: "Work with the rules that your organization writes"}
	command.AddCommand(&cobra.Command{
		Use:   "test PATH",
		Short: "Check the rules in a folder or file, and run their tests",
		Long:  "Check every rule in the YAML files of a folder, and run the tests of each rule. The command does not need a cluster. It fails if a rule is not valid, if a test does not succeed, or if a rule lacks a test for one of the results pass and fail.",
		Args:  cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			return testRules(command.Context(), output, args[0])
		},
	})
	return command
}

// ruleFile is a rule in a file, or the reason why it cannot be used.
type ruleFile struct {
	path    string
	program *custom.Program
	err     error
}

// readRules reads the YAML files of a folder and of the folders in it.
func readRules(root string) ([]ruleFile, error) {
	var paths []string
	if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		extension := filepath.Ext(path)
		if !entry.IsDir() && (path == root || extension == ".yaml" || extension == ".yml") {
			paths = append(paths, path)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	var rules []ruleFile
	places := map[string]string{}
	for _, path := range paths {
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read rules: %w", err)
		}
		documents := custom.Split(content)
		for index, document := range documents {
			rule := ruleFile{path: path}
			if len(documents) == 1 {
				document = content // The lines of the problems are the lines of the file.
			} else {
				rule.path = fmt.Sprintf("%s, rule %d", path, index+1)
			}
			if rule.program, rule.err = custom.Parse(document); rule.err == nil {
				if place, taken := places[rule.program.ID]; taken {
					rule.err = fmt.Errorf("the id %s is in %s too", rule.program.ID, place)
				} else {
					places[rule.program.ID] = rule.path
				}
			}
			rules = append(rules, rule)
		}
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("read rules: there is no rule in %s", root)
	}
	if len(rules) > custom.MaxRules {
		return nil, fmt.Errorf("read rules: there are %d rules in %s, but the limit is %d", len(rules), root, custom.MaxRules)
	}
	return rules, nil
}

func testRules(ctx context.Context, output io.Writer, root string) error {
	rules, err := readRules(root)
	if err != nil {
		return err
	}
	failed := 0
	for _, rule := range rules {
		problems := rule.problems(ctx)
		mark, name := "ok  ", rule.path
		if len(problems) > 0 {
			mark = "FAIL"
			failed++
		}
		if rule.program != nil {
			name = fmt.Sprintf("%s  %s (%s)", rule.program.ID, rule.program.Title, rule.path)
		}
		if _, err := fmt.Fprintf(output, "%s  %s\n", mark, name); err != nil {
			return fmt.Errorf("print result: %w", err)
		}
		for _, problem := range problems {
			if _, err := fmt.Fprintf(output, "      %s\n", problem); err != nil {
				return fmt.Errorf("print result: %w", err)
			}
		}
	}
	if _, err := fmt.Fprintf(output, "\n%d of %d rules are ready.\n", len(rules)-failed, len(rules)); err != nil {
		return fmt.Errorf("print result: %w", err)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d rules have problems", failed, len(rules))
	}
	return nil
}

// problems says why the rule could not be turned on.
func (rule ruleFile) problems(ctx context.Context) []string {
	var found custom.Problems
	if errors.As(rule.err, &found) {
		var texts []string
		for _, problem := range found {
			texts = append(texts, problem.String())
		}
		return texts
	} else if rule.err != nil {
		return []string{rule.err.Error()}
	}
	results := rule.program.RunTests(ctx)
	var texts []string
	for _, result := range results {
		if !result.Passed {
			text := fmt.Sprintf("%s: expected %s, got %s", result.Name, result.Expect, result.Got)
			if result.Message != "" {
				text += ". " + result.Message
			}
			texts = append(texts, text)
		}
	}
	if reason := custom.Ready(results); reason != "" && len(texts) == 0 {
		texts = append(texts, reason)
	}
	return texts
}

// scanRules returns the rules of a folder for a scan. Every one of them has to
// be ready, so that a broken rule never looks like a clean cluster.
func scanRules(ctx context.Context, root string) ([]custom.Version, error) {
	rules, err := readRules(root)
	if err != nil {
		return nil, err
	}
	versions := make([]custom.Version, 0, len(rules))
	for _, rule := range rules {
		if problems := rule.problems(ctx); len(problems) > 0 {
			return nil, fmt.Errorf("%s: %s (kubehunt rules test shows every problem)", rule.path, problems[0])
		}
		versions = append(versions, custom.Version{Rule: rule.program, Number: 1})
	}
	return versions, nil
}
