package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const readyRule = `id: ORG-001
title: Deployments need an owner
severity: low
match: { kinds: [Deployment] }
expression: '"owner" in object.labels'
remediation: Add the label owner.
tests:
  - { name: none, object: { labels: {} }, expect: fail }
  - { name: one, object: { labels: { owner: shop } }, expect: pass }
`

func ruleFolder(t *testing.T, files map[string]string) string {
	t.Helper()
	folder := t.TempDir()
	for name, content := range files {
		path := filepath.Join(folder, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return folder
}

func TestRulesTest(t *testing.T) {
	t.Parallel()
	second := strings.ReplaceAll(readyRule, "ORG-001", "ORG-002")
	for name, item := range map[string]struct {
		files   map[string]string
		text    []string
		succeed bool
	}{
		"ready":         {map[string]string{"a.yaml": readyRule, "deep/b.yml": second, "README.md": "no rule"}, []string{"ok    ORG-001", "ok    ORG-002", "2 of 2 rules are ready."}, true},
		"many in one":   {map[string]string{"all.yaml": readyRule + "---\n" + second}, []string{"all.yaml, rule 2"}, true},
		"wrong test":    {map[string]string{"a.yaml": strings.Replace(readyRule, "expect: pass", "expect: fail", 1), "b.yaml": second}, []string{"FAIL  ORG-001", "one: expected fail, got pass", "1 of 2 rules are ready."}, false},
		"no tests":      {map[string]string{"a.yaml": readyRule[:strings.Index(readyRule, "tests:")]}, []string{"FAIL  ORG-001", "at least one test"}, false},
		"wrong text":    {map[string]string{"a.yaml": "# A comment\n\n" + strings.Replace(readyRule, "object.labels'", "object.label'", 1)}, []string{"FAIL", "Line 7"}, false},
		"the same id":   {map[string]string{"a.yaml": readyRule, "b.yaml": readyRule}, []string{"the id ORG-001 is in"}, false},
		"an empty file": {map[string]string{"a.yaml": "# nothing\n"}, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var output bytes.Buffer
			command := newRootCommand(nil, &output)
			command.SetArgs([]string{"rules", "test", ruleFolder(t, item.files)})
			if err := command.Execute(); (err == nil) != item.succeed {
				t.Errorf("error = %v\n%s", err, &output)
			}
			for _, text := range item.text {
				if !strings.Contains(output.String(), text) {
					t.Errorf("%q is missing in\n%s", text, &output)
				}
			}
		})
	}
}

func TestScanClusterRunsOwnRules(t *testing.T) {
	t.Parallel()
	scanner := &recordingScanner{}
	var output bytes.Buffer
	command := newRootCommand(scanner, &output)
	command.SetArgs([]string{"scan", "cluster", "--rules", ruleFolder(t, map[string]string{"a.yaml": readyRule})})
	if err := command.Execute(); err != nil {
		t.Fatal(err)
	}
	if rules := scanner.options.Rules; len(rules) != 1 || rules[0].Rule.ID != "ORG-001" || rules[0].Monitor {
		t.Errorf("rules = %+v", rules)
	}
	// A rule that is not ready stops the scan before it starts.
	scanner.called = false
	command.SetArgs([]string{"scan", "cluster", "--rules", ruleFolder(t, map[string]string{"a.yaml": strings.Replace(readyRule, "expect: pass", "expect: fail", 1)})})
	if err := command.Execute(); err == nil || scanner.called {
		t.Errorf("error = %v, scanned %v", err, scanner.called)
	}
}
