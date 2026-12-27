// Package sast finds security issues in source code, Dockerfiles, and
// Kubernetes manifests. It reads files and never executes them.
package sast

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const (
	maxFileBytes = 1 << 20
	maxFiles     = 100_000
)

// skippedDirectories hold dependencies, build output, or test fixtures.
var skippedDirectories = map[string]struct{}{
	".git": {}, ".hg": {}, ".svn": {}, "node_modules": {}, "vendor": {}, "bower_components": {}, "dist": {}, "build": {}, ".next": {},
	".venv": {}, "venv": {}, "__pycache__": {}, ".tox": {}, "site-packages": {}, ".terraform": {}, "testdata": {}, ".idea": {}, ".vscode": {},
}

// rule describes one check. Confidence states how often the pattern is wrong.
type rule struct {
	id, title   string
	severity    domain.Severity
	confidence  string
	cwe         string
	message     string
	remediation string
}

// source is one file with the state shared by its analyzers.
type source struct {
	path     string
	language string
	content  []byte
	lines    []string
	findings []domain.CodeFinding
}

func (file *source) report(definition rule, line, column int, trace ...domain.CodeLocation) *domain.CodeFinding {
	file.findings = append(file.findings, domain.CodeFinding{
		RuleID: definition.id, Title: definition.title, Severity: definition.severity, Confidence: definition.confidence, CWE: definition.cwe,
		Language: file.language, Path: file.path, Line: line, Column: column, Snippet: file.snippet(line), Message: definition.message, Remediation: definition.remediation, Trace: trace,
	})
	return &file.findings[len(file.findings)-1]
}

func (file *source) snippet(line int) string {
	if line < 1 || line > len(file.lines) {
		return ""
	}
	text := strings.TrimSpace(file.lines[line-1])
	const limit = 160
	if runes := []rune(text); len(runes) > limit {
		text = string(runes[:limit]) + "…"
	}
	return text
}

var suppression = regexp.MustCompile(`kubehunt:ignore((?:[ ,]+KSCAN-[A-Z0-9-]+)+)`)

// suppressed reports whether the finding's line, or a comment on the line
// above it, names the rule. A bare marker without a rule ID has no effect.
func (file *source) suppressed(finding domain.CodeFinding) bool {
	for _, line := range []int{finding.Line, finding.Line - 1} {
		if line < 1 || line > len(file.lines) {
			continue
		}
		text := file.lines[line-1]
		if line != finding.Line && !startsComment(text) {
			continue
		}
		if match := suppression.FindStringSubmatch(text); match != nil && slices.Contains(strings.FieldsFunc(match[1], func(r rune) bool { return r == ' ' || r == ',' }), finding.RuleID) {
			return true
		}
	}
	return false
}

func startsComment(text string) bool {
	text = strings.TrimSpace(text)
	return strings.HasPrefix(text, "//") || strings.HasPrefix(text, "#") || strings.HasPrefix(text, "/*") || strings.HasPrefix(text, "*")
}

// Scan analyzes a file or a directory tree.
func Scan(ctx context.Context, root string) (*domain.CodeScan, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("scan code: %w", err)
	}
	base := root
	if !info.IsDir() {
		base = filepath.Dir(root)
	}
	result := &domain.CodeScan{Root: root, Languages: map[string]int{}}
	var paths []string
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		relative, relErr := filepath.Rel(base, path)
		if relErr != nil {
			relative = path
		}
		relative = filepath.ToSlash(relative)
		if walkErr != nil {
			result.Skipped = append(result.Skipped, domain.SkippedFile{Path: relative, Reason: "cannot be read"})
			if entry != nil && entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			if _, skip := skippedDirectories[entry.Name()]; skip && path != root {
				return fs.SkipDir
			}
			return nil
		}
		// Links can point outside the requested tree.
		if !entry.Type().IsRegular() || language(relative) == "" {
			return nil
		}
		if len(paths) == maxFiles {
			return fmt.Errorf("more than %d files; scan a smaller directory", maxFiles)
		}
		paths = append(paths, relative)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("scan code: %w", err)
	}

	type outcome struct {
		file       *source
		suppressed int
		skipped    string
		err        error
	}
	outcomes := make([]outcome, len(paths))
	manifests, err := newManifestAnalyzer()
	if err != nil {
		return nil, fmt.Errorf("scan code: %w", err)
	}
	jobs := make(chan int)
	var wait sync.WaitGroup
	for range max(1, runtime.GOMAXPROCS(0)) {
		wait.Go(func() {
			for index := range jobs {
				if ctx.Err() != nil {
					continue
				}
				file, reason, err := analyze(ctx, base, paths[index], manifests)
				item := outcome{file: file, skipped: reason, err: err}
				if file != nil {
					kept := file.findings[:0]
					for _, finding := range file.findings {
						if file.suppressed(finding) {
							item.suppressed++
							continue
						}
						kept = append(kept, finding)
					}
					file.findings = kept
				}
				outcomes[index] = item
			}
		})
	}
	for index := range paths {
		jobs <- index
	}
	close(jobs)
	wait.Wait()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("scan code: %w", err)
	}
	for index, item := range outcomes {
		if item.err != nil {
			return nil, fmt.Errorf("scan code: %w", item.err)
		}
		if item.skipped != "" {
			result.Skipped = append(result.Skipped, domain.SkippedFile{Path: paths[index], Reason: item.skipped})
		}
		if item.file == nil {
			continue
		}
		result.Files++
		result.Languages[item.file.language]++
		result.Suppressed += item.suppressed
		result.Findings = append(result.Findings, item.file.findings...)
	}
	slices.SortStableFunc(result.Findings, func(left, right domain.CodeFinding) int {
		return cmp.Or(cmp.Compare(right.Severity.Rank(), left.Severity.Rank()), cmp.Compare(left.Path, right.Path), cmp.Compare(left.Line, right.Line), cmp.Compare(left.RuleID, right.RuleID), cmp.Compare(left.Column, right.Column))
	})
	fingerprint(result.Findings)
	return result, nil
}

// fingerprint ignores line numbers, so unrelated edits above a finding do not
// make it look new. Equal lines in one file are numbered in order.
func fingerprint(findings []domain.CodeFinding) {
	seen := map[string]int{}
	for index := range findings {
		finding := &findings[index]
		key := strings.Join([]string{finding.RuleID, finding.Path, finding.Snippet, finding.Message}, "\x00")
		seen[key]++
		sum := sha256.Sum256(fmt.Appendf(nil, "%s\x00%d", key, seen[key]))
		finding.Fingerprint = hex.EncodeToString(sum[:])
	}
}

func analyze(ctx context.Context, base, relative string, manifests *manifestAnalyzer) (*source, string, error) {
	full := filepath.Join(base, filepath.FromSlash(relative))
	info, err := os.Lstat(full)
	if err != nil || !info.Mode().IsRegular() {
		return nil, "cannot be read", nil
	}
	if info.Size() > maxFileBytes {
		return nil, "larger than 1 MiB", nil
	}
	content, err := os.ReadFile(full)
	if err != nil {
		return nil, "cannot be read", nil
	}
	if bytes.IndexByte(content[:min(len(content), 8000)], 0) >= 0 {
		return nil, "", nil
	}
	file := &source{path: relative, language: language(relative), content: content, lines: strings.Split(strings.ReplaceAll(string(content), "\r\n", "\n"), "\n")}
	reason := ""
	switch file.language {
	case "Go":
		if err := scanGo(file); err != nil {
			reason = "Go syntax error, so only credential checks ran"
		}
	case "Python":
		scanPatterns(file, pythonPatterns, "#")
	case "JavaScript", "TypeScript":
		scanPatterns(file, scriptPatterns, "//")
	case "Dockerfile":
		scanDockerfile(file)
	case "YAML", "JSON":
		scanned, err := manifests.scan(ctx, file)
		if errors.Is(err, errTemplate) {
			reason = "Helm or other template, so manifest checks did not run"
		} else if errors.Is(err, errSyntax) {
			reason = "invalid YAML, so manifest checks did not run"
		} else if err != nil {
			return nil, "", err
		} else if scanned {
			file.language = "Kubernetes manifest"
			for index := range file.findings {
				file.findings[index].Language = file.language
			}
		}
	}
	scanCredentials(file)
	return file, reason, nil
}

func language(path string) string {
	name := strings.ToLower(filepath.Base(path))
	if strings.HasSuffix(name, ".min.js") || name == "package-lock.json" {
		return ""
	}
	if name == "dockerfile" || name == "containerfile" || strings.HasPrefix(name, "dockerfile.") || strings.HasSuffix(name, ".dockerfile") {
		return "Dockerfile"
	}
	switch filepath.Ext(name) {
	case ".go":
		return "Go"
	case ".py":
		return "Python"
	case ".js", ".jsx", ".mjs", ".cjs":
		return "JavaScript"
	case ".ts", ".tsx", ".mts", ".cts":
		return "TypeScript"
	case ".yaml", ".yml":
		return "YAML"
	case ".json":
		return "JSON"
	case ".env", ".properties", ".ini", ".toml", ".sh", ".tf", ".conf":
		return "Configuration"
	}
	if name == ".env" || strings.HasPrefix(name, ".env.") {
		return "Configuration"
	}
	return ""
}

func isTest(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	if strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, "test_") || strings.Contains(name, ".test.") || strings.Contains(name, ".spec.") {
		return true
	}
	for _, part := range strings.Split(strings.ToLower(filepath.ToSlash(filepath.Dir(path))), "/") {
		if part == "test" || part == "tests" || part == "__tests__" || part == "fixtures" {
			return true
		}
	}
	return false
}
