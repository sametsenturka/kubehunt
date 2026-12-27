// Package custom checks a cluster with rules that an organization writes itself.
// A rule is a YAML document with an expression in the Common Expression Language
// (CEL). The expression sees one object at a time and returns true if the object
// is fine.
package custom

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const (
	// Prefix starts the ID of every custom rule, so that none looks like a rule
	// of KubeHunt.
	Prefix = "ORG-"

	// MaxBytes limits one rule, and MaxRules the rules of an organization.
	MaxBytes = 64 << 10
	MaxRules = 200

	maxTests      = 50
	maxTitle      = 120
	maxText       = 2000
	maxExpression = 4096
	maxMatches    = 50
)

// Category groups the custom rules where builtin rules have their OWASP
// category.
var Category = domain.OWASPCategory{ID: "ORG", Version: "1", Title: "Rules of the organization"}

var (
	validID        = regexp.MustCompile(`^ORG-[A-Z0-9][A-Z0-9-]{0,38}[A-Z0-9]$`)
	validFramework = regexp.MustCompile(`^custom:[a-z0-9][a-z0-9-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)
	yamlLine       = regexp.MustCompile(`(?:yaml: )?line (\d+): `)
	severities     = []domain.Severity{domain.SeverityLow, domain.SeverityMedium, domain.SeverityHigh, domain.SeverityCritical}
)

// The expected results of a test.
const (
	Pass = "pass"
	Fail = "fail"
)

// Rule is a rule as a person writes it.
type Rule struct {
	ID          string          `yaml:"id" json:"id"`
	Title       string          `yaml:"title" json:"title"`
	Description string          `yaml:"description,omitempty" json:"description,omitempty"`
	Severity    domain.Severity `yaml:"severity" json:"severity"`
	Match       Match           `yaml:"match" json:"match"`
	// Expression is true for an object without a problem.
	Expression string `yaml:"expression" json:"expression"`
	// Message is an expression too, and makes the text of a finding.
	Message     string   `yaml:"message,omitempty" json:"message,omitempty"`
	Remediation string   `yaml:"remediation" json:"remediation"`
	Frameworks  []string `yaml:"frameworks,omitempty" json:"frameworks,omitempty"`
	Tests       []Test   `yaml:"tests,omitempty" json:"tests,omitempty"`
}

// Match chooses the objects. Namespaces are patterns such as prod-*, and none
// means everywhere.
type Match struct {
	Kinds      []string `yaml:"kinds" json:"kinds"`
	Namespaces []string `yaml:"namespaces,omitempty" json:"namespaces,omitempty"`
}

func (match Match) covers(object *Object) bool {
	if len(match.Namespaces) == 0 {
		return true
	}
	namespace := object.Namespace
	if object.Kind == "Namespace" {
		namespace = object.Name
	}
	return slices.ContainsFunc(match.Namespaces, func(pattern string) bool {
		matched, _ := path.Match(pattern, namespace) // Parse has checked the pattern.
		return matched && namespace != ""
	})
}

// Test is an example object and what the rule has to say about it.
type Test struct {
	Name   string         `yaml:"name" json:"name"`
	Object map[string]any `yaml:"object" json:"object"`
	Expect string         `yaml:"expect" json:"expect"`
}

// Problem says what is wrong with a rule, and where in its text. A line of zero
// means that the place is not known.
type Problem struct {
	Line    int    `json:"line,omitempty"`
	Column  int    `json:"column,omitempty"`
	Message string `json:"message"`
}

func (problem Problem) String() string {
	switch {
	case problem.Line == 0:
		return problem.Message
	case problem.Column == 0:
		return fmt.Sprintf("Line %d: %s", problem.Line, problem.Message)
	}
	return fmt.Sprintf("Line %d, column %d: %s", problem.Line, problem.Column, problem.Message)
}

// Problems is the error of a rule that cannot be used.
type Problems []Problem

func (problems Problems) Error() string {
	texts := make([]string, len(problems))
	for index, problem := range problems {
		texts[index] = problem.String()
	}
	return strings.Join(texts, "\n")
}

// Digest identifies what a rule does. Comments and layout do not change it.
func (rule Rule) Digest() string {
	data, err := json.Marshal(rule)
	if err != nil {
		panic(fmt.Sprintf("encode rule: %v", err)) // Parse accepts only plain data.
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Split separates the documents of a YAML file.
func Split(data []byte) [][]byte {
	var documents [][]byte
	var current []byte
	flush := func() {
		if len(bytes.TrimSpace(withoutComments(current))) > 0 {
			documents = append(documents, append(bytes.TrimSpace(current), '\n'))
		}
		current = nil
	}
	for line := range bytes.Lines(data) {
		if bytes.Equal(bytes.TrimRight(line, " \t\r\n"), []byte("---")) {
			flush()
			continue
		}
		current = append(current, line...)
	}
	flush()
	return documents
}

func withoutComments(data []byte) []byte {
	var result []byte
	for line := range bytes.Lines(data) {
		if !bytes.HasPrefix(bytes.TrimSpace(line), []byte("#")) {
			result = append(result, line...)
		}
	}
	return result
}

// Parse reads one rule and compiles it. The error is of the type Problems.
func Parse(data []byte) (*Program, error) {
	rule, source, err := read(data)
	if err != nil {
		return nil, err
	}
	return compile(rule, source)
}

// Read reads one rule without compiling it, for lists.
func Read(data []byte) (Rule, error) {
	rule, _, err := read(data)
	return rule, err
}

func read(data []byte) (Rule, outline, error) {
	if len(data) > MaxBytes {
		return Rule{}, outline{}, Problems{{Message: fmt.Sprintf("The rule is longer than %d KB.", MaxBytes>>10)}}
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return Rule{}, outline{}, syntaxProblems(err)
	}
	var rule Rule
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&rule); errors.Is(err, io.EOF) {
		return Rule{}, outline{}, Problems{{Message: "The rule is empty."}}
	} else if err != nil {
		return Rule{}, outline{}, syntaxProblems(err)
	}
	if err := decoder.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return Rule{}, outline{}, Problems{{Message: "Write one rule at a time. The text has a second document."}}
	}
	rule.clean()
	source := outline{fields: map[string]*yaml.Node{}, lines: strings.Split(string(data), "\n")}
	if len(document.Content) > 0 {
		source.walk("", document.Content[0])
	}
	if problems := rule.check(source); len(problems) > 0 {
		return Rule{}, source, problems
	}
	return rule, source, nil
}

func (rule *Rule) clean() {
	for _, text := range []*string{&rule.Title, &rule.Description, &rule.Expression, &rule.Message, &rule.Remediation} {
		*text = strings.TrimSpace(*text)
	}
	for index := range rule.Tests {
		rule.Tests[index].Name = strings.TrimSpace(rule.Tests[index].Name)
	}
}

// syntaxProblems takes the lines out of the messages of the YAML package.
func syntaxProblems(err error) Problems {
	texts := []string{err.Error()}
	var mismatch *yaml.TypeError
	if errors.As(err, &mismatch) {
		texts = mismatch.Errors
	}
	var problems Problems
	for _, text := range texts {
		var problem Problem
		if match := yamlLine.FindStringSubmatchIndex(text); match != nil {
			problem.Line, _ = strconv.Atoi(text[match[2]:match[3]])
			text = text[match[1]:]
		}
		text = strings.TrimPrefix(text, "yaml: ")
		if field, found := strings.CutPrefix(text, "field "); found {
			if name, _, found := strings.Cut(field, " not found"); found {
				text = fmt.Sprintf("the field %q is not known", name)
			}
		}
		problem.Message = sentence(text)
		problems = append(problems, problem)
	}
	return problems
}

func sentence(text string) string {
	if text == "" {
		return text
	}
	return strings.ToUpper(text[:1]) + strings.TrimRight(text[1:], ".") + "."
}

// outline knows where each field is in the text.
type outline struct {
	fields map[string]*yaml.Node
	lines  []string
}

func (outline outline) walk(name string, node *yaml.Node) {
	outline.fields[name] = node
	switch node.Kind {
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); index += 2 {
			outline.walk(strings.TrimPrefix(name+"."+node.Content[index].Value, "."), node.Content[index+1])
		}
	case yaml.SequenceNode:
		for index, item := range node.Content {
			outline.walk(fmt.Sprintf("%s.%d", name, index), item)
		}
	}
}

func (outline outline) problem(field, format string, values ...any) Problem {
	problem := Problem{Message: fmt.Sprintf(format, values...)}
	// A missing field has the place of what it belongs into.
	for {
		if node := outline.fields[field]; node != nil && field != "" {
			problem.Line, problem.Column = node.Line, node.Column
			return problem
		}
		cut := strings.LastIndex(field, ".")
		if cut < 0 {
			return problem
		}
		field = field[:cut]
	}
}

// inside moves a place in the text of a field to its place in the document.
func (outline outline) inside(field string, line, column int) (int, int) {
	node := outline.fields[field]
	if node == nil {
		return 0, 0
	}
	if node.Style&(yaml.LiteralStyle|yaml.FoldedStyle) == 0 {
		if line > 1 {
			return node.Line + line - 1, 0
		}
		if node.Style&(yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) != 0 {
			column++
		}
		return node.Line, node.Column + column
	}
	// The text starts in the first line that is not empty.
	first := node.Line
	for first < len(outline.lines) && strings.TrimSpace(outline.lines[first]) == "" {
		first++
	}
	if node.Style&yaml.FoldedStyle != 0 || first+line-1 >= len(outline.lines) {
		return first + 1, 0
	}
	text := outline.lines[first]
	return first + line, column + 1 + len(text) - len(strings.TrimLeft(text, " "))
}

func (rule Rule) check(source outline) Problems {
	var problems Problems
	add := func(field, format string, values ...any) {
		problems = append(problems, source.problem(field, format, values...))
	}
	if !validID.MatchString(rule.ID) {
		add("id", "The id must start with %s and go on with capital letters, digits, and dashes, such as ORG-001.", Prefix)
	}
	for _, item := range []struct {
		name, value string
		longest     int
		needed      bool
	}{{"title", rule.Title, maxTitle, true}, {"description", rule.Description, maxText, false}, {"remediation", rule.Remediation, maxText, true}, {"expression", rule.Expression, maxExpression, true}, {"message", rule.Message, maxExpression, false}} {
		if item.needed && item.value == "" {
			add(item.name, "The rule needs the field %q.", item.name)
		} else if len(item.value) > item.longest {
			add(item.name, "The field %q is longer than %d characters.", item.name, item.longest)
		}
	}
	if !slices.Contains(severities, rule.Severity) {
		add("severity", "The severity must be low, medium, high, or critical.")
	}
	if len(rule.Match.Kinds) == 0 {
		add("match.kinds", "The rule needs at least one kind in match.kinds, such as Deployment.")
	}
	for index, kind := range rule.Match.Kinds {
		if !slices.Contains(Kinds(), kind) {
			add(fmt.Sprintf("match.kinds.%d", index), "KubeHunt cannot check the kind %q. Use one of %s.", kind, strings.Join(Kinds(), ", "))
		} else if slices.Index(rule.Match.Kinds, kind) != index {
			add(fmt.Sprintf("match.kinds.%d", index), "The kind %s is there twice.", kind)
		}
	}
	if len(rule.Match.Namespaces) > maxMatches {
		add("match.namespaces", "A rule can have %d patterns for namespaces.", maxMatches)
	}
	for index, pattern := range rule.Match.Namespaces {
		if _, err := path.Match(pattern, ""); err != nil || pattern == "" {
			add(fmt.Sprintf("match.namespaces.%d", index), "%q is not a pattern for namespaces. Write a name, or a pattern such as prod-*.", pattern)
		}
	}
	if len(rule.Frameworks) > maxMatches {
		add("frameworks", "A rule can belong to %d controls.", maxMatches)
	}
	for index, name := range rule.Frameworks {
		if !validFramework.MatchString(name) {
			add(fmt.Sprintf("frameworks.%d", index), "%q is not a control. Write custom:FRAMEWORK/CONTROL, such as custom:platform-baseline/3.2.", name)
		}
	}
	if len(rule.Tests) > maxTests {
		add("tests", "A rule can have %d tests.", maxTests)
	}
	seen := map[string]bool{}
	for index, test := range rule.Tests {
		field := fmt.Sprintf("tests.%d", index)
		switch {
		case test.Name == "":
			add(field, "The test needs a name.")
		case len(test.Name) > maxTitle:
			add(field+".name", "The name of the test is longer than %d characters.", maxTitle)
		case seen[test.Name]:
			add(field+".name", "There are two tests with the name %q.", test.Name)
		}
		seen[test.Name] = true
		if test.Expect != Pass && test.Expect != Fail {
			add(field+".expect", "A test must expect pass or fail.")
		}
		if _, err := rule.example(test); err != nil {
			add(field+".object", "The object of the test %q is not valid: %s.", test.Name, err)
		}
	}
	return problems
}

// example makes the object of a test. A test can leave out the kind and the name.
func (rule Rule) example(test Test) (*Object, error) {
	data, err := json.Marshal(test.Object)
	if err != nil {
		return nil, errors.New("every key must be text")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var object Object
	if err := decoder.Decode(&object); err != nil {
		var mismatch *json.UnmarshalTypeError
		if errors.As(err, &mismatch) {
			return nil, fmt.Errorf("%s cannot be a %s", mismatch.Field, mismatch.Value)
		}
		return nil, errors.New(strings.TrimPrefix(err.Error(), "json: "))
	}
	if object.Kind == "" && len(rule.Match.Kinds) > 0 {
		object.Kind = rule.Match.Kinds[0]
	}
	if object.Name == "" {
		object.Name = "example"
	}
	return &object, nil
}
