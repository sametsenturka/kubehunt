package custom

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/ext"
	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/sametsenturka/kubehunt/internal/domain"
)

const (
	// costLimit is what Kubernetes allows for one expression of an admission
	// policy. It is about a tenth of a second.
	costLimit = 1_000_000
	// evaluationTime and ruleTime stop what the cost does not see.
	evaluationTime = 100 * time.Millisecond
	ruleTime       = 10 * time.Second

	longestMessage = 500
)

var errTime = fmt.Errorf("the rule used its %d seconds", ruleTime/time.Second)

var environment = func() *cel.Env {
	env, err := cel.NewEnv(
		// The library of string functions stays out. Some of them make a text of any
		// size in a single step, which neither the cost nor the time would stop.
		cel.OptionalTypes(),
		ext.NativeTypes(ext.ParseStructTag("json"), reflect.TypeFor[Object]()),
		cel.Variable("object", cel.ObjectType("custom.Object")),
		cel.ParserExpressionSizeLimit(maxExpression),
		cel.Function("lowerAscii", cel.MemberOverload("text_lower_ascii", []*cel.Type{cel.StringType}, cel.StringType, cel.UnaryBinding(func(value ref.Val) ref.Val {
			return types.String(strings.ToLower(string(value.(types.String))))
		}))),
		cel.Function("quantity", cel.Overload("quantity_of_text", []*cel.Type{cel.StringType}, cel.DoubleType, cel.UnaryBinding(func(value ref.Val) ref.Val {
			amount, err := resource.ParseQuantity(string(value.(types.String)))
			if err != nil {
				return types.NewErr("%q is not a quantity such as 512Mi", string(value.(types.String)))
			}
			return types.Double(amount.AsApproximateFloat64())
		}))),
	)
	if err != nil {
		panic(fmt.Sprintf("prepare expressions: %v", err)) // The options never change.
	}
	return env
}()

// Program is a rule that is ready to run.
type Program struct {
	Rule
	expression, message cel.Program
	// broken says why a stored rule cannot run any more.
	broken error
}

// Load prepares a stored rule for a scan. A rule that this version of KubeHunt
// cannot run stays there, so that the scan reports it as not assessed.
func Load(id string, data []byte) *Program {
	program, err := Parse(data)
	if err == nil {
		return program
	}
	rule, unreadable := Read(data)
	if unreadable != nil {
		rule = Rule{ID: id, Title: id, Severity: domain.SeverityLow}
	}
	return &Program{Rule: rule, broken: err}
}

func compile(rule Rule, source outline) (*Program, error) {
	program := &Program{Rule: rule}
	var problems Problems
	prepare := func(field, text string, wanted *cel.Type, name string) cel.Program {
		ast, issues := environment.Compile(text)
		if issues != nil && issues.Err() != nil {
			for _, issue := range issues.Errors() {
				line, column := source.inside(field, issue.Location.Line(), issue.Location.Column())
				problems = append(problems, Problem{Line: line, Column: column, Message: explain(field, issue.Message)})
			}
			return nil
		}
		if !ast.OutputType().IsExactType(wanted) && ast.OutputType().Kind() != types.DynKind {
			problems = append(problems, source.problem(field, "The %s must give %s, and not %s.", field, name, ast.OutputType()))
			return nil
		}
		ready, err := environment.Program(ast, cel.CostLimit(costLimit), cel.InterruptCheckFrequency(100))
		if err != nil {
			problems = append(problems, source.problem(field, "The %s cannot run: %s.", field, err))
		}
		return ready
	}
	program.expression = prepare("expression", rule.Expression, cel.BoolType, "true or false")
	if rule.Message != "" {
		program.message = prepare("message", rule.Message, cel.StringType, "text")
	}
	if len(problems) > 0 {
		return nil, problems
	}
	return program, nil
}

func explain(field, message string) string {
	message = strings.ReplaceAll(message, "custom.", "")
	if name, found := strings.CutPrefix(message, "undeclared reference to '"); found {
		name, _, _ = strings.Cut(name, "'")
		message = fmt.Sprintf("%q is not known. An expression starts with object", name)
	}
	if field == "message" && strings.HasPrefix(message, "Syntax error") {
		message = strings.TrimRight(message, ".") + ". The message is an expression too, so put its text in quotes"
	}
	return sentence(message)
}

// evaluate runs one expression within its limits.
func evaluate(ctx context.Context, program cel.Program, object *Object) (ref.Val, error) {
	limited, cancel := context.WithTimeout(ctx, evaluationTime)
	defer cancel()
	// A short expression never looks at the context itself.
	if ctx.Err() != nil {
		return nil, errTime
	}
	value, _, err := program.ContextEval(limited, map[string]any{"object": object})
	switch {
	case err == nil:
		return value, nil
	case ctx.Err() != nil:
		return nil, errTime
	case limited.Err() != nil:
		return nil, fmt.Errorf("the expression took longer than %d ms", evaluationTime/time.Millisecond)
	case strings.Contains(err.Error(), "cost limit exceeded"):
		return nil, errors.New("the expression needs too many steps")
	}
	return nil, errors.New(strings.TrimRight(err.Error(), "."))
}

// check returns whether an object is fine, or why nobody can tell.
func (program *Program) check(ctx context.Context, object *Object) (bool, error) {
	value, err := evaluate(ctx, program.expression, object)
	if err != nil {
		return false, err
	}
	result, isBool := value.(types.Bool)
	if !isBool {
		return false, fmt.Errorf("the expression gave %s, and not true or false", value.Type().TypeName())
	}
	return bool(result), nil
}

// text makes the message of a finding. A message that fails never hides the
// finding.
func (program *Program) text(ctx context.Context, object *Object) string {
	if program.message == nil {
		return program.Title
	}
	value, err := evaluate(ctx, program.message, object)
	text, isText := value.(types.String)
	if err != nil || !isText || strings.TrimSpace(string(text)) == "" {
		return program.Title
	}
	if len(text) > longestMessage {
		return strings.ToValidUTF8(string(text[:longestMessage]), "") + "…"
	}
	return string(text)
}

// TestResult is the outcome of one test.
type TestResult struct {
	Name   string `json:"name"`
	Expect string `json:"expect"`
	// Got is pass, fail, or error.
	Got     string `json:"got"`
	Message string `json:"message,omitempty"`
	Passed  bool   `json:"passed"`
}

// RunTests runs the tests of the rule.
func (program *Program) RunTests(ctx context.Context) []TestResult {
	results := make([]TestResult, 0, len(program.Tests))
	for _, test := range program.Tests {
		result := TestResult{Name: test.Name, Expect: test.Expect, Got: "error"}
		object, err := program.example(test)
		if err == nil {
			var fine bool
			if fine, err = program.check(ctx, object); err == nil {
				result.Got = Pass
				if !fine {
					result.Got, result.Message = Fail, program.text(ctx, object)
				}
			}
		}
		if err != nil {
			result.Message = sentence(err.Error())
		}
		result.Passed = result.Got == result.Expect
		results = append(results, result)
	}
	return results
}

// Ready returns why a rule cannot be turned on, or nothing.
func Ready(tests []TestResult) string {
	seen := map[string]bool{}
	failed := 0
	for _, test := range tests {
		seen[test.Expect] = true
		if !test.Passed {
			failed++
		}
	}
	switch {
	case !seen[Pass] || !seen[Fail]:
		return "The rule needs at least one test that expects pass, and one that expects fail."
	case failed == 1:
		return "A test of the rule does not succeed."
	case failed > 1:
		return fmt.Sprintf("%d tests of the rule do not succeed.", failed)
	}
	return ""
}

// Result is what a rule says about a cluster.
type Result struct {
	domain.RuleCoverage
	Passed   int
	Findings []domain.Finding
}

// Run checks every matching object. An object that cannot be checked, or that
// the time does not reach, counts as not assessed, and the others go on.
func (program *Program) Run(ctx context.Context, inventory *Inventory) Result {
	ctx, cancel := context.WithTimeout(ctx, ruleTime)
	defer cancel()
	result := Result{RuleCoverage: domain.RuleCoverage{RuleID: program.ID, Title: program.Title, Severity: program.Severity, Custom: true}}
	if program.broken != nil {
		result.Status, result.Reason = domain.CoverageNotAssessed, "the rule is not valid any more: "+strings.SplitN(program.broken.Error(), "\n", 2)[0]
		return result
	}
	for _, kind := range program.Match.Kinds {
		if _, missing := inventory.gaps[kind]; missing {
			result.MissingKinds = append(result.MissingKinds, kind)
			continue
		}
		for _, item := range inventory.kinds[kind] {
			if !program.Match.covers(item.object) {
				continue
			}
			result.Checked++
			fine, err := program.check(ctx, item.object)
			switch {
			case err != nil:
				result.Unassessed = append(result.Unassessed, domain.UnassessedObject{Resource: item.reference, Reason: sentence(err.Error())})
			case fine:
				result.Passed++
			default:
				result.Findings = append(result.Findings, program.finding(item, program.text(ctx, item.object)))
			}
		}
	}
	var reasons []string
	if len(result.MissingKinds) > 0 {
		reasons = append(reasons, "not collected: "+strings.Join(result.MissingKinds, ", "))
	}
	if count := len(result.Unassessed); count > 0 {
		noun := "objects"
		if count == 1 {
			noun = "object"
		}
		reasons = append(reasons, fmt.Sprintf("%d %s could not be checked: %s", count, noun, strings.TrimSuffix(result.Unassessed[0].Reason, ".")))
	}
	result.Reason = strings.Join(reasons, "; ")
	switch {
	case len(reasons) == 0:
		result.Status = domain.CoverageEvaluated
	case len(result.MissingKinds) == len(program.Match.Kinds) || result.Checked > 0 && len(result.Unassessed) == result.Checked:
		result.Status = domain.CoverageNotAssessed
	default:
		result.Status = domain.CoveragePartial
	}
	return result
}

// finding has the same identity as long as the rule and the object do, whatever
// happens to the expression and the message.
func (program *Program) finding(item item, message string) domain.Finding {
	reference := item.reference
	sum := sha256.Sum256([]byte(strings.Join([]string{"custom/v1", program.ID, reference.APIVersion, reference.Kind, reference.Namespace, reference.Name}, "\x00")))
	description := program.Description
	if description == "" {
		description = "This object breaks a rule that your organization wrote."
	}
	return domain.Finding{
		Fingerprint: hex.EncodeToString(sum[:16]), RuleID: program.ID, Title: program.Title, Severity: program.Severity, Resource: reference, Namespace: reference.Namespace,
		Evidence: []domain.Evidence{{Field: "object", Message: message}}, Description: description, Remediation: program.Remediation, PrimaryOWASP: Category,
	}
}

// Version is a rule at one point in time, as a scan runs it.
type Version struct {
	Rule    *Program
	Number  int
	Monitor bool
}

// Apply runs the active rules on a scan. The rules that only monitor stay apart,
// so that nothing counts what they find.
func Apply(ctx context.Context, versions []Version, state domain.ClusterState) (findings []domain.Finding, coverage *domain.CategoryCoverage, monitored []domain.MonitoredRule) {
	if len(versions) == 0 {
		return nil, nil, nil
	}
	inventory := NewInventory(state)
	category := &domain.CategoryCoverage{Category: Category, Status: domain.CoverageEvaluated}
	skipped := 0
	for _, version := range versions {
		result := version.Rule.Run(ctx, inventory)
		result.Version = version.Number
		if version.Monitor {
			monitored = append(monitored, domain.MonitoredRule{RuleCoverage: result.RuleCoverage, Failed: len(result.Findings), Examples: examples(result.Findings)})
			continue
		}
		findings = append(findings, result.Findings...)
		category.Rules = append(category.Rules, result.RuleCoverage)
		if result.Status != domain.CoverageEvaluated {
			category.Status = domain.CoveragePartial
		}
		if result.Status == domain.CoverageNotAssessed {
			skipped++
		}
	}
	if len(category.Rules) == 0 {
		return nil, nil, monitored
	}
	if skipped == len(category.Rules) {
		category.Status = domain.CoverageNotAssessed
	}
	return findings, category, monitored
}

// Examples is how many failing objects people see before they turn a rule on.
const Examples = 20

func examples(findings []domain.Finding) []domain.MonitoredObject {
	var result []domain.MonitoredObject
	for _, finding := range findings[:min(len(findings), Examples)] {
		result = append(result, domain.MonitoredObject{Resource: finding.Resource, Message: finding.Evidence[0].Message})
	}
	return result
}

// Trial is a rule tried on a scan, without any effect.
type Trial struct {
	Checked    int                       `json:"checked"`
	Passed     int                       `json:"passed"`
	Failed     int                       `json:"failed"`
	Unassessed int                       `json:"not_assessed"`
	Reason     string                    `json:"reason,omitempty"`
	Examples   []domain.MonitoredObject  `json:"examples,omitempty"`
	Skipped    []domain.UnassessedObject `json:"skipped,omitempty"`
}

// Try runs a rule on the objects of a scan.
func (program *Program) Try(ctx context.Context, state domain.ClusterState) Trial {
	result := program.Run(ctx, NewInventory(state))
	return Trial{
		Checked: result.Checked, Passed: result.Passed, Failed: len(result.Findings), Unassessed: len(result.Unassessed), Reason: result.Reason,
		Examples: examples(result.Findings), Skipped: slices.Clone(result.Unassessed[:min(len(result.Unassessed), Examples)]),
	}
}
