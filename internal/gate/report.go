package gate

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

	"github.com/sametsenturka/kubehunt/internal/history"
	"github.com/sametsenturka/kubehunt/internal/report/machine"
	"github.com/sametsenturka/kubehunt/internal/version"
)

// Formats of a decision, the default first.
var Formats = []string{"text", "json", "sarif", "markdown"}

// maxRows keeps the summary of a job readable, and below the limit of GitHub.
const maxRows = 100

// Render writes the decision.
func (decision Decision) Render(writer io.Writer, format string) error {
	switch format {
	case "text":
		return decision.text(writer)
	case "json":
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(struct {
			SchemaVersion string            `json:"schemaVersion"`
			Tool          map[string]string `json:"tool"`
			Decision
		}{"1.0", map[string]string{"name": "kubehunt", "version": version.Version}, decision}); err != nil {
			return fmt.Errorf("write the decision: %w", err)
		}
		return nil
	case "sarif":
		return decision.sarif(writer)
	case "markdown":
		return decision.markdown(writer)
	}
	return fmt.Errorf("unsupported output format %q: use %s", format, strings.Join(Formats, ", "))
}

// Headline says the result in one sentence.
func (decision Decision) Headline() string {
	open := 0
	for _, gap := range decision.Gaps {
		if gap.Accepted == "" {
			open++
		}
	}
	text := map[string]string{
		Passed:     "The gate is open: no finding breaks the policy.",
		Failed:     "The gate is closed: " + count(len(decision.Blocked), "finding breaks", "findings break") + " the policy.",
		Incomplete: "The gate has no answer: the scan did not check " + count(open, "area", "areas") + ".",
	}[decision.Status]
	if decision.Mode == Observe && decision.Status != Passed {
		text += " The policy only observes, so nothing is blocked."
	}
	return text
}

func (decision Decision) numbers() string {
	if decision.Baseline == nil {
		return count(decision.Checked, "finding", "findings") + " in the scan. There is no baseline."
	}
	return fmt.Sprintf("%s in the scan, %d of them new. %d of the baseline are gone. The baseline is from %s.", count(decision.Checked, "finding", "findings"), decision.New, decision.Gone, decision.Baseline.CreatedAt.Format("2006-01-02 15:04 UTC"))
}

func count(number int, one, many string) string {
	if number == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", number, many)
}

func (decision Decision) text(writer io.Writer) error {
	var output strings.Builder
	line := func(format string, values ...any) {
		for index, value := range values {
			if text, isText := value.(string); isText {
				values[index] = plain(text)
			}
		}
		fmt.Fprintf(&output, format+"\n", values...)
	}
	line("%s", decision.Headline())
	line("%s", decision.numbers())
	if len(decision.Blocked) > 0 {
		title := "Blocked"
		if decision.Mode == Observe {
			title = "Would be blocked"
		}
		line("\n%s", title)
		for _, item := range decision.Blocked {
			line("  %-8s %s  %s", strings.ToUpper(item.Severity), item.Rule, item.Title)
			line("           %s", item.where())
			line("           Because: %s", strings.Join(item.Because, "; "))
			if item.Fix != "" {
				line("           Fix: %s", item.Fix)
			}
		}
	}
	if len(decision.Excepted) > 0 {
		line("\nLet through by an exception")
		for _, item := range decision.Excepted {
			line("  %-8s %s  %s  (%s)", strings.ToUpper(item.Severity), item.Rule, item.where(), strings.Join(item.Because, "; "))
		}
	}
	if len(decision.Gaps) > 0 {
		line("\nNot assessed")
		for _, gap := range decision.Gaps {
			line("  %s: %s", gap.Area, gap.Reason)
			if gap.Accepted != "" {
				line("           Accepted: %s", gap.Accepted)
			}
		}
	}
	if len(decision.Warnings) > 0 {
		line("\nWarnings")
		for _, warning := range decision.Warnings {
			line("  %s", warning)
		}
	}
	return write(writer, output.String())
}

func write(writer io.Writer, text string) error {
	if _, err := io.WriteString(writer, text); err != nil {
		return fmt.Errorf("write the decision: %w", err)
	}
	return nil
}

func (item Item) where() string {
	place := item.Object
	if item.Place != "" {
		place = item.Place
	}
	if item.New {
		place += " (new)"
	}
	return place
}

// plain removes control characters, because names come from the scanned objects
// and could change the look of a terminal.
func plain(text string) string {
	return strings.Map(func(character rune) rune {
		if unicode.IsControl(character) || unicode.Is(unicode.Bidi_Control, character) {
			return ' '
		}
		return character
	}, text)
}

// marked makes a text safe inside a Markdown table.
func marked(text string) string {
	var output strings.Builder
	for _, character := range plain(text) {
		switch character {
		case '&':
			output.WriteString("&amp;")
		case '<':
			output.WriteString("&lt;")
		case '>':
			output.WriteString("&gt;")
		case '@':
			// GitHub would tell the person or team with this name.
			output.WriteString("&#64;")
		case '\\', '`', '*', '_', '{', '}', '[', ']', '(', ')', '#', '!', '|', '~':
			output.WriteRune('\\')
			output.WriteRune(character)
		default:
			output.WriteRune(character)
		}
	}
	// A plain address would become a link.
	return strings.ReplaceAll(output.String(), "://", ":&#47;&#47;")
}

func (decision Decision) markdown(writer io.Writer) error {
	var output strings.Builder
	line := func(format string, values ...any) { fmt.Fprintf(&output, format+"\n", values...) }
	line("## KubeHunt gate\n\n**%s**\n\n%s", marked(decision.Headline()), marked(decision.numbers()))
	table := func(title string, items []Item, last string) {
		if len(items) == 0 {
			return
		}
		line("\n### %s\n\n| Severity | Rule | Finding | Where | %s |\n| --- | --- | --- | --- | --- |", title, last)
		for _, item := range items[:min(len(items), maxRows)] {
			line("| %s | %s | %s | %s | %s |", marked(item.Severity), marked(item.Rule), marked(item.Title), marked(item.where()), marked(strings.Join(item.Because, "; ")))
		}
		if len(items) > maxRows {
			line("\n%d more are in the JSON output.", len(items)-maxRows)
		}
	}
	title := "Blocked"
	if decision.Mode == Observe {
		title = "Would be blocked"
	}
	table(title, decision.Blocked, "Because")
	table("Let through by an exception", decision.Excepted, "Reason")
	if len(decision.Gaps) > 0 {
		line("\n### Not assessed\n\n| Area | Reason | Accepted |\n| --- | --- | --- |")
		for _, gap := range decision.Gaps[:min(len(decision.Gaps), maxRows)] {
			line("| %s | %s | %s |", marked(gap.Area), marked(gap.Reason), marked(gap.Accepted))
		}
		if len(decision.Gaps) > maxRows {
			line("\n%d more are in the JSON output.", len(decision.Gaps)-maxRows)
		}
	}
	if len(decision.Warnings) > 0 {
		line("\n### Warnings\n")
		for _, warning := range decision.Warnings {
			line("- %s", marked(warning))
		}
	}
	return write(writer, output.String())
}

// sarif has only what the gate blocks, so that code scanning shows nothing old.
func (decision Decision) sarif(writer io.Writer) error {
	root := ""
	if decision.result.Code != nil {
		root = decision.result.Code.Root
	}
	result, err := history.Result(decision.findings, root)
	if err != nil {
		return err
	}
	notices := []string{decision.Headline()}
	for _, gap := range decision.Gaps {
		if gap.Accepted == "" {
			notices = append(notices, "Not assessed: "+gap.Area+": "+gap.Reason)
		}
	}
	return machine.SARIF{Notices: slices.Concat(notices, decision.Warnings)}.Render(writer, result)
}
