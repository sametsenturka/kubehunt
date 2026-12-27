package connect

import (
	"cmp"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	// listedFindings limits the list in a ticket for one cause.
	listedFindings = 20
	maxTitle       = 200
)

// block is a part of a ticket. Each system has its own way to write it.
type block struct {
	heading string
	text    string
	items   []item
}

type item struct{ text, link string }

func title(record Record, count int) string {
	text := fmt.Sprintf("[%s] %s: %s", severityNames[severityIDs[record.Working]], strings.Join(strings.Fields(record.Title), " "), record.Object)
	if count > 1 {
		text += fmt.Sprintf(" and %d more", count-1)
	}
	return shorten(text, maxTitle)
}

// describe writes what a ticket is about. The first record leads, and the
// others have the same cause.
func describe(records []Record) []block {
	first := records[0]
	blocks := []block{{heading: "What KubeHunt found", text: cmp.Or(first.Description, first.Title)}}
	facts := []item{{text: "Severity: " + severityNames[severityIDs[first.Working]]}, {text: fmt.Sprintf("Risk: %d of 100", first.Risk)}, {text: "Cluster: " + first.Cluster}}
	for _, fact := range []struct{ name, value string }{
		{"Namespace", first.Namespace}, {"Team", first.Team}, {"Rule", first.Rule}, {"Image", first.Image}, {"Package", strings.TrimSpace(first.Package + " " + first.Installed)}, {"Fixed in", first.Fixed},
	} {
		if fact.value != "" {
			facts = append(facts, item{text: fact.name + ": " + fact.value})
		}
	}
	if first.Exploited {
		facts = append(facts, item{text: "Attackers use this vulnerability already (CISA KEV)."})
	}
	if first.Exposed {
		facts = append(facts, item{text: "The object can be reached from outside the cluster."})
	}
	blocks = append(blocks, block{items: facts})
	affected := block{heading: "Affected objects"}
	for index, record := range records {
		if index == listedFindings {
			affected.items = append(affected.items, item{text: fmt.Sprintf("%d more, see KubeHunt", len(records)-index)})
			break
		}
		affected.items = append(affected.items, item{record.Object, record.URL})
	}
	blocks = append(blocks, affected)
	if first.Remediation != "" {
		blocks = append(blocks, block{heading: "How to fix it", text: first.Remediation})
	}
	if len(first.Evidence) > 0 {
		proof := block{heading: "Evidence"}
		for _, evidence := range first.Evidence {
			proof.items = append(proof.items, item{text: strings.TrimPrefix(cmp.Or(evidence.Message, evidence.Field+" = "+evidence.Value), " = ")})
		}
		blocks = append(blocks, proof)
	}
	return append(blocks, block{text: "KubeHunt opened this ticket and writes here when a scan shows a change. Closing the ticket does not resolve the finding: KubeHunt marks the work as done, and the next scan checks it."})
}

func resolvedNote(at time.Time) []block {
	return []block{{text: "KubeHunt no longer finds this. The scan of " + at.UTC().Format("2006-01-02 15:04 UTC") + " or an earlier one proved that the problem is gone."}}
}

func returnedNote(records []Record) []block {
	blocks := []block{{text: "KubeHunt still finds this, so the problem is not fixed or it came back."}}
	affected := block{heading: "Affected objects"}
	for _, record := range records {
		if record.State != store.StateResolved && len(affected.items) < listedFindings {
			affected.items = append(affected.items, item{record.Object, record.URL})
		}
	}
	return append(blocks, affected)
}

// plain writes text for ServiceNow. The word [code] would switch to HTML there.
func plain(blocks []block) string {
	var output strings.Builder
	for _, block := range blocks {
		if block.heading != "" {
			output.WriteString(block.heading + "\n")
		}
		if block.text != "" {
			output.WriteString(block.text + "\n")
		}
		for _, item := range block.items {
			output.WriteString("- " + strings.TrimSpace(item.text+" "+item.link) + "\n")
		}
		output.WriteString("\n")
	}
	return codeTag.ReplaceAllString(strings.TrimSpace(output.String()), "($1)")
}

var (
	codeTag = regexp.MustCompile(`(?i)\[(/?code)\]`)
	// The names in a cluster are not from KubeHunt. They must not become markup,
	// mention a person, or refer to another issue.
	markdownText = strings.NewReplacer("\\", "\\\\", "`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "<", "&lt;", ">", "&gt;", "&", "&amp;", "#", "\\#", "~", "\\~", "|", "\\|", "!", "\\!", "@", "@\u200b", "://", ":\u200b//", "\r", "", "\n", " ")
)

func markdown(blocks []block) string {
	var output strings.Builder
	for _, block := range blocks {
		if block.heading != "" {
			output.WriteString("### " + block.heading + "\n\n")
		}
		if block.text != "" {
			for _, paragraph := range strings.Split(block.text, "\n") {
				if paragraph = strings.TrimSpace(paragraph); paragraph != "" {
					output.WriteString(markdownText.Replace(paragraph) + "\n\n")
				}
			}
		}
		for _, item := range block.items {
			text := markdownText.Replace(item.text)
			if item.link != "" {
				text = "[" + text + "](" + item.link + ")"
			}
			output.WriteString("- " + text + "\n")
		}
		if len(block.items) > 0 {
			output.WriteString("\n")
		}
	}
	return strings.TrimSpace(output.String())
}

// adf writes the document format of Jira.
func adf(blocks []block) object {
	text := func(text, link string) object {
		node := object{"type": "text", "text": text}
		if link != "" {
			node["marks"] = []object{{"type": "link", "attrs": object{"href": link}}}
		}
		return node
	}
	paragraph := func(node object) object { return object{"type": "paragraph", "content": []object{node}} }
	var content []object
	for _, block := range blocks {
		if block.heading != "" {
			content = append(content, object{"type": "heading", "attrs": object{"level": 3}, "content": []object{text(block.heading, "")}})
		}
		for _, part := range strings.Split(block.text, "\n") {
			if part = strings.TrimSpace(part); part != "" { // Jira refuses an empty text.
				content = append(content, paragraph(text(part, "")))
			}
		}
		var items []object
		for _, item := range block.items {
			if item.text != "" {
				items = append(items, object{"type": "listItem", "content": []object{paragraph(text(item.text, item.link))}})
			}
		}
		if len(items) > 0 {
			content = append(content, object{"type": "bulletList", "content": items})
		}
	}
	return object{"type": "doc", "version": 1, "content": content}
}

func urgent(severity string) string {
	switch severity {
	case string(domain.SeverityCritical), string(domain.SeverityHigh):
		return "1"
	case string(domain.SeverityMedium):
		return "2"
	}
	return "3"
}
