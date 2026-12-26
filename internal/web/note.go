package web

import "strings"

// noteBlock is a heading, a paragraph, or a list. A note has no links and no
// HTML, so a shared dashboard cannot lead people to another site.
type noteBlock struct {
	Heading, Text string
	Items         []string
}

func noteBlocks(text string) []noteBlock {
	var blocks []noteBlock
	open := false // The last block takes the next line.
	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)
		heading, isHeading := strings.CutPrefix(line, "# ")
		item, isItem := strings.CutPrefix(line, "- ")
		last := len(blocks) - 1
		switch {
		case line == "":
			open = false
		case isHeading:
			blocks, open = append(blocks, noteBlock{Heading: heading}), false
		case isItem && open && blocks[last].Items != nil:
			blocks[last].Items = append(blocks[last].Items, item)
		case isItem:
			blocks, open = append(blocks, noteBlock{Items: []string{item}}), true
		case open && blocks[last].Items == nil:
			blocks[last].Text += " " + line
		default:
			blocks, open = append(blocks, noteBlock{Text: line}), true
		}
	}
	return blocks
}
