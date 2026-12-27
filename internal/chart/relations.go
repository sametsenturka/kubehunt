package chart

import (
	"html/template"
	"math"
)

// Node is a box of a diagram.
type Node struct{ Name, Kind, Link string }

const (
	nodeHeight = 38
	nodeGap    = 10
)

// Relations draws one thing in the middle, what leads to it on the left, and
// what it leads to on the right.
func Relations(width int, summary string, middle Node, before, after []Node) template.HTML {
	rows := max(len(before), len(after), 1)
	height := rows*(nodeHeight+nodeGap) - nodeGap + 4
	svg := open("relations", width, height, summary)
	// Both sides take a part only if they have boxes.
	columns := 1
	for _, side := range [][]Node{before, after} {
		if len(side) > 0 {
			columns++
		}
	}
	space := 56.0
	box := math.Min((float64(width)-space*float64(columns-1))/float64(columns), 320)
	center := (float64(width) - box) / 2
	switch {
	case len(before) == 0 && len(after) > 0:
		center = 0
	case len(after) == 0 && len(before) > 0:
		center = float64(width) - box
	}
	middleY := (float64(height) - nodeHeight) / 2
	draw := func(nodes []Node, x, from, to float64, incoming bool) {
		top := (float64(height) - float64(len(nodes)*(nodeHeight+nodeGap)-nodeGap)) / 2
		for index, node := range nodes {
			y := top + float64(index*(nodeHeight+nodeGap))
			startY, endY := middleY+nodeHeight/2, y+nodeHeight/2
			if incoming {
				startY, endY = endY, startY
			}
			bend := (from + to) / 2
			svg.add(`<path class="relation" d="M%v %vC%v %v %v %v %v %v"/>`, from, startY, bend, startY, bend, endY, to-5, endY)
			svg.add(`<path class="relation-end" d="M%v %vl-6 -4v8z"/>`, to, endY)
			svg.node(node, x, y, box, "")
		}
	}
	draw(before, 0, box, center, true)
	draw(after, float64(width)-box, center+box, float64(width)-box, false)
	svg.node(middle, center, middleY, box, " middle")
	return svg.done()
}

func (svg *svg) node(node Node, x, y, width float64, class string) {
	if node.Link != "" {
		svg.add(`<a href="%s" aria-label="%s">`, node.Link, node.Kind+" "+node.Name)
	}
	svg.add(`<g class="relation-node%s"><title>%s</title>`, class, node.Kind+" "+node.Name)
	svg.add(`<rect x="%v" y="%v" width="%v" height="%d" rx="6"/>`, x+0.5, y+0.5, width-1, nodeHeight-1)
	svg.add(`<text x="%v" y="%v">%s</text><text class="node-name" x="%v" y="%v">%s</text>`, x+10, y+15, Clip(node.Kind, width-20), x+10, y+30, Clip(node.Name, width-20))
	svg.WriteString(`</g>`)
	if node.Link != "" {
		svg.WriteString(`</a>`)
	}
}
