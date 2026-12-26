package chart

import (
	"cmp"
	"fmt"
	"html/template"
	"math"
	"slices"
)

// Part is one named amount.
type Part struct {
	Name  string
	Value float64
	Color string
	Link  string
}

// Treemap draws parts of a whole as areas. The parts must be sorted, the
// largest first.
func Treemap(width, height int, summary string, parts []Part) template.HTML {
	svg := open("treemap", width, height, summary)
	total := 0.0
	for _, part := range parts {
		total += part.Value
	}
	if total <= 0 {
		return svg.done()
	}
	area := float64(width*height) / total
	left, top, across, down := 0.0, 0.0, float64(width), float64(height)
	for start := 0; start < len(parts) && parts[start].Value > 0; {
		// Fill the shorter side with as many parts as keep the shapes square.
		side := math.Min(across, down)
		end, sum := start+1, parts[start].Value
		for end < len(parts) && parts[end].Value > 0 && ratio(parts[start:end+1], sum+parts[end].Value, side, area) <= ratio(parts[start:end], sum, side, area) {
			sum += parts[end].Value
			end++
		}
		thickness := sum * area / side
		offset := 0.0
		for _, part := range parts[start:end] {
			length := part.Value * area / thickness
			if across >= down {
				svg.tile(part, total, left, top+offset, thickness, length)
			} else {
				svg.tile(part, total, left+offset, top, length, thickness)
			}
			offset += length
		}
		if across >= down {
			left, across = left+thickness, across-thickness
		} else {
			top, down = top+thickness, down-thickness
		}
		start = end
	}
	return svg.done()
}

// ratio is the worst shape in a row of tiles. A square has the ratio 1.
func ratio(parts []Part, sum, side, area float64) float64 {
	thickness, worst := sum*area/side, 0.0
	for _, part := range parts {
		length := part.Value * area / thickness
		worst = math.Max(worst, math.Max(thickness/length, length/thickness))
	}
	return worst
}

func (svg *svg) tile(part Part, total, x, y, width, height float64) {
	label := fmt.Sprintf("%s: %s, %s%%", part.Name, Exact(part.Value), short(part.Value*100/total))
	if part.Link != "" {
		svg.add(`<a href="%s" aria-label="%s">`, part.Link, label)
	}
	svg.add(`<g class="tile-mark %s"><title>%s</title>`, part.Color, label)
	svg.add(`<rect class="fill" x="%v" y="%v" width="%v" height="%v" rx="3"/>`, x+1, y+1, math.Max(width-2, 0.5), math.Max(height-2, 0.5))
	if name := Clip(part.Name, width-16); name != "" && height >= 40 {
		svg.add(`<text class="tile-name" x="%v" y="%v">%s</text>`, x+8, y+18, name)
		svg.add(`<text class="tile-value" x="%v" y="%v">%s</text>`, x+8, y+34, Exact(part.Value))
	} else if value := Exact(part.Value); height >= 20 && width >= float64(len(value))*characterWidth+12 {
		svg.add(`<text class="tile-value" x="%v" y="%v">%s</text>`, x+6, y+15, value)
	}
	svg.WriteString(`</g>`)
	if part.Link != "" {
		svg.WriteString(`</a>`)
	}
}

// Flow is an amount between two named steps. The columns are numbered from 0.
type Flow struct {
	Column   int
	From, To string
	Value    float64
	Link     string
}

type flowNode struct {
	name          string
	column        int
	value         float64
	x, y, height  float64
	in, out       float64
	position      int
	incoming, sum float64
}

// Sankey draws how an amount divides over several steps.
func Sankey(width, height int, summary string, titles []string, flows []Flow, color func(column int, name string, position int) string) template.HTML {
	svg := open("sankey", width, height, summary)
	nodes := map[string]*flowNode{}
	columns := make([][]*flowNode, len(titles))
	node := func(column int, name string) *flowNode {
		key := fmt.Sprintf("%d\x00%s", column, name)
		if nodes[key] == nil {
			nodes[key] = &flowNode{name: name, column: column, position: len(columns[column])}
			columns[column] = append(columns[column], nodes[key])
		}
		return nodes[key]
	}
	for _, flow := range flows {
		from, to := node(flow.Column, flow.From), node(flow.Column+1, flow.To)
		from.sum += flow.Value
		to.incoming += flow.Value
	}
	const (
		thickness = 12.0
		header    = 22.0
		gap       = 10.0
	)
	scale := math.Inf(1)
	for _, column := range columns {
		total := 0.0
		for _, item := range column {
			item.value = math.Max(item.sum, item.incoming)
			total += item.value
		}
		if total > 0 {
			scale = math.Min(scale, (float64(height)-header-gap*float64(len(column)-1))/total)
		}
	}
	if math.IsInf(scale, 1) || scale <= 0 {
		return svg.done()
	}
	space := (float64(width) - thickness) / float64(max(len(titles)-1, 1))
	for index, column := range columns {
		x, y := float64(index)*space, header
		anchor, offset := "start", 0.0
		if index == len(columns)-1 {
			anchor, offset = "end", thickness
		}
		svg.add(`<text class="axis" x="%v" y="12" text-anchor="%s">%s</text>`, x+offset, anchor, titles[index])
		for _, item := range column {
			item.x, item.y, item.height = x, y, math.Max(item.value*scale, 1)
			y += item.height + gap
		}
	}
	for _, flow := range flows {
		from, to := node(flow.Column, flow.From), node(flow.Column+1, flow.To)
		size := flow.Value * scale
		left, right := from.x+thickness, to.x
		start, end := from.y+from.out+size/2, to.y+to.in+size/2
		from.out, to.in = from.out+size, to.in+size
		middle := (left + right) / 2
		label := fmt.Sprintf("%s to %s: %s", flow.From, flow.To, Exact(flow.Value))
		if flow.Link != "" {
			svg.add(`<a href="%s" aria-label="%s">`, flow.Link, label)
		}
		svg.add(`<path class="flow %s" stroke-width="%v" d="M%v %vC%v %v %v %v %v %v"><title>%s</title></path>`, color(flow.Column, flow.From, from.position), math.Max(size, 1), left, start, middle, start, middle, end, right, end, label)
		if flow.Link != "" {
			svg.WriteString(`</a>`)
		}
	}
	for index, column := range columns {
		for _, item := range column {
			svg.add(`<rect class="fill %s" x="%v" y="%v" width="%v" height="%v" rx="2"><title>%s</title></rect>`, color(index, item.name, item.position), item.x, item.y, thickness, item.height, item.name+": "+Exact(item.value))
			if item.height < 11 {
				continue
			}
			x, anchor := item.x+thickness+6, "start"
			if index == len(columns)-1 {
				x, anchor = item.x-6, "end"
			}
			svg.add(`<text class="node-name" x="%v" y="%v" text-anchor="%s">%s</text>`, x, item.y+item.height/2+4, anchor, Clip(item.name+"  "+Exact(item.value), space*0.6))
		}
	}
	return svg.done()
}

// Dot is one point of a scatter chart.
type Dot struct {
	Name string
	X, Y float64
	Link string
}

// Scatter draws two measurements of the same things.
func Scatter(width, height int, summary, horizontal, vertical string, dots []Dot) template.HTML {
	svg := open("scatter", width, height, summary)
	maximumX, maximumY := 0.0, 0.0
	for _, dot := range dots {
		maximumX, maximumY = math.Max(maximumX, dot.X), math.Max(maximumY, dot.Y)
	}
	across, up := ticks(maximumX, max(2, width/110), true), ticks(maximumY, max(2, height/60), true)
	left, right := float64(len(Compact(up[len(up)-1])))*characterWidth+12, float64(width)-14
	top, bottom := 22.0, float64(height)-38
	x := func(value float64) float64 { return left + (right-left)*value/across[len(across)-1] }
	y := func(value float64) float64 { return bottom - (bottom-top)*value/up[len(up)-1] }
	svg.add(`<text class="axis" x="0" y="11">%s</text>`, vertical)
	for _, mark := range up {
		svg.add(`<line class="grid-line" x1="%v" x2="%v" y1="%v" y2="%v"/><text class="axis" x="%v" y="%v" text-anchor="end">%s</text>`, left, right, y(mark), y(mark), left-6, y(mark)+4, Compact(mark))
	}
	for _, mark := range across {
		svg.add(`<text class="axis" x="%v" y="%v" text-anchor="middle">%s</text>`, x(mark), bottom+15, Compact(mark))
	}
	svg.add(`<text class="axis" x="%v" y="%d" text-anchor="end">%s</text>`, right, height-6, horizontal)
	ordered := slices.SortedStableFunc(slices.Values(dots), func(left, right Dot) int { return cmp.Compare(right.X*right.Y, left.X*left.Y) })
	for index, dot := range ordered {
		label := fmt.Sprintf("%s: %s %s, %s %s", dot.Name, horizontal, Exact(dot.X), vertical, Exact(dot.Y))
		svg.add(`<a href="%s" aria-label="%s"><g class="color-1"><title>%s</title><circle class="hit" cx="%v" cy="%v" r="12"/><circle class="dot" cx="%v" cy="%v" r="5"/></g></a>`, dot.Link, label, label, x(dot.X), y(dot.Y), x(dot.X), y(dot.Y))
		if index < 3 && x(dot.X)+10+float64(len(dot.Name))*characterWidth < right {
			svg.add(`<text class="node-name" x="%v" y="%v">%s</text>`, x(dot.X)+10, y(dot.Y)+4, dot.Name)
		}
	}
	return svg.done()
}

// Gauge draws a value on a scale up to a maximum, with a goal.
func Gauge(width, height int, summary, value string, share float64, goal *float64, state string) template.HTML {
	svg := open("gauge", width, height, summary)
	centerX, centerY := float64(width)/2, float64(height)-14
	radius := math.Max(20, math.Min(float64(width)/2-14, centerY-12))
	point := func(share, radius float64) (float64, float64) {
		angle := math.Pi * (1 - math.Max(0, math.Min(share, 1)))
		return centerX + radius*math.Cos(angle), centerY - radius*math.Sin(angle)
	}
	arc := func(class string, share float64) {
		startX, startY := point(0, radius)
		endX, endY := point(share, radius)
		svg.add(`<path class="%s" d="M%v %vA%v %v 0 0 1 %v %v"/>`, class, startX, startY, radius, radius, endX, endY)
	}
	arc("gauge-track", 1)
	if share > 0 {
		arc("gauge-value state-"+state, share)
	}
	if goal != nil {
		innerX, innerY := point(*goal, radius-11)
		outerX, outerY := point(*goal, radius+11)
		svg.add(`<line class="gauge-goal" x1="%v" y1="%v" x2="%v" y2="%v"/>`, innerX, innerY, outerX, outerY)
	}
	svg.add(`<text class="gauge-text" x="%v" y="%v" text-anchor="middle">%s</text>`, centerX, centerY-4, value)
	return svg.done()
}
