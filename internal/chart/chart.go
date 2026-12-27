// Package chart draws charts as SVG on the server. The page needs no inline
// style, so the content security policy can stay strict. Colors come from CSS
// classes, and the interface adds hover, zoom, and a table view.
package chart

import (
	"fmt"
	"html"
	"html/template"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// characterWidth is the average width of the 11 px chart font.
const characterWidth = 6.2

// svg collects elements. Every text and attribute from outside is escaped.
type svg struct{ strings.Builder }

func (svg *svg) add(format string, values ...any) {
	for index, value := range values {
		switch value := value.(type) {
		case string:
			values[index] = html.EscapeString(value)
		case float64:
			values[index] = short(value)
		}
	}
	fmt.Fprintf(&svg.Builder, format, values...)
}

// open starts a chart. The summary is what a screen reader says.
func open(kind string, width, height int, summary string) *svg {
	svg := &svg{}
	svg.add(`<svg class="chart chart-%s" viewBox="0 0 %d %d" width="%d" height="%d" role="img" aria-label="%s">`, kind, width, height, width, height, summary)
	return svg
}

func (svg *svg) done() template.HTML {
	svg.WriteString(`</svg>`)
	return template.HTML(svg.String()) // Every value was escaped by add.
}

func short(value float64) string {
	return strconv.FormatFloat(math.Round(value*10)/10, 'f', -1, 64)
}

// Compact shortens large numbers: 1,284 stays, 12,900 becomes 12.9K.
func Compact(value float64) string {
	size := math.Abs(value)
	switch {
	case size >= 1e6:
		return strings.TrimSuffix(strconv.FormatFloat(value/1e6, 'f', 1, 64), ".0") + "M"
	case size >= 1e4:
		return strings.TrimSuffix(strconv.FormatFloat(value/1e3, 'f', 1, 64), ".0") + "K"
	}
	return Exact(value)
}

// Exact writes a number with thousands separators and at most one decimal.
func Exact(value float64) string {
	digits := strconv.FormatFloat(math.Round(math.Abs(value)*10)/10, 'f', -1, 64)
	whole, fraction, decimal := strings.Cut(digits, ".")
	for position := len(whole) - 3; position > 0; position -= 3 {
		whole = whole[:position] + "," + whole[position:]
	}
	if decimal {
		whole += "." + fraction
	}
	if value < 0 && digits != "0" {
		whole = "-" + whole
	}
	return whole
}

// Clip shortens a text to a width in pixels. It returns "" if nothing fits.
func Clip(text string, width float64) string {
	fits := int(width / characterWidth)
	if utf8.RuneCountInString(text) <= fits {
		return text
	}
	if fits < 4 {
		return ""
	}
	return string([]rune(text)[:fits-1]) + "…"
}

// ticks returns clean steps from zero to at least the maximum.
func ticks(maximum float64, count int, whole bool) []float64 {
	if maximum <= 0 {
		maximum = 1
	}
	rough := maximum / float64(count)
	magnitude := math.Pow(10, math.Floor(math.Log10(rough)))
	step := magnitude * 10
	for _, factor := range []float64{1, 2, 2.5, 5} {
		if factor*magnitude >= rough {
			step = factor * magnitude
			break
		}
	}
	if whole {
		step = math.Max(1, math.Ceil(step))
	}
	result := []float64{0}
	for value := step; ; value += step {
		result = append(result, value)
		if value >= maximum {
			return result
		}
	}
}

// Color returns the CSS class of the fill for a name. Severities keep their
// color everywhere. Other names get the next color in a fixed order.
func Color(name string, position int) string {
	switch name {
	case "critical", "high", "medium", "low", "info", "unknown":
		return "color-" + name
	case "Other":
		return "color-other"
	}
	if position >= 8 {
		return "color-other"
	}
	return "color-" + strconv.Itoa(position+1)
}

// Line is one series over time. A nil point is unknown.
type Line struct {
	Name   string
	Color  string
	Points []*float64
}

// Band is the usual range of a point.
type Band struct{ Low, High float64 }

// Time describes a chart over time.
type Time struct {
	Width, Height int
	Summary       string
	// Display is "line", "area", or "bars". Areas and bars are stacked.
	Display string
	Lines   []Line
	// Starts holds the start of each step, and Hourly the kind of labels.
	Starts []time.Time
	Hourly bool
	// Measured is false for steps without a scan. Partial marks a last step that
	// has not ended.
	Measured []bool
	Partial  bool
	Whole    bool
	Suffix   string
	// Bands is the usual range of the first line, and Marked its unusual points.
	Bands  []*Band
	Marked []bool
	// Changes is the number of cluster changes in each step.
	Changes []int
	// Notes says what is special about a step, such as a new way to count.
	Notes []string
	// Ahead continues the first line with an estimate.
	Ahead []Band
	// Links holds the page behind each segment of a bar chart.
	Links [][]string
	// Maximum is a fixed end of the axis, such as 100 for a percentage.
	Maximum float64
}

const (
	marginTop    = 10
	marginBottom = 22
	marginRight  = 12
)

// Timeline draws values over time.
func Timeline(chart Time) template.HTML {
	steps := len(chart.Starts)
	stacked := chart.Display == "area" || chart.Display == "bars"
	tops := make([]float64, steps)
	maximum := 0.0
	for _, line := range chart.Lines {
		for step, point := range line.Points {
			if point == nil {
				continue
			}
			if stacked {
				tops[step] += *point
			} else {
				tops[step] = math.Max(tops[step], *point)
			}
			maximum = math.Max(maximum, tops[step])
		}
	}
	for _, band := range chart.Bands {
		if band != nil {
			maximum = math.Max(maximum, band.High)
		}
	}
	for _, band := range chart.Ahead {
		maximum = math.Max(maximum, band.High)
	}
	marks := ticks(maximum, max(2, (chart.Height-marginTop-marginBottom)/44), chart.Whole)
	if chart.Maximum > 0 {
		marks = []float64{0, chart.Maximum / 4, chart.Maximum / 2, chart.Maximum * 3 / 4, chart.Maximum}
	}
	top := marks[len(marks)-1]
	left := 0.0
	for _, mark := range marks {
		left = math.Max(left, float64(len(Compact(mark)+chart.Suffix))*characterWidth)
	}
	left += 10
	bottom, right := float64(chart.Height-marginBottom), float64(chart.Width-marginRight)
	columns := steps + len(chart.Ahead)
	slot := (right - left) / float64(max(columns, 1))
	x := func(step int) float64 { return left + (float64(step)+0.5)*slot }
	y := func(value float64) float64 {
		return bottom - (bottom-marginTop)*math.Min(value, top)/top
	}

	svg := open("time", chart.Width, chart.Height, chart.Summary)
	for _, mark := range marks {
		svg.add(`<line class="grid-line" x1="%v" x2="%v" y1="%v" y2="%v"/>`, left, right, y(mark), y(mark))
		svg.add(`<text class="axis" x="%v" y="%v" text-anchor="end">%s</text>`, left-6, y(mark)+4, Compact(mark)+chart.Suffix)
	}
	timeLabels(svg, chart, x, bottom, left, right)

	if len(chart.Bands) == steps && steps > 0 {
		svg.band(chart.Bands, x, y)
	}
	base := make([]float64, steps)
	thickness := math.Min(24, slot*0.7)
	for index, line := range chart.Lines {
		svg.add(`<g class="series %s" data-series="%d">`, line.Color, index)
		switch chart.Display {
		case "bars":
			for step, point := range line.Points {
				if point == nil || *point <= 0 {
					continue
				}
				low, high := y(base[step]), y(base[step]+*point)
				base[step] += *point
				last := true
				for _, above := range chart.Lines[index+1:] {
					last = last && (above.Points[step] == nil || *above.Points[step] <= 0)
				}
				link := ""
				if len(chart.Links) > index && len(chart.Links[index]) > step {
					link = chart.Links[index][step]
				}
				if link != "" {
					svg.add(`<a href="%s" aria-label="%s" tabindex="-1">`, link, fmt.Sprintf("%s, %s: %s", line.Name, stamp(chart.Starts[step], chart.Hourly), Exact(*point)))
				}
				gap := 2.0
				if low-high < 4 || base[step] == *point {
					gap = 0
				}
				svg.column(x(step)-thickness/2, high, thickness, math.Max(low-high-gap, 1), last)
				if link != "" {
					svg.WriteString(`</a>`)
				}
			}
		case "area":
			svg.area(line.Points, base, x, y)
		default:
			svg.path(line.Points, chart, x, y)
			if len(chart.Lines) == 1 && steps <= 31 || len(line.Points) == 1 {
				svg.dots(line.Points, chart.Measured, x, y)
			}
		}
		svg.WriteString(`</g>`)
	}
	if len(chart.Ahead) > 0 && len(chart.Lines) > 0 {
		svg.ahead(chart, steps, x, y)
	}
	for step, marked := range chart.Marked {
		if marked && len(chart.Lines) > 0 && chart.Lines[0].Points[step] != nil {
			svg.add(`<circle class="unusual" cx="%v" cy="%v" r="6"/>`, x(step), y(*chart.Lines[0].Points[step]))
		}
	}
	for step, note := range chart.Notes {
		if note != "" {
			svg.add(`<g class="note"><title>%s</title><line x1="%v" x2="%v" y1="%d" y2="%v"/><circle cx="%v" cy="%d" r="4"/></g>`, note, x(step), x(step), marginTop, bottom, x(step), marginTop)
		}
	}
	for step, count := range chart.Changes {
		if count > 0 {
			svg.add(`<path class="change-mark" d="M%v %vl4 -6h-8z"><title>%s</title></path>`, x(step), bottom, plural(count, "cluster change"))
		}
	}
	svg.WriteString(`<line class="crosshair" hidden=""/>`)
	return svg.data(chart, x, left, right, bottom)
}

// data writes the positions that the page script needs for the crosshair.
func (svg *svg) data(chart Time, x func(int) float64, left, right, bottom float64) template.HTML {
	positions, starts := make([]string, len(chart.Starts)), make([]string, len(chart.Starts))
	for step := range chart.Starts {
		positions[step], starts[step] = short(x(step)), chart.Starts[step].UTC().Format(time.RFC3339)
	}
	drawn := svg.String()
	attributes := fmt.Sprintf(` data-x="%s" data-starts="%s" data-plot="%s %d %s %s"`, strings.Join(positions, " "), strings.Join(starts, " "), short(left), marginTop, short(right), short(bottom))
	return template.HTML(strings.Replace(drawn, "<svg", "<svg"+attributes, 1) + `</svg>`)
}

func plural(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(count) + " " + noun + "s"
}

func stamp(at time.Time, hourly bool) string {
	if hourly {
		return at.Format("2 Jan 15:04")
	}
	return at.Format("2 Jan 2006")
}

func timeLabels(svg *svg, chart Time, x func(int) float64, bottom, left, right float64) {
	layout, width := "2 Jan", 44.0
	if chart.Hourly {
		layout = "15:04"
	}
	if len(chart.Starts) < 2 {
		for step, start := range chart.Starts {
			svg.add(`<text class="axis" x="%v" y="%v" text-anchor="middle">%s</text>`, x(step), bottom+16, start.Format(layout))
		}
		return
	}
	every := int(math.Ceil((width + 16) / (x(1) - x(0))))
	for _, nice := range []int{1, 2, 3, 4, 6, 7, 14, 28} {
		if nice >= every {
			every = nice
			break
		}
	}
	for step := (len(chart.Starts) - 1) % every; step < len(chart.Starts); step += every {
		if x(step)-width/2 < left-10 || x(step)+width/2 > right+marginRight {
			continue
		}
		svg.add(`<text class="axis" x="%v" y="%v" text-anchor="middle">%s</text>`, x(step), bottom+16, chart.Starts[step].Format(layout))
	}
}

// column draws a bar with a rounded top.
func (svg *svg) column(x, y, width, height float64, rounded bool) {
	radius := math.Min(4, math.Min(width/2, height))
	if !rounded {
		radius = 0
	}
	svg.add(`<path class="fill" d="M%v %vv%va%v %v 0 0 1 %v %vh%va%v %v 0 0 1 %v %vv%vz"/>`, x, y+height, -(height - radius), radius, radius, radius, -radius, width-2*radius, radius, radius, radius, radius, height-radius)
}

func (svg *svg) area(points []*float64, base []float64, x func(int) float64, y func(float64) float64) {
	start := -1
	flush := func(end int) {
		if start < 0 {
			return
		}
		var upper, lower strings.Builder
		for step := start; step < end; step++ {
			command := "L"
			if step == start {
				command = "M"
			}
			fmt.Fprintf(&upper, "%s%s %s", command, short(x(step)), short(y(base[step])))
		}
		for step := end - 1; step >= start; step-- {
			fmt.Fprintf(&lower, "L%s %s", short(x(step)), short(y(base[step]-*points[step])))
		}
		if end-start == 1 {
			svg.add(`<circle class="dot" cx="%v" cy="%v" r="4"/>`, x(start), y(base[start]))
		}
		svg.add(`<path class="wash" d="%s"/><path class="stroke" d="%s"/>`, upper.String()+lower.String()+"Z", upper.String())
		start = -1
	}
	for step, point := range points {
		if point == nil {
			flush(step)
			continue
		}
		base[step] += *point
		if start < 0 {
			start = step
		}
	}
	flush(len(points))
}

// path draws a line. Parts without a scan and the running step are dashed.
func (svg *svg) path(points []*float64, chart Time, x func(int) float64, y func(float64) float64) {
	var solid, dashed strings.Builder
	previous := -1
	for step, point := range points {
		if point == nil {
			previous = -1
			continue
		}
		if previous >= 0 {
			uncertain := len(chart.Measured) > step && !chart.Measured[step] || chart.Partial && step == len(points)-1
			target := &solid
			if uncertain {
				target = &dashed
			}
			fmt.Fprintf(target, "M%s %sL%s %s", short(x(previous)), short(y(*points[previous])), short(x(step)), short(y(*point)))
		}
		previous = step
	}
	if solid.Len() > 0 {
		svg.add(`<path class="stroke" d="%s"/>`, solid.String())
	}
	if dashed.Len() > 0 {
		svg.add(`<path class="stroke dashed" d="%s"/>`, dashed.String())
	}
}

func (svg *svg) dots(points []*float64, measured []bool, x func(int) float64, y func(float64) float64) {
	for step, point := range points {
		if point != nil && (len(measured) <= step || measured[step]) {
			svg.add(`<circle class="dot" cx="%v" cy="%v" r="4"/>`, x(step), y(*point))
		}
	}
}

func (svg *svg) band(bands []*Band, x func(int) float64, y func(float64) float64) {
	var upper []string
	var lower []string
	flush := func() {
		if len(upper) > 1 {
			slices.Reverse(lower)
			svg.add(`<path class="usual" d="%s"/>`, "M"+strings.Join(append(upper, lower...), "L")+"Z")
		}
		upper, lower = nil, nil
	}
	for step, band := range bands {
		if band == nil {
			flush()
			continue
		}
		upper = append(upper, short(x(step))+" "+short(y(band.High)))
		lower = append(lower, short(x(step))+" "+short(y(band.Low)))
	}
	flush()
}

func (svg *svg) ahead(chart Time, steps int, x func(int) float64, y func(float64) float64) {
	points := chart.Lines[0].Points
	last := len(points) - 1
	for last >= 0 && points[last] == nil {
		last--
	}
	if last < 0 {
		return
	}
	line := "M" + short(x(last)) + " " + short(y(*points[last]))
	upper, lower := []string{short(x(last)) + " " + short(y(*points[last]))}, []string{}
	for index, band := range chart.Ahead {
		position := short(x(steps + index))
		line += "L" + position + " " + short(y((band.Low+band.High)/2))
		upper, lower = append(upper, position+" "+short(y(band.High))), append(lower, position+" "+short(y(band.Low)))
	}
	slices.Reverse(lower)
	svg.add(`<g class="%s"><path class="usual" d="%s"/><path class="stroke dashed" d="%s"/></g>`, chart.Lines[0].Color, "M"+strings.Join(append(upper, lower...), "L")+"Z", line)
}

// Spark is the small trend behind a single value.
func Spark(points []*float64, width, height int) template.HTML {
	low, high, known := math.Inf(1), math.Inf(-1), 0
	for _, point := range points {
		if point != nil {
			low, high = math.Min(low, *point), math.Max(high, *point)
			known++
		}
	}
	if known < 2 {
		return ""
	}
	if high == low {
		high++
		low--
	}
	svg := &svg{}
	svg.add(`<svg class="spark" viewBox="0 0 %d %d" preserveAspectRatio="none" aria-hidden="true">`, width, height)
	x := func(step int) float64 { return 2 + float64(step)*float64(width-4)/float64(len(points)-1) }
	y := func(value float64) float64 { return 3 + (high-value)/(high-low)*float64(height-6) }
	line, area, started := "", "", -1
	for step, point := range points {
		if point == nil {
			continue
		}
		command := "L"
		if started < 0 {
			command, started = "M", step
		}
		line += command + short(x(step)) + " " + short(y(*point))
	}
	area = line + "V" + strconv.Itoa(height) + "H" + short(x(started)) + "Z"
	svg.add(`<path class="wash" d="%s"/><path class="stroke" d="%s"/>`, area, line)
	return svg.done()
}

var anchors = regexp.MustCompile(`</?a\b[^>]*>`)

// Plain leaves out the links, because they only work inside the console.
func Plain(chart template.HTML) template.HTML {
	return template.HTML(anchors.ReplaceAllString(string(chart), ""))
}

// Standalone turns a chart into a file of its own.
func Standalone(chart template.HTML, style string) []byte {
	drawn := string(Plain(chart))
	drawn = strings.Replace(drawn, "<svg ", `<svg xmlns="http://www.w3.org/2000/svg" `, 1)
	end := strings.Index(drawn, ">") + 1
	return []byte(drawn[:end] + "<style><![CDATA[" + style + "]]></style>" + drawn[end:] + "\n")
}
