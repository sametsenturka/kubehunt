package chart

import (
	"encoding/xml"
	"errors"
	"html/template"
	"io"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

// elements parses a chart. Broken markup or escaping makes it fail.
func elements(t *testing.T, drawing template.HTML) []xml.StartElement {
	t.Helper()
	decoder := xml.NewDecoder(strings.NewReader(string(drawing)))
	var result []xml.StartElement
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return result
		}
		if err != nil {
			t.Fatalf("%v in %s", err, drawing)
		}
		if element, ok := token.(xml.StartElement); ok {
			for _, attribute := range element.Attr {
				if attribute.Name.Local == "style" || strings.HasPrefix(attribute.Name.Local, "on") {
					t.Errorf("<%s> has the attribute %s", element.Name.Local, attribute.Name.Local)
				}
				if strings.Contains(attribute.Value, "NaN") || strings.Contains(attribute.Value, "Inf") {
					t.Errorf("<%s> has %s=%q", element.Name.Local, attribute.Name.Local, attribute.Value)
				}
			}
			if element.Name.Local == "script" || element.Name.Local == "b" {
				t.Errorf("a name became the element <%s>", element.Name.Local)
			}
			result = append(result, element)
		}
	}
}

func number(t *testing.T, element xml.StartElement, name string) float64 {
	t.Helper()
	for _, attribute := range element.Attr {
		if attribute.Name.Local == name {
			value, err := strconv.ParseFloat(attribute.Value, 64)
			if err != nil {
				t.Fatal(err)
			}
			return value
		}
	}
	return math.NaN()
}

func values(numbers ...float64) []*float64 {
	result := make([]*float64, len(numbers))
	for index := range numbers {
		if numbers[index] >= 0 {
			result[index] = &numbers[index]
		}
	}
	return result
}

const hostile = `<script>alert("x")</script><b>'&`

func TestChartsAreValidForAnyData(t *testing.T) {
	starts := func(count int) []time.Time {
		result := make([]time.Time, count)
		for index := range result {
			result[index] = time.Date(2026, 3, 1+index, 0, 0, 0, 0, time.UTC)
		}
		return result
	}
	for _, display := range []string{"line", "area", "bars"} {
		for name, points := range map[string][]*float64{"none": {}, "one": values(3), "zero": values(0, 0, 0), "gaps": values(-1, 5, -1, 7, 8), "large": values(1e7, 2e7)} {
			for _, width := range []int{120, 300, 1100} {
				measured := make([]bool, len(points))
				bands := make([]*Band, len(points))
				for index := range points {
					if index != 1 {
						bands[index] = &Band{1, 9}
					}
				}
				elements(t, Timeline(Time{Width: width, Height: 160, Summary: hostile, Display: display, Starts: starts(len(points)), Measured: measured, Partial: true, Bands: bands, Marked: make([]bool, len(points)), Changes: make([]int, len(points)), Ahead: []Band{{1, 2}, {0, 3}}, Lines: []Line{{hostile, "color-1", points}, {"b", "color-2", points}}, Links: [][]string{{"/x?a=1&b=2", "/y"}}}))
				if t.Failed() {
					t.Fatalf("%s chart with %s", display, name)
				}
			}
		}
	}
	parts := []Part{{hostile, 40, "color-1", "/findings?q=a&b"}, {"b", 30, "color-2", ""}, {"c", 1, "color-3", ""}, {"d", 0, "color-4", ""}}
	elements(t, Treemap(400, 200, hostile, parts))
	elements(t, Treemap(400, 200, "nothing", nil))
	for _, size := range [][2]int{{120, 60}, {240, 300}, {346, 200}, {1100, 420}} {
		elements(t, Donut(size[0], size[1], hostile, hostile, parts))
		elements(t, Donut(size[0], size[1], "one part", "findings", parts[:1]))
		elements(t, Donut(size[0], size[1], "nothing", "findings", nil))
	}
	elements(t, Sankey(500, 200, hostile, []string{"A", "B", "C"}, []Flow{{0, hostile, "y", 3, "/a"}, {1, "y", "z", 2, ""}, {1, "y", "w", 1, ""}}, func(_ int, name string, position int) string { return Color(name, position) }))
	elements(t, Sankey(500, 200, "nothing", []string{"A", "B"}, nil, nil))
	elements(t, Scatter(400, 200, hostile, "Findings", "Risk", []Dot{{hostile, 3, 4, "/a?b&c"}, {"b", 0, 0, "/"}}))
	elements(t, Scatter(400, 200, "nothing", "Findings", "Risk", nil))
	goal := 0.9
	for _, share := range []float64{0, 0.5, 1, 7} {
		elements(t, Gauge(200, 120, hostile, hostile, share, &goal, "good"))
	}
	elements(t, Spark(values(-1, 2, 2, -1, 2), 100, 30))
}

func TestTreemapAreasMatchTheValues(t *testing.T) {
	parts := []Part{{"a", 60, "x", ""}, {"b", 30, "x", ""}, {"c", 20, "x", ""}, {"d", 10, "x", ""}, {"e", 5, "x", ""}}
	index := 0
	for _, element := range elements(t, Treemap(600, 300, "", parts)) {
		if element.Name.Local != "rect" {
			continue
		}
		width, height := number(t, element, "width")+2, number(t, element, "height")+2
		if want := parts[index].Value * 600 * 300 / 125; math.Abs(width*height-want) > want*0.02 {
			t.Errorf("%s has an area of %.0f, want %.0f", parts[index].Name, width*height, want)
		}
		if x, y := number(t, element, "x"), number(t, element, "y"); x < 0 || y < 0 || x+width > 602 || y+height > 302 {
			t.Errorf("%s leaves the chart", parts[index].Name)
		}
		index++
	}
	if index != len(parts) {
		t.Errorf("%d of %d parts are drawn", index, len(parts))
	}
}

func TestNumbers(t *testing.T) {
	for value, want := range map[float64][2]string{0: {"0", "0"}, 1284: {"1,284", "1,284"}, 12900: {"12.9K", "12,900"}, 1234567: {"1.2M", "1,234,567"}, 3.14159: {"3.1", "3.1"}, -1500: {"-1,500", "-1,500"}, -0.01: {"0", "0"}} {
		if got := [2]string{Compact(value), Exact(value)}; got != want {
			t.Errorf("%v = %v, want %v", value, got, want)
		}
	}
	for maximum, want := range map[float64]float64{0: 1, 3: 3, 47: 60, 100: 100, 980: 1000} {
		if marks := ticks(maximum, 3, true); marks[len(marks)-1] != want || len(marks) > 6 {
			t.Errorf("ticks up to %v = %v, want %v", maximum, marks, want)
		}
	}
	if Clip("namespace-one", 60) != "namespac…" || Clip("abcdef", 10) != "" || Clip("ab", 13) != "ab" {
		t.Errorf("clip = %q, %q", Clip("namespace-one", 60), Clip("abcdef", 10))
	}
}

func TestDonutNamesEveryPart(t *testing.T) {
	parts := []Part{{"critical", 1, "color-critical", "/a"}, {"high", 499, "color-high", "/b"}, {"low", 500, "color-low", ""}}
	for _, width := range []int{240, 346, 1100} {
		drawing := string(Donut(width, 208, "Open findings by severity", "findings", parts))
		for _, want := range []string{">1,000<", ">critical<", ">499<", "&lt;1%", "critical: 1, &lt;1%", `href="/b"`} {
			if !strings.Contains(drawing, want) {
				t.Errorf("%d px: %q is missing in %s", width, want, drawing)
			}
		}
	}
	for share, want := range map[float64]string{0: "0%", 0.001: "<1%", 0.5: "50%", 0.999: ">99%", 1: "100%"} {
		if got := percent(share); got != want {
			t.Errorf("%v = %s, want %s", share, got, want)
		}
	}
}
