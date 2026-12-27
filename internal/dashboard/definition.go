// Package dashboard reads dashboard definitions and calculates their widgets.
// A definition is plain JSON, so a person can export, review, and import it.
package dashboard

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	// Schema is the version of the format.
	Schema = 1
	// Columns is the width of the grid.
	Columns = 12

	MaxWidgets   = 50
	maxHeight    = 16
	maxText      = 4000
	maxVariables = 8
	maxSize      = 256 << 10
)

// Types of widgets.
const (
	TypeValue        = "value"
	TypeTime         = "timeseries"
	TypeTop          = "toplist"
	TypeTable        = "table"
	TypeDonut        = "donut"
	TypeTreemap      = "treemap"
	TypeHeatmap      = "heatmap"
	TypeSankey       = "sankey"
	TypeDistribution = "distribution"
	TypeScatter      = "scatter"
	TypeGauge        = "gauge"
	TypeFindings     = "findings"
	TypeUnusual      = "unusual"
	TypeForecast     = "forecast"
	TypeCoverage     = "coverage"
	TypeChanges      = "changes"
	TypeNote         = "note"
	TypeSection      = "section"
)

// Kind describes a type of widget for the editor and for validation.
type Kind struct {
	Type  string `json:"type"`
	Label string `json:"label"`
	Help  string `json:"help"`
	// Metrics is the largest number of metrics. Zero means that none is used.
	Metrics int `json:"metrics"`
	// Groups holds the smallest and largest number of groups.
	Groups [2]int `json:"groups"`
	// Width and Height are the size of a new widget.
	Width  int `json:"width"`
	Height int `json:"height"`
	// Query is set if the widget reads findings that a query can narrow.
	Query bool `json:"query"`
}

// Kinds lists the types of widgets.
var Kinds = []Kind{
	{TypeValue, "Single value", "One number with the change since the period before.", 1, [2]int{0, 0}, 3, 2, true},
	{TypeTime, "Time series", "Change over time, as lines, areas, or bars.", 1, [2]int{0, 1}, 6, 5, true},
	{TypeTop, "Top list", "Groups in order of their value.", 1, [2]int{1, 1}, 4, 5, true},
	{TypeTable, "Table", "Several metrics for each group.", 6, [2]int{1, 2}, 6, 5, true},
	{TypeDonut, "Donut", "Parts of a whole with a few groups, and the total.", 1, [2]int{1, 1}, 4, 4, true},
	{TypeTreemap, "Treemap", "Parts of a whole with many groups.", 1, [2]int{1, 1}, 6, 5, true},
	{TypeHeatmap, "Heatmap", "Two groups against each other, or one group over time.", 1, [2]int{1, 2}, 6, 5, true},
	{TypeSankey, "Flow", "How findings divide over two to four fields.", 1, [2]int{2, 4}, 8, 6, true},
	{TypeDistribution, "Distribution", "How age, risk, CVSS, or EPSS is spread.", 0, [2]int{1, 1}, 4, 5, true},
	{TypeScatter, "Scatter", "Two metrics of the same groups.", 2, [2]int{1, 1}, 6, 5, true},
	{TypeGauge, "Gauge", "A percentage against a goal.", 1, [2]int{0, 0}, 3, 4, true},
	{TypeFindings, "Findings", "The most severe findings of a query.", 0, [2]int{0, 0}, 12, 5, true},
	{TypeUnusual, "Unusual increases", "Days with more findings than the days before suggest.", 0, [2]int{0, 0}, 6, 4, false},
	{TypeForecast, "Forecast", "When the open findings of a query reach zero at the current pace.", 0, [2]int{0, 0}, 6, 5, true},
	{TypeCoverage, "Not assessed", "What the last scans could not check, and why.", 0, [2]int{0, 0}, 6, 4, false},
	{TypeChanges, "Cluster changes", "The latest changes of objects with security-relevant settings.", 0, [2]int{0, 0}, 6, 5, false},
	{TypeNote, "Note", "Text with simple formatting.", 0, [2]int{0, 0}, 6, 2, false},
	{TypeSection, "Section", "A heading that groups the widgets below it.", 0, [2]int{0, 0}, 12, 1, false},
}

// FindKind returns nil for an unknown type.
func FindKind(name string) *Kind {
	index := slices.IndexFunc(Kinds, func(kind Kind) bool { return kind.Type == name })
	if index < 0 {
		return nil
	}
	return &Kinds[index]
}

// Widget is one part of a dashboard. X counts from 0, and Y only decides the
// order: the grid moves every widget up as far as it fits.
type Widget struct {
	ID      string   `json:"id"`
	Type    string   `json:"type"`
	Title   string   `json:"title,omitempty"`
	X       int      `json:"x"`
	Y       int      `json:"y"`
	Width   int      `json:"width"`
	Height  int      `json:"height"`
	Metrics []string `json:"metrics,omitempty"`
	Groups  []string `json:"groups,omitempty"`
	Query   string   `json:"query,omitempty"`
	// Display is "line", "area", or "bars" for a time series.
	Display string `json:"display,omitempty"`
	Limit   int    `json:"limit,omitempty"`
	// Goal is a value from 0 to 100 on a gauge.
	Goal *float64 `json:"goal,omitempty"`
	// Usual adds the range that the days before suggest to a time series.
	Usual bool `json:"usual,omitempty"`
	// Changes marks cluster changes on a time series.
	Changes bool   `json:"changes,omitempty"`
	Text    string `json:"text,omitempty"`
}

// Definition is a complete dashboard.
type Definition struct {
	Schema      int      `json:"schema"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	Range       string   `json:"range,omitempty"`
	Compare     bool     `json:"compare,omitempty"`
	Variables   []string `json:"variables,omitempty"`
	Widgets     []Widget `json:"widgets"`
}

// Parse reads and checks a definition. Unknown fields are an error, so a typing
// mistake does not disappear silently.
func Parse(data []byte) (Definition, error) {
	var definition Definition
	if len(data) > maxSize {
		return definition, fmt.Errorf("a dashboard can have at most %d KB", maxSize>>10)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&definition); err != nil {
		return definition, fmt.Errorf("this is not a dashboard definition: %s", strings.TrimPrefix(err.Error(), "json: "))
	}
	if _, err := decoder.Token(); err != io.EOF {
		return definition, fmt.Errorf("there is text after the dashboard definition")
	}
	return definition, definition.normalize()
}

func (definition *Definition) normalize() error {
	if definition.Schema != Schema {
		return fmt.Errorf("the schema must be %d", Schema)
	}
	definition.Title = strings.TrimSpace(definition.Title)
	if definition.Title == "" || len(definition.Title) > 120 {
		return fmt.Errorf("a dashboard needs a title of at most 120 characters")
	}
	if len(definition.Description) > 1000 {
		return fmt.Errorf("the description can have at most 1,000 characters")
	}
	if definition.Range != "" && !slices.ContainsFunc(analytics.Presets, func(preset analytics.Preset) bool { return preset.Name == definition.Range }) {
		return fmt.Errorf("there is no time range %q", definition.Range)
	}
	if len(definition.Variables) > maxVariables {
		return fmt.Errorf("a dashboard can have at most %d variables", maxVariables)
	}
	for _, name := range definition.Variables {
		if err := checkGroup(name); err != nil {
			return err
		}
	}
	if len(definition.Widgets) > MaxWidgets {
		return fmt.Errorf("a dashboard can have at most %d widgets", MaxWidgets)
	}
	seen := map[string]bool{}
	for index := range definition.Widgets {
		widget := &definition.Widgets[index]
		if widget.ID == "" {
			widget.ID = "w" + strconv.Itoa(index+1)
		}
		if seen[widget.ID] || len(widget.ID) > 32 || strings.Trim(widget.ID, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return fmt.Errorf("widget %d needs its own ID of lower-case letters, digits, and dashes", index+1)
		}
		seen[widget.ID] = true
		if err := widget.check(); err != nil {
			name := widget.Title
			if name == "" {
				name = widget.ID
			}
			return fmt.Errorf("widget %q: %w", name, err)
		}
	}
	slices.SortStableFunc(definition.Widgets, func(left, right Widget) int { return (left.Y-right.Y)*Columns + left.X - right.X })
	return nil
}

func checkGroup(name string) error {
	if !store.FindingSchema.Field(name).Groupable() {
		return fmt.Errorf("the field %q cannot group findings", name)
	}
	return nil
}

func (widget *Widget) check() error {
	kind := FindKind(widget.Type)
	if kind == nil {
		return fmt.Errorf("there is no widget type %q", widget.Type)
	}
	if widget.Width < 1 || widget.X < 0 || widget.Y < 0 || widget.X+widget.Width > Columns || widget.Height < 1 || widget.Height > maxHeight || widget.Y > 1000 {
		return fmt.Errorf("the position must fit in %d columns and the height in %d rows", Columns, maxHeight)
	}
	if len(widget.Title) > 120 || len(widget.Text) > maxText {
		return fmt.Errorf("the title or the text is too long")
	}
	if kind.Metrics > 0 && len(widget.Metrics) == 0 || len(widget.Metrics) > kind.Metrics || widget.Type == TypeScatter && len(widget.Metrics) != 2 {
		return fmt.Errorf("the number of metrics does not fit the type")
	}
	for _, name := range widget.Metrics {
		metric := analytics.FindMetric(name)
		switch {
		case metric == nil:
			return fmt.Errorf("there is no metric %q", name)
		case len(widget.Groups) > 0 && !metric.Filtered():
			return fmt.Errorf("the metric %q cannot be grouped", name)
		case widget.Type == TypeGauge && metric.Unit != analytics.UnitPercent:
			return fmt.Errorf("a gauge needs a percentage")
		case (widget.Type == TypeTreemap || widget.Type == TypeSankey) && metric.Unit != analytics.UnitCount && metric.Unit != analytics.UnitPoints:
			return fmt.Errorf("the metric %q has no parts to add up", name)
		case widget.Type == TypeDonut && !metric.Additive():
			return fmt.Errorf("the metric %q has no parts to add up", name)
		}
	}
	if len(widget.Groups) < kind.Groups[0] || len(widget.Groups) > kind.Groups[1] {
		return fmt.Errorf("the number of groups does not fit the type")
	}
	for _, name := range widget.Groups {
		if widget.Type == TypeDistribution {
			if _, known := distributions[name]; !known {
				return fmt.Errorf("the field %q has no distribution", name)
			}
		} else if err := checkGroup(name); err != nil {
			return err
		}
	}
	if !slices.Contains([]string{"", "line", "area", "bars"}, widget.Display) {
		return fmt.Errorf("there is no display %q", widget.Display)
	}
	if widget.Limit < 0 || widget.Limit > 50 {
		return fmt.Errorf("the limit must be between 1 and 50")
	}
	if widget.Goal != nil && (*widget.Goal < 0 || *widget.Goal > 100) {
		return fmt.Errorf("the goal must be between 0 and 100")
	}
	if widget.Query != "" && !kind.Query {
		return fmt.Errorf("this type has no query")
	}
	_, err := query.Parse(store.FindingSchema, widget.Query)
	return err
}

// JSON returns the definition for export.
func (definition Definition) JSON() []byte {
	data, err := json.MarshalIndent(definition, "", "  ")
	if err != nil {
		panic(err) // A definition is plain data.
	}
	return append(data, '\n')
}

//go:embed ready/*.json
var readyFiles embed.FS

// Ready is a dashboard that comes with KubeHunt. It cannot be changed, only
// copied.
type Ready struct {
	Slug string
	Definition
}

// readyOrder is the order in the list of dashboards.
var readyOrder = []string{"executive", "operations", "posture", "vulnerabilities", "identity", "health"}

// ReadyDashboards returns the dashboards that come with KubeHunt.
var ReadyDashboards = func() []Ready {
	result := make([]Ready, len(readyOrder))
	for index, slug := range readyOrder {
		data, err := readyFiles.ReadFile("ready/" + slug + ".json")
		if err != nil {
			panic(err)
		}
		definition, err := Parse(data)
		if err != nil {
			panic(fmt.Sprintf("ready/%s.json: %v", slug, err))
		}
		result[index] = Ready{slug, definition}
	}
	return result
}()
