package web

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/dashboard"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/version"
)

const (
	paperA4     = "A4"
	paperLetter = "Letter"

	// sheetWidth is the space between the margins of a portrait page in pixels.
	sheetWidth = 688
	sheetGap   = 14
	// sheetColumns is the most that fits on a portrait page.
	sheetColumns = 7
	// sheetRows and sheetNumbers keep a report readable. CSV and JSON have
	// everything.
	sheetRows    = 2000
	sheetNumbers = 40
)

var papers = []string{paperA4, paperLetter}

// document is a report as one HTML file. It needs nothing from a network, and
// its print layout is also the PDF.
type document struct {
	Title, Description string
	// Kind names the source, such as "Findings".
	Kind     string
	Created  time.Time
	Zone     string
	Person   string
	Access   string
	Version  string
	Clusters []store.Scan
	Range    string
	Filter   string
	Gaps     []dashboard.Gap

	Numbers []sheetNumber
	Rows    []sheetRow
	Tables  []sheetTable
	Columns []findingColumn
	List    [][]findingCell
	Note    string
	// Framework is set for a compliance report.
	Framework *sheetFramework

	Paper string
	Wide  bool
	Style, Script,
	Policy template.HTML
	// Tools is set while the report is open in the console.
	Tools *sheetTools

	amount amount
	// Summary is the only content that also goes into an email.
	Summary string
}

type sheetNumber struct {
	Label, Class string
	Count        int
}

// sheetRow holds widgets that stand next to each other. A page never ends inside
// one.
type sheetRow struct {
	Heading, Text string
	Widgets       []sheetWidget
}

type sheetWidget struct {
	boardWidget
	Span int
}

// sheetTable has the numbers of one chart.
type sheetTable struct {
	Title  string
	Table  dashboard.Table
	Hidden int
}

type sheetTools struct {
	Back, Download, PDF string
	Papers              []sortLink
}

const printScript = `document.getElementById("print").addEventListener("click", () => window.print());`

func inline(element, content string) (template.HTML, string) {
	sum := sha256.Sum256([]byte(content))
	return template.HTML("<" + element + ">" + content + "</" + element + ">"), "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// finish adds the style and the policy that blocks every connection.
func (document *document) finish() error {
	size := document.Paper
	if document.Wide = len(document.Columns) > sheetColumns; document.Wide {
		size += " landscape"
	}
	var style strings.Builder
	for _, name := range []string{"static/chart.css", "static/report.css"} {
		data, err := embeddedFiles.ReadFile(name)
		if err != nil {
			return err
		}
		style.Write(data)
	}
	fmt.Fprintf(&style, "@page { size: %s; }\n", size)
	var styleHash, scriptHash string
	document.Style, styleHash = inline("style", style.String())
	document.Script, scriptHash = inline("script", printScript)
	document.Policy = template.HTML("default-src 'none'; style-src " + styleHash + "; script-src " + scriptHash + "; base-uri 'none'; form-action 'none'")
	return nil
}

// document starts a report with what its first page must say.
func (visit *visit) document(kind, title, paper string) (*document, error) {
	scans, err := visit.lastScans()
	if err != nil {
		return nil, err
	}
	gaps, err := visit.gaps(visit.ctx(), scans)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(papers, paper) {
		paper = paperA4
	}
	return &document{
		Title: title, Kind: kind, Created: visit.now, Zone: visit.zone.String(), Person: visit.who.Username, Version: version.Version,
		Access: scopeText(visit.access()), Clusters: scans, Gaps: gaps, Paper: paper,
	}, nil
}

// add puts a widget on the page. Charts need more space on paper than on a
// screen, because nobody can point at them.
func (document *document) add(widgets []dashboard.Widget, render func(dashboard.Widget, int, int) boardWidget) {
	var row sheetRow
	var pending []dashboard.Widget
	used := 0
	flush := func() {
		if len(pending) == 0 {
			return
		}
		spans := make([]int, len(pending))
		for index, widget := range pending {
			spans[index] = sheetSpan(widget)
		}
		for free := dashboard.Columns - used; free > 0; {
			for index := range spans {
				if free > 0 {
					spans[index]++
					free--
				}
			}
		}
		column := (sheetWidth - (dashboard.Columns-1)*sheetGap) / dashboard.Columns
		height := 0
		for _, widget := range pending {
			height = max(height, widget.Height)
		}
		for index, widget := range pending {
			width := spans[index]*column + (spans[index]-1)*sheetGap - 24
			row.Widgets = append(row.Widgets, sheetWidget{render(widget, width, min(max(height*46, 70), 300)), spans[index]})
		}
		document.Rows = append(document.Rows, row)
		row, pending, used = sheetRow{}, nil, 0
	}
	for _, widget := range widgets {
		if widget.Type == dashboard.TypeSection {
			flush()
			row.Heading, row.Text = widget.Title, widget.Text
			continue
		}
		span := sheetSpan(widget)
		if used+span > dashboard.Columns {
			flush()
		}
		pending, used = append(pending, widget), used+span
	}
	flush()
	for _, row := range document.Rows {
		for _, widget := range row.Widgets {
			if widget.Chart == "" || widget.Visible || widget.Type == dashboard.TypeDonut || len(widget.Table.Rows) == 0 {
				// The legend of a donut has all its numbers.
				continue
			}
			table := sheetTable{Title: widget.Title, Table: widget.Table}
			if len(table.Table.Rows) > sheetNumbers {
				table.Hidden, table.Table.Rows = len(table.Table.Rows)-sheetNumbers, table.Table.Rows[:sheetNumbers]
			}
			document.Tables = append(document.Tables, table)
		}
	}
}

func sheetSpan(widget dashboard.Widget) int {
	switch widget.Type {
	case dashboard.TypeValue:
		return 3
	case dashboard.TypeGauge:
		return 4
	case dashboard.TypeTable, dashboard.TypeFindings, dashboard.TypeSankey, dashboard.TypeHeatmap, dashboard.TypeNote:
		return dashboard.Columns
	case dashboard.TypeTime, dashboard.TypeForecast:
		if widget.Width >= 8 {
			return dashboard.Columns
		}
	}
	return 6
}

// boardDocument is a dashboard on paper.
func (visit *visit) boardDocument(item *board, paper string) (*document, error) {
	frame := visit.boardFrame(item.Definition, "/dashboards/"+item.Key)
	if frame.problem != nil {
		return nil, refuse(http.StatusBadRequest, "%s", capitalize(frame.problem.Error()))
	}
	result, err := visit.document("Dashboard", item.Definition.Title, paper)
	if err != nil {
		return nil, err
	}
	result.Description = item.Definition.Description
	result.Range, result.Filter = frame.span.From.Format("2 Jan 2006 15:04")+" to "+frame.span.To.Format("2 Jan 2006 15:04"), frame.filter.String()
	if index := slices.IndexFunc(analytics.Presets, func(preset analytics.Preset) bool { return preset.Name == frame.span.Name }); index >= 0 {
		result.Range = analytics.Presets[index].Label + ", " + result.Range
	}
	if frame.compare {
		result.Range += ", compared with the period before"
	}
	renderer, err := visit.renderer(frame.span, frame.compare, frame.filter)
	if err != nil {
		return nil, err
	}
	result.add(item.Definition.Widgets, func(widget dashboard.Widget, width, height int) boardWidget {
		return visit.sizedWidget(renderer, widget, frame, width, height)
	})
	result.Summary = fmt.Sprintf("The dashboard %q for %s.", item.Definition.Title, strings.ToLower(result.Range[:1])+result.Range[1:])
	return result, result.finish()
}

// document is the list of findings on paper, with its totals first.
func (explorer explorer) document(paper string) (*document, error) {
	result, err := explorer.visit.document("Findings", "Findings", paper)
	if err != nil {
		return nil, err
	}
	result.Filter = explorer.query.String()
	if result.amount, err = explorer.count(sheetRows); err != nil {
		return nil, err
	}
	result.Numbers = append(result.Numbers, sheetNumber{Label: "Findings", Count: result.amount.Total})
	severities, err := explorer.database.FindingFacet(explorer.ctx(), explorer.selection(), "severity")
	if err != nil {
		return nil, err
	}
	for _, item := range severities {
		result.Numbers = append(result.Numbers, sheetNumber{capitalize(item.Value), "severity severity-" + item.Value, item.Count})
	}
	result.Summary = severityText(result.amount.Total, severities)
	if result.amount.Total > 0 {
		if err := explorer.sheetCharts(result); err != nil {
			return nil, err
		}
	}
	if note := result.amount.note(); note != "" {
		result.Note = strings.Replace(note, "in this file. Narrow the filter to get the others.", "in this report. A CSV or JSON export has up to "+chart.Exact(exportLimit)+".", 1)
	}
	result.Columns = explorer.columns()
	if err := explorer.each(explorer.order(), sheetRows, func(item store.Finding) error {
		row := make([]findingCell, len(result.Columns))
		for index, column := range result.Columns {
			row[index] = findingCell{Name: column.name, Number: column.number}
			switch {
			case column.at != nil:
				row[index].At = column.at(item)
			case column.name == "due":
				row[index].At = item.DueAt
			default:
				row[index].Text = column.text(item)
			}
		}
		result.List = append(result.List, row)
		return nil
	}); err != nil {
		return nil, err
	}
	return result, result.finish()
}

func severityText(total int, severities []store.Count) string {
	var parts []string
	for _, item := range severities {
		parts = append(parts, chart.Exact(float64(item.Count))+" "+item.Value)
	}
	if len(parts) == 0 {
		return plural(total, "finding") + "."
	}
	return plural(total, "finding") + ": " + strings.Join(parts, ", ") + "."
}

func (explorer explorer) summary() (string, error) {
	total, err := explorer.count(0)
	if err != nil {
		return "", err
	}
	severities, err := explorer.database.FindingFacet(explorer.ctx(), explorer.selection(), "severity")
	return severityText(total.Total, severities), err
}

// sheetCharts divides the listed findings by the fields that people ask about
// first.
func (explorer explorer) sheetCharts(result *document) error {
	fields := []string{"severity", "category", "namespace", "status"}
	if explorer.cluster.All {
		fields[3] = "cluster"
	}
	views, pieces := map[string]dashboard.View{}, map[string][]chart.Part{}
	var widgets []dashboard.Widget
	for _, field := range fields {
		counts, err := explorer.database.FindingFacet(explorer.ctx(), explorer.selection(), field)
		if err != nil {
			return err
		}
		if len(counts) == 0 {
			continue
		}
		known := store.FindingSchema.Field(field)
		label, most := known.Label, 5
		if len(known.Values) > 0 {
			most = 6
		}
		view := dashboard.View{Widget: dashboard.Widget{ID: field, Type: dashboard.TypeDonut, Title: "Findings by " + inSentence(label), Height: 4}}
		view.Table.Columns = []string{label, "Findings"}
		var parts []chart.Part
		rest := result.amount.Total
		add := func(name, color string, count int) {
			rest -= count
			view.Table.Rows = append(view.Table.Rows, []dashboard.Cell{{Text: name}, {Text: chart.Exact(float64(count)), Number: true}})
			parts = append(parts, chart.Part{Name: name, Value: float64(count), Color: color})
		}
		for index, item := range counts {
			if index == most-1 && len(counts) > most {
				break
			}
			position := index
			if len(known.Values) > 0 {
				position = max(slices.Index(known.Values, item.Value), 0)
			}
			add(explorer.label(field, item.Value), chart.Color(item.Value, position), item.Count)
		}
		if rest > 0 {
			add("Other", "color-other", rest)
		}
		views[field], widgets = view, append(widgets, view.Widget)
		pieces[field] = parts
	}
	result.add(widgets, func(widget dashboard.Widget, width, height int) boardWidget {
		view := views[widget.ID]
		view.Chart = chart.Donut(width, height, view.Title, "findings", pieces[widget.ID])
		return boardWidget{View: view}
	})
	return nil
}

// sendDocument shows a report, or sends it as a file if it has a name.
func (visit *visit) sendDocument(event store.Event, result *document, name string) error {
	policy := string(result.Policy)
	visit.w.Header().Set("Content-Security-Policy", policy+"; frame-ancestors 'none'")
	return visit.stream(event, name, contentTypes[formatHTML], func(output io.Writer) error { return visit.template.ExecuteTemplate(output, "report", result) })
}

// Label is the head of the column in a report.
func (column findingColumn) Label() string { return column.label }

// inSentence writes a label inside a sentence. An acronym keeps its letters.
func inSentence(label string) string {
	if len(label) > 1 && label[1] >= 'A' && label[1] <= 'Z' {
		return label
	}
	return strings.ToLower(label)
}

// sheet reads what the address asks for: a page, a file, or a PDF.
func (visit *visit) sheet(address pageQuery, event store.Event, name string, build func(paper string) (*document, error)) error {
	values := visit.r.URL.Query()
	paper, format := values.Get("paper"), values.Get("format")
	if format != formatHTML && format != formatPDF {
		format = ""
	}
	event.Changes["format"] = set(cmp.Or(format, formatHTML))
	result, err := build(paper)
	if err != nil {
		return err
	}
	switch format {
	case formatPDF:
		if visit.printer == nil {
			return refuse(http.StatusNotFound, "This console cannot make a PDF by itself. Open the report, and print it as a PDF. An administrator can add a browser for PDF files with --chromium.")
		}
		data, err := visit.printer.document(visit.ctx(), visit.console, result)
		if err != nil {
			return err
		}
		return visit.stream(event, name+".pdf", contentTypes[formatPDF], func(output io.Writer) error {
			_, err := output.Write(data)
			return err
		})
	case formatHTML:
		return visit.sendDocument(event, result, name+".html")
	}
	address.values.Set("paper", result.Paper)
	back := address.clone()
	back.path = strings.TrimSuffix(back.path, "/report")
	back.values.Del("paper")
	result.Tools = &sheetTools{Back: back.String(), Download: address.With("format", formatHTML)}
	if visit.printer != nil {
		result.Tools.PDF = address.With("format", formatPDF)
	}
	for _, size := range papers {
		result.Tools.Papers = append(result.Tools.Papers, sortLink{Label: size, URL: address.With("paper", size), Active: size == result.Paper})
	}
	return visit.sendDocument(event, result, "")
}

func (visit *visit) handleFindingsReport() error {
	explorer := visit.explorer()
	if explorer.problem != nil {
		return explorer.problem
	}
	address := explorer.address.clone()
	address.path = "/findings/report"
	for _, name := range []string{"open", "page", "as", "by", "measure", "range"} {
		address.values.Del(name)
	}
	return visit.sheet(address, explorer.exported(formatHTML), "kubehunt-findings", explorer.document)
}

func exportedBoard(item *board, format string) store.Event {
	return store.Event{Action: "dashboard.export", EntityType: "dashboard", EntityID: item.Key, Changes: store.Changes{"format": set(format), "title": set(item.Definition.Title)}}
}

func (visit *visit) handleBoardReport() error {
	item, err := visit.board(visit.r.PathValue("id"))
	if err != nil {
		return err
	}
	address := visit.boardFrame(item.Definition, "/dashboards/"+item.Key+"/report").address
	for _, name := range []string{"tv", "rotate", "every"} {
		address.values.Del(name)
	}
	return visit.sheet(address, exportedBoard(item, formatHTML), "kubehunt-"+slug(item.Definition.Title), func(paper string) (*document, error) { return visit.boardDocument(item, paper) })
}
