package web

import (
	"cmp"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/dashboard"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// board is a dashboard together with where it comes from.
type board struct {
	Key        string
	ID         int64
	Definition dashboard.Definition
	Owner      string
	Version    int
	Shared     bool
	Mine       bool
	Ready      bool
	Favorite   bool
	Updated    store.Dashboard
}

// board loads a dashboard by the name of a ready one or by its number.
func (visit *visit) board(key string) (*board, error) {
	for _, ready := range dashboard.ReadyDashboards {
		if ready.Slug == key {
			return &board{Key: key, Definition: ready.Definition, Owner: "KubeHunt", Ready: true, Shared: true}, nil
		}
	}
	id, err := strconv.ParseInt(key, 10, 64)
	if err != nil {
		return nil, store.ErrNotFound
	}
	item, err := visit.database.Dashboard(visit.ctx(), id, visit.who.UserID)
	if err != nil {
		return nil, err
	}
	return visit.stored(item)
}

func (visit *visit) stored(item store.Dashboard) (*board, error) {
	definition, err := dashboard.Parse(item.Definition)
	if err != nil {
		return nil, err
	}
	owner := item.Owner
	if owner == "" {
		owner = "local"
	}
	return &board{Key: strconv.FormatInt(item.ID, 10), ID: item.ID, Definition: definition, Owner: owner, Version: item.Version, Shared: item.Shared, Mine: item.OwnerID == visit.who.UserID, Updated: item}, nil
}

// editable reports whether the person may save the dashboard.
func (visit *visit) editable(item *board) bool {
	return !item.Ready && (item.Mine && visit.who.Can(auth.View) || visit.who.Can(auth.Administer))
}

// boardRow and boardTable carry the frame, whose token every form needs.
type boardRow struct {
	Frame pageData
	Item  *board
}

type boardTable struct {
	Frame pageData
	Name  string
	Items []*board
}

type boardsView struct {
	framed
	Favorites, Mine, Shared, Ready []*board
}

func (visit *visit) handleBoards() error {
	items, err := visit.database.Dashboards(visit.ctx(), visit.who.UserID)
	if err != nil {
		return err
	}
	favorites, err := visit.database.Favorites(visit.ctx(), visit.who.UserID)
	if err != nil {
		return err
	}
	view := &boardsView{}
	add := func(list *[]*board, item *board) {
		if item.Favorite = favorites[item.Key]; item.Favorite {
			view.Favorites = append(view.Favorites, item)
		}
		*list = append(*list, item)
	}
	for _, item := range items {
		loaded, err := visit.stored(item)
		if err != nil {
			return err
		}
		if loaded.Mine {
			add(&view.Mine, loaded)
		} else {
			add(&view.Shared, loaded)
		}
	}
	for _, ready := range dashboard.ReadyDashboards {
		add(&view.Ready, &board{Key: ready.Slug, Definition: ready.Definition, Owner: "KubeHunt", Ready: true, Shared: true})
	}
	return visit.show(page{name: "dashboards", title: "Dashboards", description: "Trends and breakdowns from your scan history. Copy a ready dashboard to change it."}, view)
}

// frameOf reads the choices at the top of a dashboard from the address.
type boardFrame struct {
	address pageQuery
	span    analytics.Span
	compare bool
	filter  query.Query
	problem error
}

func (visit *visit) boardFrame(definition dashboard.Definition, path string) boardFrame {
	raw := visit.r.URL.Query()
	frame := boardFrame{address: parseQuery(path, raw, "cluster", "range", "from", "to", "compare", "tv", "rotate", "every")}
	name := raw.Get("range")
	if name == "" {
		name = definition.Range
	}
	frame.span = analytics.NewSpan(name, visit.now)
	if raw.Get("range") == "custom" {
		span, err := analytics.CustomSpan(raw.Get("from"), raw.Get("to"), visit.now)
		if err != nil {
			frame.problem = err
		} else {
			frame.span = span
		}
	}
	frame.compare = definition.Compare
	if raw.Has("compare") {
		frame.compare = raw.Get("compare") == "1"
	}
	frame.filter = mustParse("")
	if text := raw.Get("f"); text != "" {
		frame.address.values.Set("f", text)
		filter, err := query.Parse(store.FindingSchema, text)
		if err != nil {
			frame.problem = err
		} else {
			frame.filter = filter
		}
	}
	return frame
}

type boardVariable struct {
	Field, Label, Chosen string
	Values               []facetChoice
	Clear                string
	Hidden               int
}

type boardWidget struct {
	dashboard.View
	// Address is the widget alone, for a refresh or another size.
	Address string
	CSV     string
	SVG     string
	Explore string
	W, H    int
}

// Place is the class list for the grid.
func (widget boardWidget) Place() string {
	return "c" + strconv.Itoa(widget.X+1) + " s" + strconv.Itoa(widget.Width) + " r" + strconv.Itoa(widget.View.Height)
}

// Help lines are the definitions of the metrics.
func (widget boardWidget) HelpLines() []string {
	if widget.Help == "" {
		return nil
	}
	return strings.Split(widget.Help, "\n")
}

func (widget boardWidget) Paragraphs() []noteBlock { return noteBlocks(widget.Text) }

type boardView struct {
	framed
	*board
	Editable  bool
	Problem   string
	Ranges    []sortLink
	Custom    bool
	From, To  string
	RangeText string
	Compare   sortLink
	Hidden    []hiddenField
	Variables []boardVariable
	Filter    string
	Clear     string
	Widgets   []boardWidget
	Export    string
	Report    string
	Schedule  string
	Scoped    string

	TV    bool
	Exit  string
	Next  string
	Every int
}

func (visit *visit) handleBoard() error {
	key := visit.r.PathValue("id")
	item, err := visit.board(key)
	if err != nil {
		return err
	}
	favorites, err := visit.database.Favorites(visit.ctx(), visit.who.UserID)
	if err != nil {
		return err
	}
	item.Favorite = favorites[key]
	path := "/dashboards/" + key
	frame := visit.boardFrame(item.Definition, path)
	view := &boardView{board: item, Editable: visit.editable(item), Export: path + "/export", Custom: frame.span.Name == "custom", From: frame.span.From.Format("2006-01-02"), Filter: frame.filter.String()}
	last := frame.span.Buckets[len(frame.span.Buckets)-1]
	view.To = last.From.Format("2006-01-02")
	if frame.span.Step == "week" {
		view.To = frame.span.To.AddDate(0, 0, -1).Format("2006-01-02")
	}
	view.RangeText = frame.span.From.Format("2 Jan 2006") + " to " + frame.span.To.Format("2 Jan 2006")
	if frame.problem != nil {
		view.Problem = capitalize(frame.problem.Error())
	}
	for _, preset := range analytics.Presets {
		next := frame.address.clone()
		next.values.Del("from")
		next.values.Del("to")
		active := preset.Name == frame.span.Name
		if active {
			view.RangeText = preset.Label
		}
		view.Ranges = append(view.Ranges, sortLink{Label: preset.Label, URL: next.With("range", preset.Name), Active: active})
	}
	view.Compare = sortLink{URL: frame.address.With("compare", "1"), Active: frame.compare}
	if frame.compare {
		view.Compare.URL = frame.address.With("compare", "0")
	}
	for key, values := range frame.address.values {
		if !slices.Contains([]string{"range", "from", "to"}, key) {
			view.Hidden = append(view.Hidden, hiddenField{key, values[0]})
		}
	}
	view.Clear = frame.address.With("f", "")
	if err := visit.boardVariables(view, frame); err != nil {
		return err
	}
	renderer, err := visit.renderer(frame.span, frame.compare, frame.filter)
	if err != nil {
		return err
	}
	content := visit.contentWidth()
	view.TV = frame.address.Get("tv") == "1"
	if view.TV {
		view.tv(frame)
	}
	for _, widget := range item.Definition.Widgets {
		view.Widgets = append(view.Widgets, visit.boardWidget(renderer, widget, frame, content))
	}
	paper := frame.address.clone()
	for _, name := range []string{"tv", "rotate", "every"} {
		paper.values.Del(name)
	}
	paper.path += "/report"
	view.Report = paper.String()
	if frame.span.Name == "custom" {
		// Fixed dates would give the same report every week.
		for _, name := range []string{"range", "from", "to"} {
			paper.values.Del(name)
		}
	}
	view.Schedule = visit.scheduleURL(store.ReportDashboard, key, paper)
	access := visit.access()
	if !access.All {
		view.Scoped = "The numbers cover only the namespaces and teams that you can see."
	}
	return visit.show(page{name: "dashboard", menu: "dashboards", title: item.Definition.Title, description: item.Definition.Description}, view)
}

func (visit *visit) boardWidget(renderer *dashboard.Renderer, widget dashboard.Widget, frame boardFrame, content int) boardWidget {
	width, height := widgetSize(widget, content)
	return visit.sizedWidget(renderer, widget, frame, width, height)
}

func (visit *visit) sizedWidget(renderer *dashboard.Renderer, widget dashboard.Widget, frame boardFrame, width, height int) boardWidget {
	result := boardWidget{View: renderer.Render(visit.ctx(), widget, width, height), W: width, H: height}
	address := frame.address.clone()
	for _, name := range []string{"tv", "rotate", "every"} {
		address.values.Del(name)
	}
	address.path = strings.TrimSuffix(address.path, "/") + "/widgets/" + url.PathEscape(widget.ID)
	result.Address = address.String()
	address.path += ".csv"
	result.CSV = address.String()
	if result.Chart != "" {
		address.path = strings.TrimSuffix(address.path, ".csv") + ".svg"
		result.SVG = address.String()
	}
	kind := dashboard.FindKind(widget.Type)
	if kind != nil && kind.Query && len(widget.Metrics) > 0 {
		if metric := analytics.FindMetric(widget.Metrics[0]); metric != nil && metric.Filtered() {
			text := mustParse(widget.Query).And(frame.filter)
			pairs := []string{"q", text.String(), "range", frame.span.Name, "measure", metric.Name}
			if len(widget.Groups) > 0 {
				display := map[string]string{dashboard.TypeTime: "time", dashboard.TypeTop: "top", dashboard.TypeTreemap: "treemap", dashboard.TypeDonut: "donut"}[widget.Type]
				if display == "" {
					display = "table"
				}
				pairs = append(pairs, "by", widget.Groups[0], "as", display)
			}
			result.Explore = visit.link("/findings", pairs...)
		}
	}
	return result
}

// boardVariables fills the filters at the top. Each count uses the other
// filters, like the facets of the findings list.
func (visit *visit) boardVariables(view *boardView, frame boardFrame) error {
	with := func(filter query.Query) string { return frame.address.With("f", filter.String()) }
	for _, name := range view.Definition.Variables {
		if name == "cluster" && !visit.cluster.All {
			continue
		}
		field := store.FindingSchema.Field(name)
		counts, err := visit.database.FindingFacet(visit.ctx(), store.FindingQuery{Query: openFindings.And(frame.filter.Without(name)), Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}, name)
		if err != nil {
			return err
		}
		variable := boardVariable{Field: name, Label: field.Label, Clear: with(frame.filter.Without(name))}
		chosen := 0
		for _, item := range counts {
			choice := facetChoice{Label: visit.label(name, item.Value), Value: item.Value, Count: item.Count, Active: frame.filter.Selected(name, item.Value), URL: with(frame.filter.Toggle(name, item.Value))}
			if choice.Active {
				if chosen++; chosen == 1 {
					variable.Chosen = choice.Label
				}
			}
			if len(variable.Values) >= 50 && !choice.Active {
				variable.Hidden++
				continue
			}
			variable.Values = append(variable.Values, choice)
		}
		if chosen > 1 {
			variable.Chosen += " +" + strconv.Itoa(chosen-1)
		}
		view.Variables = append(view.Variables, variable)
	}
	return nil
}

// tv prepares the full-screen view that moves on to the next dashboard.
func (view *boardView) tv(frame boardFrame) {
	view.Every, _ = strconv.Atoi(frame.address.Get("every"))
	view.Every = min(max(view.Every, 15), 3600)
	names := strings.Split(frame.address.Get("rotate"), ",")
	exit := frame.address.clone()
	for _, name := range []string{"tv", "rotate", "every"} {
		exit.values.Del(name)
	}
	view.Exit = exit.String()
	if index := slices.Index(names, view.Key); index >= 0 && len(names) > 1 {
		next := frame.address.clone()
		next.path = "/dashboards/" + url.PathEscape(names[(index+1)%len(names)])
		next.values.Del("f")
		view.Next = next.String()
	}
}

// handleRotation starts the full-screen view for the chosen dashboards.
func (visit *visit) handleRotation() error {
	names := visit.r.URL.Query()["d"]
	if len(names) == 0 {
		return refuse(http.StatusBadRequest, "Choose at least one dashboard.")
	}
	for _, name := range names {
		if _, err := visit.board(name); err != nil {
			return err
		}
	}
	http.Redirect(visit.w, visit.r, visit.link("/dashboards/"+names[0], "tv", "1", "rotate", strings.Join(names, ","), "every", visit.r.URL.Query().Get("every")), http.StatusSeeOther)
	return nil
}

// size reads the space of a widget that the page measured.
func size(values url.Values) (int, int) {
	width, _ := strconv.Atoi(values.Get("w"))
	height, _ := strconv.Atoi(values.Get("h"))
	return min(max(width, 120), 4000), min(max(height, 60), 2000)
}

// handleWidget sends one widget as a part of the page, as CSV, or as an image.
func (visit *visit) handleWidget() error {
	item, err := visit.board(visit.r.PathValue("id"))
	if err != nil {
		return err
	}
	return visit.sendWidget(item.Definition, "/dashboards/"+item.Key)
}

// sendWidget draws the widget that the address names, or returns it as a file.
func (visit *visit) sendWidget(definition dashboard.Definition, path string) error {
	name, format := visit.r.PathValue("widget"), ""
	for _, ending := range []string{".csv", ".svg"} {
		if short, found := strings.CutSuffix(name, ending); found {
			name, format = short, ending
		}
	}
	index := slices.IndexFunc(definition.Widgets, func(widget dashboard.Widget) bool { return widget.ID == name })
	if index < 0 {
		return store.ErrNotFound
	}
	widget := definition.Widgets[index]
	frame := visit.boardFrame(definition, path)
	if frame.problem != nil {
		return refuse(http.StatusBadRequest, "%s", capitalize(frame.problem.Error()))
	}
	renderer, err := visit.renderer(frame.span, frame.compare, frame.filter)
	if err != nil {
		return err
	}
	file := "kubehunt-" + slug(definition.Title) + "-" + slug(name)
	event := func(format string) store.Event {
		return store.Event{Action: "widget.export", EntityType: "widget", EntityID: name, Changes: store.Changes{"format": set(format), "title": set(cmp.Or(widget.Title, definition.Title)), "query": set(widget.Query)}}
	}
	switch format {
	case ".csv":
		view := renderer.Render(visit.ctx(), widget, defaultWidth, 400)
		return visit.stream(event("csv"), file+".csv", contentTypes[formatCSV], func(output io.Writer) error { return csv.NewWriter(output).WriteAll(view.CSV()) })
	case ".svg":
		width, height := widgetSize(widget, defaultWidth)
		view := renderer.Render(visit.ctx(), widget, width, height)
		if view.Chart == "" {
			return refuse(http.StatusNotFound, "This widget has no chart to download.")
		}
		style, err := embeddedFiles.ReadFile("static/chart.css")
		if err != nil {
			return err
		}
		return visit.stream(event("svg"), file+".svg", "image/svg+xml", func(output io.Writer) error {
			_, err := output.Write(chart.Standalone(view.Chart, string(style)))
			return err
		})
	}
	width, height := size(visit.r.URL.Query())
	return visit.fragment("widget-body", visit.sizedWidget(renderer, widget, frame, width, height))
}

func slug(text string) string {
	var output strings.Builder
	for _, character := range strings.ToLower(text) {
		if character >= 'a' && character <= 'z' || character >= '0' && character <= '9' {
			output.WriteRune(character)
		} else if output.Len() > 0 && !strings.HasSuffix(output.String(), "-") {
			output.WriteByte('-')
		}
	}
	return strings.Trim(output.String(), "-")
}

type editorView struct {
	framed
	*board
	Board      dashboard.Definition
	Definition string
	Catalog    string
	Cancel     string
	Versions   []store.DashboardVersion
}

// catalog tells the editor what a widget can show.
func catalog() string {
	type choice struct {
		Value string `json:"value"`
		Label string `json:"label"`
		Help  string `json:"help,omitempty"`
		// Filtered metrics follow a query, and Stock metrics describe a moment.
		Filtered bool   `json:"filtered,omitempty"`
		Unit     string `json:"unit,omitempty"`
	}
	result := struct {
		Kinds     []dashboard.Kind `json:"kinds"`
		Metrics   []choice         `json:"metrics"`
		Groups    []choice         `json:"groups"`
		Facets    []choice         `json:"facets"`
		Spread    []choice         `json:"spread"`
		Ranges    []choice         `json:"ranges"`
		Row, Gap  int
		Extra     int
		MaxNumber int `json:"max"`
	}{Kinds: dashboard.Kinds, Row: gridRow, Gap: gridGap, Extra: cardHeight, MaxNumber: dashboard.MaxWidgets}
	for _, metric := range analytics.Metrics {
		result.Metrics = append(result.Metrics, choice{metric.Name, metric.Label, metric.Help, metric.Filtered(), metric.Unit})
	}
	for _, field := range store.FindingSchema.Fields {
		if field.Groupable() {
			result.Groups = append(result.Groups, choice{Value: field.Name, Label: field.Label})
		}
		if field.Facet {
			result.Facets = append(result.Facets, choice{Value: field.Name, Label: field.Label})
		}
	}
	for _, name := range dashboard.DistributionFields {
		label := map[string]string{"age": "Age", "risk": "Risk", "cvss": "CVSS", "epss": "EPSS"}[name]
		result.Spread = append(result.Spread, choice{Value: name, Label: label})
	}
	for _, preset := range analytics.Presets {
		result.Ranges = append(result.Ranges, choice{Value: preset.Name, Label: preset.Label})
	}
	data, err := json.Marshal(result)
	if err != nil {
		panic(err) // The catalog is constant data.
	}
	return string(data)
}

func (visit *visit) handleEditor() error {
	item, err := visit.board(visit.r.PathValue("id"))
	if err != nil {
		return err
	}
	if !visit.editable(item) {
		return refuse(http.StatusForbidden, "You can only change your own dashboards. Copy this one first.")
	}
	versions, err := visit.database.DashboardVersions(visit.ctx(), item.ID)
	if err != nil {
		return err
	}
	view := &editorView{board: item, Board: item.Definition, Definition: string(item.Definition.JSON()), Catalog: catalog(), Cancel: "/dashboards/" + item.Key, Versions: versions}
	return visit.show(page{name: "editor", menu: "dashboards", title: "Edit dashboard", description: "Drag widgets, or select one and use the arrow keys. Changes are stored when you save."}, view)
}

type savedBoard struct {
	Definition json.RawMessage `json:"definition"`
	Version    int             `json:"version"`
	Shared     bool            `json:"shared"`
}

// body reads one JSON document and refuses unknown fields.
func (visit *visit) body(target any) error {
	decoder := json.NewDecoder(visit.r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return refuse(http.StatusBadRequest, "The JSON is not valid: %v", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return refuse(http.StatusBadRequest, "The body must be one JSON document.")
	}
	return nil
}

func parseBoard(data []byte) (dashboard.Definition, error) {
	definition, err := dashboard.Parse(data)
	if err != nil {
		return definition, refuse(http.StatusBadRequest, "The dashboard is not valid: %v", err)
	}
	return definition, nil
}

// share checks whether the person may show a dashboard to everyone.
func (visit *visit) share(wanted bool) error {
	if wanted && !visit.who.Can(auth.Triage) {
		return refuse(http.StatusForbidden, "Your role can keep dashboards for yourself, but not share them.")
	}
	return nil
}

func (visit *visit) createBoard(definition dashboard.Definition, shared bool) (int64, error) {
	var id int64
	err := visit.changeNamed("dashboard", func() string { return strconv.FormatInt(id, 10) }, store.Changes{"title": set(definition.Title)}, func(tx *store.Tx) (err error) {
		id, err = tx.CreateDashboard(store.Dashboard{Title: definition.Title, OwnerID: visit.who.UserID, Shared: shared, Definition: definition.JSON()}, visit.who.Actor.Name)
		return err
	})
	return id, err
}

func (visit *visit) updateBoard(item *board, definition dashboard.Definition, version int, shared bool) (int, error) {
	next := 0
	changes := store.Changes{"title": changed(item.Definition.Title, definition.Title), "version": changed(version, version+1)}
	err := visit.change("dashboard", item.Key, changes, func(tx *store.Tx) (err error) {
		next, err = tx.UpdateDashboard(store.Dashboard{ID: item.ID, Title: definition.Title, Shared: shared, Version: version, Definition: definition.JSON()}, visit.who.Actor.Name)
		return err
	})
	return next, err
}

// handleCreateBoard makes an empty dashboard, a copy, or one from a file.
func (visit *visit) handleCreateBoard() error {
	definition := dashboard.Definition{Schema: dashboard.Schema, Title: "New dashboard", Range: analytics.DefaultPreset, Variables: []string{"namespace", "team", "severity"}, Widgets: []dashboard.Widget{}}
	done := "saved"
	if source := visit.form("copy"); source != "" {
		item, err := visit.board(source)
		if err != nil {
			return err
		}
		definition, done = item.Definition, "copied"
		definition.Title = clipText("Copy of "+definition.Title, 100)
	} else if text := visit.form("import"); text != "" {
		imported, err := parseBoard([]byte(text))
		if err != nil {
			return err
		}
		definition = imported
	} else if title := visit.form("title"); title != "" {
		definition.Title = clipText(title, 100)
	}
	id, err := visit.createBoard(definition, false)
	if err != nil {
		return err
	}
	return visit.redirect("/dashboards/"+strconv.FormatInt(id, 10)+"/edit", done)
}

func clipText(text string, length int) string {
	if runes := []rune(text); len(runes) > length {
		return string(runes[:length])
	}
	return text
}

func (visit *visit) handleSaveBoard() error {
	item, err := visit.board(visit.r.PathValue("id"))
	if err != nil {
		return err
	}
	if !visit.editable(item) {
		return refuse(http.StatusForbidden, "You can only change your own dashboards.")
	}
	var saved savedBoard
	if err := visit.body(&saved); err != nil {
		return err
	}
	definition, err := parseBoard(saved.Definition)
	if err != nil {
		return err
	}
	if err := visit.share(saved.Shared && !item.Shared); err != nil {
		return err
	}
	version, err := visit.updateBoard(item, definition, saved.Version, saved.Shared)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, map[string]int{"version": version})
}

// handlePreview draws a widget that is not saved yet.
func (visit *visit) handlePreview() error {
	var draft struct {
		Widget  dashboard.Widget `json:"widget"`
		Range   string           `json:"range"`
		Compare bool             `json:"compare"`
		Width   int              `json:"w"`
		Height  int              `json:"h"`
	}
	if err := visit.body(&draft); err != nil {
		return err
	}
	definition := dashboard.Definition{Schema: dashboard.Schema, Title: "Preview", Range: draft.Range, Compare: draft.Compare, Widgets: []dashboard.Widget{draft.Widget}}
	definition, err := parseBoard(definition.JSON())
	if err != nil {
		return err
	}
	frame := visit.boardFrame(definition, "/dashboards/preview")
	renderer, err := visit.renderer(frame.span, frame.compare, frame.filter)
	if err != nil {
		return err
	}
	view := visit.sizedWidget(renderer, definition.Widgets[0], frame, min(max(draft.Width, 120), 4000), min(max(draft.Height, 60), 2000))
	view.CSV, view.SVG, view.Address = "", "", ""
	return visit.fragment("widget-body", view)
}

// handleAddWidget puts a chart from the findings page on a dashboard.
func (visit *visit) handleAddWidget() error {
	var widget dashboard.Widget
	if err := json.Unmarshal([]byte(visit.r.PostForm.Get("widget")), &widget); err != nil {
		return refuse(http.StatusBadRequest, "The widget is not valid.")
	}
	if title := visit.form("title"); title != "" {
		widget.Title = clipText(title, 100)
	}
	target := visit.form("dashboard")
	if target == "" {
		widget.X, widget.Y = 0, 0
		definition := dashboard.Definition{Schema: dashboard.Schema, Title: "New dashboard", Range: analytics.DefaultPreset, Variables: []string{"namespace", "team", "severity"}, Widgets: []dashboard.Widget{widget}}
		definition, err := parseBoard(definition.JSON())
		if err != nil {
			return err
		}
		id, err := visit.createBoard(definition, false)
		if err != nil {
			return err
		}
		return visit.redirect("/dashboards/"+strconv.FormatInt(id, 10), "added")
	}
	item, err := visit.board(target)
	if err != nil {
		return err
	}
	if !visit.editable(item) {
		return refuse(http.StatusForbidden, "You can only change your own dashboards.")
	}
	definition := item.Definition
	widget.X, widget.Y = 0, 0
	for _, other := range definition.Widgets {
		widget.Y = max(widget.Y, other.Y+other.Height)
	}
	definition.Widgets = append(slices.Clone(definition.Widgets), widget)
	if definition, err = parseBoard(definition.JSON()); err != nil {
		return err
	}
	if _, err := visit.updateBoard(item, definition, item.Version, item.Shared); err != nil {
		return err
	}
	return visit.redirect("/dashboards/"+item.Key, "added")
}

func (visit *visit) handleRestoreBoard() error {
	item, err := visit.board(visit.r.PathValue("id"))
	if err != nil {
		return err
	}
	if !visit.editable(item) {
		return refuse(http.StatusForbidden, "You can only change your own dashboards.")
	}
	versions, err := visit.database.DashboardVersions(visit.ctx(), item.ID)
	if err != nil {
		return err
	}
	wanted, _ := strconv.Atoi(visit.form("version"))
	index := slices.IndexFunc(versions, func(version store.DashboardVersion) bool { return version.Version == wanted })
	if index < 0 {
		return store.ErrNotFound
	}
	definition, err := parseBoard(versions[index].Definition)
	if err != nil {
		return err
	}
	if _, err := visit.updateBoard(item, definition, item.Version, item.Shared); err != nil {
		return err
	}
	return visit.redirect("/dashboards/"+item.Key, "restored")
}

func (visit *visit) handleDeleteBoard() error {
	item, err := visit.board(visit.r.PathValue("id"))
	if err != nil {
		return err
	}
	if !visit.editable(item) {
		return refuse(http.StatusForbidden, "You can only delete your own dashboards.")
	}
	if visit.form("confirm") != item.Definition.Title {
		return refuse(http.StatusBadRequest, "Type the title of the dashboard to delete it with all its versions.")
	}
	if err := visit.change("dashboard", item.Key, store.Changes{"title": store.Change{Before: item.Definition.Title}}, func(tx *store.Tx) error { return tx.DeleteDashboard(item.ID) }); err != nil {
		return err
	}
	return visit.redirect("/dashboards", "deleted")
}

func (visit *visit) handleFavorite() error {
	item, err := visit.board(visit.r.PathValue("id"))
	if err != nil {
		return err
	}
	marked := visit.form("marked") == "yes"
	if err := visit.change("dashboard", item.Key, store.Changes{"enabled": set(marked)}, func(tx *store.Tx) error {
		return tx.SetFavorite(visit.who.UserID, item.Key, marked)
	}); err != nil {
		return err
	}
	return visit.redirect(safePath(visit.form("return")), "")
}

func (visit *visit) handleExportBoard() error {
	item, err := visit.board(visit.r.PathValue("id"))
	if err != nil {
		return err
	}
	return visit.stream(exportedBoard(item, formatJSON), "kubehunt-dashboard-"+slug(item.Definition.Title)+".json", contentTypes[formatJSON], func(output io.Writer) error {
		_, err := output.Write(append(item.Definition.JSON(), '\n'))
		return err
	})
}
