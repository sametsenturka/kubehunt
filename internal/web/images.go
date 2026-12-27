package web

import (
	"bytes"
	"cmp"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/domain"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/sbom"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	imagesPath   = "/images"
	packagesPath = "/packages"
	// shownPlaces limits the images of one package on its page.
	shownPlaces = 200
	// shownUses is how many workloads of an image are in the list at once.
	shownUses = 10
)

func contentLabel(field, value string) string {
	switch field {
	case "severity":
		return capitalize(strings.ReplaceAll(value, "_", " "))
	case "exploited":
		return map[string]string{"1": "Yes", "0": "No", "yes": "Yes", "no": "No"}[value]
	case "system":
		return cmp.Or(value, "Not known")
	}
	return value
}

// severityColor keeps the reserved colors for real risks.
func severityColor(value string) string {
	switch value {
	case store.SeverityNone:
		return "color-3"
	case store.SeverityNotAssessed, string(domain.SeverityUnknown):
		return "color-other"
	}
	return "color-" + value
}

// contentsList is a list of images, or of the packages in them.
type contentsList struct {
	*visit
	schema  *query.Schema
	unit    string
	address pageQuery
	query   query.Query
	problem *query.Error
	facet   func(name string, selection store.ImageQuery) ([]store.Count, error)
	// packages is set after the first read of the packages.
	packages *packageCounts
}

func (visit *visit) contentsList(schema *query.Schema, path string) *contentsList {
	raw := visit.r.URL.Query()
	result := &contentsList{visit: visit, schema: schema, unit: strings.TrimPrefix(path, "/"), address: parseQuery(path, raw, "q", "sort", "dir", "page", "cluster")}
	result.facet = func(name string, selection store.ImageQuery) ([]store.Count, error) {
		if schema == store.ImageSchema {
			return visit.database.ImageFacet(visit.ctx(), selection, name)
		}
		if result.packages != nil && selection.Query.String() == result.query.String() {
			return result.packages.facet(schema.Field(name)), nil
		}
		return visit.database.PackageFacet(visit.ctx(), selection, name)
	}
	parsed, err := query.Parse(schema, raw.Get("q"))
	if !errors.As(err, &result.problem) {
		result.query = parsed
	}
	return result
}

func (visit *visit) contentsQuery(selected query.Query) store.ImageQuery {
	return store.ImageQuery{Query: selected, Access: visit.access(), Cluster: visit.cluster.filter(), Now: visit.now}
}

func (list *contentsList) with(changed query.Query) string {
	return list.address.withQuery(changed.String())
}

// contentsView is what the two lists have in common.
type contentsView struct {
	framed
	queryBox
	Tabs     []sortLink
	Clear    string
	Facets   []facetView
	Total    int
	Known    bool
	Columns  []sortLink
	From, To int
	Previous,
	Next string
}

func (visit *visit) imageTabs(active string) []sortLink {
	return imageTabs(active, func(path string) string { return visit.link(path) })
}

// imageTabs are the pages of this part.
func imageTabs(active string, link func(string) string) []sortLink {
	tabs := []sortLink{}
	for _, item := range []struct{ path, label string }{{"/vulnerabilities", "Vulnerabilities"}, {imagesPath, "Images"}, {packagesPath, "Packages"}} {
		tabs = append(tabs, sortLink{Label: item.label, URL: link(item.path), Active: item.path == active})
	}
	return tabs
}

func (list *contentsList) view(example string) (contentsView, error) {
	view := contentsView{queryBox: newQueryBox(list.schema, list.address, list.query, list.problem), Tabs: list.imageTabs(list.address.path), Clear: list.with(query.Query{})}
	view.Example = example
	images, err := list.database.CountImages(list.ctx(), list.contentsQuery(query.Query{}))
	if view.Known = images > 0; err != nil || !view.Known || list.problem != nil {
		return view, err
	}
	for _, field := range list.schema.Facets() {
		if field.Name == "cluster" && !list.cluster.All {
			continue
		}
		counts, err := list.facet(field.Name, list.contentsQuery(list.query.Without(field.Name)))
		if err != nil {
			return view, err
		}
		facet, active := facetView{Field: field.Name, Label: field.Label, Help: field.Help}, 0
		for _, item := range counts {
			choice := facetChoice{
				Label: contentLabel(field.Name, item.Value), Value: item.Value, Count: item.Count, Active: list.query.Selected(field.Name, item.Value),
				URL: list.with(list.query.Toggle(field.Name, item.Value)), Only: list.with(list.query.Only(field.Name, item.Value)), Exclude: list.with(list.query.Without(field.Name).Exclude(field.Name, item.Value)),
			}
			if choice.Active {
				active++
			}
			if len(facet.Values) >= facetLimit && !choice.Active {
				facet.Hidden++
				continue
			}
			facet.Values = append(facet.Values, choice)
		}
		if len(counts) > 1 || active > 0 {
			view.Facets = append(view.Facets, facet)
		}
	}
	return view, nil
}

// third is the width of one of three charts next to each other.
func (visit *visit) third() int {
	width := visit.contentWidth()
	if width < narrowWidth {
		return width - cardWidth
	}
	return (width-2*gridGap)/3 - cardWidth
}

func (list *contentsList) donut(field, summary string) (template.HTML, error) {
	counts, err := list.facet(field, list.contentsQuery(list.query))
	if err != nil {
		return "", err
	}
	parts := make([]chart.Part, len(counts))
	for index, item := range counts {
		parts[index] = chart.Part{Name: contentLabel(field, item.Value), Value: float64(item.Count), Link: list.with(list.query.Only(field, item.Value))}
		switch field {
		case "severity":
			parts[index].Color = severityColor(item.Value)
		case "system":
			if item.Value == "" {
				parts[index].Color = "color-other"
			}
		case "exploited":
			parts[index].Color = map[string]string{"Yes": "color-critical", "No": "color-other"}[parts[index].Name]
		}
	}
	return shareDonut(list.third(), summary, list.unit, parts), nil
}

// shareDonut colors the parts that have no color, and folds the small ones.
func shareDonut(width int, summary, unit string, parts []chart.Part) template.HTML {
	const most = 6
	if len(parts) == 0 {
		return ""
	}
	shown, rest := []chart.Part{}, 0.0
	for _, part := range parts {
		if part.Color == "" {
			if len(shown) == most {
				rest += part.Value
				continue
			}
			part.Color = "color-" + strconv.Itoa(len(shown)+1)
		}
		shown = append(shown, part)
	}
	if rest > 0 {
		shown = append(shown, chart.Part{Name: analytics.Other, Value: rest, Color: "color-other"})
	}
	return chart.Donut(width, catalogDonut, summary, unit, shown)
}

type listColumn struct{ name, label, class string }

// page fills in the columns and the pages, and returns what to read.
func (list *contentsList) page(view *contentsView, columns []listColumn) store.Page {
	page := store.Page{Sort: list.address.Get("sort"), Ascending: list.address.Get("dir") == "up", Limit: rowsPerPage}
	if field := list.schema.Field(page.Sort); field == nil || !field.Sort {
		page.Sort = "severity"
	}
	number, _ := strconv.Atoi(list.address.Get("page"))
	number = min(max(number, 1), max(1, (view.Total+rowsPerPage-1)/rowsPerPage))
	page.Offset = (number - 1) * rowsPerPage
	for _, item := range columns {
		if item.name == "cluster" && !list.cluster.All {
			continue
		}
		link := sortLink{Label: item.label, Class: item.class}
		if item.name != "" {
			next := list.address.clone()
			next.values.Del("page")
			next.values.Set("sort", item.name)
			next.values.Del("dir")
			link.Active = item.name == page.Sort
			if link.Active && !page.Ascending {
				next.values.Set("dir", "up")
			}
			link.URL, link.Rising = next.String(), link.Active && page.Ascending
		}
		view.Columns = append(view.Columns, link)
	}
	if view.Total > 0 {
		view.From, view.To = page.Offset+1, min(page.Offset+rowsPerPage, view.Total)
	}
	if number > 1 {
		view.Previous = list.address.With("page", strconv.Itoa(number-1))
	}
	if view.To < view.Total {
		view.Next = list.address.With("page", strconv.Itoa(number+1))
	}
	return page
}

type clusterImageRow struct {
	store.ClusterImage
	URL string
}

func (visit *visit) newImageRow(item store.ClusterImage) clusterImageRow {
	return clusterImageRow{item, visit.imageURL(item.ID)}
}

func (visit *visit) imageURL(id int64) string {
	return visit.link(imagesPath + "/" + strconv.FormatInt(id, 10))
}

func (row clusterImageRow) RiskText() string { return contentLabel("severity", row.Severity) }

// Bars are the vulnerabilities by severity, the worst first.
func (row clusterImageRow) Bars() []bar {
	var bars []bar
	for _, severity := range vulnerabilitySeverities {
		if count := row.Counts[string(severity)]; count > 0 {
			bars = append(bars, bar{Label: capitalize(string(severity)), Class: string(severity), Count: count})
		}
	}
	return bars
}

type imagesView struct {
	contentsView
	Severities, Systems, Exploited template.HTML
	Rows                           []clusterImageRow
	Formats                        []string
}

var imagesScreen = page{name: "images", menu: "vulnerabilities", title: "Images", description: "What the workloads run, what is inside, and how risky it is."}

func (visit *visit) handleImages() error {
	list := visit.contentsList(store.ImageSchema, imagesPath)
	common, err := list.view("severity:>=high image:*web*")
	if err != nil {
		return err
	}
	view := &imagesView{contentsView: common, Formats: sbom.Formats}
	if !view.Known || list.problem != nil {
		return visit.show(imagesScreen, view)
	}
	if view.Total, err = visit.database.CountImages(visit.ctx(), visit.contentsQuery(list.query)); err != nil {
		return err
	}
	for _, item := range []struct {
		field, summary string
		target         *template.HTML
	}{{"severity", "Images by highest risk", &view.Severities}, {"system", "Images by system", &view.Systems}, {"exploited", "Images with a known exploited vulnerability", &view.Exploited}} {
		if *item.target, err = list.donut(item.field, item.summary); err != nil {
			return err
		}
	}
	page := list.page(&view.contentsView, []listColumn{{"severity", "Highest risk", ""}, {"image", "Image", ""}, {"cluster", "Cluster", ""}, {"", "Workloads", "number"}, {"packages", "Packages", "number"}, {"vulnerabilities", "Vulnerabilities", ""}, {"", "Bill of materials", ""}})
	items, err := visit.database.Images(visit.ctx(), visit.contentsQuery(list.query), page)
	if err != nil {
		return err
	}
	for _, item := range items {
		view.Rows = append(view.Rows, visit.newImageRow(item))
	}
	return visit.show(imagesScreen, view)
}

type packageRow struct {
	store.Package
	URL string
}

func (row packageRow) RiskText() string { return contentLabel("severity", row.Severity) }

type packagesView struct {
	contentsView
	Severities, Types, Versions template.HTML
	Rows                        []packageRow
}

func (visit *visit) packageURL(ecosystem, name string) string {
	return visit.link(packagesPath+"/package", "type", ecosystem, "name", name)
}

func (visit *visit) handlePackages() error {
	list := visit.contentsList(store.PackageSchema, packagesPath)
	if list.problem == nil {
		var err error
		if list.packages, err = list.countPackages(); err != nil {
			return err
		}
	}
	common, err := list.view("package:openssl version:3.0.*")
	if err != nil {
		return err
	}
	view := &packagesView{contentsView: common}
	screen := page{name: "packages", menu: "vulnerabilities", title: "Packages", description: "Every package in the images, so that you know in minutes where a vulnerable one runs."}
	if !view.Known || list.problem != nil {
		return visit.show(screen, view)
	}
	view.Total = list.packages.total
	if view.Types, err = list.donut("type", "Packages by type"); err != nil {
		return err
	}
	view.Severities = shareDonut(list.third(), "Packages by highest risk", list.unit, severityParts(list.packages.severities))
	var parts []chart.Part
	for index, name := range []string{"One version", "2 versions", "3 versions", "4 or more"} {
		if count := list.packages.versions[index]; count > 0 {
			parts = append(parts, chart.Part{Name: name, Value: float64(count), Color: "color-" + strconv.Itoa(index+1)})
		}
	}
	view.Versions = shareDonut(list.third(), "Packages by versions in use", list.unit, parts)
	page := list.page(&view.contentsView, []listColumn{{"severity", "Highest risk", ""}, {"package", "Package", ""}, {"type", "Type", ""}, {"versions", "Versions", ""}, {"images", "Images", "number"}})
	items, err := visit.database.Packages(visit.ctx(), visit.contentsQuery(list.query), page)
	if err != nil {
		return err
	}
	for _, item := range items {
		view.Rows = append(view.Rows, packageRow{item, visit.packageURL(item.Ecosystem, item.Name)})
	}
	return visit.show(screen, view)
}

// packageCounts holds the numbers of one selection of packages.
type packageCounts struct {
	total int
	// facets counts each package once for every value of a field.
	facets map[string]map[string]int
	// severities counts a package by its worst version, and versions[0] those
	// with one version.
	severities map[string]int
	versions   [4]int
}

func (list *contentsList) countPackages() (*packageCounts, error) {
	items, err := list.database.PackageVersions(list.ctx(), list.contentsQuery(list.query))
	if err != nil {
		return nil, err
	}
	type pack struct{ ecosystem, name string }
	type value struct {
		pack
		field, text string
	}
	type known struct {
		severity string
		versions int
	}
	counts := &packageCounts{facets: map[string]map[string]int{}, severities: map[string]int{}}
	packages, seen := map[pack]*known{}, map[value]bool{}
	order := store.PackageSchema.Field("severity").Values
	for _, item := range items {
		id := pack{item.Ecosystem, item.Name}
		found := packages[id]
		if found == nil {
			found = &known{severity: item.Severity}
			packages[id] = found
		}
		if slices.Index(order, item.Severity) < slices.Index(order, found.severity) {
			found.severity = item.Severity
		}
		exploited := "no"
		if item.Exploited {
			exploited = "yes"
		}
		for _, part := range []value{{id, "version", item.Version}, {id, "severity", item.Severity}, {id, "type", item.Ecosystem}, {id, "system", item.System}, {id, "cluster", item.Cluster}, {id, "exploited", exploited}} {
			if seen[part] {
				continue
			}
			seen[part] = true
			if part.field == "version" {
				found.versions++
				continue
			}
			if counts.facets[part.field] == nil {
				counts.facets[part.field] = map[string]int{}
			}
			counts.facets[part.field][part.text]++
		}
	}
	for _, item := range packages {
		counts.severities[item.severity]++
		counts.versions[min(item.versions, len(counts.versions))-1]++
	}
	counts.total = len(packages)
	return counts, nil
}

// facet returns the values like the database does.
func (counts *packageCounts) facet(field *query.Field) []store.Count {
	items := []store.Count{}
	for value, count := range counts.facets[field.Name] {
		items = append(items, store.Count{Value: value, Count: count})
	}
	slices.SortFunc(items, func(left, right store.Count) int {
		return cmp.Or(cmp.Compare(slices.Index(field.Values, left.Value), slices.Index(field.Values, right.Value)), cmp.Compare(right.Count, left.Count), cmp.Compare(left.Value, right.Value))
	})
	return items
}

// severityParts are the parts of a donut, the worst first.
func severityParts(counts map[string]int) []chart.Part {
	var parts []chart.Part
	for _, severity := range store.PackageSchema.Field("severity").Values {
		if counts[severity] > 0 {
			parts = append(parts, chart.Part{Name: contentLabel("severity", severity), Value: float64(counts[severity]), Color: severityColor(severity)})
		}
	}
	return parts
}

type placeRow struct {
	store.PackagePlace
	URL string
}

func (row placeRow) RiskText() string { return contentLabel("severity", row.Severity) }

type packageView struct {
	framed
	Tabs      []sortLink
	Ecosystem string
	Name      string
	// Images and Workloads are what the package reaches, and Versions how many
	// different ones are in use.
	Images, Workloads, Versions int
	Severity                    string
	RiskText                    string
	Donut, Severities           template.HTML
	Places                      []placeRow
	More                        bool
	Findings                    string
}

func (visit *visit) handlePackage() error {
	values := visit.r.URL.Query()
	view := &packageView{Tabs: visit.imageTabs(packagesPath), Ecosystem: values.Get("type"), Name: values.Get("name")}
	places, err := visit.database.PackagePlaces(visit.ctx(), visit.contentsQuery(query.Query{}), view.Ecosystem, view.Name, shownPlaces+1)
	if err != nil {
		return err
	}
	if len(places) == 0 {
		return store.ErrNotFound
	}
	if view.More = len(places) > shownPlaces; view.More {
		places = places[:shownPlaces]
	}
	images, versions, severities := map[int64]bool{}, map[string]int{}, map[string]int{}
	for _, item := range places {
		view.Places = append(view.Places, placeRow{item, visit.imageURL(item.ImageID)})
		if !images[item.ImageID] {
			images[item.ImageID] = true
			view.Workloads += item.Uses
		}
		versions[item.Version]++
		severities[item.Severity]++
	}
	view.Images, view.Versions, view.Severity = len(images), len(versions), places[0].Severity
	view.RiskText = contentLabel("severity", view.Severity)
	parts := []chart.Part{}
	for version, count := range versions {
		parts = append(parts, chart.Part{Name: version, Value: float64(count)})
	}
	slices.SortFunc(parts, func(left, right chart.Part) int {
		return cmp.Or(cmp.Compare(right.Value, left.Value), cmp.Compare(left.Name, right.Name))
	})
	view.Donut = shareDonut(visit.third(), "Places by version", "places", parts)
	view.Severities = shareDonut(visit.third(), "Places by highest risk", "places", severityParts(severities))
	return visit.show(page{name: "package", menu: "vulnerabilities", title: view.Name, description: "Where this package runs, and in which version."}, view)
}

type imageView struct {
	framed
	Row      clusterImageRow
	Contents *domain.ImageInventory
	Uses     []store.ImageUse
	// MoreUses counts the workloads that are folded away.
	MoreUses           int
	Known, Types       template.HTML
	Unknown            int
	Formats            []string
	Packages, Findings string
	// Listed is set if the bill of materials can list the vulnerabilities.
	Listed bool
}

func (visit *visit) handleImage() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	item, err := visit.database.Image(visit.ctx(), id, visit.access())
	if err != nil {
		return err
	}
	view := &imageView{Row: visit.newImageRow(item), Formats: sbom.Formats}
	if view.Uses, err = visit.database.ImageUses(visit.ctx(), id, visit.access()); err != nil {
		return err
	}
	view.MoreUses = max(0, len(view.Uses)-shownUses)
	everything, err := query.Parse(store.PackageSchema, "")
	if err != nil {
		return err
	}
	view.Packages = packagesPath + "?" + url.Values{"q": {everything.Only("image", item.Reference).String()}, "cluster": {item.ClusterID}}.Encode()
	view.Findings = "/findings?" + url.Values{"q": {openFindings.Only("image", item.Reference).String()}, "cluster": {item.ClusterID}}.Encode()
	view.Known = shareDonut(visit.third(), "Vulnerabilities by severity", "vulnerabilities", severityParts(item.Counts))
	if item.Digest != "" {
		if view.Contents, err = visit.database.ImageContents(visit.ctx(), item.Digest); err != nil {
			return err
		}
		view.Types = shareDonut(visit.third(), "Packages by type", "packages", componentTypes(view.Contents.Components))
		for _, layer := range view.Contents.Layers {
			if layer.Unknown() {
				view.Unknown++
			}
		}
		report, _, err := visit.lastReport(item)
		if err != nil {
			return err
		}
		view.Listed = report != nil
	}
	return visit.show(page{name: "image", menu: "vulnerabilities", title: domain.Repository(item.Reference), description: "What is in this image, and which workloads use it."}, view)
}

func componentTypes(components []domain.Component) []chart.Part {
	counts := map[string]int{}
	for _, item := range components {
		counts[item.Ecosystem]++
	}
	var parts []chart.Part
	for name, count := range counts {
		parts = append(parts, chart.Part{Name: name, Value: float64(count)})
	}
	slices.SortFunc(parts, func(left, right chart.Part) int {
		return cmp.Or(cmp.Compare(right.Value, left.Value), cmp.Compare(left.Name, right.Name))
	})
	return parts
}

// lastReport is what the last scan of the cluster said about an image. It is nil
// if that scan did not look into images.
func (visit *visit) lastReport(item store.ClusterImage) (*domain.ImageReport, domain.VulnerabilityDatabase, error) {
	var none domain.VulnerabilityDatabase
	scans, err := visit.database.Scans(visit.ctx(), store.ScanFilter{Clusters: []string{item.ClusterID}, Statuses: []string{store.ScanSucceeded}, Limit: 1})
	if err != nil || len(scans) == 0 {
		return nil, none, err
	}
	result, err := visit.database.Snapshot(visit.ctx(), scans[0].ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, none, nil
	}
	if err != nil || result.Images == nil {
		return nil, none, err
	}
	for index, report := range result.Images.Images {
		if report.Reference == item.Reference && report.Digest == item.Referenced && report.Error == "" {
			return &result.Images.Images[index], result.Images.Database, nil
		}
	}
	return nil, none, nil
}

var sbomTypes = map[string]string{sbom.CycloneDX: "application/vnd.cyclonedx+json", sbom.SPDX: "application/spdx+json"}

// handleImageSBOM writes the bill of materials from what the scan stored, so it
// needs no access to the registry.
func (visit *visit) handleImageSBOM() error {
	if err := visit.known("format", "vulnerabilities"); err != nil {
		return err
	}
	values := visit.r.URL.Query()
	format := cmp.Or(values.Get("format"), sbom.CycloneDX)
	if !slices.Contains(sbom.Formats, format) {
		return refuse(http.StatusBadRequest, "The format is one of: %s.", strings.Join(sbom.Formats, ", "))
	}
	with := values.Get("vulnerabilities")
	if !slices.Contains([]string{"", "yes", "no"}, with) {
		return refuse(http.StatusBadRequest, "The parameter vulnerabilities is yes or no.")
	}
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	item, err := visit.database.Image(visit.ctx(), id, visit.access())
	if err != nil {
		return err
	}
	if item.Digest == "" {
		return refuse(http.StatusConflict, "KubeHunt could not read this image, so it has no bill of materials. %s", item.Error)
	}
	report := domain.ImageReport{Reference: item.Reference, Digest: item.Referenced, OS: item.System, Packages: item.Packages}
	document := sbom.Document{Name: item.Reference, Vulnerabilities: with == "yes", Time: visit.now}
	if document.Vulnerabilities {
		last, database, err := visit.lastReport(item)
		if err != nil {
			return err
		}
		if last == nil {
			return refuse(http.StatusConflict, "The last scan of this cluster did not look for vulnerabilities in the image. Leave them out, or scan again with images.")
		}
		report, document.Database = *last, database
	}
	if report.Inventory, err = visit.database.ImageContents(visit.ctx(), item.Digest); err != nil {
		return err
	}
	document.Images = []domain.ImageReport{report}
	var data bytes.Buffer
	if err := document.Write(&data, format); err != nil {
		return err
	}
	repository := domain.Repository(item.Reference)
	name := strings.Map(func(char rune) rune {
		if char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9' || strings.ContainsRune("-_.", char) {
			return char
		}
		return '-'
	}, repository[strings.LastIndex(repository, "/")+1:])
	return visit.download(name+map[string]string{sbom.CycloneDX: ".cdx.json", sbom.SPDX: ".spdx.json"}[format], sbomTypes[format], data.Bytes())
}

func (visit *visit) handleImageSuggest() error {
	return visit.suggestContents(store.ImageSchema, imagesPath)
}

func (visit *visit) handlePackageSuggest() error {
	return visit.suggestContents(store.PackageSchema, packagesPath)
}

func (visit *visit) suggestContents(schema *query.Schema, path string) error {
	field := schema.Field(visit.r.URL.Query().Get("field"))
	if field == nil {
		return store.ErrNotFound
	}
	values := field.Values
	if len(values) == 0 && field.Facet {
		counts, err := visit.contentsList(schema, path).facet(field.Name, visit.contentsQuery(query.Query{}))
		if err != nil {
			return err
		}
		for _, item := range counts {
			values = append(values, item.Value)
		}
	}
	return visit.json(http.StatusOK, suggested(values))
}
