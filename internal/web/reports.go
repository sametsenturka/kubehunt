package web

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/analytics"
	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/schedule"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	reportsPerPerson = 50
	filesShown       = 50
	shortestReport   = time.Hour
	maxDomains       = 50
)

// reportFormats lists what a source can become.
var reportFormats = map[string][]string{
	store.ReportFindings:  {formatPDF, formatHTML, formatCSV, formatJSON, formatSARIF},
	store.ReportDashboard: {formatPDF, formatHTML},
}

func reportURL(id int64) string { return "/reports/" + strconv.FormatInt(id, 10) }

// reportFilter limits people to their own reports. Administrators see all of
// them, because they answer for what leaves KubeHunt.
func (visit *visit) reportFilter() store.ReportFilter {
	return store.ReportFilter{Owner: visit.who.UserID, Everyone: visit.who.Can(auth.Administer)}
}

func (visit *visit) report(id int64) (store.Report, error) {
	filter := visit.reportFilter()
	filter.ID = id
	items, err := visit.database.Reports(visit.ctx(), filter)
	if err != nil {
		return store.Report{}, err
	}
	if len(items) == 0 {
		return store.Report{}, store.ErrNotFound
	}
	return items[0], nil
}

// timing is a schedule as the form shows it.
type timing struct {
	Frequency, Time string
	Weekday, Day    int
	Cron            string
}

var simpleCron = regexp.MustCompile(`^(\d{1,2}) (\d{1,2}) (\*|\d{1,2}) \* (\*|[0-6])$`)

func newTiming(expression string) timing {
	result := timing{Frequency: "cron", Time: "08:00", Weekday: 1, Day: 1, Cron: expression}
	parts := simpleCron.FindStringSubmatch(expression)
	if parts == nil || parts[3] != "*" && parts[4] != "*" {
		return result
	}
	minute, _ := strconv.Atoi(parts[1])
	hour, _ := strconv.Atoi(parts[2])
	result.Time = fmt.Sprintf("%02d:%02d", hour, minute)
	switch {
	case parts[3] != "*":
		result.Frequency = "monthly"
		result.Day, _ = strconv.Atoi(parts[3])
	case parts[4] != "*":
		result.Frequency = "weekly"
		result.Weekday, _ = strconv.Atoi(parts[4])
	default:
		result.Frequency = "daily"
	}
	return result
}

// expression is the schedule in the language of the scheduler.
func (timing timing) expression() (string, error) {
	if timing.Frequency == "cron" {
		return timing.Cron, nil
	}
	at, err := time.Parse("15:04", timing.Time)
	if err != nil {
		return "", refuse(http.StatusBadRequest, "Enter a time such as 08:00.")
	}
	start := fmt.Sprintf("%d %d ", at.Minute(), at.Hour())
	switch timing.Frequency {
	case "daily":
		return start + "* * *", nil
	case "weekly":
		return start + "* * " + strconv.Itoa(timing.Weekday), nil
	case "monthly":
		return start + strconv.Itoa(timing.Day) + " * *", nil
	}
	return "", refuse(http.StatusBadRequest, "Choose how often the report is made.")
}

// Text says when a report is made.
func (timing timing) Text() string {
	switch timing.Frequency {
	case "daily":
		return "Every day at " + timing.Time
	case "weekly":
		return "Every " + time.Weekday(timing.Weekday).String() + " at " + timing.Time
	case "monthly":
		return "On day " + strconv.Itoa(timing.Day) + " of every month at " + timing.Time
	}
	return timing.Cron
}

// Weekdays starts on Monday. The value is the number in a cron expression.
func (timing timing) Weekdays() []analyticsChoice {
	var days []analyticsChoice
	for number := range 7 {
		day := (number + 1) % 7
		days = append(days, analyticsChoice{strconv.Itoa(day), time.Weekday(day).String(), day == timing.Weekday})
	}
	return days
}

// source says what a report shows, in words.
func (visit *visit) reportSource(item store.Report) (title, address string) {
	if item.Source == store.ReportDashboard {
		title, address = "Dashboard", "/dashboards/"+item.Dashboard
		if board, err := visit.board(item.Dashboard); err == nil {
			title = board.Definition.Title
		}
		return title, address + "?" + item.Query
	}
	return "Findings", "/findings?" + item.Query
}

type reportRow struct {
	store.Report
	What, Address string
	When          timing
	Last          *store.ReportFile
}

type fileRow struct {
	store.ReportFile
	Note string
}

func fileRows(files []store.ReportFile) []fileRow {
	rows := make([]fileRow, len(files))
	for index, file := range files {
		rows[index] = fileRow{file, file.Problem}
		if file.File != "" && file.Rows < file.Total {
			rows[index].Note = strings.TrimSpace(fmt.Sprintf("Holds %d of %s. ", file.Rows, plural(file.Total, "finding")) + file.Problem)
		}
	}
	return rows
}

// Size is the size for a person.
func (row fileRow) Length() string {
	switch {
	case row.Size >= 1<<20:
		return strconv.FormatFloat(float64(row.Size)/(1<<20), 'f', 1, 64) + " MB"
	case row.Size >= 1<<10:
		return strconv.FormatInt(row.Size>>10, 10) + " KB"
	}
	return strconv.FormatInt(row.Size, 10) + " bytes"
}

type reportsView struct {
	framed
	Rows  []reportRow
	Files []fileRow
	Days  int
	All   bool
}

func (visit *visit) handleReports() error {
	filter := visit.reportFilter()
	items, err := visit.database.Reports(visit.ctx(), filter)
	if err != nil {
		return err
	}
	filter.Limit = filesShown
	files, err := visit.database.ReportFiles(visit.ctx(), filter)
	if err != nil {
		return err
	}
	view := &reportsView{Files: fileRows(files), Days: store.ReportDays, All: filter.Everyone && visit.signIn != nil}
	for _, item := range items {
		row := reportRow{Report: item, When: newTiming(item.Expression)}
		row.What, row.Address = visit.reportSource(item)
		if index := slices.IndexFunc(files, func(file store.ReportFile) bool { return file.ReportID == item.ID }); index >= 0 {
			row.Last = &files[index]
		}
		view.Rows = append(view.Rows, row)
	}
	return visit.show(page{name: "reports", title: "Reports", description: "Findings and dashboards as files, made at fixed times with what their owner can see."}, view)
}

type reportView struct {
	framed
	Item      store.Report
	What      string
	Address   string
	When      timing
	Formats   []analyticsChoice
	Papers    []analyticsChoice
	Channels  []store.Channel
	Domains   []string
	Printer   bool
	Files     []fileRow
	Days      int
	Problem   string
	Condition string
}

var formatLabels = map[string]string{formatPDF: "PDF", formatHTML: "HTML, one file that works offline", formatCSV: "CSV for spreadsheets", formatJSON: "JSON with all details", formatSARIF: "SARIF for code tools"}

func (visit *visit) showReport(view *reportView) error {
	item := view.Item
	view.What, view.Address = visit.reportSource(item)
	view.Printer, view.Days = visit.printer != nil, store.ReportDays
	if view.When.Frequency == "" {
		view.When = newTiming(item.Expression)
	}
	if values, err := url.ParseQuery(item.Query); err == nil {
		view.Condition = values.Get("q") + values.Get("f")
	}
	for _, format := range reportFormats[item.Source] {
		view.Formats = append(view.Formats, analyticsChoice{format, formatLabels[format], format == item.Format})
	}
	for _, paper := range papers {
		view.Papers = append(view.Papers, analyticsChoice{paper, paper, paper == item.Paper})
	}
	channels, err := visit.database.Channels(visit.ctx())
	if err != nil {
		return err
	}
	view.Channels = keep(channels, func(channel store.Channel) bool {
		return channel.Kind == notify.Email && (channel.Enabled || channel.ID == item.Channel)
	})
	delivery, err := visit.database.Delivery(visit.ctx())
	if err != nil {
		return err
	}
	view.Domains = delivery.Domains
	title := "New report"
	if item.ID != 0 {
		title = item.Name
		filter := visit.reportFilter()
		filter.Report, filter.Limit = item.ID, filesShown
		files, err := visit.database.ReportFiles(visit.ctx(), filter)
		if err != nil {
			return err
		}
		view.Files = fileRows(files)
	}
	return visit.show(page{name: "report-form", menu: "reports", title: title, description: "The report always shows what its owner can see when it is made."}, view)
}

func (visit *visit) handleReportForm() error {
	if visit.r.PathValue("id") != "" {
		id, err := visit.pathID("id")
		if err != nil {
			return err
		}
		item, err := visit.report(id)
		if err != nil {
			return err
		}
		return visit.showReport(&reportView{Item: item})
	}
	values := visit.r.URL.Query()
	item := store.Report{Source: cmp.Or(values.Get("source"), store.ReportFindings), Dashboard: values.Get("dashboard"), Query: values.Get("query"), Format: formatPDF, Paper: paperA4, Expression: "0 8 * * 1", Timezone: visit.zone.String(), Enabled: true}
	if err := visit.checkSource(&item); err != nil {
		return err
	}
	item.Name = "Weekly findings"
	if item.Source == store.ReportDashboard {
		title, _ := visit.reportSource(item)
		item.Name = clipText("Weekly "+title, 100)
	}
	return visit.showReport(&reportView{Item: item})
}

// checkSource keeps only the filters that the source knows, and always names the
// cluster. A report never covers more when somebody adds a cluster later.
func (visit *visit) checkSource(item *store.Report) error {
	values, err := url.ParseQuery(item.Query)
	if err != nil {
		return refuse(http.StatusBadRequest, "The filters of the report cannot be read.")
	}
	var address pageQuery
	parameter := "q"
	switch item.Source {
	case store.ReportFindings:
		item.Dashboard = ""
		address = parseQuery("", values, "sort", "dir", "cols")
		if !values.Has("q") {
			address.values.Set("q", openFindings.String())
		}
	case store.ReportDashboard:
		if _, err := visit.board(item.Dashboard); err != nil {
			return err
		}
		parameter = "f"
		address = parseQuery("", values, "range", "compare")
		if name := address.Get("range"); name != "" && !slices.ContainsFunc(analytics.Presets, func(preset analytics.Preset) bool { return preset.Name == name }) {
			return refuse(http.StatusBadRequest, "A report that repeats needs a range such as the past 30 days, and not fixed dates.")
		}
	default:
		return refuse(http.StatusBadRequest, "A report shows findings or a dashboard.")
	}
	if text := values.Get(parameter); values.Has(parameter) {
		parsed, err := query.Parse(store.FindingSchema, text)
		if err != nil {
			return err
		}
		address.values.Set(parameter, parsed.String())
	}
	if len(visit.cluster.options) == 0 {
		return refuse(http.StatusBadRequest, "Add a cluster before you schedule a report.")
	}
	cluster := cmp.Or(values.Get("cluster"), visit.cluster.Key)
	if cluster != allClusters && !slices.ContainsFunc(visit.cluster.options, func(item option) bool { return item.Key == cluster || item.ID != "" && item.ID == cluster }) {
		return refuse(http.StatusBadRequest, "There is no cluster named %q.", cluster)
	}
	address.values.Set("cluster", cluster)
	item.Query = address.values.Encode()
	return nil
}

func (visit *visit) handleSaveReport() error {
	item := store.Report{
		Name: visit.form("name"), Source: visit.form("source"), Dashboard: visit.form("dashboard"), Query: visit.form("query"), Format: visit.form("format"), Paper: visit.form("paper"),
		Timezone: visit.form("timezone"), Recipients: strings.Fields(strings.ReplaceAll(visit.form("recipients"), ",", " ")), Enabled: true,
	}
	item.Channel, _ = strconv.ParseInt(visit.form("channel"), 10, 64)
	when := timing{Frequency: visit.form("frequency"), Time: visit.form("time"), Cron: visit.form("cron")}
	when.Weekday, _ = strconv.Atoi(visit.form("weekday"))
	when.Day, _ = strconv.Atoi(visit.form("day"))
	if visit.r.PathValue("id") != "" {
		id, err := visit.pathID("id")
		if err != nil {
			return err
		}
		existing, err := visit.report(id)
		if err != nil {
			return err
		}
		item.ID, item.Enabled, item.OwnerID, item.Owner = id, existing.Enabled, existing.OwnerID, existing.Owner
		item.Source, item.Dashboard, item.Query = existing.Source, existing.Dashboard, existing.Query
		item.Version, _ = strconv.Atoi(visit.form("version"))
	}
	var id int64
	expression, err := when.expression()
	if err == nil {
		item.Expression = expression
		id, err = visit.saveReport(&item)
	}
	if status, message, _ := explain(err); err != nil && status < 500 && status != http.StatusConflict && status != http.StatusNotFound {
		if reportFormats[item.Source] == nil {
			return err
		}
		return visit.showReport(&reportView{Item: item, When: when, Problem: message})
	} else if err != nil {
		return err
	}
	return visit.redirect(reportURL(id), "saved")
}

// saveReport is the only way to store a report.
func (visit *visit) saveReport(item *store.Report) (int64, error) {
	bad := func(format string, values ...any) (int64, error) {
		return 0, refuse(http.StatusBadRequest, format, values...)
	}
	if item.Name = strings.Join(strings.Fields(item.Name), " "); item.Name == "" || len([]rune(item.Name)) > 100 {
		return bad("Give the report a name with up to 100 characters.")
	}
	if item.ID == 0 {
		item.OwnerID, item.Owner = visit.who.UserID, cmp.Or(visit.who.Username, visit.who.Actor.Name)
	} else if item.OwnerID != visit.who.UserID {
		// The file shows what the owner can see, so only the owner decides what
		// goes into it and who gets it.
		return 0, refuse(http.StatusForbidden, "Only the owner can change a report. You can stop or delete it.")
	}
	if !visit.who.Can(auth.View) {
		// An API key can have the one scope without the other.
		return 0, refuse(http.StatusForbidden, "A report shows findings, so this needs the %q permission too.", auth.View)
	}
	if err := visit.checkSource(item); err != nil {
		return 0, err
	}
	if !slices.Contains(reportFormats[item.Source], item.Format) {
		return bad("Choose one of these formats: %s.", strings.Join(reportFormats[item.Source], ", "))
	}
	if item.Paper = cmp.Or(item.Paper, paperA4); !slices.Contains(papers, item.Paper) {
		return bad("The paper is A4 or Letter.")
	}
	item.Timezone = cmp.Or(item.Timezone, visit.zone.String())
	expression, err := schedule.Parse(item.Expression, item.Timezone)
	if err != nil {
		return bad("%s.", capitalize(err.Error()))
	}
	if item.NextRun = expression.Next(visit.now); item.NextRun.IsZero() {
		return bad("This schedule never comes due.")
	}
	if expression.Period(visit.now) < shortestReport {
		return bad("A report can be made once an hour at most.")
	}
	if err := visit.checkRecipients(item); err != nil {
		return 0, err
	}
	id := item.ID
	changes := store.Changes{"name": set(item.Name), "format": set(item.Format), "query": set(item.Query), "expression": set(item.Expression), "timezone": set(item.Timezone), "recipients": set(item.Recipients), "enabled": set(item.Enabled), "version": set(item.Version + 1)}
	owned, err := visit.database.Reports(visit.ctx(), store.ReportFilter{Owner: visit.who.UserID})
	if err != nil {
		return 0, err
	}
	if item.ID == 0 && len(owned) >= reportsPerPerson {
		return bad("You already have %d reports. Delete one first.", reportsPerPerson)
	}
	return id, visit.changeNamed("report", func() string { return strconv.FormatInt(id, 10) }, changes, func(tx *store.Tx) (err error) {
		if item.ID != 0 {
			return tx.UpdateReport(*item)
		}
		id, err = tx.CreateReport(*item)
		return err
	})
}

func (visit *visit) checkRecipients(item *store.Report) error {
	if item.Channel == 0 {
		if len(item.Recipients) > 0 {
			return refuse(http.StatusBadRequest, "Choose the email channel that sends the report.")
		}
		item.Recipients = []string{}
		return nil
	}
	channel, err := visit.database.Channel(visit.ctx(), item.Channel)
	if errors.Is(err, store.ErrNotFound) || err == nil && channel.Kind != notify.Email {
		return refuse(http.StatusBadRequest, "Choose an email channel.")
	} else if err != nil {
		return err
	}
	config, err := notify.ParseConfig(channel.Config)
	if err != nil {
		return err
	}
	config.To = item.Recipients
	if _, err := visit.queue.Sender.Check(notify.Email, config); err != nil {
		return refuse(http.StatusBadRequest, "%s.", capitalize(err.Error()))
	}
	delivery, err := visit.database.Delivery(visit.ctx())
	if err != nil {
		return err
	}
	for _, address := range item.Recipients {
		if !allowedRecipient(delivery, address) {
			if len(delivery.Domains) == 0 {
				return refuse(http.StatusBadRequest, "An administrator must first allow the domains that reports may go to.")
			}
			return refuse(http.StatusBadRequest, "Reports may not go to %s. The allowed domains are: %s.", address, strings.Join(delivery.Domains, ", "))
		}
	}
	return nil
}

func (visit *visit) enableReport(id int64, enabled bool) error {
	item, err := visit.report(id)
	if err != nil {
		return err
	}
	if enabled {
		if item.OwnerID != visit.who.UserID {
			return refuse(http.StatusForbidden, "Only the owner can start a report again.")
		}
		expression, err := schedule.Parse(item.Expression, item.Timezone)
		if err != nil {
			return err
		}
		item.NextRun = expression.Next(visit.now)
	}
	before := item.Enabled
	item.Enabled = enabled
	return visit.change("report", strconv.FormatInt(id, 10), store.Changes{"enabled": changed(before, enabled)}, func(tx *store.Tx) error { return tx.UpdateReport(item) })
}

func (visit *visit) handleEnableReport() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.enableReport(id, visit.form("enabled") == "yes"); err != nil {
		return err
	}
	return visit.redirect(reportURL(id), "saved")
}

// runNow makes the report due. The usual loop makes the file, so that a slow
// report never blocks a page.
func (visit *visit) runNow(id int64) error {
	item, err := visit.report(id)
	if err != nil {
		return err
	}
	if item.OwnerID != visit.who.UserID {
		return refuse(http.StatusForbidden, "Only the owner can make a report.")
	}
	if !item.Enabled {
		return refuse(http.StatusConflict, "The report is off. Turn it on first.")
	}
	if err := visit.change("report", strconv.FormatInt(id, 10), store.Changes{"name": set(item.Name)}, func(tx *store.Tx) error { return tx.PlanReport(id, visit.now, 0) }); err != nil {
		return err
	}
	select {
	case visit.reportNow <- struct{}{}:
	default:
	}
	return nil
}

func (visit *visit) handleRunReport() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.runNow(id); err != nil {
		return err
	}
	return visit.redirect(reportURL(id), "making")
}

// deleteReport expects a version, or 0 for any.
func (visit *visit) deleteReport(id int64, version int) error {
	item, err := visit.report(id)
	if err != nil {
		return err
	}
	if version != 0 && version != item.Version {
		return store.ErrConflict
	}
	return visit.change("report", strconv.FormatInt(id, 10), store.Changes{"name": store.Change{Before: item.Name}, "query": store.Change{Before: item.Query}}, func(tx *store.Tx) error { return tx.DeleteReport(id) })
}

func (visit *visit) handleDeleteReport() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	if err := visit.deleteReport(id, 0); err != nil {
		return err
	}
	return visit.redirect("/reports", "deleted")
}

// handleReportFile sends a stored file. It always arrives as a download, so it
// never runs inside the console.
func (visit *visit) handleReportFile() error {
	id, err := visit.pathID("id")
	if err != nil {
		return err
	}
	filter := visit.reportFilter()
	filter.ID = id
	files, err := visit.database.ReportFiles(visit.ctx(), filter)
	if err != nil {
		return err
	}
	if len(files) == 0 || files[0].File == "" {
		return store.ErrNotFound
	}
	item := files[0]
	file, err := visit.openReport(item.File)
	if err != nil {
		return err
	}
	defer file.Close()
	visit.w.Header().Set("Content-Length", strconv.FormatInt(item.Size, 10))
	event := store.Event{Action: "report.download", EntityType: "report_file", EntityID: strconv.FormatInt(id, 10), Changes: store.Changes{"name": set(item.Name), "format": set(item.Format)}}
	return visit.stream(event, item.Name, contentTypes[item.Format], func(output io.Writer) error {
		_, err := io.Copy(output, file)
		return err
	})
}

type deliveryView struct {
	framed
	Domains  []string
	Printer  string
	Days     int
	Channels int
}

func (visit *visit) handleDelivery() error {
	delivery, err := visit.database.Delivery(visit.ctx())
	if err != nil {
		return err
	}
	channels, err := visit.database.Channels(visit.ctx())
	if err != nil {
		return err
	}
	view := &deliveryView{Domains: delivery.Domains, Days: store.ReportDays, Channels: len(keep(channels, func(channel store.Channel) bool { return channel.Kind == notify.Email }))}
	if visit.printer != nil {
		view.Printer = visit.printer.path
	}
	return visit.show(page{name: "delivery", title: "Report delivery", description: "Where scheduled reports may go, and how PDF files are made."}, view)
}

var domainName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}$`)

func (visit *visit) saveDelivery(domains []string) (store.Delivery, error) {
	delivery := store.Delivery{Domains: []string{}}
	for _, name := range domains {
		name = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(name), "@"))
		if !domainName.MatchString(name) || len(name) > 253 {
			return delivery, refuse(http.StatusBadRequest, "%q is not a domain such as example.com.", name)
		}
		delivery.Domains = append(delivery.Domains, name)
	}
	slices.Sort(delivery.Domains)
	if delivery.Domains = slices.Compact(delivery.Domains); len(delivery.Domains) > maxDomains {
		return delivery, refuse(http.StatusBadRequest, "Write at most %d domains.", maxDomains)
	}
	before, err := visit.database.Delivery(visit.ctx())
	if err != nil {
		return delivery, err
	}
	return delivery, visit.change("setting", "report_delivery", store.Changes{"recipients": changed(before.Domains, delivery.Domains)}, func(tx *store.Tx) error { return tx.SetDelivery(delivery) })
}

func (visit *visit) handleSaveDelivery() error {
	if _, err := visit.saveDelivery(strings.Fields(strings.ReplaceAll(visit.form("domains"), ",", " "))); err != nil {
		return err
	}
	return visit.redirect("/settings/reports", "saved")
}

// scheduleURL opens the form for a report of the page that a person sees.
func (visit *visit) scheduleURL(source, key string, address pageQuery) string {
	if !visit.who.Can(auth.Report) {
		return ""
	}
	address = address.clone()
	address.values.Set("cluster", visit.cluster.Key)
	values := url.Values{"source": {source}, "query": {address.values.Encode()}}
	if key != "" {
		values.Set("dashboard", key)
	}
	return "/reports/new?" + values.Encode()
}
