package web

import (
	"cmp"
	"context"
	"encoding/json"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/chart"
	"github.com/sametsenturka/kubehunt/internal/connect"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	connectionsPath = "/settings/connections"
	deliveryDays    = 30
	shownTickets    = 50
	// tryTimeout ends a test before the console has to give up on the request.
	tryTimeout = 20 * time.Second
)

type connectionKind struct{ Name, Label, Help string }

var connectionKinds = []connectionKind{
	{connect.Splunk, "Splunk", "Sends events to an HTTP Event Collector. Searches and a dashboard are ready to download."},
	{connect.Datadog, "Datadog", "Sends logs to the intake of your Datadog site."},
	{connect.Elastic, "Elasticsearch", "Adds documents in the Elastic Common Schema to an index or a data stream."},
	{connect.HTTP, "OCSF over HTTPS", "Sends JSON in the Open Cybersecurity Schema Framework " + connect.OCSFVersion + " to any address, such as a data lake."},
	{connect.File, "File", "Writes OCSF as JSON lines into a directory that the operator allows, for an agent to pick up."},
	{connect.Jira, "Jira Cloud", "Opens issues in a project, and writes a comment when a scan proves the fix."},
	{connect.ServiceNow, "ServiceNow", "Opens incidents through the Table API, and follows their state."},
	{connect.GitHub, "GitHub Issues", "Opens issues in a private repository. A public one is refused, because everyone could read the findings."},
}

func findConnectionKind(name string) *connectionKind {
	index := slices.IndexFunc(connectionKinds, func(kind connectionKind) bool { return kind.Name == name })
	if index < 0 {
		return nil
	}
	return &connectionKinds[index]
}

// Tickets reports whether the kind opens tickets.
func (kind connectionKind) Tickets() bool { return connect.Tickets(kind.Name) }

type connectionRow struct {
	store.Connection
	Label, Target string
	// Waiting counts the events that the target does not have yet, or the tickets
	// that are not open yet.
	Waiting int
}

// Health is off, stopped, retrying, or working.
func (row connectionRow) Health() string {
	switch {
	case !row.Enabled:
		return "off"
	case row.Stopped:
		return "stopped"
	case row.Problem != "":
		return "retrying"
	}
	return "working"
}

func (row connectionRow) HealthLabel() string {
	return map[string]string{"off": "Off", "stopped": "Stopped", "retrying": "Trying again", "working": "Working"}[row.Health()]
}

// Opens reports whether the connection is for tickets.
func (row connectionRow) Opens() bool { return connect.Tickets(row.Kind) }

func (visit *visit) connectionRow(item store.Connection) (connectionRow, connect.Config, error) {
	config, err := connect.ParseConfig(item.Config)
	if err != nil {
		return connectionRow{}, config, err
	}
	row := connectionRow{Connection: item, Label: findConnectionKind(item.Kind).Label, Target: config.Target(item.Kind)}
	if row.Opens() {
		counts, err := visit.database.TicketCounts(visit.ctx(), item.ID)
		row.Waiting = counts[store.TicketWaiting]
		return row, config, err
	}
	if !item.Enabled {
		return row, config, nil
	}
	selected, err := connect.ParseQuery(item.Query)
	if err != nil { // The connection says so in its problem.
		selected = query.Query{}
	}
	row.Waiting, err = visit.database.Backlog(visit.ctx(), store.FindingQuery{Query: selected, Access: store.Everything, Now: visit.now}, item.Position)
	return row, config, err
}

// deliveries draws how much a connection, or all of them, sent on each day.
func (visit *visit) deliveries(id int64, width int, unit string) (template.HTML, dayTable, error) {
	today := visit.now.UTC().Truncate(24 * time.Hour)
	start := today.AddDate(0, 0, 1-deliveryDays)
	days, err := visit.database.ConnectionDays(visit.ctx(), id, start)
	if err != nil || len(days) == 0 {
		return "", dayTable{}, err
	}
	sent := chart.Line{Name: unit, Color: "color-1", Points: make([]*float64, deliveryDays)}
	failed := chart.Line{Name: "Failed attempts", Points: make([]*float64, deliveryDays)}
	drawing := chart.Time{Width: width, Height: 220, Display: "bars", Whole: true, Partial: true, Summary: unit + " on each day in UTC"}
	for index := range deliveryDays {
		drawing.Starts = append(drawing.Starts, start.AddDate(0, 0, index))
		sent.Points[index], failed.Points[index] = new(float64), new(float64)
	}
	for _, day := range days {
		index := int(day.Day.Sub(start) / (24 * time.Hour))
		*sent.Points[index], *failed.Points[index] = float64(day.Sent), float64(day.Failed)
	}
	drawing.Lines = []chart.Line{sent}
	image := chart.Timeline(drawing)
	drawing.Lines = append(drawing.Lines, failed) // Attempts are no events, so only the table has them.
	return image, newDayTable(drawing), nil
}

type ticketPart struct{ state, label, color string }

var ticketParts = []ticketPart{
	{store.TicketOpen, "Open", "color-1"}, {store.TicketDone, "Closed", "color-2"}, {store.TicketWaiting, "Not opened yet", "color-3"}, {store.TicketGone, "Deleted there", "color-other"},
}

func ticketDonut(counts map[string]int, width int) template.HTML {
	var parts []chart.Part
	for _, item := range ticketParts {
		if counts[item.state] > 0 {
			parts = append(parts, chart.Part{Name: item.label, Value: float64(counts[item.state]), Color: item.color})
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return chart.Donut(width, 220, "Tickets by state", "tickets", parts)
}

type connectionsView struct {
	framed
	Rows    []connectionRow
	Kinds   []connectionKind
	Address bool
	Sent    template.HTML
	Table   dayTable
	Donut   template.HTML
}

func (visit *visit) handleConnections() error {
	items, err := visit.database.Connections(visit.ctx())
	if err != nil {
		return err
	}
	view := &connectionsView{Kinds: connectionKinds, Address: visit.watcher.Address != ""}
	counts := map[string]int{}
	for _, item := range items {
		row, _, err := visit.connectionRow(item)
		if err != nil {
			return err
		}
		view.Rows = append(view.Rows, row)
		if row.Opens() {
			own, err := visit.database.TicketCounts(visit.ctx(), item.ID)
			if err != nil {
				return err
			}
			for state, count := range own {
				counts[state] += count
			}
		}
	}
	width := visit.contentWidth()
	side, wide := width-cardWidth, width-cardWidth
	if len(counts) > 0 && width >= narrowWidth {
		side, wide = 380-cardWidth, width-380-gridGap-cardWidth
	}
	view.Donut = ticketDonut(counts, side)
	if view.Sent, view.Table, err = visit.deliveries(0, wide, "Delivered"); err != nil {
		return err
	}
	return visit.show(page{name: "integrations", title: "Connections", description: "Other systems that get findings, or in which KubeHunt opens tickets. Only administrators choose the targets."}, view)
}

type connectionView struct {
	framed
	Row     connectionRow
	Kind    connectionKind
	Config  connect.Config
	Secrets string
	Exports string
	Sites   []string
	Trial   *connect.Trial
	Problem string
	Sent    template.HTML
	Table   dayTable
	Donut   template.HTML
	Tickets []store.Ticket
	Address bool
}

// secretInput is a field for the reference to a secret.
type secretInput struct {
	Label, Value, Example string
	Needed                bool
}

func secretField(view *connectionView, label, example string, needed bool) secretInput {
	return secretInput{label, view.Config.Secret, example, needed}
}

func (visit *visit) handleConnection() error {
	view := &connectionView{Row: connectionRow{Connection: store.Connection{Kind: visit.r.URL.Query().Get("kind")}}, Config: connect.Config{Each: connect.PerCause, Limit: 20, IssueType: "Task", Table: "incident", CloseCode: "Solution provided", Signals: true}}
	if visit.r.PathValue("id") == "" {
		if findConnectionKind(view.Row.Kind) == nil {
			return visit.redirect(connectionsPath, "")
		}
		return visit.showConnection(view)
	}
	if err := visit.loadConnection(view); err != nil {
		return err
	}
	return visit.showConnection(view)
}

func (visit *visit) loadConnection(view *connectionView) error {
	item, err := visit.pathConnection()
	if err != nil {
		return err
	}
	view.Row, view.Config, err = visit.connectionRow(item)
	return err
}

func (visit *visit) pathConnection() (store.Connection, error) {
	id, err := visit.pathID("id")
	if err != nil {
		return store.Connection{}, err
	}
	return visit.database.Connection(visit.ctx(), id)
}

func (visit *visit) showConnection(view *connectionView) error {
	view.Kind, view.Secrets, view.Exports, view.Sites, view.Address = *findConnectionKind(view.Row.Kind), visit.queue.Sender.Secrets.Directory, visit.connections.Exports, connect.Sites, visit.watcher.Address != ""
	title := "New connection: " + view.Kind.Label
	if id := view.Row.ID; id != 0 {
		title = view.Row.Name
		width := visit.contentWidth()
		side, wide := width-cardWidth, width-cardWidth
		unit := "Events delivered"
		var err error
		if view.Kind.Tickets() {
			unit = "Tickets and comments written"
			counts, err := visit.database.TicketCounts(visit.ctx(), id)
			if err != nil {
				return err
			}
			if len(counts) > 0 && width >= narrowWidth {
				side, wide = 380-cardWidth, width-380-gridGap-cardWidth
			}
			view.Donut = ticketDonut(counts, side)
			if view.Tickets, err = visit.database.Tickets(visit.ctx(), store.TicketFilter{Connection: id, Limit: shownTickets}); err != nil {
				return err
			}
		}
		if view.Sent, view.Table, err = visit.deliveries(id, wide, unit); err != nil {
			return err
		}
	}
	return visit.show(page{name: "integration", menu: "integrations", title: title, description: view.Kind.Help}, view)
}

func (visit *visit) handleSaveConnection() error {
	item := store.Connection{Kind: visit.form("kind"), Name: visit.form("name"), Query: visit.form("q")}
	if visit.r.PathValue("id") != "" {
		existing, err := visit.pathConnection()
		if err != nil {
			return err
		}
		name, text := item.Name, item.Query
		item = existing
		item.Name, item.Query = name, text
		item.Version, _ = strconv.Atoi(visit.form("version"))
	}
	if findConnectionKind(item.Kind) == nil {
		return refuse(http.StatusBadRequest, "Choose a kind of connection.")
	}
	yes := func(name string) bool { return visit.form(name) == "yes" }
	config := connect.Config{
		URL: visit.form("url"), Secret: visit.form("secret"), Username: visit.form("username"), Site: visit.form("site"), Index: visit.form("index"), File: visit.form("file"), Snapshot: yes("snapshot"), Signals: yes("signals"),
		Project: visit.form("project"), IssueType: visit.form("issue_type"), Table: visit.form("table"), Repository: visit.form("repository"), Each: visit.form("ticket_per"), Automatic: yes("automatic"), Close: yes("close"), CloseCode: visit.form("close_code"), Evidence: yes("evidence"),
	}
	config.Limit, _ = strconv.Atoi(visit.form("daily_limit"))
	id, err := visit.saveConnection(item, config)
	if status, message, _ := explain(err); err != nil && status < 500 && status != http.StatusConflict {
		return visit.showConnection(&connectionView{Row: connectionRow{Connection: item, Label: findConnectionKind(item.Kind).Label}, Config: config, Problem: message})
	} else if err != nil {
		return err
	}
	message := "saved"
	if !item.Enabled {
		message = "connected"
	}
	return visit.redirect(connectionsPath+"/"+strconv.FormatInt(id, 10), message)
}

// saveConnection is the only way to store a connection. A new one is off.
func (visit *visit) saveConnection(item store.Connection, config connect.Config) (int64, error) {
	item.Name, item.Query = strings.TrimSpace(item.Name), strings.TrimSpace(item.Query)
	if item.Name == "" || len(item.Name) > 100 {
		return 0, refuse(http.StatusBadRequest, "Give the connection a name with up to 100 characters.")
	}
	config, err := visit.connections.Check(item.Kind, config)
	if err == nil {
		_, err = connect.ParseQuery(item.Query)
	}
	if err != nil {
		return 0, refuse(http.StatusBadRequest, "%s.", strings.TrimSuffix(capitalize(err.Error()), "."))
	}
	if item.Config, err = json.Marshal(config); err != nil {
		return 0, err
	}
	item.CreatedBy = visit.who.Actor.Name
	id := item.ID
	changes := store.Changes{"name": set(item.Name), "kind": set(item.Kind), "destination": set(config.Target(item.Kind)), "query": set(item.Query), "version": set(item.Version + 1)}
	err = visit.changeNamed("connection", func() string { return strconv.FormatInt(id, 10) }, changes, func(tx *store.Tx) error {
		items, err := tx.Connections()
		if err != nil {
			return err
		}
		if slices.ContainsFunc(items, func(other store.Connection) bool {
			return other.ID != item.ID && strings.EqualFold(other.Name, item.Name)
		}) {
			return refuse(http.StatusBadRequest, "There is already a connection with this name.")
		}
		if item.ID != 0 {
			return tx.UpdateConnection(item)
		}
		id, err = tx.CreateConnection(item)
		return err
	})
	if err == nil {
		visit.connections.Wake()
	}
	return id, err
}

func (visit *visit) turnConnection(item store.Connection, on bool, version int) error {
	if item.Enabled == on {
		return nil
	}
	err := visit.change("connection", strconv.FormatInt(item.ID, 10), store.Changes{"name": set(item.Name), "enabled": changed(item.Enabled, on)}, func(tx *store.Tx) error {
		return tx.TurnConnection(item.ID, on, version)
	})
	if err == nil {
		visit.connections.Wake()
	}
	return err
}

func (visit *visit) handleTurnConnection() error {
	item, err := visit.pathConnection()
	if err != nil {
		return err
	}
	on, message := visit.form("enabled") == "yes", "connection_off"
	if on {
		message = "connection_on"
	}
	version, _ := strconv.Atoi(visit.form("version"))
	if err := visit.turnConnection(item, on, version); err != nil {
		return err
	}
	return visit.redirect(connectionsPath+"/"+strconv.FormatInt(item.ID, 10), message)
}

func (visit *visit) tryConnection(item store.Connection) (connect.Trial, error) {
	if err := visit.record("connection", strconv.FormatInt(item.ID, 10), store.Changes{"name": set(item.Name)}); err != nil {
		return connect.Trial{}, err
	}
	ctx, cancel := context.WithTimeoutCause(visit.ctx(), tryTimeout, errSlowTarget)
	defer cancel()
	trial, err := visit.connections.Try(ctx, item)
	if err != nil && visit.ctx().Err() == nil {
		return connect.Trial{Problem: context.Cause(ctx).Error()}, nil
	}
	return trial, err
}

var errSlowTarget = errorText("the target did not answer in " + tryTimeout.String())

type errorText string

func (text errorText) Error() string { return string(text) }

func (visit *visit) handleTryConnection() error {
	view := &connectionView{}
	if err := visit.loadConnection(view); err != nil {
		return err
	}
	trial, err := visit.tryConnection(view.Row.Connection)
	if err != nil {
		return err
	}
	view.Trial = &trial
	return visit.showConnection(view)
}

func (visit *visit) retryConnection(item store.Connection) error {
	err := visit.change("connection", strconv.FormatInt(item.ID, 10), store.Changes{"name": set(item.Name)}, func(tx *store.Tx) error { return tx.RetryConnection(item.ID) })
	if err == nil {
		visit.connections.Wake()
	}
	return err
}

func (visit *visit) handleRetryConnection() error {
	item, err := visit.pathConnection()
	if err != nil {
		return err
	}
	if err := visit.retryConnection(item); err != nil {
		return err
	}
	return visit.redirect(connectionsPath+"/"+strconv.FormatInt(item.ID, 10), "retried")
}

// deleteConnection expects a version, or 0 for any.
func (visit *visit) deleteConnection(item store.Connection, version int) error {
	if version != 0 && version != item.Version {
		return store.ErrConflict
	}
	return visit.change("connection", strconv.FormatInt(item.ID, 10), store.Changes{"name": store.Change{Before: item.Name}}, func(tx *store.Tx) error { return tx.DeleteConnection(item.ID) })
}

func (visit *visit) handleDeleteConnection() error {
	item, err := visit.pathConnection()
	if err != nil {
		return err
	}
	if visit.form("confirm") != item.Name {
		return refuse(http.StatusBadRequest, "Write the name of the connection to delete it.")
	}
	if err := visit.deleteConnection(item, 0); err != nil {
		return err
	}
	return visit.redirect(connectionsPath, "deleted")
}

func (visit *visit) splunkConfig() (connect.Config, error) {
	item, err := visit.pathConnection()
	if err != nil {
		return connect.Config{}, err
	}
	if item.Kind != connect.Splunk {
		return connect.Config{}, store.ErrNotFound
	}
	return connect.ParseConfig(item.Config)
}

func (visit *visit) handleSplunkSearches() error {
	config, err := visit.splunkConfig()
	if err != nil {
		return err
	}
	return visit.download("savedsearches.conf", "text/plain; charset=utf-8", connect.SavedSearches(config))
}

func (visit *visit) handleSplunkDashboard() error {
	config, err := visit.splunkConfig()
	if err != nil {
		return err
	}
	return visit.download("kubehunt-dashboard.xml", "application/xml", connect.Dashboard(config))
}

// ticketsOf returns the tickets of a finding, and where the person can open
// another one. The title of a ticket can name objects that the person cannot
// see, so it is left out.
func (visit *visit) ticketsOf(finding store.Finding) ([]store.Ticket, []store.Connection, error) {
	tickets, err := visit.database.Tickets(visit.ctx(), store.TicketFilter{Finding: finding.ID, Limit: relatedLimit})
	if err != nil {
		return nil, nil, err
	}
	for index := range tickets {
		tickets[index].Title = ""
	}
	if !visit.who.Can(auth.Triage) || finding.State == store.StateResolved {
		return tickets, nil, nil
	}
	items, err := visit.database.Connections(visit.ctx())
	desks := slices.DeleteFunc(items, func(item store.Connection) bool {
		return !item.Enabled || !connect.Tickets(item.Kind) || slices.ContainsFunc(tickets, func(ticket store.Ticket) bool {
			return ticket.ConnectionID == item.ID && ticket.State != store.TicketGone
		})
	})
	return tickets, desks, err
}

// openTicket asks for the ticket of a finding that the person can change.
func (visit *visit) openTicket(finding string, connection int64) error {
	access := visit.who.Access(auth.Triage)
	item, err := visit.database.Finding(visit.ctx(), finding, access)
	if err != nil {
		return err
	}
	target, err := visit.database.Connection(visit.ctx(), connection)
	if err != nil {
		return err
	}
	if !target.Enabled || !connect.Tickets(target.Kind) {
		return refuse(http.StatusConflict, "This connection opens no tickets now.")
	}
	if item.State == store.StateResolved {
		return refuse(http.StatusConflict, "The finding is resolved, so it needs no ticket.")
	}
	config, err := connect.ParseConfig(target.Config)
	if err != nil {
		return err
	}
	err = visit.change("finding", item.ID, store.Changes{"destination": set(target.Name)}, func(tx *store.Tx) error {
		_, err := visit.connections.Want(tx, target, config, item, access, cmp.Or(visit.who.Actor.Name, "Someone"))
		return err
	})
	if err == nil {
		visit.connections.Wake()
	}
	return err
}

func (visit *visit) handleTicket() error {
	connection, _ := strconv.ParseInt(visit.form("connection"), 10, 64)
	if err := visit.openTicket(visit.form("id"), connection); err != nil {
		return err
	}
	return visit.back("/findings", "ticket", 0)
}
