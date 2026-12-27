package web

import (
	"net/http"
	"slices"
	"strconv"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/connect"
	"github.com/sametsenturka/kubehunt/internal/store"
)

// connectionRoutes are the addresses for connections and tickets.
var connectionRoutes = []route{
	{http.MethodGet, "connections", auth.Administer, "", (*visit).apiConnections},
	{http.MethodPost, "connections", auth.Administer, "connection.create", (*visit).apiCreateConnection},
	{http.MethodGet, "connections/{id}", auth.Administer, "", (*visit).apiConnection},
	{http.MethodPut, "connections/{id}", auth.Administer, "connection.update", (*visit).apiUpdateConnection},
	{http.MethodDelete, "connections/{id}", auth.Administer, "connection.delete", (*visit).apiDeleteConnection},
	{http.MethodPost, "connections/{id}/state", auth.Administer, "connection.turn", (*visit).apiTurnConnection},
	{http.MethodPost, "connections/{id}/test", auth.Administer, "connection.test", (*visit).apiTryConnection},
	{http.MethodPost, "connections/{id}/retry", auth.Administer, "connection.retry", (*visit).apiRetryConnection},
	{http.MethodGet, "tickets", auth.Administer, "", (*visit).apiTickets},
	{http.MethodGet, "findings/{id}/tickets", auth.View, "", (*visit).apiFindingTickets},
	{http.MethodPost, "findings/{id}/tickets", auth.Triage, "ticket.create", (*visit).apiOpenTicket},
}

// sentConnectionRow is a connection with its health.
type sentConnectionRow struct {
	store.Connection
	Health  string `json:"health"`
	Waiting int    `json:"waiting"`
}

func (visit *visit) apiConnections() error {
	if err := visit.whole(); err != nil {
		return err
	}
	items, err := visit.database.Connections(visit.ctx())
	if err != nil {
		return err
	}
	rows := make([]sentConnectionRow, len(items))
	for index, item := range items {
		row, _, err := visit.connectionRow(item)
		if err != nil {
			return err
		}
		rows[index] = sentConnectionRow{item, row.Health(), row.Waiting}
	}
	return visit.json(http.StatusOK, list{Data: rows})
}

func (visit *visit) apiConnection() error {
	if err := visit.whole(); err != nil {
		return err
	}
	item, err := visit.pathConnection()
	if err != nil {
		return err
	}
	return visit.sendConnection(http.StatusOK, item.ID)
}

func (visit *visit) sendConnection(status int, id int64) error {
	item, err := visit.database.Connection(visit.ctx(), id)
	if err != nil {
		return err
	}
	row, _, err := visit.connectionRow(item)
	if err != nil {
		return err
	}
	visit.w.Header().Set("ETag", etag(item.Version))
	return visit.json(status, sentConnectionRow{item, row.Health(), row.Waiting})
}

type sentConnection struct {
	Name   string         `json:"name"`
	Kind   string         `json:"kind"`
	Query  string         `json:"query"`
	Config connect.Config `json:"config"`
}

func (visit *visit) apiCreateConnection() error {
	var sent sentConnection
	if err := visit.body(&sent); err != nil {
		return err
	}
	id, err := visit.saveConnection(store.Connection{Name: sent.Name, Kind: sent.Kind, Query: sent.Query}, sent.Config)
	if err != nil {
		return err
	}
	visit.w.Header().Set("Location", apiPrefix+"connections/"+strconv.FormatInt(id, 10))
	return visit.sendConnection(http.StatusCreated, id)
}

func (visit *visit) apiUpdateConnection() error {
	item, err := visit.pathConnection()
	if err != nil {
		return err
	}
	if item.Version, err = visit.expectedVersion(); err != nil {
		return err
	}
	var sent sentConnection
	if err := visit.body(&sent); err != nil {
		return err
	}
	if sent.Kind != "" && sent.Kind != item.Kind {
		return refuse(http.StatusBadRequest, "The kind of a connection cannot change. Create a new connection.")
	}
	item.Name, item.Query = sent.Name, sent.Query
	if _, err := visit.saveConnection(item, sent.Config); err != nil {
		return err
	}
	return visit.sendConnection(http.StatusOK, item.ID)
}

func (visit *visit) apiDeleteConnection() error {
	item, err := visit.pathConnection()
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	if err := visit.deleteConnection(item, version); err != nil {
		return err
	}
	visit.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (visit *visit) apiTurnConnection() error {
	item, err := visit.pathConnection()
	if err != nil {
		return err
	}
	version, err := visit.expectedVersion()
	if err != nil {
		return err
	}
	var sent struct {
		Enabled *bool `json:"enabled"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	if sent.Enabled == nil {
		return refuse(http.StatusBadRequest, "Say with enabled whether the connection is on.")
	}
	if err := visit.turnConnection(item, *sent.Enabled, version); err != nil {
		return err
	}
	return visit.sendConnection(http.StatusOK, item.ID)
}

func (visit *visit) apiTryConnection() error {
	item, err := visit.pathConnection()
	if err != nil {
		return err
	}
	trial, err := visit.tryConnection(item)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, struct {
		Works bool `json:"works"`
		connect.Trial
	}{trial.Problem == "", trial})
}

func (visit *visit) apiRetryConnection() error {
	item, err := visit.pathConnection()
	if err != nil {
		return err
	}
	if err := visit.retryConnection(item); err != nil {
		return err
	}
	return visit.sendConnection(http.StatusOK, item.ID)
}

func (visit *visit) apiTickets() error {
	if err := visit.whole("connection_id", "state", "limit", "cursor"); err != nil {
		return err
	}
	values := visit.r.URL.Query()
	size, err := visit.pageSize()
	if err != nil {
		return err
	}
	filter := store.TicketFilter{State: values.Get("state"), Limit: size + 1}
	if filter.State != "" && !slices.ContainsFunc(ticketParts, func(part ticketPart) bool { return part.state == filter.State }) {
		return refuse(http.StatusBadRequest, "The state must be waiting, open, done, or gone.")
	}
	if text := values.Get("connection_id"); text != "" {
		if filter.Connection, err = strconv.ParseInt(text, 10, 64); err != nil || filter.Connection < 1 {
			return refuse(http.StatusBadRequest, "The connection is a number.")
		}
	}
	if filter.Before, err = visit.numberCursor(); err != nil {
		return err
	}
	items, err := visit.database.Tickets(visit.ctx(), filter)
	if err != nil {
		return err
	}
	answer := list{}
	if len(items) > size {
		items = items[:size]
		answer.Next = strconv.FormatInt(items[size-1].ID, 10)
	}
	answer.Data = items
	return visit.json(http.StatusOK, answer)
}

func (visit *visit) apiFindingTickets() error {
	if err := visit.known(); err != nil {
		return err
	}
	item, err := visit.database.Finding(visit.ctx(), visit.r.PathValue("id"), visit.access())
	if err != nil {
		return err
	}
	tickets, _, err := visit.ticketsOf(item)
	if err != nil {
		return err
	}
	return visit.json(http.StatusOK, list{Data: tickets})
}

func (visit *visit) apiOpenTicket() error {
	var sent struct {
		Connection int64 `json:"connection_id"`
	}
	if err := visit.body(&sent); err != nil {
		return err
	}
	id := visit.r.PathValue("id")
	if err := visit.openTicket(id, sent.Connection); err != nil {
		return err
	}
	tickets, err := visit.database.Tickets(visit.ctx(), store.TicketFilter{Finding: id, Connection: sent.Connection, Limit: 1})
	if err != nil {
		return err
	}
	tickets[0].Title = ""
	return visit.json(http.StatusAccepted, tickets[0])
}
