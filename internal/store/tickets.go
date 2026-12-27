package store

import (
	"context"
	"database/sql"
	"time"
)

// The states of a ticket. A waiting ticket is not open in the other system yet,
// and one that is gone was deleted there.
const (
	TicketWaiting = "waiting"
	TicketOpen    = "open"
	TicketDone    = "done"
	TicketGone    = "gone"
)

// What the last comment in a ticket says about its findings.
const (
	ToldOpen     = "open"
	ToldResolved = "resolved"
)

// Ticket is a task in another system for one finding or one root cause.
type Ticket struct {
	ID           int64  `json:"id"`
	ConnectionID int64  `json:"connection_id"`
	Connection   string `json:"connection"`
	Kind         string `json:"kind"`
	Key          string `json:"-"`
	Title        string `json:"title"`
	State        string `json:"state"`
	Ref          string `json:"reference,omitempty"`
	URL          string `json:"url,omitempty"`
	// Remote is the status in the words of the other system.
	Remote   string    `json:"remote_status,omitempty"`
	Told     string    `json:"-"`
	ByHand   bool      `json:"-"`
	OpenedBy string    `json:"opened_by"`
	Attempts int       `json:"attempts"`
	NextAt   time.Time `json:"next_attempt_at,omitzero"`
	Problem  string    `json:"problem,omitempty"`
	Stopped  bool      `json:"stopped"`
	Created  time.Time `json:"created_at"`
	Opened   time.Time `json:"opened_at,omitzero"`
	Synced   time.Time `json:"checked_at,omitzero"`
	// Findings counts what the ticket is for, and Unresolved those of them that
	// still count.
	Findings   int `json:"findings"`
	Unresolved int `json:"open_findings"`
}

const (
	ticketUnresolved = `(SELECT COUNT(*) FROM ticket_findings l JOIN findings f ON f.id = l.finding_id WHERE l.ticket_id = t.id AND f.state != 'resolved')`
	ticketColumns    = `SELECT t.id, t.connection_id, c.name, c.kind, t.key, t.title, t.state, t.ref, t.url, t.remote, t.told, t.by_hand, t.opened_by, t.attempts, NULLIF(t.next_at, 0), t.problem, t.stopped, t.created_at, t.opened_at, t.synced_at, (SELECT COUNT(*) FROM ticket_findings l WHERE l.ticket_id = t.id), ` + ticketUnresolved + ` FROM tickets t JOIN connections c ON c.id = t.connection_id`
)

func scanTicket(items *[]Ticket) func(*sql.Rows) error {
	return func(rows *sql.Rows) error {
		var item Ticket
		err := rows.Scan(&item.ID, &item.ConnectionID, &item.Connection, &item.Kind, &item.Key, &item.Title, &item.State, &item.Ref, &item.URL, &item.Remote, &item.Told, &item.ByHand, &item.OpenedBy, &item.Attempts, instant{&item.NextAt}, &item.Problem, &item.Stopped, instant{&item.Created}, instant{&item.Opened}, instant{&item.Synced}, &item.Findings, &item.Unresolved)
		*items = append(*items, item)
		return err
	}
}

// TicketFilter selects tickets. Empty fields match everything.
type TicketFilter struct {
	Connection int64
	Finding    string
	State      string
	Before     int64
	Limit      int
}

// Tickets returns the newest first.
func (store *Store) Tickets(ctx context.Context, filter TicketFilter) ([]Ticket, error) {
	var conditions conditions
	if filter.Connection != 0 {
		conditions.add("t.connection_id = ?", filter.Connection)
	}
	if filter.Finding != "" {
		conditions.add("t.id IN (SELECT ticket_id FROM ticket_findings WHERE finding_id = ?)", filter.Finding)
	}
	if filter.State != "" {
		conditions.add("t.state = ?", filter.State)
	}
	if filter.Before != 0 {
		conditions.add("t.id < ?", filter.Before)
	}
	where, arguments := conditions.where()
	items := []Ticket{}
	return items, store.query(ctx, scanTicket(&items), ticketColumns+where+` ORDER BY t.id DESC LIMIT ?`, append(arguments, limit(filter.Limit))...)
}

// TicketCounts counts the tickets of a connection by state.
func (store *Store) TicketCounts(ctx context.Context, connection int64) (map[string]int, error) {
	counts := map[string]int{}
	items, err := store.counts(ctx, `SELECT state, COUNT(*) FROM tickets WHERE connection_id = ? GROUP BY state`, connection)
	for _, item := range items {
		counts[item.Value] = item.Count
	}
	return counts, err
}

// TicketWork returns the tickets that need a step in the other system and may
// get one now. Those that waited longest come first. Newly opened tickets stay
// below a limit in 24 hours, unless a person asked for them. Closing also returns the
// open tickets whose findings are resolved.
func (store *Store) TicketWork(ctx context.Context, connection int64, now time.Time, allowed int, closing bool, synced time.Time, count int) ([]Ticket, error) {
	var items []Ticket
	return items, store.query(ctx, scanTicket(&items), ticketColumns+` WHERE t.connection_id = ? AND NOT t.stopped AND t.next_at <= ? AND (
		t.state = 'waiting' AND (t.by_hand OR t.id IN (SELECT id FROM tickets WHERE connection_id = ? AND state = 'waiting' AND NOT by_hand AND NOT stopped AND next_at <= ? ORDER BY id LIMIT MAX(0, ? - (SELECT COUNT(*) FROM tickets WHERE connection_id = ? AND NOT by_hand AND opened_at > ?))))
		OR t.state IN ('open', 'done') AND (t.told = 'open') != (`+ticketUnresolved+` > 0)
		OR ? AND t.state = 'open' AND `+ticketUnresolved+` = 0
		OR t.state IN ('open', 'done') AND t.synced_at <= ? AND `+ticketUnresolved+` > 0
	) ORDER BY t.next_at, t.state != 'waiting', COALESCE(t.synced_at, 0), t.id LIMIT ?`, connection, millis(now), connection, millis(now), allowed, connection, millis(now.Add(-day)), closing, millis(synced), count)
}

// TicketFindings returns the findings of a ticket with their details, the most
// severe first.
func (store *Store) TicketFindings(ctx context.Context, ticket int64) ([]Finding, error) {
	var items []Finding
	return items, store.query(ctx, func(rows *sql.Rows) error {
		var payload []byte
		item, err := scanFinding(rows, &payload)
		item.Payload = payload
		items = append(items, item)
		return err
	}, `SELECT `+findingColumns+`, f.payload`+findingTables+` JOIN ticket_findings l ON l.finding_id = f.id WHERE l.ticket_id = ? ORDER BY f.state = 'resolved', f.severity_rank DESC, f.risk DESC, f.id`, ticket)
}

// WantTicket puts findings on the ticket with the key, and makes the ticket if
// there is none. A finding that has a ticket of the connection keeps it. It
// returns the ticket of the first finding.
func (tx *Tx) WantTicket(item Ticket, findings []string) (int64, error) {
	if len(findings) == 0 {
		return 0, ErrNotFound
	}
	var ticket int64
	free := tx.one(`SELECT ticket_id FROM ticket_findings WHERE connection_id = ? AND finding_id = ?`, []any{item.ConnectionID, findings[0]}, &ticket)
	if free == nil {
		if item.ByHand { // A person can replace a ticket that was deleted.
			return ticket, tx.exec(`UPDATE tickets SET state = 'waiting', ref = '', url = '', remote = '', told = 'open', by_hand = 1, attempts = 0, next_at = 0, problem = '', stopped = 0 WHERE id = ? AND state = 'gone'`, ticket)
		}
		return ticket, nil
	} else if free != ErrNotFound {
		return 0, free
	}
	if err := tx.exec(`INSERT INTO tickets (connection_id, key, title, by_hand, opened_by, created_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET by_hand = MAX(by_hand, excluded.by_hand)`, item.ConnectionID, item.Key, item.Title, item.ByHand, item.OpenedBy, millis(tx.Now)); err != nil {
		return 0, err
	}
	if err := tx.one(`SELECT id FROM tickets WHERE connection_id = ? AND key = ?`, []any{item.ConnectionID, item.Key}, &ticket); err != nil {
		return 0, err
	}
	return ticket, tx.exec(`INSERT INTO ticket_findings (connection_id, finding_id, ticket_id) SELECT ?, value, ? FROM json_each(?) WHERE true ON CONFLICT DO NOTHING`, item.ConnectionID, ticket, list(findings))
}

// TicketsNotFixed marks the finished tickets of findings that a later scan still
// found, so that the ticket gets a comment about it.
func (tx *Tx) TicketsNotFixed(connection int64, findings []string) error {
	return tx.exec(`UPDATE tickets SET told = 'resolved' WHERE connection_id = ? AND state = 'done' AND id IN (SELECT ticket_id FROM ticket_findings WHERE finding_id IN (SELECT value FROM json_each(?)))`, connection, list(findings))
}

// DropSolvedTickets removes the tickets that nobody opened yet and whose
// findings are all resolved.
func (tx *Tx) DropSolvedTickets(connection int64) error {
	return tx.exec(`DELETE FROM tickets AS t WHERE t.connection_id = ? AND t.state = 'waiting' AND `+ticketUnresolved+` = 0`, connection)
}

// SaveTicket stores what the other system knows. It ends the problems of the
// ticket.
func (tx *Tx) SaveTicket(item Ticket) error {
	return tx.found(`UPDATE tickets SET state = ?, ref = ?, url = ?, remote = ?, told = ?, attempts = 0, next_at = 0, problem = '', stopped = 0, opened_at = COALESCE(opened_at, ?), synced_at = ? WHERE id = ?`,
		item.State, item.Ref, item.URL, item.Remote, item.Told, millis(tx.Now), millis(tx.Now), item.ID)
}

// TicketFailed stores a failed attempt for one ticket. A zero next time ends the
// attempts until a person starts them again.
func (tx *Tx) TicketFailed(id int64, problem string, next time.Time) error {
	at := int64(0)
	if !next.IsZero() {
		at = millis(next)
	}
	return tx.exec(`UPDATE tickets SET attempts = attempts + 1, next_at = ?, problem = ?, stopped = ? WHERE id = ?`, at, problem, next.IsZero(), id)
}

// TicketIDs returns the unresolved findings of a ticket that nobody marked as
// done yet.
func (tx *Tx) TicketIDs(ticket int64) ([]string, error) {
	return tx.MatchFindingsWhere(`f.state != 'resolved' AND f.status != 'done' AND f.id IN (SELECT finding_id FROM ticket_findings WHERE ticket_id = ?)`, ticket)
}
