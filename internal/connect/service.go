package connect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/query"
	"github.com/sametsenturka/kubehunt/internal/store"
	"github.com/sametsenturka/kubehunt/internal/work"
)

const (
	tick = 10 * time.Second
	// lookEvery is the time between two looks at the status of a ticket.
	lookEvery = 10 * time.Minute
	// ticketsAtOnce limits the steps of one round, and mostFailures ends a round
	// in which nothing works.
	ticketsAtOnce = 20
	mostFailures  = 3
	maxProblem    = 500
)

// Service runs the connections.
type Service struct {
	Store  *store.Store
	Sender *notify.Sender
	// Exports is the directory for files, or empty if files are not allowed.
	Exports string
	// Address is where people open KubeHunt, or empty if nobody said so.
	Address string

	wake    chan struct{}
	files   sync.Mutex
	largest int64 // Replaces largestFile in a test.
}

func New(database *store.Store, sender *notify.Sender) *Service {
	return &Service{Store: database, Sender: sender, wake: make(chan struct{}, 1)}
}

// Wake makes the loop look at once.
func (service *Service) Wake() {
	select {
	case service.wake <- struct{}{}:
	default:
	}
}

// Loop works on the connections until the context ends.
func (service *Service) Loop(ctx context.Context) {
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		for {
			more, err := service.Tick(ctx)
			if err != nil && ctx.Err() == nil {
				slog.Error("cannot work on the connections", "error", err)
			}
			if err != nil || !more {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-service.wake:
		}
	}
}

// Tick makes one round for each connection that is on, and reports whether
// there is more to do at once. Connections do not wait for each other.
func (service *Service) Tick(ctx context.Context) (bool, error) {
	items, err := service.Store.Connections(ctx)
	if err != nil {
		return false, err
	}
	now := service.Store.Now()
	more, errs := make([]bool, len(items)), make([]error, len(items))
	var group sync.WaitGroup
	for index, item := range items {
		if item.Enabled && !item.Stopped && !item.NextAt.After(now) {
			group.Go(func() { more[index], errs[index] = service.round(ctx, item) })
		}
	}
	group.Wait()
	return slices.Contains(more, true), errors.Join(errs...)
}

func (service *Service) round(ctx context.Context, item store.Connection) (bool, error) {
	config, err := ParseConfig(item.Config)
	if err == nil {
		config, err = service.Check(item.Kind, config)
	}
	var selected query.Query
	if err == nil {
		selected, err = ParseQuery(item.Query)
	}
	if err != nil {
		return false, service.failed(ctx, item, err)
	}
	selection := store.FindingQuery{Query: selected, Access: store.Everything, Now: service.Store.Now()}
	var more bool
	if Tickets(item.Kind) {
		more, err = service.tickets(ctx, item, config, selection)
	} else {
		more, err = service.stream(ctx, item, config, selection)
	}
	if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrNotFound) {
		return false, nil // Somebody changed the connection. The next round reads it again.
	}
	return more, err
}

// failed stores that an attempt did not work, and when the next one is.
func (service *Service) failed(ctx context.Context, item store.Connection, problem error) error {
	if ctx.Err() != nil {
		return ctx.Err() // KubeHunt stops, and the target did nothing wrong.
	}
	text := shorten(problem.Error(), maxProblem)
	next := service.next(item.Attempts+1, problem)
	return service.write(ctx, func(tx *store.Tx) error {
		if next.IsZero() {
			if err := tx.AddSystemEvent(store.SystemEvent{Type: "connection.stopped", Level: "error", Subject: item.Name, Message: fmt.Sprintf("The connection stopped after %d attempts. %s. Nothing is lost: it goes on when an administrator starts it again.", item.Attempts+1, text)}); err != nil {
				return err
			}
		}
		return tx.ConnectionFailed(item.ID, text, next)
	})
}

func (service *Service) next(failed int, problem error) time.Time {
	wait, again := notify.Wait(failed)
	if !again {
		return time.Time{}
	}
	var refused *notify.StatusError
	if errors.As(problem, &refused) {
		wait = max(wait, refused.RetryAfter)
	}
	return service.Store.Now().Add(wait)
}

// write stores an outcome even while KubeHunt stops, because the other system
// has it already.
func (service *Service) write(ctx context.Context, change func(*store.Tx) error) error {
	return service.Store.Write(context.WithoutCancel(ctx), change)
}

// stream sends the next events. The position moves only after the target
// accepted a batch, so nothing is lost and at worst something arrives twice.
func (service *Service) stream(ctx context.Context, item store.Connection, config Config, selection store.FindingQuery) (bool, error) {
	// A sign of an attack does not wait behind the findings of a large scan.
	if more, err := service.signals(ctx, item, config); more || err != nil {
		return more, err
	}
	changes, last, err := service.Store.ChangedFindings(ctx, selection, item.Position, mostEvents)
	if err != nil {
		return false, err
	}
	if len(changes) > 0 {
		var batch [][]byte
		size, taken := 0, 0
		for _, change := range changes {
			event := service.format(item.Kind, config, service.changed(change, config.Evidence))
			if size+len(event)+1 > mostBytes && taken > 0 {
				last = changes[taken-1].ID
				break
			}
			batch, size, taken = append(batch, event), size+len(event)+1, taken+1
		}
		return service.send(ctx, item, config, batch, last, item.Snapshot)
	}
	if last != item.Position {
		if err := service.write(ctx, func(tx *store.Tx) error { return tx.MoveConnection(item, last, item.Snapshot, 0) }); err != nil {
			return false, err
		}
		item.Position = last
	}
	if !config.Snapshot {
		return false, nil
	}
	return service.snapshot(ctx, item, config, selection)
}

// snapshot sends the open findings of a cluster after a scan.
func (service *Service) snapshot(ctx context.Context, item store.Connection, config Config, selection store.FindingQuery) (bool, error) {
	at := item.Snapshot
	if at.Now == 0 {
		var err error
		if at.Now, err = service.Store.NextSnapshot(ctx, at.Done); err != nil || at.Now == 0 {
			return false, err
		}
		at.After = ""
	}
	scan, err := service.Store.Scan(ctx, at.Now)
	if errors.Is(err, store.ErrNotFound) { // Retention removed it.
		return true, service.write(ctx, func(tx *store.Tx) error {
			return tx.MoveConnection(item, item.Position, store.Snapshot{Done: at.Now}, 0)
		})
	} else if err != nil {
		return false, err
	}
	selection.Cluster = scan.ClusterID
	findings, err := service.Store.SnapshotFindings(ctx, selection, at.After, mostEvents)
	if err != nil {
		return false, err
	}
	var batch [][]byte
	size := 0
	for _, finding := range findings {
		event := service.format(item.Kind, config, service.listed(finding, scan.ID, config.Evidence))
		if size+len(event)+1 > mostBytes && len(batch) > 0 {
			break
		}
		batch, size, at.After = append(batch, event), size+len(event)+1, finding.ID
	}
	if len(batch) == len(findings) && len(findings) < mostEvents {
		at = store.Snapshot{Done: at.Now}
	}
	if len(batch) == 0 {
		return true, service.write(ctx, func(tx *store.Tx) error { return tx.MoveConnection(item, item.Position, at, 0) })
	}
	return service.send(ctx, item, config, batch, item.Position, at)
}

func (service *Service) send(ctx context.Context, item store.Connection, config Config, batch [][]byte, position int64, snapshot store.Snapshot) (bool, error) {
	if _, err := service.deliver(ctx, item.Kind, config, batch); err != nil {
		return false, service.failed(ctx, item, err)
	}
	return true, service.write(ctx, func(tx *store.Tx) error { return tx.MoveConnection(item, position, snapshot, len(batch)) })
}

// Trial is the outcome of a test.
type Trial struct {
	// Status is the answer of the target, or 0 if there was none.
	Status  int    `json:"status,omitempty"`
	Problem string `json:"problem,omitempty"`
}

// Try sends a sample event, or looks at the settings of a system with tickets.
// It opens no ticket.
func (service *Service) Try(ctx context.Context, item store.Connection) (Trial, error) {
	config, err := ParseConfig(item.Config)
	if err == nil {
		config, err = service.Check(item.Kind, config)
	}
	var status int
	if err == nil && Tickets(item.Kind) {
		var desk desk
		if desk, err = service.desk(item.Kind, config); err == nil {
			status, err = desk.check(ctx)
		}
	} else if err == nil {
		status, err = service.deliver(ctx, item.Kind, config, [][]byte{service.format(item.Kind, config, service.sample())})
	}
	if err != nil && ctx.Err() != nil {
		return Trial{}, ctx.Err()
	}
	trial := Trial{Status: status}
	if err != nil {
		trial.Problem = shorten(err.Error(), maxProblem)
	}
	return trial, nil
}

// Marker names a ticket in the other system. It stays the same for a key.
func Marker(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "kubehunt-" + hex.EncodeToString(sum[:10])
}

// Want asks for the ticket of a finding, for a person or for KubeHunt itself. A
// ticket for a cause also gets the other open findings with it that the access
// allows.
func (service *Service) Want(tx *store.Tx, connection store.Connection, config Config, finding store.Finding, access store.Access, actor string) (int64, error) {
	key, ids := "finding\x00"+finding.ID, []string{finding.ID}
	if config.Each == PerCause {
		cause, selected := work.Cause(finding)
		others, err := tx.MatchFindings(store.FindingQuery{Query: selected, Cluster: finding.ClusterID, Access: access, Now: tx.Now})
		if err != nil {
			return 0, err
		}
		open, err := tx.WorkFindings(store.FindingQuery{IDs: others, Access: store.Everything, Now: tx.Now})
		if err != nil {
			return 0, err
		}
		key = "cause\x00" + cause
		for _, other := range open {
			if other.ID != finding.ID && other.Open() && !other.Muted {
				ids = append(ids, other.ID)
			}
		}
	}
	return tx.WantTicket(store.Ticket{ConnectionID: connection.ID, Key: key, Title: title(service.record(finding, false), len(ids)), ByHand: actor != "", OpenedBy: actorName(actor)}, ids)
}

func actorName(actor string) string {
	if actor == "" {
		return "KubeHunt"
	}
	return actor
}

// tickets first decides which tickets have to exist, and then works on them.
func (service *Service) tickets(ctx context.Context, item store.Connection, config Config, selection store.FindingQuery) (bool, error) {
	everything := selection
	everything.Query = query.Query{}
	changes, last, err := service.Store.ChangedFindings(ctx, everything, item.Position, mostEvents)
	if err != nil {
		return false, err
	}
	if last != item.Position {
		if err := service.write(ctx, func(tx *store.Tx) error { return service.plan(tx, item, config, selection, changes, last) }); err != nil {
			return false, err
		}
		if len(changes) == mostEvents {
			return true, nil
		}
	}
	return service.workOn(ctx, item, config)
}

func (service *Service) plan(tx *store.Tx, item store.Connection, config Config, selection store.FindingQuery, changes []store.Changed, last int64) error {
	if err := tx.MoveConnection(item, last, item.Snapshot, 0); err != nil {
		return err
	}
	wanted, notFixed := []string{}, []string{}
	for _, change := range changes {
		switch change.Type {
		case store.EventOpened, store.EventReopened, store.EventSeverityChanged:
			// What the first scan found was there before, and would open a ticket for
			// everything at once.
			if !change.Baseline {
				wanted = append(wanted, change.Finding.ID)
			}
		case work.EventNotFixed:
			notFixed = append(notFixed, change.Finding.ID)
		}
	}
	if config.Automatic && len(wanted) > 0 {
		selection.IDs = wanted
		findings, err := tx.WorkFindings(selection)
		if err != nil {
			return err
		}
		for _, finding := range findings {
			if !finding.Open() || finding.Muted {
				continue
			}
			if _, err := service.Want(tx, item, config, finding.Finding, store.Everything, ""); err != nil {
				return err
			}
		}
	}
	return errors.Join(tx.TicketsNotFixed(item.ID, notFixed), tx.DropSolvedTickets(item.ID))
}

// workOn makes the next step for some tickets. A problem of one ticket does not
// stop the others, but a problem of the target ends the round.
func (service *Service) workOn(ctx context.Context, item store.Connection, config Config) (bool, error) {
	now := service.Store.Now()
	tickets, err := service.Store.TicketWork(ctx, item.ID, now, config.Limit, config.Close, now.Add(-lookEvery), ticketsAtOnce)
	if err != nil || len(tickets) == 0 {
		return false, err
	}
	desk, err := service.desk(item.Kind, config)
	if err != nil {
		return false, service.failed(ctx, item, err)
	}
	failures := 0
	for _, ticket := range tickets {
		sent, err := service.step(ctx, desk, config, ticket)
		if err == nil {
			failures = 0
			if err := service.write(ctx, func(tx *store.Tx) error { return tx.Delivered(item.ID, sent) }); err != nil {
				return false, err
			}
			continue
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		var broken *storeError
		if errors.As(err, &broken) {
			return false, broken.error
		}
		if failures++; !ofTicket(err) || failures == mostFailures {
			return false, service.failed(ctx, item, err)
		}
		if err := service.write(ctx, func(tx *store.Tx) error {
			return tx.TicketFailed(ticket.ID, shorten(err.Error(), maxProblem), service.next(ticket.Attempts+1, err))
		}); err != nil {
			return false, err
		}
	}
	return true, nil // The next round finds nothing if this was all.
}

// ofTicket reports whether only this ticket has the problem.
func ofTicket(err error) bool {
	var refused *notify.StatusError
	return errors.As(err, &refused) && slices.Contains([]int{http.StatusBadRequest, http.StatusNotFound, http.StatusConflict, http.StatusGone, http.StatusUnprocessableEntity}, refused.Status)
}

// storeError is a problem of the database and not of the target.
type storeError struct{ error }

// step brings one ticket and the other system together. It returns how much it
// wrote there.
func (service *Service) step(ctx context.Context, desk desk, config Config, ticket store.Ticket) (int, error) {
	marker := Marker(ticket.Key)
	if ticket.State == store.TicketWaiting {
		findings, err := service.Store.TicketFindings(ctx, ticket.ID)
		if err != nil {
			return 0, &storeError{err}
		}
		if len(findings) == 0 {
			return 0, nil
		}
		found, err := desk.find(ctx, marker)
		if errors.Is(err, errNoTicket) {
			records := service.records(findings, config.Evidence)
			found, err = desk.open(ctx, draft{marker, ticket.Title, records[0].Working, describe(records)})
		}
		if err != nil {
			return 0, err
		}
		ticket.State, ticket.Ref, ticket.URL, ticket.Remote, ticket.Told = store.TicketOpen, found.ref, found.url, found.status, store.ToldOpen
		return 1, service.save(ctx, ticket)
	}
	found, err := desk.look(ctx, ticket.Ref, marker)
	if errors.Is(err, errNoTicket) {
		ticket.State, ticket.Remote = store.TicketGone, ""
		return 0, service.save(ctx, ticket)
	} else if err != nil {
		return 0, err
	}
	closed := found.done && ticket.State == store.TicketOpen
	ticket.Remote, ticket.State = found.status, store.TicketOpen
	if found.done {
		ticket.State = store.TicketDone
	}
	if closed && ticket.Unresolved > 0 {
		return 0, service.finish(ctx, ticket)
	}
	sent := 0
	if solved := ticket.Unresolved == 0; solved != (ticket.Told == store.ToldResolved) {
		if err := service.tell(ctx, desk, &ticket, marker, solved); err != nil {
			return 0, err
		}
		sent++
	}
	if config.Close && ticket.Unresolved == 0 && ticket.State == store.TicketOpen {
		if err := desk.close(ctx, ticket.Ref, marker); err != nil {
			return sent, err
		}
		if found, err = desk.look(ctx, ticket.Ref, marker); err == nil {
			ticket.Remote = found.status
		}
		ticket.State = store.TicketDone
		sent++
	}
	return sent, service.save(ctx, ticket)
}

// tell writes in a ticket that its findings are gone or that they are back.
func (service *Service) tell(ctx context.Context, desk desk, ticket *store.Ticket, marker string, solved bool) error {
	findings, err := service.Store.TicketFindings(ctx, ticket.ID)
	if err != nil {
		return &storeError{err}
	}
	note, told := returnedNote(service.records(findings, false)), store.ToldOpen
	if solved {
		var last time.Time
		for _, finding := range findings {
			if finding.ResolvedAt.After(last) {
				last = finding.ResolvedAt
			}
		}
		note, told = resolvedNote(last), store.ToldResolved
	}
	if err := desk.comment(ctx, ticket.Ref, marker, note); err != nil {
		return err
	}
	ticket.Told = told
	// A problem of the next step must not write the comment again.
	return service.save(ctx, *ticket)
}

// finish marks the findings of a closed ticket as done. Only the next scan can
// resolve them.
func (service *Service) finish(ctx context.Context, ticket store.Ticket) error {
	err := service.write(ctx, func(tx *store.Tx) error {
		ids, err := tx.TicketIDs(ticket.ID)
		if err != nil {
			return err
		}
		for part := range slices.Chunk(ids, work.Largest) {
			done := store.StatusDone
			if _, err := work.Apply(tx, work.Person{Name: ticket.Connection + " " + ticket.Ref, Access: store.Everything}, part, work.Change{Status: &done}); err != nil {
				return err
			}
		}
		return tx.SaveTicket(ticket)
	})
	return broken(err)
}

func (service *Service) save(ctx context.Context, ticket store.Ticket) error {
	return broken(service.write(ctx, func(tx *store.Tx) error { return tx.SaveTicket(ticket) }))
}

func broken(err error) error {
	if err == nil {
		return nil
	}
	return &storeError{err}
}

func (service *Service) records(findings []store.Finding, evidence bool) []Record {
	records := make([]Record, len(findings))
	for index, finding := range findings {
		records[index] = service.record(finding, evidence)
	}
	return records
}
