package web

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sametsenturka/kubehunt/internal/auth"
	"github.com/sametsenturka/kubehunt/internal/notify"
	"github.com/sametsenturka/kubehunt/internal/schedule"
	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	reportTick     = 10 * time.Second
	reportRetry    = 5 * time.Minute
	reportAttempts = 3
	reportTime     = 5 * time.Minute
	reportEnding   = ".report"
)

// shelf is the directory of the files that reports made.
type shelf struct {
	mutex sync.Mutex
	root  *os.Root
	// temporary is the directory of a console that keeps its history in memory.
	temporary string
}

// open creates the directory at its first use.
func (shelf *shelf) open(database string) (*os.Root, error) {
	shelf.mutex.Lock()
	defer shelf.mutex.Unlock()
	if shelf.root != nil {
		return shelf.root, nil
	}
	path := filepath.Join(filepath.Dir(database), "reports")
	if database == "" {
		var err error
		if path, err = os.MkdirTemp("", "kubehunt-reports-"); err != nil {
			return nil, err
		}
		shelf.temporary = path
	} else if err := os.MkdirAll(path, 0o700); err != nil {
		return nil, fmt.Errorf("open the directory of reports: %w", err)
	}
	var err error
	shelf.root, err = os.OpenRoot(path)
	return shelf.root, err
}

func (shelf *shelf) close() error {
	shelf.mutex.Lock()
	defer shelf.mutex.Unlock()
	if shelf.root == nil {
		return nil
	}
	err := shelf.root.Close()
	shelf.root = nil
	if shelf.temporary != "" {
		err = errors.Join(err, os.RemoveAll(shelf.temporary))
	}
	return err
}

func (console *console) openReport(name string) (io.ReadCloser, error) {
	root, err := console.shelf.open(console.database.Path())
	if err != nil {
		return nil, err
	}
	return root.Open(name)
}

// stored is a new file with what the console says about it.
type stored struct {
	name, sum string
	size      int64
}

// keepReport writes a file under a random name. A failed one leaves nothing.
func (console *console) keepReport(write func(io.Writer) error) (result stored, err error) {
	root, err := console.shelf.open(console.database.Path())
	if err != nil {
		return stored{}, err
	}
	token, _, err := auth.NewToken()
	if err != nil {
		return stored{}, err
	}
	result.name = token + reportEnding
	file, err := root.OpenFile(result.name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return stored{}, err
	}
	sum := sha256.New()
	err = write(io.MultiWriter(file, sum))
	if err == nil {
		var info fs.FileInfo
		if info, err = file.Stat(); err == nil {
			result.size = info.Size()
		}
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return stored{}, errors.Join(err, root.Remove(result.name))
	}
	result.sum = hex.EncodeToString(sum.Sum(nil))
	return result, nil
}

// halted means that a report can never succeed without a change by a person.
type halted struct{ reason string }

func (halted *halted) Error() string { return halted.reason }

// reader is a visit without a browser. It sees what the owner of the report can
// see at this moment.
func (console *console) reader(ctx context.Context, item store.Report) (*visit, error) {
	path := "/findings"
	if item.Source == store.ReportDashboard {
		path = "/dashboards/" + item.Dashboard
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, path+"?"+item.Query, nil)
	if err != nil {
		return nil, err
	}
	visit := &visit{console: console, w: &probe{header: http.Header{}}, r: request, id: "report-" + strconv.FormatInt(item.ID, 10), now: console.now()}
	switch {
	case item.OwnerID != 0:
		user, err := console.database.User(ctx, item.OwnerID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, &halted{"The account of " + item.Owner + " does not exist any more."}
		} else if err != nil {
			return nil, err
		}
		if user.Disabled {
			return nil, &halted{"The account of " + item.Owner + " is off."}
		}
		if visit.who, err = visit.principal(user); err != nil {
			return nil, err
		}
		if !visit.who.Can(auth.Report) || !visit.who.Can(auth.View) {
			return nil, &halted{"The role of " + item.Owner + " does not allow reports any more."}
		}
	case console.signIn != nil:
		return nil, &halted{"The report is from the time without accounts, so nobody's permission applies to it."}
	default:
		person := *console.local
		visit.who = &person
	}
	if err := visit.selectCluster(); err != nil {
		return nil, &halted{"The cluster of this report is not known any more."}
	}
	return visit, nil
}

// made is the content of a new file.
type made struct {
	stored
	format, summary, problem string
	amount                   amount
}

func (visit *visit) makeReport(item store.Report) (made, error) {
	result := made{format: item.Format}
	var sheet *document
	var err error
	if item.Source == store.ReportDashboard {
		board, found := visit.board(item.Dashboard)
		if errors.Is(found, store.ErrNotFound) {
			return result, &halted{"The dashboard does not exist any more, or " + cmp.Or(visit.who.Username, "you") + " cannot see it."}
		} else if found != nil {
			return result, found
		}
		sheet, err = visit.boardDocument(board, item.Paper)
	} else {
		explorer := visit.explorer()
		if explorer.problem != nil {
			return result, &halted{"The filter is not valid any more: " + explorer.problem.Message}
		}
		if item.Format != formatHTML && item.Format != formatPDF {
			if result.summary, err = explorer.summary(); err != nil {
				return result, err
			}
			result.stored, err = visit.keepReport(func(output io.Writer) (err error) {
				result.amount, err = explorer.write(output, item.Format)
				return err
			})
			return result, err
		}
		sheet, err = explorer.document(item.Paper)
	}
	if err != nil {
		return result, err
	}
	sheet.Title = item.Name
	result.amount, result.summary = sheet.amount, sheet.Summary
	if item.Format == formatPDF {
		problem := "This console has no browser for PDF files, so the report is an HTML file. It prints the same way."
		if visit.printer != nil {
			data, err := visit.printer.document(visit.ctx(), visit.console, sheet)
			if err == nil {
				result.stored, err = visit.keepReport(func(output io.Writer) error {
					_, err := output.Write(data)
					return err
				})
				return result, err
			}
			if visit.ctx().Err() != nil {
				return result, err
			}
			slog.Error("cannot make a PDF", "report", item.ID, "error", err)
			problem = "The browser could not make the PDF, so the report is an HTML file. The log has the details."
		}
		result.format, result.problem = formatHTML, problem
	}
	result.stored, err = visit.keepReport(func(output io.Writer) error { return visit.template.ExecuteTemplate(output, "report", sheet) })
	return result, err
}

// reportMessage checks the recipients again, because the rules can be stricter now. It
// returns no message if the report stays in the console.
func (visit *visit) reportMessage(item store.Report, file store.ReportFile, summary string) (*notify.Message, string, error) {
	if item.Channel == 0 {
		return nil, "", nil
	}
	channel, err := visit.database.Channel(visit.ctx(), item.Channel)
	if errors.Is(err, store.ErrNotFound) {
		return nil, "It was not sent, because the channel does not exist any more.", nil
	} else if err != nil {
		return nil, "", err
	}
	if channel.Kind != notify.Email || !channel.Enabled {
		return nil, "It was not sent, because the channel is off.", nil
	}
	delivery, err := visit.database.Delivery(visit.ctx())
	if err != nil {
		return nil, "", err
	}
	for _, address := range item.Recipients {
		if !allowedRecipient(delivery, address) {
			return nil, "It was not sent, because reports may not go to " + address + ".", nil
		}
	}
	message := &notify.Message{
		Kind: notify.KindReport, Monitor: item.Name, Summary: summary, At: visit.now, To: item.Recipients, Problems: []string{}, Findings: []notify.Finding{}, Total: file.Total,
		Note: "The report is attached. It shows what " + cmp.Or(visit.who.Username, "KubeHunt") + " can see.", File: &notify.Attachment{Stored: file.File, Name: file.Name, Type: contentTypes[file.Format]},
	}
	if file.Size > notify.MaxAttachment {
		message.File, message.Note = nil, "The report is too large for an email. Download it from KubeHunt."
	}
	return message, "", nil
}

func allowedRecipient(delivery store.Delivery, address string) bool {
	at := strings.LastIndex(address, "@")
	return slices.Contains(delivery.Domains, strings.ToLower(address[at+1:]))
}

// runReports makes every report that is due, one after the other. A run that was
// missed while KubeHunt was off happens once.
func (console *console) runReports(ctx context.Context) error {
	items, err := console.database.Reports(ctx, store.ReportFilter{Everyone: true})
	if err != nil {
		return err
	}
	for _, item := range items {
		if item.Enabled && !item.NextRun.After(console.now()) {
			if err := console.runReport(ctx, item); err != nil {
				return err
			}
		}
	}
	return nil
}

func (console *console) runReport(ctx context.Context, item store.Report) error {
	expression, err := schedule.Parse(item.Expression, item.Timezone)
	if err != nil {
		return fmt.Errorf("report %d: %w", item.ID, err)
	}
	started := console.now()
	next := expression.Next(started)
	if next.IsZero() {
		next = started.AddDate(1, 0, 0)
	}
	// The next run is planned first, so a slow report never builds a queue.
	if err := console.database.Write(ctx, func(tx *store.Tx) error { return tx.PlanReport(item.ID, next, item.Failures) }); err != nil {
		return err
	}
	limited, cancel := context.WithTimeout(ctx, reportTime)
	defer cancel()
	file := store.ReportFile{ReportID: item.ID, Format: item.Format, Planned: item.NextRun, OwnerID: item.OwnerID}
	var message *notify.Message
	visit, err := console.reader(limited, item)
	if err == nil {
		var content made
		if content, err = visit.makeReport(item); err == nil {
			file.File, file.SHA256, file.Size, file.Format, file.Rows, file.Total = content.name, content.sum, content.size, content.format, content.amount.Rows, content.amount.Total
			file.Name = cmp.Or(slug(item.Name), "report") + "-" + started.In(expression.Location()).Format("2006-01-02") + "." + content.format
			var problem string
			message, problem, err = visit.reportMessage(item, file, content.summary)
			file.Problem = strings.TrimSpace(content.problem + " " + problem)
		}
	}
	// What happened must be stored even while KubeHunt stops.
	record := context.WithoutCancel(ctx)
	event := store.Event{Actor: store.System, Action: "report.run", EntityType: "report", EntityID: strconv.FormatInt(item.ID, 10), Outcome: store.OutcomeSuccess, Changes: store.Changes{"name": set(item.Name), "format": set(file.Format), "query": set(item.Query), "username": set(item.Owner)}}
	var stop *halted
	switch {
	case err == nil:
		if message != nil {
			event.Changes["recipients"] = set(item.Recipients)
		}
		err = console.database.Write(record, func(tx *store.Tx) error {
			id, err := tx.AddReportFile(file)
			if err != nil {
				return err
			}
			if message != nil {
				message.ID = "report-" + strconv.FormatInt(id, 10)
				if console.watcher.Address != "" {
					message.URL = console.watcher.Address + "/reports/files/" + strconv.FormatInt(id, 10)
				}
				data, err := json.Marshal(message)
				if err != nil {
					return err
				}
				if err := tx.QueueNotification(store.Notification{Event: message.ID, ChannelID: item.Channel, Kind: message.Kind, Message: data}); err != nil {
					return err
				}
			}
			if err := tx.PlanReport(item.ID, next, 0); err != nil {
				return err
			}
			return tx.Audit(event)
		})
		console.queue.Wake()
		return err
	case errors.As(err, &stop):
		event.Action, event.Outcome, event.Changes["reason"] = "report.stopped", store.OutcomeFailure, set(stop.reason)
		return console.database.Write(record, func(tx *store.Tx) error {
			if err := tx.StopReport(item.ID, stop.reason); err != nil {
				return err
			}
			if err := tx.AddSystemEvent(store.SystemEvent{Type: "report.stopped", Level: "warning", Subject: item.Name, Message: fmt.Sprintf("The report %q of %s was stopped. %s", item.Name, item.Owner, stop.reason)}); err != nil {
				return err
			}
			return tx.Audit(event)
		})
	case ctx.Err() != nil:
		// KubeHunt stops. The report is made after the next start.
		return console.database.Write(record, func(tx *store.Tx) error { return tx.PlanReport(item.ID, item.NextRun, item.Failures) })
	}
	slog.Error("cannot make a report", "report", item.ID, "error", err)
	if item.Failures+1 < reportAttempts {
		return console.database.Write(record, func(tx *store.Tx) error {
			return tx.PlanReport(item.ID, started.Add(reportRetry), item.Failures+1)
		})
	}
	status, reason, _ := explain(err)
	if status == http.StatusInternalServerError {
		reason = "Something went wrong in KubeHunt. The log has the details."
	}
	file.Name, file.Problem = item.Name, reason
	event.Outcome = store.OutcomeFailure
	return console.database.Write(record, func(tx *store.Tx) error {
		if _, err := tx.AddReportFile(file); err != nil {
			return err
		}
		if err := tx.PlanReport(item.ID, next, 0); err != nil {
			return err
		}
		if err := tx.AddSystemEvent(store.SystemEvent{Type: "report.failed", Level: "error", Subject: item.Name, Message: fmt.Sprintf("The report %q of %s failed %d times. %s", item.Name, item.Owner, reportAttempts, reason)}); err != nil {
			return err
		}
		return tx.Audit(event)
	})
}

// makeReports runs until the console stops.
func (console *console) makeReports(ctx context.Context) {
	if err := console.sweepReports(ctx); err != nil && ctx.Err() == nil {
		slog.Error("cannot clean the directory of reports", "error", err)
	}
	ticker := time.NewTicker(reportTick)
	defer ticker.Stop()
	for {
		if err := console.runReports(ctx); err != nil && ctx.Err() == nil {
			slog.Error("cannot make the reports", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-console.reportNow:
		}
	}
}

// expireReports removes files after their time. The file goes first, so that no
// file stays without a record.
func (console *console) expireReports(ctx context.Context) error {
	files, err := console.database.OldReportFiles(ctx)
	if err != nil || len(files) == 0 {
		return err
	}
	root, err := console.shelf.open(console.database.Path())
	if err != nil {
		return err
	}
	for _, file := range files {
		if file.File != "" {
			if err := root.Remove(file.File); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		if err := console.database.Write(ctx, func(tx *store.Tx) error { return tx.DeleteReportFile(file.ID) }); err != nil {
			return err
		}
	}
	return nil
}

// sweepReports removes files that a crash left without a record.
func (console *console) sweepReports(ctx context.Context) error {
	if console.database.Path() == "" {
		return nil
	}
	files, err := console.database.AllReportFiles(ctx)
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, file := range files {
		known[file.File] = true
	}
	root, err := console.shelf.open(console.database.Path())
	if err != nil {
		return err
	}
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), reportEnding) && !known[entry.Name()] {
			if err := root.Remove(entry.Name()); err != nil {
				return err
			}
		}
	}
	return nil
}
