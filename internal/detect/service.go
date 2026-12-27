package detect

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	// Silence is the time without events after which a log counts as broken.
	Silence = 15 * time.Minute
	// LargestBody and PerMinute limit what a cluster can send.
	LargestBody = 10 << 20
	PerMinute   = 100_000

	// ahead is how far the clock of an API server may be in front.
	ahead = 5 * time.Minute
	// atOnce is the number of events in one step, so that other writes get a turn.
	atOnce      = 1000
	mostObjects = 60
)

// ErrTooMany is returned if a cluster sends more than PerMinute.
var ErrTooMany = errors.New("this cluster sent too many events in the last minute")

// Service judges the audit logs of the clusters.
type Service struct {
	Store *store.Store
	// Files maps the names of clusters to their log files.
	Files map[string]string
	// Cluster returns the ID of a configured cluster, or nothing before its
	// first scan.
	Cluster func(name string) string
	// Found is called after a new signal.
	Found func()
	// history judges events of any age and leaves out what needs a longer past.
	history bool

	mu     sync.Mutex
	minute time.Time
	counts map[string]int
	// problems says which files cannot be read.
	problems map[string]string
}

func New(database *store.Store) *Service {
	return &Service{Store: database, Cluster: func(string) string { return "" }, counts: map[string]int{}, problems: map[string]string{}}
}

// Outcome says what became of the events of a request.
type Outcome struct {
	Accepted int `json:"accepted"`
	// Repeated events were already there. Skipped ones are of a stage that does
	// not count, and Outdated ones are too old.
	Repeated int `json:"repeated"`
	Skipped  int `json:"skipped"`
	Outdated int `json:"outdated"`
	Broken   int `json:"broken"`
	Signals  int `json:"signals"`
}

func (outcome *Outcome) add(other Outcome) {
	outcome.Accepted += other.Accepted
	outcome.Repeated += other.Repeated
	outcome.Outdated += other.Outdated
	outcome.Signals += other.Signals
}

// Take judges the events that a cluster sent, unless there are too many.
func (service *Service) Take(ctx context.Context, cluster string, batch Batch) (Outcome, error) {
	if !service.room(cluster, batch.Size()) {
		return Outcome{}, errors.Join(ErrTooMany, service.Refuse(ctx, cluster, batch.Size()))
	}
	return service.judge(ctx, cluster, batch, nil)
}

func (service *Service) room(cluster string, count int) bool {
	service.mu.Lock()
	defer service.mu.Unlock()
	if minute := service.Store.Now().Truncate(time.Minute); !minute.Equal(service.minute) {
		service.minute, service.counts = minute, map[string]int{}
	}
	if service.counts[cluster]+count > PerMinute {
		return false
	}
	service.counts[cluster] += count
	return true
}

// Refuse counts events that were not judged.
func (service *Service) Refuse(ctx context.Context, cluster string, count int) error {
	return service.Store.Write(ctx, func(tx *store.Tx) error {
		log, err := tx.AuditLog(cluster, tx.Now)
		if err != nil {
			return err
		}
		log.Refused, log.HeardAt = log.Refused+int64(count), tx.Now
		return tx.SaveAuditLog(log)
	})
}

// judge works through a batch in steps. The place of a file moves together with
// the last step, so a restart neither loses nor repeats an event.
func (service *Service) judge(ctx context.Context, cluster string, batch Batch, place *Place) (Outcome, error) {
	total := Outcome{Skipped: batch.Skipped, Broken: batch.Broken}
	events := batch.Events
	slices.SortStableFunc(events, func(left, right Event) int { return left.At.Compare(right.At) })
	first := true
	for first || len(events) > 0 {
		step := events[:min(len(events), atOnce)]
		events = events[len(step):]
		var outcome Outcome
		err := service.Store.Write(ctx, func(tx *store.Tx) error {
			outcome = Outcome{}
			start := tx.Now
			if len(step) > 0 {
				start = step[0].At
			}
			log, err := tx.AuditLog(cluster, start)
			if err != nil {
				return err
			}
			if len(step) > 0 || batch.Size() > 0 {
				log.HeardAt = tx.Now
			}
			if first {
				log.Broken += int64(batch.Broken)
			}
			if place != nil && len(events) == 0 {
				if log.Place, err = json.Marshal(place); err != nil {
					return err
				}
			}
			judge := &judge{Tx: tx, log: log, history: service.history, windows: map[window][]store.AuditMark{}, running: map[string][]string{}}
			if outcome, err = judge.run(step); err != nil {
				return err
			}
			return tx.SaveAuditLog(judge.log)
		})
		if err != nil {
			return total, err
		}
		first = false
		total.add(outcome)
	}
	if total.Signals > 0 && service.Found != nil {
		service.Found()
	}
	return total, nil
}

// judge decides about some events of one log in one transaction.
type judge struct {
	*store.Tx
	log        store.AuditLog
	history    bool
	exceptions []store.SignalException
	touched    bool
	// windows and running keep what one step needs again and again.
	windows map[window][]store.AuditMark
	running map[string][]string
}

func (judge *judge) run(events []Event) (Outcome, error) {
	var outcome Outcome
	var err error
	if judge.exceptions, err = judge.SignalExceptions(); err != nil {
		return outcome, err
	}
	hours := map[store.AuditHour]int{}
	for _, event := range events {
		if !judge.history && (event.At.Before(judge.Now.Add(-store.AuditEventAge)) || event.At.After(judge.Now.Add(ahead))) {
			outcome.Outdated++
			continue
		}
		sum := sha256.Sum256([]byte(event.ID))
		fresh, err := judge.SeeAuditEvent(judge.log.ID, sum[:16], event.At)
		if err != nil {
			return outcome, err
		}
		if !fresh {
			outcome.Repeated++
			continue
		}
		if judge.log.Accepted == 0 && outcome.Accepted == 0 {
			judge.log.FirstAt, judge.log.LastAt = event.At, event.At
		}
		outcome.Accepted++
		if event.At.After(judge.log.LastAt) {
			judge.log.LastAt = event.At
		}
		hours[store.AuditHour{Hour: event.At.Truncate(time.Hour), Identity: event.User, Verb: event.Verb, Resource: cmp.Or(event.What(), "/"), Namespace: event.Namespace, Outcome: event.Outcome()}]++
		judge.look(event)
		for _, rule := range Rules {
			created, err := judge.apply(rule, event)
			if err != nil {
				return outcome, fmt.Errorf("%s: %w", rule.ID, err)
			}
			if created {
				outcome.Signals++
			}
		}
	}
	for hour, count := range hours {
		if err := judge.CountAuditEvents(judge.log.ID, hour, count); err != nil {
			return outcome, err
		}
	}
	for key, marks := range judge.windows {
		if err := judge.SaveAuditMarks(judge.log.ID, key.rule, key.identity, marks, marks[len(marks)-1].At); err != nil {
			return outcome, err
		}
	}
	judge.log.Accepted += int64(outcome.Accepted)
	judge.log.Outdated += int64(outcome.Outdated)
	if outcome.Accepted > 0 {
		judge.log.Silent = false
	}
	if judge.touched {
		return outcome, judge.RefreshSignaled(judge.log.ClusterID)
	}
	return outcome, nil
}

// look notes if the audit policy leaves out content that a rule needs. The last
// event with or without it decides.
func (judge *judge) look(event Event) {
	if event.Subresource != "" || !event.succeeded() || event.Verb != "create" {
		return
	}
	need := ""
	if isBinding(event.Resource) {
		need = "bindings"
	} else if isWorkload(event.Resource) {
		need = "pods"
	} else {
		return
	}
	known := slices.Index(judge.log.Blind, need)
	if event.facts.blind && known < 0 {
		judge.log.Blind = append(judge.log.Blind, need)
	} else if !event.facts.blind && known >= 0 {
		judge.log.Blind = slices.Delete(judge.log.Blind, known, known+1)
	}
}

// excepted reports whether the work of an identity is normal for a rule.
func (judge *judge) excepted(rule, identity string) bool {
	return slices.ContainsFunc(judge.exceptions, func(item store.SignalException) bool {
		return item.Enabled && (len(item.Rules) == 0 || slices.Contains(item.Rules, rule)) && slices.ContainsFunc(item.Identities, func(pattern string) bool { return Matches(pattern, identity) })
	})
}

// Learned is when the rules for new values start to report.
func Learned(log store.AuditLog) time.Time { return log.FirstAt.Add(Learning) }

func (judge *judge) apply(rule Rule, event Event) (bool, error) {
	value, detail, found := rule.find(event)
	if !found || judge.excepted(rule.ID, event.User) {
		return false, nil
	}
	event.Detail = short(detail)
	if event.As != "" {
		event.Detail += ", as " + event.As
	}
	events := []store.AuditEvent{event.AuditEvent}
	if rule.Method == MethodNew || rule.again {
		if rule.Method == MethodNew && judge.history {
			return false, nil
		}
		fresh, err := judge.SeeAuditValue(judge.log.ID, rule.ID, hashed(value), event.At)
		if err != nil {
			return false, err
		}
		if rule.Method == MethodNew && (!fresh || event.At.Before(Learned(judge.log))) || rule.again && !fresh && event.Verb != "create" {
			return false, nil
		}
	}
	if rule.Method == MethodThreshold {
		var err error
		if events, err = judge.count(rule, event, value); err != nil || len(events) == 0 {
			return false, err
		}
	}
	return judge.report(rule, event, events)
}

// hashed keeps long values short in the database.
func hashed(value string) string {
	if len(value) <= 200 {
		return value
	}
	sum := sha256.Sum256([]byte(value))
	return fmt.Sprintf("%s#%x", strings.ToValidUTF8(value[:120], ""), sum[:16])
}

type window struct{ rule, identity string }

// count adds an event to the window of its identity. It returns the events that
// no signal has yet if the window is full.
func (judge *judge) count(rule Rule, event Event, value string) ([]store.AuditEvent, error) {
	key := window{rule.ID, event.User}
	marks, known := judge.windows[key]
	if !known {
		var err error
		if marks, err = judge.AuditMarks(judge.log.ID, rule.ID, event.User); err != nil {
			return nil, err
		}
	}
	mark := store.AuditMark{AuditEvent: event.AuditEvent, Value: hashed(value)}
	mark.Groups = nil
	marks = slices.DeleteFunc(marks, func(other store.AuditMark) bool {
		same := other.Value == mark.Value
		mark.Told = mark.Told || same && other.Told
		return same || event.At.Sub(other.At) >= rule.Within
	})
	marks = append(marks, mark)
	marks = marks[max(0, len(marks)-rule.Limit):]
	var events []store.AuditEvent
	if len(marks) == rule.Limit {
		for index := range marks {
			if !marks[index].Told {
				marks[index].Told = true
				events = append(events, marks[index].AuditEvent)
			}
		}
	}
	judge.windows[key] = marks
	return events, nil
}

// report adds events to the signal of the last hour, or makes a new one.
func (judge *judge) report(rule Rule, event Event, events []store.AuditEvent) (bool, error) {
	objects, err := judge.about(event)
	if err != nil {
		return false, err
	}
	known, err := judge.SignalFor(judge.log.ClusterID, rule.ID, event.User, event.At, Window)
	created := errors.Is(err, store.ErrNotFound)
	if err != nil && !created {
		return false, err
	}
	if created {
		known = store.AuditSignal{ClusterID: judge.log.ClusterID, Rule: rule.ID, Title: rule.Title, Severity: string(rule.Severity), Rank: rule.Severity.Rank(), Identity: event.User, FirstAt: events[0].At, LastAt: events[0].At}
	}
	known.Count += len(events)
	for _, item := range events {
		if item.At.Before(known.FirstAt) {
			known.FirstAt = item.At
		}
		if !item.At.Before(known.LastAt) {
			known.LastAt, known.Address, known.Detail = item.At, item.Address, item.Detail
		}
	}
	fresh := false
	for _, object := range objects {
		if len(known.Objects) < mostObjects && !slices.Contains(known.Objects, object) {
			known.Objects, fresh = append(known.Objects, object), true
		}
	}
	if created {
		known.ID, err = judge.CreateSignal(known)
	} else {
		err = judge.GrowSignal(known)
	}
	if err != nil {
		return false, err
	}
	judge.touched = judge.touched || fresh
	for _, item := range events {
		if err := judge.AddSignalEvent(known.ID, item, Kept); err != nil {
			return false, err
		}
	}
	return created, nil
}

// about names the assets behind an event: the identity, the workloads that run
// as it, and the workload that the request changed.
func (judge *judge) about(event Event) ([]string, error) {
	var objects []string
	if account, found := strings.CutPrefix(event.User, serviceAccount); found {
		namespace, name, _ := strings.Cut(account, ":")
		object := store.ObjectName("ServiceAccount", namespace, name)
		running, known := judge.running[object]
		if !known {
			var err error
			if running, err = judge.RunningAs(judge.log.ClusterID, object); err != nil {
				return nil, err
			}
			judge.running[object] = running
		}
		objects = append(append(objects, object), running...)
	} else if event.User != "" {
		objects = append(objects, store.ObjectName("User", "", event.User))
	}
	objects = append(objects, event.facts.subjects...)
	if kind := workloads[event.Resource]; kind != "" && event.Name != "" {
		object := store.ObjectName(kind, event.Namespace, event.Name)
		if kind == "Pod" {
			owner, err := judge.OwnerOfPod(judge.log.ClusterID, event.Namespace, event.Name)
			if err != nil {
				return nil, err
			}
			object = cmp.Or(owner, object)
		}
		objects = append(objects, object)
	}
	return objects, nil
}
