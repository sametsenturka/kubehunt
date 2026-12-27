// Package work manages what people and automation rules decide about findings.
// The scanner finds and resolves problems. This package only orders the work.
package work

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sametsenturka/kubehunt/internal/store"
)

const (
	// Largest is the largest number of findings in one change.
	Largest = 1000
	// UndoTime is how long a change can be undone.
	UndoTime = 10 * time.Minute

	shortestExplanation = 10
	longestText         = 4000
	longestMute         = 365 * day
	maxTags             = 20

	day = 24 * time.Hour
)

// Events in the history of a finding, next to those of the scanner.
const (
	EventStatus      = "status"
	EventDisposition = "disposition"
	EventAssigned    = "assigned"
	EventTeam        = "team"
	EventDue         = "due"
	EventMuted       = "muted"
	EventUnmuted     = "unmuted"
	EventMuteEnded   = "mute_ended"
	EventNote        = "note"
	EventTagged      = "tagged"
	EventUntagged    = "untagged"
	EventSeverity    = "working_severity"
	EventInbox       = "inbox"
	EventNotFixed    = "not_fixed"
	EventUndone      = "undone"
)

// Problem is a change that cannot be made as asked. Its text is for the person.
type Problem struct {
	Status  int
	Message string
}

func (problem *Problem) Error() string { return problem.Message }

func refuse(status int, format string, values ...any) error {
	return &Problem{status, fmt.Sprintf(format, values...)}
}

func invalid(format string, values ...any) error {
	return refuse(http.StatusBadRequest, format, values...)
}

// Mute takes findings off the lists for a time.
type Mute struct {
	Reason string    `json:"reason"`
	Note   string    `json:"note"`
	Until  time.Time `json:"until"`
}

func (mute *Mute) check(now time.Time) error {
	if !slices.Contains(store.MuteReasons, mute.Reason) {
		return invalid("Choose why you mute the finding. The reasons are: %s.", strings.Join(store.MuteReasons, ", "))
	}
	if utf8.RuneCountInString(mute.Note) < shortestExplanation || utf8.RuneCountInString(mute.Note) > longestText {
		return invalid("Explain the mute in %d to %d characters, so that others understand it later.", shortestExplanation, longestText)
	}
	if mute.Until.IsZero() {
		if mute.Reason == store.ReasonAcceptedRisk {
			return invalid("An accepted risk needs an end date of at most one year from now.")
		}
		mute.Until = now.Add(longestMute)
	}
	if !mute.Until.After(now) || mute.Until.After(now.Add(longestMute+day)) {
		return invalid("The end of a mute must be in the future, and at most one year from now.")
	}
	return nil
}

// Change is what a person sets. Nil and empty fields stay as they are.
type Change struct {
	Status      *string
	Disposition *string
	Assignee    *string
	Team        *string
	// Due sets an own due date. The zero time returns to the policy.
	Due        *time.Time
	Mute       *Mute
	Unmute     bool
	AddTags    []string
	RemoveTags []string
	Note       string
	// Version is the expected version of a single finding, or 0.
	Version int
}

// Empty reports whether nothing would change.
func (change Change) Empty() bool {
	return change.Status == nil && change.Disposition == nil && change.Assignee == nil && change.Team == nil && change.Due == nil && change.Mute == nil && !change.Unmute && len(change.AddTags)+len(change.RemoveTags) == 0 && change.Note == ""
}

func (change *Change) check(now time.Time) error {
	switch {
	case change.Empty():
		return invalid("Choose what to change.")
	case change.Status != nil && !slices.Contains(store.Statuses, *change.Status):
		return invalid("The status must be one of: %s. Only a scan can resolve a finding.", strings.Join(store.Statuses, ", "))
	case change.Disposition != nil && !slices.Contains(store.Dispositions, *change.Disposition):
		return invalid("The disposition must be one of: %s.", strings.Join(store.Dispositions, ", "))
	case change.Team != nil && len(*change.Team) > 100:
		return invalid("The name of a team can have at most 100 characters.")
	case utf8.RuneCountInString(change.Note) > longestText:
		return invalid("A note can have at most %d characters.", longestText)
	case change.Mute != nil && change.Unmute:
		return invalid("A change can mute or unmute, but not both.")
	case change.Due != nil && !change.Due.IsZero() && change.Due.After(now.Add(5*longestMute)):
		return invalid("The due date is too far in the future.")
	}
	for _, tag := range change.AddTags {
		if err := checkTag(tag); err != nil {
			return err
		}
	}
	if change.Mute != nil {
		return change.Mute.check(now)
	}
	return nil
}

func checkTag(tag string) error {
	if tag == "" || len(tag) > 60 || strings.ContainsFunc(tag, func(character rune) bool {
		return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:/", character)
	}) {
		return invalid("A tag has up to 60 letters, digits, and the characters - _ . : /. It has no spaces.")
	}
	return nil
}

// Person is who makes a change.
type Person struct {
	UserID int64
	Name   string
	// Access is what the person can triage.
	Access store.Access
}

// Result says what a change did.
type Result struct {
	// ID undoes the change.
	ID    int64
	Count int
}

// Apply changes findings. If the person cannot see one of them, nothing changes.
func Apply(tx *store.Tx, person Person, ids []string, change Change) (Result, error) {
	tx.Now = tx.Now.Truncate(time.Millisecond) // The database keeps milliseconds.
	if err := change.check(tx.Now); err != nil {
		return Result{}, err
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) == 0 {
		return Result{}, invalid("Choose at least one finding.")
	}
	if len(ids) > Largest {
		return Result{}, invalid("One change can cover at most %d findings.", Largest)
	}
	selection := store.FindingQuery{Access: person.Access, IDs: ids, Now: tx.Now}
	findings, err := tx.WorkFindings(selection)
	if err != nil {
		return Result{}, err
	}
	if len(findings) != len(ids) {
		if len(ids) == 1 {
			return Result{}, store.ErrNotFound
		}
		return Result{}, refuse(http.StatusForbidden, "%d of the %d findings do not exist, or you cannot change them. Nothing was changed.", len(ids)-len(findings), len(ids))
	}
	if change.Version != 0 && findings[0].Version != change.Version {
		return Result{}, store.ErrConflict
	}
	if change.Assignee != nil && *change.Assignee != "" {
		people, err := People(tx)
		if err != nil {
			return Result{}, err
		}
		for _, item := range findings {
			if !people.See(*change.Assignee, item.Finding) {
				return Result{}, invalid("%s cannot see %q, so this person cannot take the finding.", *change.Assignee, item.Object)
			}
		}
	}
	decisions, err := tx.Decisions(selection)
	if err != nil {
		return Result{}, err
	}
	record := store.TriageChange{UserID: person.UserID, Actor: person.Name}
	for _, item := range findings {
		record.Before = append(record.Before, snapshot(item, decisions[item.ID]))
		editor := editor{tx: tx, item: item, decisions: decisions[item.ID], actor: person.Name}
		if err := editor.apply(change); err != nil {
			return Result{}, err
		}
	}
	if err := (engine{Tx: tx}).run(selection); err != nil {
		return Result{}, err
	}
	if err := versions(tx, &record, ids); err != nil {
		return Result{}, err
	}
	id, err := tx.AddTriageChange(record)
	return Result{ID: id, Count: len(findings)}, err
}

func snapshot(item *store.WorkFinding, decisions map[string]store.Decision) store.Before {
	before := store.Before{ID: item.ID, Triage: item.Triage, Inbox: item.Inbox, SoonAt: item.SoonAt, DueLeft: item.DueLeft, Paused: item.Paused}
	before.Decisions = slices.SortedFunc(maps.Values(decisions), func(left, right store.Decision) int { return strings.Compare(left.Field, right.Field) })
	return before
}

// versions remembers the versions after the change.
func versions(tx *store.Tx, record *store.TriageChange, ids []string) error {
	findings, err := tx.WorkFindings(store.FindingQuery{Access: store.Everything, IDs: ids, Now: tx.Now})
	if err != nil {
		return err
	}
	for index := range findings {
		record.Before[index].Version = findings[index].Version
	}
	return nil
}

// Undo takes a change back. Findings that changed again since then stay as they
// are, and skipped counts them.
func Undo(tx *store.Tx, person Person, id int64) (undone, skipped int, err error) {
	record, err := tx.TriageChange(id)
	if err != nil {
		return 0, 0, err
	}
	if record.UserID != person.UserID {
		return 0, 0, store.ErrNotFound
	}
	if !record.UndoneAt.IsZero() {
		return 0, 0, refuse(http.StatusConflict, "This change was already undone.")
	}
	if tx.Now.Sub(record.At) > UndoTime {
		return 0, 0, refuse(http.StatusConflict, "A change can be undone for %d minutes. Change the findings again instead.", int(UndoTime.Minutes()))
	}
	ids := make([]string, len(record.Before))
	for index, before := range record.Before {
		ids[index] = before.ID
	}
	selection := store.FindingQuery{Access: person.Access, IDs: ids, Now: tx.Now}
	findings, err := tx.WorkFindings(selection)
	if err != nil {
		return 0, 0, err
	}
	decisions, err := tx.Decisions(selection)
	if err != nil {
		return 0, 0, err
	}
	current := map[string]*store.WorkFinding{}
	for _, item := range findings {
		current[item.ID] = item
	}
	for _, before := range record.Before {
		item := current[before.ID]
		if item == nil || item.Version != before.Version {
			skipped++
			continue
		}
		if err := restore(tx, item, before, decisions[item.ID], person.Name); err != nil {
			return 0, 0, err
		}
		undone++
	}
	if err := (engine{Tx: tx}).run(selection); err != nil {
		return 0, 0, err
	}
	return undone, skipped, tx.EndTriageChange(id)
}

func restore(tx *store.Tx, item *store.WorkFinding, before store.Before, decisions map[string]store.Decision, actor string) error {
	for _, tag := range item.Tags {
		if !slices.Contains(before.Triage.Tags, tag) {
			if _, err := tx.RemoveTag(item.ID, tag); err != nil {
				return err
			}
		}
	}
	for _, tag := range before.Triage.Tags {
		if !slices.Contains(item.Tags, tag) {
			if _, err := tx.AddTag(item.ID, tag, actor, 0); err != nil {
				return err
			}
		}
	}
	for field := range decisions {
		if err := tx.Forget(item.ID, field); err != nil {
			return err
		}
	}
	for _, decision := range before.Decisions {
		if err := tx.Decide(item.ID, decision); err != nil {
			return err
		}
	}
	fix := item.FixAt
	item.Triage = before.Triage
	item.Inbox, item.SoonAt, item.DueLeft, item.Paused, item.FixAt = before.Inbox, before.SoonAt, before.DueLeft, before.Paused, fix
	if err := tx.SaveTriage(item.Finding); err != nil {
		return err
	}
	return tx.AddFindingEvent(store.FindingEvent{FindingID: item.ID, Type: EventUndone, Actor: actor})
}

// editor changes one finding for a person and writes its history.
type editor struct {
	tx        *store.Tx
	item      *store.WorkFinding
	decisions map[string]store.Decision
	actor     string
}

func (editor editor) event(kind, before, after string) error {
	return editor.tx.AddFindingEvent(store.FindingEvent{FindingID: editor.item.ID, Type: kind, Actor: editor.actor, Before: before, After: after})
}

func (editor editor) decide(field, value string) error {
	return editor.tx.Decide(editor.item.ID, store.Decision{Field: field, Actor: editor.actor, At: editor.tx.Now, Value: value})
}

// text sets a plain field. An equal value still becomes a decision of a person,
// so that a rule does not change it later.
func (editor editor) text(target, value *string, field, kind string) error {
	if value == nil {
		return nil
	}
	if err := editor.decide(field, *value); err != nil {
		return err
	}
	if *target == *value {
		return nil
	}
	before := *target
	*target = *value
	return editor.event(kind, before, *value)
}

func (editor editor) apply(change Change) error {
	item, tx := editor.item, editor.tx
	if change.Status != nil {
		if item.State == store.StateResolved {
			return refuse(http.StatusConflict, "A scan resolved %q. Its status cannot change any more.", item.Title)
		}
		if *change.Status != item.Status {
			item.NotFixed = false
		}
	}
	if err := errors.Join(
		editor.text(&item.Status, change.Status, store.FieldStatus, EventStatus),
		editor.text(&item.Disposition, change.Disposition, store.FieldDisposition, EventDisposition),
		editor.text(&item.Assignee, change.Assignee, store.FieldAssignee, EventAssigned),
		editor.text(&item.AssignedTeam, change.Team, store.FieldTeam, EventTeam),
	); err != nil {
		return err
	}
	if change.Due != nil {
		before := stamp(item.DueAt)
		if change.Due.IsZero() {
			if err := tx.Forget(item.ID, store.FieldDue); err != nil {
				return err
			}
			if err := editor.event(EventDue, before, "policy"); err != nil {
				return err
			}
		} else if err := errors.Join(editor.decide(store.FieldDue, stamp(*change.Due)), editor.event(EventDue, before, stamp(*change.Due))); err != nil {
			return err
		}
	}
	if change.Mute != nil {
		if item.Muted {
			stopMute(item, tx.Now)
		}
		if err := errors.Join(editor.decide(store.FieldMute, encode(change.Mute)), editor.event(EventMuted, "", muteText(*change.Mute))); err != nil {
			return err
		}
		startMute(item, *change.Mute, tx.Now)
	}
	if change.Unmute {
		if err := editor.decide(store.FieldMute, ""); err != nil {
			return err
		}
		if item.Muted {
			stopMute(item, tx.Now)
			if err := editor.event(EventUnmuted, "", ""); err != nil {
				return err
			}
		}
	}
	for _, tag := range change.RemoveTags {
		removed, err := tx.RemoveTag(item.ID, tag)
		if err != nil {
			return err
		}
		if removed {
			if err := editor.event(EventUntagged, tag, ""); err != nil {
				return err
			}
		}
	}
	for _, tag := range change.AddTags {
		if len(item.Tags) >= maxTags {
			return invalid("A finding can have at most %d tags.", maxTags)
		}
		added, err := tx.AddTag(item.ID, tag, editor.actor, 0)
		if err != nil {
			return err
		}
		if added {
			item.Tags = append(item.Tags, tag)
			if err := editor.event(EventTagged, "", tag); err != nil {
				return err
			}
		}
	}
	if change.Note != "" {
		if err := errors.Join(tx.AddNote(item.ID, editor.actor, change.Note), editor.event(EventNote, "", "")); err != nil {
			return err
		}
	}
	return tx.SaveTriage(item.Finding)
}

func startMute(item *store.WorkFinding, mute Mute, at time.Time) {
	item.Muted, item.MuteReason, item.MuteNote, item.MutedAt, item.MuteUntil = true, mute.Reason, mute.Note, at, mute.Until
}

// stopMute ends a mute. The clock of the target stood still until then.
func stopMute(item *store.WorkFinding, at time.Time) {
	from := item.MutedAt
	if from.Before(item.OpenedAt) {
		from = item.OpenedAt
	}
	if at.After(from) {
		item.Paused += at.Sub(from)
	}
	item.Muted, item.MuteReason, item.MuteNote, item.MutedAt, item.MuteUntil = false, "", "", time.Time{}, time.Time{}
}

func muteText(mute Mute) string {
	return mute.Reason + " until " + stamp(mute.Until) + ": " + mute.Note
}

func stamp(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.UTC().Format(time.RFC3339)
}
