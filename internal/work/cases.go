package work

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sametsenturka/kubehunt/internal/store"
)

// Steps in the timeline of a case. A changed field uses its own name.
const (
	CaseCreated        = "created"
	CaseFindingsAdded  = "findings_added"
	CaseFindingRemoved = "finding_removed"
	CaseAssetAdded     = "asset_added"
	CaseAssetRemoved   = "asset_removed"
	CaseNoteAdded      = "note_added"
	CaseNoteEdited     = "note_edited"
	CaseTaskAdded      = "task_added"
	CaseTaskChanged    = "task_changed"
	CasePlanAdded      = "plan_added"

	longestTitle  = 200
	largestPlan   = 50
	caseFindings  = 5000
	shortestClose = 10
)

// Caser is a person who works on cases.
type Caser struct {
	Name string
	// Cases are the ones that the person can see, and Findings what the person
	// can add to them.
	Cases    store.CaseAccess
	Findings store.Access
}

// CaseChange is what a person sets. Nil fields stay as they are.
type CaseChange struct {
	Title, Summary, Priority, Status *string
	// Resolution and Explanation are necessary to close a case.
	Resolution, Explanation *string
	Owner, Team             *string
	Watchers                *[]string
	// Due sets a due date. The zero time removes it.
	Due *time.Time
	// Confirm closes a case with open findings.
	Confirm bool
	// Version is the version that the person saw.
	Version int
}

func checkText(name, value string, shortest, longest int) error {
	size := utf8.RuneCountInString(strings.TrimSpace(value))
	if size < shortest {
		if shortest == 1 {
			return invalid("%s cannot be empty.", name)
		}
		return invalid("%s needs at least %d characters.", name, shortest)
	}
	if size > longest {
		return invalid("%s can have at most %d characters.", name, longest)
	}
	return nil
}

func checkPerson(tx *store.Tx, name string) error {
	if name == "" {
		return nil
	}
	users, err := tx.Users()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(users, func(user store.User) bool { return strings.EqualFold(user.Username, name) && !user.Disabled }) {
		return invalid("There is no active user %q.", name)
	}
	return nil
}

func checkCase(item store.Case) error {
	if err := checkText("The title", item.Title, 1, longestTitle); err != nil {
		return err
	}
	if err := checkText("The summary", item.Summary, 0, longestText); err != nil {
		return err
	}
	switch {
	case !slices.Contains(store.CasePriorities, item.Priority):
		return invalid("The priority must be one of: %s.", strings.Join(store.CasePriorities, ", "))
	case !slices.Contains(store.CaseStatuses, item.Status):
		return invalid("The status must be one of: %s.", strings.Join(store.CaseStatuses, ", "))
	case len(item.Team) > 100:
		return invalid("The name of a team can have at most 100 characters.")
	}
	return nil
}

// OpenCase creates a case with findings and a copy of the tasks of a plan.
func OpenCase(tx *store.Tx, person Caser, item store.Case, findings []string, plan int64) (int64, error) {
	item.Title, item.Status = strings.TrimSpace(item.Title), store.CaseOpen
	item.Priority, item.CreatedBy = cmp.Or(item.Priority, "P3"), cmp.Or(person.Cases.Username, person.Name)
	if err := checkCase(item); err != nil {
		return 0, err
	}
	if err := checkPerson(tx, item.Owner); err != nil {
		return 0, err
	}
	id, err := tx.CreateCase(item)
	if err != nil {
		return 0, err
	}
	if err := tx.AddCaseEvent(id, store.CaseEvent{Actor: person.Name, Type: CaseCreated}); err != nil {
		return 0, err
	}
	if err := setWatchers(tx, id, item.Watchers); err != nil {
		return 0, err
	}
	if len(findings) > 0 {
		if _, err := linkFindings(tx, person, id, findings); err != nil {
			return 0, err
		}
	}
	if plan != 0 {
		if err := copyPlan(tx, person, id, plan); err != nil {
			return 0, err
		}
	}
	return id, nil
}

func setWatchers(tx *store.Tx, id int64, names []string) error {
	for _, name := range names {
		if err := checkPerson(tx, name); err != nil {
			return err
		}
	}
	return tx.SetWatchers(id, names)
}

// linkFindings adds findings that the person can see. One hidden finding refuses
// all of them.
func linkFindings(tx *store.Tx, person Caser, id int64, findings []string) (int, error) {
	slices.Sort(findings)
	findings = slices.Compact(findings)
	if len(findings) > Largest {
		return 0, invalid("One change can cover at most %d findings.", Largest)
	}
	visible, err := tx.WorkFindings(store.FindingQuery{Access: person.Findings, IDs: findings, Now: tx.Now})
	if err != nil {
		return 0, err
	}
	if len(visible) != len(findings) || len(findings) == 0 {
		return 0, refuse(http.StatusForbidden, "%d of the %d findings do not exist, or you cannot change them. Nothing was changed.", len(findings)-len(visible), len(findings))
	}
	added := 0
	for _, finding := range findings {
		isNew, err := tx.LinkFinding(id, finding)
		if err != nil {
			return 0, err
		}
		if isNew {
			added++
		}
	}
	item, err := tx.Case(store.AllCases, id)
	if err != nil {
		return 0, err
	}
	if item.Findings > caseFindings {
		return 0, invalid("A case can have at most %d findings.", caseFindings)
	}
	if added == 0 {
		return 0, nil
	}
	return added, tx.AddCaseEvent(id, store.CaseEvent{Actor: person.Name, Type: CaseFindingsAdded, After: strconv.Itoa(added)})
}

func copyPlan(tx *store.Tx, person Caser, id, plan int64) error {
	template, err := tx.Plan(plan)
	if err != nil {
		return err
	}
	tasks, err := tx.CaseTasks(id)
	if err != nil {
		return err
	}
	if len(tasks)+len(template.Tasks) > 2*largestPlan {
		return invalid("A case can have at most %d tasks.", 2*largestPlan)
	}
	for _, task := range template.Tasks {
		if _, err := tx.AddCaseTask(id, store.CaseTask{Phase: task.Phase, Title: task.Title, NeedsNote: task.NeedsNote}); err != nil {
			return err
		}
	}
	return tx.AddCaseEvent(id, store.CaseEvent{Actor: person.Name, Type: CasePlanAdded, After: template.Name})
}

// AddToCase links findings to an existing case and returns how many were new.
func AddToCase(tx *store.Tx, person Caser, id int64, findings []string) (int, error) {
	if _, err := editable(tx, person, id); err != nil {
		return 0, err
	}
	return linkFindings(tx, person, id, findings)
}

// editable returns a case that the person can see and that is not closed.
func editable(tx *store.Tx, person Caser, id int64) (store.Case, error) {
	item, err := tx.Case(person.Cases, id)
	if err == nil && item.Status == store.CaseClosed {
		err = refuse(http.StatusConflict, "%s is closed. Open it again to change it.", item.Number())
	}
	return item, err
}

// RemoveFromCase takes one finding out. A finding that the person cannot see
// stays.
func RemoveFromCase(tx *store.Tx, person Caser, id int64, finding string) error {
	if _, err := editable(tx, person, id); err != nil {
		return err
	}
	visible, err := tx.WorkFindings(store.FindingQuery{Access: person.Findings, IDs: []string{finding}, Now: tx.Now})
	if err != nil {
		return err
	}
	removed := false
	if len(visible) == 1 {
		if removed, err = tx.UnlinkFinding(id, finding); err != nil {
			return err
		}
	}
	if !removed {
		return store.ErrNotFound
	}
	return tx.AddCaseEvent(id, store.CaseEvent{Actor: person.Name, Type: CaseFindingRemoved, After: "1"})
}

// ChangeAsset adds an object of the inventory to a case, or takes it out.
func ChangeAsset(tx *store.Tx, person Caser, id int64, cluster, object string, add bool) error {
	if _, err := editable(tx, person, id); err != nil {
		return err
	}
	kind, changed, err := CaseAssetAdded, false, error(nil)
	if add {
		changed, err = tx.LinkAsset(id, cluster, object, person.Findings)
		if errors.Is(err, store.ErrNotFound) {
			return invalid("There is no object %q in this cluster. Write it like in the inventory, such as Deployment/shop/web.", object)
		}
	} else {
		kind = CaseAssetRemoved
		changed, err = tx.UnlinkAsset(id, cluster, object)
	}
	if err != nil || !changed {
		return err
	}
	return tx.AddCaseEvent(id, store.CaseEvent{Actor: person.Name, Type: kind, After: "1"})
}

// ChangeCase sets the fields of a case and writes each change to its timeline.
func ChangeCase(tx *store.Tx, person Caser, id int64, change CaseChange) (store.Case, error) {
	before, err := tx.Case(person.Cases, id)
	if err != nil {
		return before, err
	}
	if change.Version != before.Version {
		return before, store.ErrConflict
	}
	item := before
	for _, field := range []struct {
		target, value *string
	}{{&item.Title, change.Title}, {&item.Summary, change.Summary}, {&item.Priority, change.Priority}, {&item.Status, change.Status}, {&item.Resolution, change.Resolution}, {&item.Explanation, change.Explanation}, {&item.Owner, change.Owner}, {&item.Team, change.Team}} {
		if field.value != nil {
			*field.target = strings.TrimSpace(*field.value)
		}
	}
	if change.Due != nil {
		item.Due = *change.Due
	}
	if err := checkCase(item); err != nil {
		return before, err
	}
	if item.Owner != before.Owner {
		if err := checkPerson(tx, item.Owner); err != nil {
			return before, err
		}
	}
	switch {
	case item.Status == store.CaseClosed && before.Status == store.CaseClosed:
		return before, refuse(http.StatusConflict, "%s is closed. Open it again to change it.", item.Number())
	case item.Status == store.CaseClosed:
		if !slices.Contains(store.CaseResolutions, item.Resolution) {
			return before, invalid("Choose how the case ended: %s.", strings.ReplaceAll(strings.Join(store.CaseResolutions, ", "), "_", " "))
		}
		if err := checkText("The explanation", item.Explanation, shortestClose, longestText); err != nil {
			return before, err
		}
		if item.Open > 0 && !change.Confirm {
			return before, refuse(http.StatusConflict, "%d findings of this case are still open. Closing the case does not resolve them. Confirm that you want to close it.", item.Open)
		}
		item.ClosedAt = tx.Now
	default:
		// The timeline keeps how an earlier closing ended.
		item.Resolution, item.Explanation, item.ClosedAt = "", "", time.Time{}
	}
	if err := tx.UpdateCase(item); err != nil {
		return before, err
	}
	if change.Watchers != nil {
		if err := setWatchers(tx, id, *change.Watchers); err != nil {
			return before, err
		}
	}
	for _, field := range []struct{ name, before, after string }{
		{"title", before.Title, item.Title}, {"summary", before.Summary, item.Summary}, {"priority", before.Priority, item.Priority}, {"status", before.Status, item.Status},
		{"owner", before.Owner, item.Owner}, {"team", before.Team, item.Team}, {"due", stamp(before.Due), stamp(item.Due)},
	} {
		if field.before == field.after {
			continue
		}
		if field.name == "status" && field.after == store.CaseClosed {
			field.after += ": " + item.Resolution + ": " + item.Explanation
		}
		if err := tx.AddCaseEvent(id, store.CaseEvent{Actor: person.Name, Type: field.name, Before: field.before, After: field.after}); err != nil {
			return before, err
		}
	}
	return tx.Case(store.AllCases, id)
}

// WriteNote adds a note, or a new text of an own note. The earlier text stays.
func WriteNote(tx *store.Tx, person Caser, id, note int64, text string) error {
	if _, err := tx.Case(person.Cases, id); err != nil {
		return err
	}
	if err := checkText("A note", text, 1, longestText); err != nil {
		return err
	}
	event := store.CaseEvent{Actor: person.Name, Type: CaseNoteAdded}
	if note != 0 {
		notes, err := tx.CaseNotes(id)
		if err != nil {
			return err
		}
		index := slices.IndexFunc(notes, func(item store.CaseNote) bool { return item.ID == note })
		if index < 0 {
			return store.ErrNotFound
		}
		if !strings.EqualFold(notes[index].Actor, person.Name) {
			return refuse(http.StatusForbidden, "Only the person who wrote a note can edit it.")
		}
		event.Type = CaseNoteEdited
	}
	return errors.Join(tx.SaveCaseNote(id, note, person.Name, text), tx.AddCaseEvent(id, event))
}

// AddPlan copies the tasks of a plan into a case.
func AddPlan(tx *store.Tx, person Caser, id, plan int64) error {
	if _, err := editable(tx, person, id); err != nil {
		return err
	}
	return copyPlan(tx, person, id, plan)
}

// AddTask adds one task to the plan of a case.
func AddTask(tx *store.Tx, person Caser, id int64, task store.CaseTask) (int64, error) {
	if _, err := editable(tx, person, id); err != nil {
		return 0, err
	}
	if err := checkTask(store.PlanTask{Phase: task.Phase, Title: task.Title}); err != nil {
		return 0, err
	}
	if err := checkPerson(tx, task.Owner); err != nil {
		return 0, err
	}
	tasks, err := tx.CaseTasks(id)
	if err != nil {
		return 0, err
	}
	if len(tasks) >= 2*largestPlan {
		return 0, invalid("A case can have at most %d tasks.", 2*largestPlan)
	}
	added, err := tx.AddCaseTask(id, task)
	if err != nil {
		return 0, err
	}
	return added, tx.AddCaseEvent(id, store.CaseEvent{Actor: person.Name, Type: CaseTaskAdded, After: task.Title})
}

func checkTask(task store.PlanTask) error {
	if err := checkText("A task", task.Title, 1, longestTitle); err != nil {
		return err
	}
	return checkText("A phase", task.Phase, 0, 60)
}

// ChangeTask sets the status, the owner, and the note of a task.
func ChangeTask(tx *store.Tx, person Caser, id int64, task store.CaseTask) error {
	if _, err := editable(tx, person, id); err != nil {
		return err
	}
	tasks, err := tx.CaseTasks(id)
	if err != nil {
		return err
	}
	index := slices.IndexFunc(tasks, func(item store.CaseTask) bool { return item.ID == task.ID })
	if index < 0 {
		return store.ErrNotFound
	}
	item := tasks[index]
	if task.Version != item.Version {
		return store.ErrConflict
	}
	if !slices.Contains(store.TaskStatuses, task.Status) {
		return invalid("The status of a task must be one of: %s.", strings.Join(store.TaskStatuses, ", "))
	}
	if err := checkText("The note of a task", task.Note, 0, longestText); err != nil {
		return err
	}
	if task.Owner != item.Owner {
		if err := checkPerson(tx, task.Owner); err != nil {
			return err
		}
	}
	if task.Status == store.TaskDone && item.NeedsNote && strings.TrimSpace(task.Note) == "" {
		return invalid("This task needs a note before it can be done.")
	}
	before := item.Status
	if task.Status != item.Status {
		item.DoneBy, item.DoneAt = "", time.Time{}
		if task.Status == store.TaskDone {
			item.DoneBy, item.DoneAt = person.Name, tx.Now
		}
	}
	item.Status, item.Owner, item.Note = task.Status, task.Owner, task.Note
	if err := tx.UpdateCaseTask(item); err != nil || before == item.Status {
		return err
	}
	return tx.AddCaseEvent(id, store.CaseEvent{Actor: person.Name, Type: CaseTaskChanged, Before: item.Title, After: item.Status})
}

// SavePlan stores a template. Cases keep the tasks that they already have.
func SavePlan(tx *store.Tx, plan store.Plan) (int64, error) {
	if err := checkText("The name", plan.Name, 1, 100); err != nil {
		return 0, err
	}
	if err := checkText("The description", plan.Description, 0, longestText); err != nil {
		return 0, err
	}
	if len(plan.Tasks) == 0 || len(plan.Tasks) > largestPlan {
		return 0, invalid("A plan needs between 1 and %d tasks.", largestPlan)
	}
	for _, task := range plan.Tasks {
		if err := checkTask(task); err != nil {
			return 0, err
		}
	}
	plans, err := tx.Plans()
	if err != nil {
		return 0, err
	}
	if slices.ContainsFunc(plans, func(item store.Plan) bool { return item.ID != plan.ID && strings.EqualFold(item.Name, plan.Name) }) {
		return 0, refuse(http.StatusConflict, "There is already a plan with the name %q.", plan.Name)
	}
	return tx.SavePlan(plan)
}
