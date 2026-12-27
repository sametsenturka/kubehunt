package work

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sametsenturka/kubehunt/internal/store"
)

func (bench *bench) users(names ...string) {
	bench.do(func(tx *store.Tx) error {
		for _, name := range names {
			if _, err := tx.CreateUser(store.User{Username: name, Bindings: []store.Binding{{Role: store.RoleAnalyst}}}); err != nil {
				return err
			}
		}
		return nil
	})
}

// try runs a change that can be refused, and returns the status of the refusal.
func (bench *bench) try(change func(*store.Tx) error) int {
	bench.Helper()
	err := bench.Write(bench.Context(), change)
	var problem *Problem
	switch {
	case err == nil:
		return 0
	case errors.As(err, &problem):
		return problem.Status
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, store.ErrConflict):
		return http.StatusConflict
	}
	bench.Fatal(err)
	return 0
}

func (bench *bench) kind(id int64) []string {
	events, err := bench.CaseEvents(bench.Context(), id)
	if err != nil {
		bench.Fatal(err)
	}
	var kinds []string
	for _, event := range events {
		kinds = append(kinds, event.Type)
	}
	return kinds
}

func TestCaseFromStartToEnd(t *testing.T) {
	bench := newBench(t)
	bench.users("ada", "ben")
	bench.find("a", nil)
	bench.find("b", nil)
	ada := Caser{Name: "ada", Cases: store.AllCases, Findings: store.Everything}
	var id int64
	bench.do(func(tx *store.Tx) (err error) {
		id, err = OpenCase(tx, ada, store.Case{Title: " Exposed shop ", Owner: "ben", Watchers: []string{"ada"}}, []string{"a", "b", "a"}, 1)
		return err
	})
	get := func() store.Case {
		t.Helper()
		item, err := bench.Case(t.Context(), store.AllCases, id)
		if err != nil {
			t.Fatal(err)
		}
		return item
	}
	item := get()
	if item.Number() != "KH-1" || item.Title != "Exposed shop" || item.Priority != "P3" || item.Findings != 2 || item.Open != 2 || item.Tasks == 0 || item.Ready() {
		t.Fatalf("new case = %+v", item)
	}

	// A case has its own copy of the plan.
	tasks, err := bench.CaseTasks(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	bench.do(func(tx *store.Tx) error {
		plan, err := tx.Plan(1)
		if err != nil {
			return err
		}
		plan.Tasks = []store.PlanTask{{Title: "Another task"}}
		_, err = SavePlan(tx, plan)
		return err
	})
	if after, _ := bench.CaseTasks(t.Context(), id); !slices.Equal(tasks, after) {
		t.Error("a change of the template changed the case")
	}

	// A task that needs a note.
	task := tasks[slices.IndexFunc(tasks, func(task store.CaseTask) bool { return task.NeedsNote })]
	task.Status = store.TaskDone
	change := func(tx *store.Tx) error { return ChangeTask(tx, ada, id, task) }
	if status := bench.try(change); status != http.StatusBadRequest {
		t.Errorf("done without the note = %d", status)
	}
	task.Note = "It answers on port 443."
	if status := bench.try(change); status != 0 {
		t.Errorf("done with the note = %d", status)
	}
	if status := bench.try(change); status != http.StatusConflict {
		t.Errorf("the same task again = %d", status)
	}

	// Only one of two people who saw the same version can save.
	first, second := value("P1"), value("P2")
	if status := bench.try(func(tx *store.Tx) error {
		_, err := ChangeCase(tx, ada, id, CaseChange{Priority: first, Version: item.Version})
		return err
	}); status != 0 {
		t.Fatal(status)
	}
	if status := bench.try(func(tx *store.Tx) error {
		_, err := ChangeCase(tx, ada, id, CaseChange{Priority: second, Version: item.Version})
		return err
	}); status != http.StatusConflict || get().Priority != "P1" {
		t.Errorf("a lost change = %d", status)
	}

	// Closing.
	closing := func(change CaseChange) int {
		change.Status, change.Version = value(store.CaseClosed), get().Version
		return bench.try(func(tx *store.Tx) error { _, err := ChangeCase(tx, ada, id, change); return err })
	}
	if status := closing(CaseChange{}); status != http.StatusBadRequest {
		t.Errorf("closed without a resolution: %d", status)
	}
	if status := closing(CaseChange{Resolution: value("fixed"), Explanation: value("ok")}); status != http.StatusBadRequest {
		t.Errorf("closed with a short explanation: %d", status)
	}
	done := CaseChange{Resolution: value("fixed"), Explanation: value("The route is closed.")}
	if status := closing(done); status != http.StatusConflict {
		t.Errorf("closed with open findings: %d", status)
	}
	bench.resolve("a")
	bench.resolve("b")
	if item := get(); !item.Ready() || item.Status == store.CaseClosed {
		t.Errorf("a scan resolved everything: ready %v, status %s", item.Ready(), item.Status)
	}
	if status := closing(done); status != 0 {
		t.Fatal(status)
	}
	if status := bench.try(func(tx *store.Tx) error { _, err := AddToCase(tx, ada, id, []string{"a"}); return err }); status != http.StatusConflict {
		t.Errorf("a closed case changed: %d", status)
	}
	version := get().Version
	bench.do(func(tx *store.Tx) error {
		_, err := ChangeCase(tx, ada, id, CaseChange{Status: value(store.CaseOpen), Version: version})
		return err
	})
	if item := get(); item.Resolution != "" || !item.ClosedAt.IsZero() {
		t.Errorf("an opened case keeps its end: %+v", item)
	}
	if kinds := bench.kind(id); !slices.Equal(kinds, []string{CaseCreated, CaseFindingsAdded, CasePlanAdded, CaseTaskChanged, "priority", "status", "status"}) {
		t.Errorf("timeline = %v", kinds)
	}
	if err := bench.Write(t.Context(), func(tx *store.Tx) error { return tx.AddCaseEvent(999, store.CaseEvent{}) }); err == nil {
		t.Error("an event without a case was stored")
	}
}

func TestClosingDoesNotResolveFindings(t *testing.T) {
	bench := newBench(t)
	bench.find("a", nil)
	person := Caser{Name: "ada", Cases: store.AllCases, Findings: store.Everything}
	bench.do(func(tx *store.Tx) error {
		id, err := OpenCase(tx, person, store.Case{Title: "One"}, []string{"a"}, 0)
		if err != nil {
			return err
		}
		_, err = ChangeCase(tx, person, id, CaseChange{Status: value(store.CaseClosed), Resolution: value("accepted"), Explanation: value("The owner accepts it."), Confirm: true, Version: 1})
		return err
	})
	if item := bench.get("a"); item.State != store.StateOpen || item.Status != store.StatusNew {
		t.Errorf("the finding changed to %s, %s", item.State, item.Status)
	}
}

func TestCaseNotesKeepEarlierTexts(t *testing.T) {
	bench := newBench(t)
	ada, ben := Caser{Name: "ada", Cases: store.AllCases}, Caser{Name: "ben", Cases: store.AllCases}
	bench.do(func(tx *store.Tx) error {
		_, err := OpenCase(tx, ada, store.Case{Title: "One"}, nil, 0)
		return errors.Join(err, WriteNote(tx, ada, 1, 0, "first"), WriteNote(tx, ada, 1, 0, "other"))
	})
	for _, text := range []string{"second", "third"} {
		bench.pass(1)
		bench.do(func(tx *store.Tx) error { return WriteNote(tx, ada, 1, 1, text) })
	}
	if status := bench.try(func(tx *store.Tx) error { return WriteNote(tx, ben, 1, 1, "not mine") }); status != http.StatusForbidden {
		t.Errorf("somebody else edited the note: %d", status)
	}
	notes, err := bench.CaseNotes(t.Context(), 1)
	if err != nil || len(notes) != 2 || notes[0].Text != "third" || len(notes[0].Earlier) != 2 || notes[0].Earlier[0].Text != "first" || notes[0].Earlier[1].Text != "second" {
		t.Errorf("notes = %+v %v", notes, err)
	}
}

func TestCaseScope(t *testing.T) {
	bench := newBench(t)
	bench.users("ada", "ben")
	bench.find("shop", func(item *store.Finding) { item.Team = "shop" })
	bench.find("bank", func(item *store.Finding) { item.Team, item.Namespace = "bank", "bank" })
	admin := Caser{Name: "root", Cases: store.AllCases, Findings: store.Everything}
	ben := Caser{Name: "ben", Cases: store.CaseAccess{Username: "ben", Teams: []string{"shop"}}, Findings: store.Access{Grants: []store.Grant{{Teams: []string{"shop"}}}}}
	bench.do(func(tx *store.Tx) error {
		for _, item := range []store.Case{{Title: "Shop", Team: "Shop"}, {Title: "Bank", Team: "bank"}, {Title: "Watched", Watchers: []string{"Ben"}}, {Title: "Owned", Owner: "BEN"}} {
			if _, err := OpenCase(tx, admin, item, []string{"bank"}, 0); err != nil {
				return err
			}
		}
		return nil
	})
	items, err := bench.Cases(t.Context(), store.CaseFilter{Access: ben.Cases, Limit: 10})
	var titles []string
	for _, item := range items {
		titles = append(titles, item.Title)
	}
	if err != nil || !slices.Equal(titles, []string{"Owned", "Watched", "Shop"}) {
		t.Errorf("ben sees %v %v", titles, err)
	}
	if status := bench.try(func(tx *store.Tx) error { _, err := AddToCase(tx, ben, 2, []string{"shop"}); return err }); status != http.StatusNotFound {
		t.Errorf("ben changed a hidden case: %d", status)
	}
	if status := bench.try(func(tx *store.Tx) error { _, err := AddToCase(tx, ben, 1, []string{"shop", "bank"}); return err }); status != http.StatusForbidden {
		t.Errorf("ben added a hidden finding: %d", status)
	}
	if status := bench.try(func(tx *store.Tx) error { return RemoveFromCase(tx, ben, 1, "bank") }); status != http.StatusNotFound {
		t.Errorf("ben removed a hidden finding: %d", status)
	}
	if status := bench.try(func(tx *store.Tx) error { _, err := AddToCase(tx, ben, 1, []string{"shop"}); return err }); status != 0 {
		t.Errorf("ben cannot add an own finding: %d", status)
	}

	// People who are gone leave no name behind.
	user, err := bench.UserByName(t.Context(), "ben")
	if err != nil {
		t.Fatal(err)
	}
	bench.do(func(tx *store.Tx) error {
		if _, err := tx.CreateUser(store.User{Username: "root", Bindings: []store.Binding{{Role: store.RoleAdmin}}}); err != nil {
			return err
		}
		return tx.DeleteUser(user.ID)
	})
	for id := int64(1); id <= 4; id++ {
		item, err := bench.Case(t.Context(), store.AllCases, id)
		if err != nil || item.Owner != "" || len(item.Watchers) != 0 {
			t.Errorf("case %d = %+v %v", id, item, err)
		}
	}
}

func TestCasesAreChecked(t *testing.T) {
	bench := newBench(t)
	person := Caser{Name: "ada", Cases: store.AllCases, Findings: store.Everything}
	for _, item := range []store.Case{{}, {Title: strings.Repeat("a", 201)}, {Title: "a", Priority: "P9"}, {Title: "a", Owner: "nobody"}, {Title: "a", Watchers: []string{"nobody"}}} {
		if status := bench.try(func(tx *store.Tx) error { _, err := OpenCase(tx, person, item, nil, 0); return err }); status != http.StatusBadRequest {
			t.Errorf("%+v = %d", item, status)
		}
	}
	for _, plan := range []store.Plan{{}, {Name: "a"}, {Name: "a", Tasks: []store.PlanTask{{}}}, {Name: "a", Tasks: make([]store.PlanTask, 51)}} {
		if status := bench.try(func(tx *store.Tx) error { _, err := SavePlan(tx, plan); return err }); status != http.StatusBadRequest {
			t.Errorf("%+v = %d", plan, status)
		}
	}
	if (store.Case{Due: bench.now}).Late(bench.now.Add(time.Hour)) != true {
		t.Error("a case past its date is not late")
	}
}
