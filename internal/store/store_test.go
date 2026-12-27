package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func open(t *testing.T, dir string) *Store {
	t.Helper()
	database, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}

func write(t *testing.T, database *Store, change func(*Tx) error) {
	t.Helper()
	if err := database.Write(t.Context(), change); err != nil {
		t.Fatal(err)
	}
}

func TestDatabaseFileIsPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data with ? and #")
	if runtime.GOOS == "windows" {
		dir = filepath.Join(t.TempDir(), "data dir")
	}
	database := open(t, dir)
	write(t, database, func(tx *Tx) error { return tx.SetSetting("a", 1) })
	if runtime.GOOS == "windows" {
		return // Windows has no permission bits.
	}
	for path, want := range map[string]os.FileMode{dir: 0o700, database.Path(): 0o600, database.Path() + "-wal": 0o600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("mode of %s = %o, want %o", path, got, want)
		}
	}
}

func TestDatabaseFromANewerVersionIsRefused(t *testing.T) {
	dir := t.TempDir()
	database := open(t, dir)
	write(t, database, func(tx *Tx) error {
		return tx.exec(`INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (999, 'future', '', 0)`)
	})
	_ = database.Close()
	if _, err := Open(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Errorf("error = %v", err)
	}
}

func event(action string) Event {
	return Event{Actor: Actor{Type: "user", ID: "1", Name: "ada"}, Action: action, EntityType: "finding", EntityID: "f1"}
}

func TestAuditChainFindsTheFirstChange(t *testing.T) {
	database := open(t, "")
	for range 5 {
		if err := database.Audit(t.Context(), event("finding.muted")); err != nil {
			t.Fatal(err)
		}
	}
	verify := func() ChainReport {
		t.Helper()
		report, err := database.VerifyAudit(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	if report := verify(); report.Broken != 0 || report.Checked != 5 {
		t.Fatalf("report = %+v", report)
	}
	write(t, database, func(tx *Tx) error { return tx.exec(`UPDATE audit_events SET actor = 'eve' WHERE seq = 3`) })
	if report := verify(); report.Broken != 3 || report.Checked != 2 {
		t.Errorf("report after a change = %+v", report)
	}
	write(t, database, func(tx *Tx) error {
		if err := tx.exec(`UPDATE audit_events SET actor = 'ada' WHERE seq = 3`); err != nil {
			return err
		}
		return tx.exec(`DELETE FROM audit_events WHERE seq = 2`)
	})
	if report := verify(); report.Broken != 2 {
		t.Errorf("report after a removal = %+v", report)
	}
}

func TestAuditKeepsOnlyKnownFields(t *testing.T) {
	database := open(t, "")
	item := event("integration.changed")
	item.Changes = Changes{"name": {After: "SIEM"}, "password": {After: "hunter2-secret"}, "token": {Before: "khp_secret"}}
	if err := database.Audit(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	events, err := database.AuditEvents(t.Context(), AuditFilter{})
	if err != nil || len(events) != 1 || len(events[0].Changes) != 1 || events[0].Changes["name"].After != "SIEM" {
		t.Errorf("events = %+v, %v", events, err)
	}
	if err := database.Audit(t.Context(), Event{Action: "nonsense"}); err == nil {
		t.Error("an action without a verb was accepted")
	}
}

func TestChangeIsUndoneWhenItsAuditRecordFails(t *testing.T) {
	database := open(t, "")
	write(t, database, func(tx *Tx) error { return tx.exec(`DROP TABLE audit_events`) })
	err := database.Write(t.Context(), func(tx *Tx) error {
		if err := tx.SetSetting("theme", "dark"); err != nil {
			return err
		}
		return tx.Audit(event("setting.changed"))
	})
	var value string
	if readErr := database.Setting(t.Context(), "theme", &value); err == nil || readErr != nil || value != "" {
		t.Errorf("error = %v, stored value = %q", err, value)
	}
}

func TestExpirySealsTheAuditChain(t *testing.T) {
	database := open(t, "")
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	database.Now = func() time.Time { return now }
	for range 3 {
		if err := database.Audit(t.Context(), event("finding.muted")); err != nil {
			t.Fatal(err)
		}
	}
	now = now.AddDate(0, 0, 400)
	if err := database.Expire(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := database.Audit(t.Context(), event("finding.muted")); err != nil {
		t.Fatal(err)
	}
	report, err := database.VerifyAudit(t.Context())
	events, _ := database.AuditEvents(t.Context(), AuditFilter{})
	if err != nil || report.Broken != 0 || report.Checked != 1 || len(events) != 1 || events[0].Seq != 4 {
		t.Errorf("report = %+v, events = %+v, error = %v", report, events, err)
	}
	if (Retention{Snapshots: 90, Measurements: 90, Audit: 30}).Validate() == nil {
		t.Error("audit records can be removed after 30 days")
	}
}

func TestLastAdministratorCannotBeRemoved(t *testing.T) {
	database := open(t, "")
	admin := []Binding{{Role: RoleAdmin}}
	var ada, bob int64
	write(t, database, func(tx *Tx) (err error) {
		ada, err = tx.CreateUser(User{Username: "ada", Bindings: admin})
		return err
	})
	for name, change := range map[string]func(*Tx) error{
		"demote": func(tx *Tx) error { return tx.UpdateUser(ada, 1, false, []Binding{{Role: RoleViewer}}) },
		"scope": func(tx *Tx) error {
			return tx.UpdateUser(ada, 1, false, []Binding{{Role: RoleAdmin, Teams: []string{"a"}}})
		},
		"disable": func(tx *Tx) error { return tx.UpdateUser(ada, 1, true, admin) },
		"delete":  func(tx *Tx) error { return tx.DeleteUser(ada) },
	} {
		if err := database.Write(t.Context(), change); !errors.Is(err, ErrLastAdmin) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
	write(t, database, func(tx *Tx) (err error) {
		if bob, err = tx.CreateUser(User{Username: "bob", Bindings: admin}); err != nil {
			return err
		}
		return tx.CreateSession(Session{Hash: []byte("h"), UserID: ada})
	})
	write(t, database, func(tx *Tx) error { return tx.UpdateUser(ada, 1, false, []Binding{{Role: RoleViewer}}) })
	if _, err := database.Session(t.Context(), []byte("h")); !errors.Is(err, ErrNotFound) {
		t.Errorf("the session survived a role change: %v", err)
	}
	if err := database.Write(t.Context(), func(tx *Tx) error { return tx.UpdateUser(ada, 1, false, admin) }); !errors.Is(err, ErrConflict) {
		t.Errorf("an old version was accepted: %v", err)
	}
	if err := database.Write(t.Context(), func(tx *Tx) error { _, err := tx.CreateUser(User{Username: "BOB"}); return err }); err == nil {
		t.Error("the same name with other capitals was accepted")
	}
	_ = bob
}

func TestFrameworkIsNotOverwrittenByAnOldCopy(t *testing.T) {
	database := open(t, "")
	save := func(version int, definition string) error {
		return database.Write(t.Context(), func(tx *Tx) error {
			return tx.SaveFramework(Framework{ID: "house", Definition: []byte(definition), Author: "ada", Version: version})
		})
	}
	if err := save(0, `{"a":1}`); err != nil {
		t.Fatal(err)
	}
	if err := save(0, `{"a":2}`); !errors.Is(err, ErrConflict) {
		t.Errorf("a second framework with the ID: %v", err)
	}
	if err := save(1, `{"a":3}`); err != nil {
		t.Fatal(err)
	}
	if err := save(1, `{"a":4}`); !errors.Is(err, ErrConflict) {
		t.Errorf("an old version: %v", err)
	}
	items, err := database.Frameworks(t.Context(), "house")
	if err != nil || len(items) != 1 || items[0].Version != 2 || string(items[0].Definition) != `{"a":3}` {
		t.Errorf("frameworks = %+v, %v", items, err)
	}
	if err := database.Write(t.Context(), func(tx *Tx) error { return tx.DeleteFramework("house", 1) }); !errors.Is(err, ErrConflict) {
		t.Errorf("delete an old version: %v", err)
	}
	write(t, database, func(tx *Tx) error { return tx.DeleteFramework("house", 0) })
}
