package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// TestTheCatalogTakesOverOlderData fills a database of the version before the
// catalog, and opens it.
func TestTheCatalogTakesOverOlderData(t *testing.T) {
	directory := t.TempDir()
	database, err := Open(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	path := database.Path()
	if err := database.Close(); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(t.TempDir(), filepath.Base(path))
	direct, err := sql.Open("sqlite", old)
	if err != nil {
		t.Fatal(err)
	}
	known, err := migrations()
	if err != nil {
		t.Fatal(err)
	}
	statements := []string{`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at INTEGER NOT NULL)`}
	for _, item := range known {
		if item.version < 8 {
			statements = append(statements, item.body, `INSERT INTO schema_migrations VALUES (`+string(rune('0'+item.version))+`, '`+item.name+`', '`+item.checksum+`', 0)`)
		}
	}
	statements = append(statements,
		`INSERT INTO clusters (id, name, context, server, first_seen, last_seen) VALUES ('c', 'production', '', '', 1, 1)`,
		`INSERT INTO resource_changes (scan_id, cluster_id, at, type, area, object, kind, namespace, name, team, fields) VALUES (1, 'c', 1, 'removed', 'access', 'Role/shop/reader', 'Role', 'shop', 'reader', 'store', '[]')`,
	)
	for _, statement := range statements {
		if _, err := direct.Exec(statement); err != nil {
			t.Fatalf("%.80s: %v", statement, err)
		}
	}
	if err := direct.Close(); err != nil {
		t.Fatal(err)
	}
	database, err = Open(t.Context(), filepath.Dir(old))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	changes, err := database.ResourceChanges(t.Context(), ChangeFilter{Access: Everything, Limit: 5})
	if err != nil || len(changes) != 1 || changes[0].Object != "Role/shop/reader" || changes[0].Team != "store" {
		t.Errorf("%+v %v", changes, err)
	}
}
