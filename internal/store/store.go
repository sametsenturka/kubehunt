// Package store keeps scan history, findings, users, and settings in one
// SQLite file. It holds no cluster credentials and no secret values.
package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // Registers the "sqlite" driver.
)

const (
	fileName        = "kubehunt.db"
	readConnections = 8
)

var (
	// ErrNotFound means that the requested record does not exist or is hidden.
	ErrNotFound = errors.New("not found")
	// ErrConflict means that the record changed since the caller read it.
	ErrConflict = errors.New("the record changed since you opened it")
)

//go:embed migrations/*.sql
var migrationFiles embed.FS

// Store is safe for concurrent use by one process.
type Store struct {
	db        *sql.DB
	path      string
	writing   sync.Mutex
	Now       func() time.Time
	Ephemeral bool
}

// Open opens or creates the database in dir. An empty dir keeps everything in
// memory, and it is lost when the process ends.
func Open(ctx context.Context, dir string) (*Store, error) {
	store := &Store{Now: time.Now, Ephemeral: dir == ""}
	source := "file::memory:"
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("open data directory: %w", err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("protect data directory: %w", err)
		}
		store.path = filepath.Join(dir, fileName)
		// Create the file first, so that it never exists with wider permissions.
		file, err := os.OpenFile(store.path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open database: %w", err)
		}
		if err := errors.Join(file.Chmod(0o600), file.Close()); err != nil {
			return nil, fmt.Errorf("protect database: %w", err)
		}
		source = (&url.URL{Scheme: "file", Opaque: (&url.URL{Path: filepath.ToSlash(store.path)}).EscapedPath()}).String()
	}
	options := url.Values{"_txlock": {"immediate"}, "_pragma": {"busy_timeout(5000)", "foreign_keys(1)", "journal_mode(WAL)", "synchronous(NORMAL)"}}
	db, err := sql.Open("sqlite", source+"?"+options.Encode())
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	store.db = db
	db.SetMaxOpenConns(readConnections)
	if store.Ephemeral {
		// Every connection to an in-memory database would see its own copy.
		db.SetMaxOpenConns(1)
		db.SetConnMaxLifetime(0)
		db.SetConnMaxIdleTime(0)
	}
	if err := store.migrate(ctx); err != nil {
		return nil, errors.Join(err, db.Close())
	}
	return store, nil
}

func (store *Store) Close() error { return store.db.Close() }

// Path is empty for an in-memory store.
func (store *Store) Path() string { return store.path }

type migration struct {
	version  int
	name     string
	checksum string
	body     string
}

func migrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		return nil, err
	}
	result := make([]migration, 0, len(entries))
	for index, entry := range entries {
		body, err := migrationFiles.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return nil, err
		}
		prefix, _, _ := strings.Cut(entry.Name(), "_")
		version, err := strconv.Atoi(prefix)
		if err != nil || version != index+1 {
			return nil, fmt.Errorf("migration %s is out of order", entry.Name())
		}
		// Git can check files out with Windows line endings.
		text := strings.ReplaceAll(string(body), "\r\n", "\n")
		sum := sha256.Sum256([]byte(text))
		result = append(result, migration{version, entry.Name(), hex.EncodeToString(sum[:]), text})
	}
	return result, nil
}

func (store *Store) migrate(ctx context.Context) error {
	known, err := migrations()
	if err != nil {
		return fmt.Errorf("read migrations: %w", err)
	}
	if _, err := store.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at INTEGER NOT NULL)`); err != nil {
		return fmt.Errorf("prepare database: %w", err)
	}
	applied := map[int]string{}
	err = store.query(ctx, func(rows *sql.Rows) error {
		var version int
		var checksum string
		if err := rows.Scan(&version, &checksum); err != nil {
			return err
		}
		applied[version] = checksum
		return nil
	}, `SELECT version, checksum FROM schema_migrations`)
	if err != nil {
		return fmt.Errorf("read database version: %w", err)
	}
	for version := range applied {
		if version > len(known) {
			return fmt.Errorf("the database was written by a newer version of KubeHunt (schema %d, this build knows %d)", version, len(known))
		}
	}
	for _, item := range known {
		if checksum, done := applied[item.version]; done {
			if checksum != item.checksum {
				return fmt.Errorf("migration %s does not match the one that created this database", item.name)
			}
			continue
		}
		err := store.Write(ctx, func(tx *Tx) error {
			if err := tx.exec(item.body); err != nil {
				return err
			}
			return tx.exec(`INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)`, item.version, item.name, item.checksum, millis(tx.Now))
		})
		if err != nil {
			return fmt.Errorf("apply migration %s: %w", item.name, err)
		}
	}
	return nil
}

// Tx is one atomic change. Now is the same for every record that it writes.
type Tx struct {
	tx  *sql.Tx
	ctx context.Context
	Now time.Time
	// prepared has the statements that ran before. The transaction closes them.
	prepared map[string]*sql.Stmt
}

// Write runs change in one transaction. An error, a panic, or a crash leaves
// the database as it was.
func (store *Store) Write(ctx context.Context, change func(*Tx) error) error {
	store.writing.Lock()
	defer store.writing.Unlock()
	transaction, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("start transaction: %w", err)
	}
	defer func() { _ = transaction.Rollback() }()
	if err := change(&Tx{tx: transaction, ctx: ctx, Now: store.Now().UTC(), prepared: map[string]*sql.Stmt{}}); err != nil {
		return err
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("commit transaction: %w", err)
	}
	return nil
}

// repeated returns the prepared form of a statement from its second run on, or
// nil before that. A scan writes thousands of rows with the same few statements,
// and SQLite takes longer to parse one than to run it.
func (tx *Tx) repeated(statement string) (*sql.Stmt, error) {
	known, seen := tx.prepared[statement]
	if !seen || known != nil {
		tx.prepared[statement] = known
		return known, nil
	}
	known, err := tx.tx.PrepareContext(tx.ctx, statement)
	if err != nil {
		return nil, err
	}
	tx.prepared[statement] = known
	return known, nil
}

func (tx *Tx) run(statement string, arguments []any) (sql.Result, error) {
	known, err := tx.repeated(statement)
	if err != nil {
		return nil, err
	}
	if known == nil {
		return tx.tx.ExecContext(tx.ctx, statement, arguments...)
	}
	return known.ExecContext(tx.ctx, arguments...)
}

func (tx *Tx) exec(statement string, arguments ...any) error {
	_, err := tx.run(statement, arguments)
	return err
}

// changed runs a statement and reports how many rows it touched.
func (tx *Tx) changed(statement string, arguments ...any) (int64, error) {
	result, err := tx.run(statement, arguments)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (tx *Tx) insert(statement string, arguments ...any) (int64, error) {
	result, err := tx.run(statement, arguments)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

type querier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// each reads all rows and closes them before it returns. The in-memory store
// has one connection, so rows must never stay open while other queries run.
func each(ctx context.Context, source querier, scan func(*sql.Rows) error, statement string, arguments ...any) error {
	rows, err := source.QueryContext(ctx, statement, arguments...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (store *Store) query(ctx context.Context, scan func(*sql.Rows) error, statement string, arguments ...any) error {
	return each(ctx, store.db, scan, statement, arguments...)
}

func (tx *Tx) query(scan func(*sql.Rows) error, statement string, arguments ...any) error {
	return each(tx.ctx, tx.tx, scan, statement, arguments...)
}

func (store *Store) one(ctx context.Context, statement string, arguments []any, destination ...any) error {
	return notFound(store.db.QueryRowContext(ctx, statement, arguments...).Scan(destination...))
}

func (tx *Tx) one(statement string, arguments []any, destination ...any) error {
	known, err := tx.repeated(statement)
	if err != nil {
		return err
	}
	if known == nil {
		return notFound(tx.tx.QueryRowContext(tx.ctx, statement, arguments...).Scan(destination...))
	}
	return notFound(known.QueryRowContext(tx.ctx, arguments...).Scan(destination...))
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func millis(value time.Time) int64 { return value.UnixMilli() }

func nullMillis(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return millis(value)
}

// instant scans an integer column of Unix milliseconds. NULL becomes the zero time.
type instant struct{ target *time.Time }

func (value instant) Scan(source any) error {
	switch source := source.(type) {
	case nil:
		*value.target = time.Time{}
	case int64:
		*value.target = time.UnixMilli(source).UTC()
	default:
		return fmt.Errorf("unexpected time column of type %T", source)
	}
	return nil
}

// document scans a JSON column.
type document struct{ target any }

func (value document) Scan(source any) error {
	switch source := source.(type) {
	case string:
		return json.Unmarshal([]byte(source), value.target)
	case []byte:
		return json.Unmarshal(source, value.target)
	}
	return fmt.Errorf("unexpected JSON column of type %T", source)
}

func encode(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		// Only plain data types reach this function.
		panic(fmt.Sprintf("encode JSON column: %v", err))
	}
	return string(data)
}

// list encodes a nil slice as an empty JSON array.
func list(values []string) string {
	if values == nil {
		values = []string{}
	}
	return encode(values)
}

// Setting reads a JSON setting into target. A missing setting changes nothing.
func (store *Store) Setting(ctx context.Context, key string, target any) error {
	err := store.one(ctx, `SELECT value FROM settings WHERE key = ?`, []any{key}, document{target})
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func (tx *Tx) Setting(key string, target any) error {
	err := tx.one(`SELECT value FROM settings WHERE key = ?`, []any{key}, document{target})
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

func (tx *Tx) SetSetting(key string, value any) error {
	return tx.exec(`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`, key, encode(value), millis(tx.Now))
}
