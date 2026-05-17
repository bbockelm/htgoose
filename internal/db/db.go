// Package db owns the htgoose SQLite database: opening it with the
// pure-Go driver, running goose migrations on startup, and exposing
// the shared *sql.DB to the rest of the daemon. The schema covers the
// User/Identity model, browser sessions, glidein groups, factories,
// and the group→factory wiring used by the frontend matcher.
package db

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	_ "github.com/glebarez/sqlite"
	"github.com/pressly/goose/v3"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Open opens (or creates) the SQLite DB at path. Foreign-key
// enforcement is turned on so ON DELETE CASCADE actually fires.
// Migrations are *not* run here — call Migrate after.
func Open(path string) (*sql.DB, error) {
	if err := checkPathWritable(path); err != nil {
		return nil, fmt.Errorf("db: open %s: %w", path, err)
	}
	// _pragma=foreign_keys(1): without this SQLite silently ignores FK
	// constraints. _pragma=journal_mode(WAL): better concurrency for the
	// occasional concurrent reader (the web UI) while writes serialize.
	dsn := path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
	d, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("db: open %s: %w", path, err)
	}
	d.SetMaxOpenConns(1)
	return d, nil
}

// Migrate applies all pending migrations in migrations/. Idempotent.
func Migrate(ctx context.Context, d *sql.DB) error {
	goose.SetBaseFS(migrationFS)
	goose.SetTableName("htgoose_db_version")
	goose.SetLogger(quietLogger{})
	if err := goose.SetDialect("sqlite3"); err != nil {
		return fmt.Errorf("db: dialect: %w", err)
	}
	if err := goose.UpContext(ctx, d, "migrations"); err != nil {
		return fmt.Errorf("db: migrate: %w", err)
	}
	return nil
}

func checkPathWritable(path string) error {
	parent := filepath.Dir(path)
	info, err := os.Stat(parent)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(parent, 0o750); err != nil {
			return fmt.Errorf("create parent dir %s: %w", parent, err)
		}
		info, err = os.Stat(parent)
		if err != nil {
			return fmt.Errorf("stat parent dir %s: %w", parent, err)
		}
	} else if err != nil {
		return fmt.Errorf("stat parent dir %s: %w", parent, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("parent path %s is not a directory", parent)
	}
	probe, err := os.CreateTemp(parent, ".htgoose-writable-probe-*")
	if err != nil {
		return fmt.Errorf("parent dir %s is not writable: %w", parent, err)
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())
	return nil
}

type quietLogger struct{}

func (quietLogger) Fatal(_ ...any)            {}
func (quietLogger) Fatalf(_ string, _ ...any) {}
func (quietLogger) Print(_ ...any)            {}
func (quietLogger) Println(_ ...any)          {}
func (quietLogger) Printf(_ string, _ ...any) {}
