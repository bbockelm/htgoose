package groups

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/bbockelm/htgoose/internal/db"
)

// openTestDB spins up a temporary SQLite database with all migrations
// applied. Shared by the credential tests and any other small unit
// tests in this package that need a real schema.
func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.sqlite")
	d, err := db.Open(path)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := db.Migrate(context.Background(), d); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	return d
}
