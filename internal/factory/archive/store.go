package archive

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Store wraps the SQL operations the archive subpackage needs.
// Lives here (not on factory.Store) so the archive feature can be
// developed and tested in isolation: factory.Store has a lot of
// surface that pulls in goose migrations, KEK loading, etc.
//
// The DB handle is shared with the rest of the factory; that's
// fine for SQLite where one writer at a time is the norm.
type Store struct {
	db *sql.DB
}

// NewStore wraps an open *sql.DB. Caller is responsible for
// running migrations before calling any Store method.
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

const selectColumns = `id, group_id, group_name, entry_id, entry_name,
	resource_name, cluster_id, proc_id, final_state,
	storage_key, wrapped_dek, size_bytes, sha256_hex,
	created_at, expires_at`

func scanArchive(row interface{ Scan(...any) error }) (*Archive, error) {
	a := &Archive{}
	var created, expires string
	if err := row.Scan(
		&a.ID,
		&a.GroupID, &a.GroupName, &a.EntryID, &a.EntryName,
		&a.ResourceName, &a.ClusterID, &a.ProcID, &a.FinalState,
		&a.StorageKey, &a.WrappedDEK, &a.SizeBytes, &a.SHA256Hex,
		&created, &expires,
	); err != nil {
		return nil, err
	}
	if t, err := time.Parse(time.RFC3339Nano, created); err == nil {
		a.CreatedAt = t
	}
	if t, err := time.Parse(time.RFC3339Nano, expires); err == nil {
		a.ExpiresAt = t
	}
	return a, nil
}

// Create inserts a new archive row. The caller must have already
// populated WrappedDEK, StorageKey, SizeBytes etc. — the store
// doesn't synthesise those, the Service does.
//
// Returns an error if the row already exists (caller should mint a
// fresh UUID); the assumption is that ID is generated upstream.
func (s *Store) Create(ctx context.Context, a *Archive) error {
	if a.ID == "" {
		return errors.New("archive: Create requires an ID")
	}
	if a.StorageKey == "" {
		return errors.New("archive: Create requires StorageKey")
	}
	if len(a.WrappedDEK) == 0 {
		return errors.New("archive: Create requires WrappedDEK")
	}
	if a.ExpiresAt.IsZero() {
		return errors.New("archive: Create requires ExpiresAt")
	}
	created := a.CreatedAt
	if created.IsZero() {
		created = time.Now().UTC()
		a.CreatedAt = created
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO glidein_log_archives(
			id, group_id, group_name, entry_id, entry_name,
			resource_name, cluster_id, proc_id, final_state,
			storage_key, wrapped_dek, size_bytes, sha256_hex,
			created_at, expires_at)
		 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		a.ID,
		a.GroupID, a.GroupName, a.EntryID, a.EntryName,
		a.ResourceName, a.ClusterID, a.ProcID, a.FinalState,
		a.StorageKey, a.WrappedDEK, a.SizeBytes, a.SHA256Hex,
		created.Format(time.RFC3339Nano),
		a.ExpiresAt.Format(time.RFC3339Nano),
	)
	if err != nil {
		return fmt.Errorf("archive: insert: %w", err)
	}
	return nil
}

// Get fetches one archive by id. Returns ErrNotFound when missing
// (not sql.ErrNoRows) — callers use errors.Is on our error.
func (s *Store) Get(ctx context.Context, id string) (*Archive, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+selectColumns+` FROM glidein_log_archives WHERE id = ?`, id)
	a, err := scanArchive(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("archive: get %s: %w", id, err)
	}
	return a, nil
}

// ListByGroup returns archives for one group ordered newest-first,
// up to limit rows. limit <= 0 → no limit (caller's problem).
func (s *Store) ListByGroup(ctx context.Context, groupID string, limit int) ([]*Archive, error) {
	return s.listBy(ctx, "group_id", groupID, limit)
}

// ListByEntry mirrors ListByGroup, keyed by entry_id.
func (s *Store) ListByEntry(ctx context.Context, entryID string, limit int) ([]*Archive, error) {
	return s.listBy(ctx, "entry_id", entryID, limit)
}

func (s *Store) listBy(ctx context.Context, col, val string, limit int) ([]*Archive, error) {
	q := `SELECT ` + selectColumns + ` FROM glidein_log_archives WHERE ` + col + ` = ? ORDER BY created_at DESC`
	args := []any{val}
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("archive: list by %s: %w", col, err)
	}
	defer func() { _ = rows.Close() }()
	var out []*Archive
	for rows.Next() {
		a, err := scanArchive(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListExpired returns all archives whose expires_at is at or before
// `before`. The retention cleaner calls this with time.Now().
func (s *Store) ListExpired(ctx context.Context, before time.Time) ([]*Archive, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+selectColumns+` FROM glidein_log_archives
		  WHERE expires_at <= ? ORDER BY expires_at ASC`,
		before.Format(time.RFC3339Nano))
	if err != nil {
		return nil, fmt.Errorf("archive: list expired: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*Archive
	for rows.Next() {
		a, err := scanArchive(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Delete removes the row by id. Returns ErrNotFound when no row
// matched; the cleaner uses this as a "nothing to do" signal but
// HTTP DELETE turns it into a 404.
func (s *Store) Delete(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM glidein_log_archives WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("archive: delete %s: %w", id, err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
