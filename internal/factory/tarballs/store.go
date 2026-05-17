package tarballs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/bbockelm/htgoose/internal/auth"
)

// ErrTarballNotFound is what Store.Get / Delete returns when the
// requested catalog row doesn't exist. Distinct from ErrNoMatch
// (selector) — that's "row absent in the catalog vs no row matches
// the platform."
var ErrTarballNotFound = errors.New("tarballs: catalog row not found")

// Store is the SQLite-backed catalog. Pure CRUD; no business
// policy (the selector lives one file over).
type Store struct {
	db *sql.DB
}

func NewStore(db *sql.DB) *Store { return &Store{db: db} }

// Insert adds a new catalog row. ID is generated if empty. Returns
// the assigned id.
//
// sha256 must be unique across the catalog (the schema's UNIQUE
// constraint enforces this); attempting to insert a duplicate
// returns an error the caller surfaces as "already in catalog."
func (s *Store) Insert(ctx context.Context, t *Tarball) error {
	if t.ID == "" {
		t.ID = auth.NewUUID()
	}
	if t.AddedAt.IsZero() {
		t.AddedAt = time.Now().UTC()
	}
	const q = `INSERT INTO factory_condor_tarballs(
		id, condor_version, os_id, os_version_id, arch, variant,
		sha256, size_bytes, filename, source_url, source_kind,
		storage_path, added_at, added_by
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
	_, err := s.db.ExecContext(ctx, q,
		t.ID, t.CondorVersion, t.OSID, t.OSVersionID, t.Arch, t.Variant,
		t.SHA256, t.SizeBytes, t.Filename, t.SourceURL, t.SourceKind,
		t.StoragePath, t.AddedAt.Format("2006-01-02T15:04:05.000Z"), t.AddedBy,
	)
	if err != nil {
		return fmt.Errorf("tarballs: insert: %w", err)
	}
	return nil
}

// Get returns the row with the given id.
func (s *Store) Get(ctx context.Context, id string) (*Tarball, error) {
	row := s.db.QueryRowContext(ctx, selectBase+`WHERE id = ?`, id)
	t, err := scanTarball(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrTarballNotFound
		}
		return nil, fmt.Errorf("tarballs: get: %w", err)
	}
	return t, nil
}

// GetBySHA256 returns the row with a given content hash. Used by
// the /dl handler — workers fetch by sha and we 404 if the hash
// isn't in the catalog.
func (s *Store) GetBySHA256(ctx context.Context, sha string) (*Tarball, error) {
	row := s.db.QueryRowContext(ctx, selectBase+`WHERE sha256 = ?`, sha)
	t, err := scanTarball(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrTarballNotFound
		}
		return nil, fmt.Errorf("tarballs: get by sha: %w", err)
	}
	return t, nil
}

// List returns every row in the catalog. Ordered for stable UI
// rendering (newest condor version first within each platform).
func (s *Store) List(ctx context.Context) ([]Tarball, error) {
	rows, err := s.db.QueryContext(ctx, selectBase+
		`ORDER BY arch, os_id, os_version_id, condor_version DESC, variant`)
	if err != nil {
		return nil, fmt.Errorf("tarballs: list: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Tarball
	for rows.Next() {
		t, err := scanTarball(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// Delete removes a catalog row. The caller is responsible for
// deciding whether to remove the on-disk bytes — they may be
// shared (different catalog entries could in principle reference
// the same sha256, e.g. a tarball that runs equally well on two
// distros).
func (s *Store) Delete(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM factory_condor_tarballs WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("tarballs: delete: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrTarballNotFound
	}
	return nil
}

// CountReferencesToSHA returns how many catalog rows point at the
// given sha. Used before Storage.Remove so we don't delete bytes
// another row still needs.
func (s *Store) CountReferencesToSHA(ctx context.Context, sha string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM factory_condor_tarballs WHERE sha256 = ?`,
		sha).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("tarballs: ref count: %w", err)
	}
	return n, nil
}

// ---- internals ---------------------------------------------------------

const selectBase = `SELECT
	id, condor_version, os_id, os_version_id, arch, variant,
	sha256, size_bytes, filename, source_url, source_kind,
	storage_path, added_at, added_by
FROM factory_condor_tarballs `

// scanner is the subset of *sql.Row and *sql.Rows we need.
type scanner interface {
	Scan(dest ...any) error
}

func scanTarball(sc scanner) (*Tarball, error) {
	var t Tarball
	var addedAt string
	if err := sc.Scan(
		&t.ID, &t.CondorVersion, &t.OSID, &t.OSVersionID, &t.Arch, &t.Variant,
		&t.SHA256, &t.SizeBytes, &t.Filename, &t.SourceURL, &t.SourceKind,
		&t.StoragePath, &addedAt, &t.AddedBy,
	); err != nil {
		return nil, err
	}
	if tt, err := time.Parse("2006-01-02T15:04:05.000Z", addedAt); err == nil {
		t.AddedAt = tt
	} else if tt, err := time.Parse(time.RFC3339Nano, addedAt); err == nil {
		t.AddedAt = tt
	}
	return &t, nil
}
