package factory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/bbockelm/htgoose/internal/auth"
	"github.com/bbockelm/htgoose/internal/factory/tarballs"
)

// CustomizationBundle is one row in the bundle library — a named
// tarball with audit + content-addressed bytes on disk. The bytes
// themselves are *not* secret (the glidein fetches them at
// /dl/customization without auth), so they live in the same
// tarballs.Storage layout the HTCondor-release catalog uses; the
// only thing this table owns is the human-facing metadata.
type CustomizationBundle struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Description       string    `json:"description"`
	Filename          string    `json:"filename"`
	SHA256            string    `json:"sha256"`
	SizeBytes         int64     `json:"size_bytes"`
	StoragePath       string    `json:"-"` // server-side; never goes on the wire
	ClonedFromID      string    `json:"cloned_from_id,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	CreatedByUserID   string    `json:"created_by_user_id,omitempty"`
	CreatedByUsername string    `json:"created_by_username,omitempty"`
}

// CustomizationActive is the singleton row pointing at the
// currently-active bundle, plus when/who flipped the pointer.
type CustomizationActive struct {
	BundleID          string    `json:"bundle_id"`
	UpdatedAt         time.Time `json:"updated_at"`
	UpdatedByUserID   string    `json:"updated_by_user_id,omitempty"`
	UpdatedByUsername string    `json:"updated_by_username,omitempty"`
}

// CustomizationBundleStore wraps an open *sql.DB + the
// content-addressed on-disk storage. Both Insert and Clone call
// through to Storage.Ingest, which hashes-as-it-writes and
// promotes atomically — two operators uploading the same bytes
// concurrently race harmlessly and end up sharing storage.
type CustomizationBundleStore struct {
	db      *sql.DB
	storage *tarballs.Storage
}

// NewCustomizationBundleStore wires the store. The Storage root
// should be operator-configurable (HTGOOSE_FACTORY_BUNDLES_DIR);
// main.go picks the path and calls tarballs.NewStorage.
func NewCustomizationBundleStore(db *sql.DB, storage *tarballs.Storage,
) *CustomizationBundleStore {
	return &CustomizationBundleStore{db: db, storage: storage}
}

// Insert ingests a new bundle from src (a gzipped tarball stream)
// and writes the catalog row. The caller supplies the audit info;
// we mint the id and stamp created_at server-side. Existing
// content-deduplicated bytes are reused — two bundles with the
// same sha256 share the on-disk file.
func (s *CustomizationBundleStore) Insert(ctx context.Context,
	name, description, filename string, src io.Reader,
	creatorID, creatorUsername string,
) (*CustomizationBundle, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("customization bundle: name is required")
	}
	if s.storage == nil {
		return nil, errors.New("customization bundle: storage not configured")
	}
	res, err := s.storage.Ingest(src, "")
	if err != nil {
		return nil, fmt.Errorf("ingest bundle bytes: %w", err)
	}
	b := &CustomizationBundle{
		ID:                auth.NewUUID(),
		Name:              name,
		Description:       description,
		Filename:          filename,
		SHA256:            res.SHA256,
		SizeBytes:         res.SizeBytes,
		StoragePath:       res.Path,
		CreatedAt:         time.Now().UTC(),
		CreatedByUserID:   creatorID,
		CreatedByUsername: creatorUsername,
	}
	if err := s.insertRow(ctx, b); err != nil {
		// Bytes are still on disk; another bundle may already
		// share them. Garbage-collecting on insert failure is
		// not worth the race surface — the next Delete pass will
		// notice if nothing references them. (CountReferencesToSHA
		// covers this.)
		return nil, fmt.Errorf("insert bundle row: %w", err)
	}
	return b, nil
}

// Clone duplicates an existing bundle's row under a new name,
// sharing the on-disk bytes (no extra storage cost). The caller
// can rename + describe; cloned_from_id records the parent.
func (s *CustomizationBundleStore) Clone(ctx context.Context,
	sourceID, newName, newDescription, creatorID, creatorUsername string,
) (*CustomizationBundle, error) {
	if strings.TrimSpace(newName) == "" {
		return nil, errors.New("customization bundle: name is required for clone")
	}
	src, err := s.Get(ctx, sourceID)
	if err != nil {
		return nil, err
	}
	b := &CustomizationBundle{
		ID:                auth.NewUUID(),
		Name:              newName,
		Description:       newDescription,
		Filename:          src.Filename,
		SHA256:            src.SHA256,
		SizeBytes:         src.SizeBytes,
		StoragePath:       src.StoragePath, // same bytes
		ClonedFromID:      src.ID,
		CreatedAt:         time.Now().UTC(),
		CreatedByUserID:   creatorID,
		CreatedByUsername: creatorUsername,
	}
	if err := s.insertRow(ctx, b); err != nil {
		return nil, fmt.Errorf("insert clone row: %w", err)
	}
	return b, nil
}

func (s *CustomizationBundleStore) insertRow(ctx context.Context, b *CustomizationBundle) error {
	var clonedFrom any
	if b.ClonedFromID != "" {
		clonedFrom = b.ClonedFromID
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO customization_bundles(id, name, description, filename,
			sha256, size_bytes, storage_path, cloned_from_id,
			created_at, created_by_user_id, created_by_username)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		b.ID, b.Name, b.Description, b.Filename,
		b.SHA256, b.SizeBytes, b.StoragePath, clonedFrom,
		b.CreatedAt.UTC().Format(time.RFC3339Nano),
		b.CreatedByUserID, b.CreatedByUsername)
	return err
}

// Get loads one bundle by id. ErrNotFound when absent.
func (s *CustomizationBundleStore) Get(ctx context.Context, id string) (*CustomizationBundle, error) {
	row := s.db.QueryRowContext(ctx, customizationBundleSelect+" WHERE id = ?", id)
	return scanBundle(row)
}

// List returns all bundles, newest-first.
func (s *CustomizationBundleStore) List(ctx context.Context) ([]*CustomizationBundle, error) {
	rows, err := s.db.QueryContext(ctx,
		customizationBundleSelect+" ORDER BY created_at DESC")
	if err != nil {
		return nil, fmt.Errorf("list customization bundles: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []*CustomizationBundle{}
	for rows.Next() {
		b, err := scanBundle(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// Delete removes a bundle row. ErrInvalidArgument when the row is
// the currently-active bundle (operator must switch first). When
// no other row references the same sha256 the on-disk bytes are
// removed too; cloned-and-shared bytes are left in place.
func (s *CustomizationBundleStore) Delete(ctx context.Context, id string) error {
	active, _ := s.GetActive(ctx)
	if active != nil && active.BundleID == id {
		return errors.New("customization bundle: cannot delete the active bundle; choose another active first")
	}
	b, err := s.Get(ctx, id)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM customization_bundles WHERE id = ?`, id); err != nil {
		return fmt.Errorf("delete bundle row: %w", err)
	}
	// Storage GC: only drop the bytes when no surviving row
	// references the same sha256.
	var refs int
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM customization_bundles WHERE sha256 = ?`,
		b.SHA256).Scan(&refs); err != nil {
		return nil // row deleted; storage GC is best-effort
	}
	if refs == 0 {
		// Best-effort; leaving an orphan file is harmless (just
		// disk waste). A future janitor sweep can pick it up.
		_ = removeIfExists(b.StoragePath)
	}
	return nil
}

// GetActive returns the currently-active bundle pointer, or nil
// when no active bundle is set. Distinct from "not configured"
// (a fresh install never set one) vs. "deleted underneath us"
// (CASCADE handles that — the FK drops the active row when the
// referenced bundle is removed).
func (s *CustomizationBundleStore) GetActive(ctx context.Context) (*CustomizationActive, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT bundle_id, updated_at, updated_by_user_id, updated_by_username
		  FROM customization_bundle_active WHERE id = 1`)
	a := &CustomizationActive{}
	var updated string
	if err := row.Scan(&a.BundleID, &updated, &a.UpdatedByUserID, &a.UpdatedByUsername); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get active bundle: %w", err)
	}
	a.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return a, nil
}

// SetActive flips the singleton pointer to bundleID. The audit
// fields record who flipped it; the singleton row is upserted in
// one round-trip.
func (s *CustomizationBundleStore) SetActive(ctx context.Context,
	bundleID, userID, username string,
) error {
	if bundleID == "" {
		return errors.New("customization bundle: bundle id is required")
	}
	if _, err := s.Get(ctx, bundleID); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO customization_bundle_active(id, bundle_id, updated_at,
			updated_by_user_id, updated_by_username)
		VALUES (1, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			bundle_id           = excluded.bundle_id,
			updated_at          = excluded.updated_at,
			updated_by_user_id  = excluded.updated_by_user_id,
			updated_by_username = excluded.updated_by_username`,
		bundleID, now, userID, username)
	if err != nil {
		return fmt.Errorf("set active bundle: %w", err)
	}
	return nil
}

// ClearActive drops the singleton pointer. The submit-glidein
// resolver then falls back to the HTGOOSE_FACTORY_CUSTOMIZATION_BUNDLE
// config path (if set), or skips customization entirely.
func (s *CustomizationBundleStore) ClearActive(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM customization_bundle_active WHERE id = 1`)
	if err != nil {
		return fmt.Errorf("clear active bundle: %w", err)
	}
	return nil
}

// OpenActiveContent returns the on-disk path of the currently-
// active bundle so the HTTP handler can stream it via
// http.ServeContent. Returns ("", nil) when no bundle is active
// — caller falls back to the config-knob path.
func (s *CustomizationBundleStore) OpenActiveContent(ctx context.Context,
) (path, sha256 string, err error) {
	a, err := s.GetActive(ctx)
	if err != nil || a == nil {
		return "", "", err
	}
	b, err := s.Get(ctx, a.BundleID)
	if err != nil {
		return "", "", err
	}
	return b.StoragePath, b.SHA256, nil
}

const customizationBundleSelect = `SELECT
	id, name, description, filename,
	sha256, size_bytes, storage_path, COALESCE(cloned_from_id, ''),
	created_at, created_by_user_id, created_by_username
  FROM customization_bundles`

func scanBundle(sc interface{ Scan(...any) error }) (*CustomizationBundle, error) {
	b := &CustomizationBundle{}
	var created string
	if err := sc.Scan(&b.ID, &b.Name, &b.Description, &b.Filename,
		&b.SHA256, &b.SizeBytes, &b.StoragePath, &b.ClonedFromID,
		&created, &b.CreatedByUserID, &b.CreatedByUsername); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	b.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return b, nil
}

// removeIfExists deletes p, swallowing "doesn't exist" — used by
// the storage-GC path on bundle delete so a missing file (perhaps
// the operator manually cleaned) doesn't fail the whole call.
func removeIfExists(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
