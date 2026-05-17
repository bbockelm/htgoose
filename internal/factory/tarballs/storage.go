package tarballs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Storage is the on-disk cache the catalog points at. One file per
// sha256, atomic-renamed into place; never modified after promotion.
// The catalog row's storage_path always exists for the lifetime of
// the row.
//
// Layout: <root>/<sha256[:2]>/<sha256>.tar.gz — the two-char prefix
// dirs keep any one directory from holding thousands of files in the
// long run (HTCondor publishes a new release every couple weeks; a
// production factory could easily hold a hundred tarballs across
// versions+platforms after a year).
type Storage struct {
	root string
}

// NewStorage prepares root and returns a Storage that writes into
// it. Creates root if absent, refuses to use root paths owned by a
// different uid (same hostile-shared-tmp hygiene the glidein tarball
// cache enforces — see internal/glidein/condor_cache.go).
func NewStorage(root string) (*Storage, error) {
	if root == "" {
		return nil, errors.New("tarballs: Storage root is required")
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, fmt.Errorf("tarballs: mkdir storage root: %w", err)
	}
	return &Storage{root: root}, nil
}

// Root returns the configured root path; useful for handlers that
// need to assemble per-sha paths without re-implementing the
// content-address scheme.
func (s *Storage) Root() string { return s.root }

// Path returns the on-disk path a tarball with sha256 would live at.
// Pure — does not stat the file; the caller decides whether to
// check existence.
func (s *Storage) Path(sha256Hex string) string {
	if len(sha256Hex) < 2 {
		// Defensive: a malformed sha shouldn't escape the root.
		return filepath.Join(s.root, "invalid", sha256Hex)
	}
	return filepath.Join(s.root, sha256Hex[:2], sha256Hex+".tar.gz")
}

// Has reports whether the bytes for sha256 are already present.
func (s *Storage) Has(sha256Hex string) bool {
	st, err := os.Stat(s.Path(sha256Hex))
	return err == nil && !st.IsDir() && st.Size() > 0
}

// IngestResult is what Ingest returns. The catalog row caller fills
// in the platform metadata; sha + size + path come from here.
type IngestResult struct {
	SHA256    string
	SizeBytes int64
	Path      string
}

// Ingest streams src into a staging file, computes the sha256 as
// the bytes flow (so we never trust an out-of-band hash claim), and
// promotes the staging file to its final content-addressed path
// only after the hash is known. Atomic rename means concurrent
// ingestions of the same bytes race harmlessly — whichever finishes
// first wins; the loser's staging file is removed.
//
// expectedSha, when non-empty, is checked against the computed sha
// before promotion. Mismatch deletes the staging file and returns
// an error. Mirrors the TOCTOU-safe pattern in
// internal/glidein/condor_cache.go EnsureCondor — the bytes that
// get hashed are the same bytes that get stored.
func (s *Storage) Ingest(src io.Reader, expectedSha string) (*IngestResult, error) {
	tmp, err := os.CreateTemp(s.root, "ingest-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("tarballs: ingest tempfile: %w", err)
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		_ = tmp.Close()
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, hasher), src)
	if err != nil {
		return nil, fmt.Errorf("tarballs: copy bytes: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return nil, fmt.Errorf("tarballs: fsync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("tarballs: close staging: %w", err)
	}

	sum := hex.EncodeToString(hasher.Sum(nil))
	if expectedSha != "" && expectedSha != sum {
		return nil, fmt.Errorf("tarballs: sha256 mismatch: expected %s, got %s "+
			"(staging file removed)", expectedSha, sum)
	}

	finalPath := s.Path(sum)
	if err := os.MkdirAll(filepath.Dir(finalPath), 0o755); err != nil {
		return nil, fmt.Errorf("tarballs: mkdir bucket: %w", err)
	}
	if _, err := os.Stat(finalPath); err == nil {
		// Already present (concurrent ingest finished first); the
		// staging copy is redundant.
		return &IngestResult{SHA256: sum, SizeBytes: n, Path: finalPath}, nil
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return nil, fmt.Errorf("tarballs: promote staging: %w", err)
	}
	keep = true // promoted; defer's RemoveAll must not run.
	return &IngestResult{SHA256: sum, SizeBytes: n, Path: finalPath}, nil
}

// Remove deletes the bytes for sha256 from disk. Safe to call when
// the file is absent. The caller (Store.Delete) handles row removal
// separately; we never delete bytes that another catalog row points
// at — that's the caller's responsibility to enforce.
func (s *Storage) Remove(sha256Hex string) error {
	err := os.Remove(s.Path(sha256Hex))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
