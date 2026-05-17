package archive

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Storage is the put/get/delete contract for the underlying blob
// store. The "key" is an opaque string the Service chooses; the
// store's only job is to round-trip the bytes. Errors percolate
// up; callers are responsible for translating to HTTP statuses.
//
// Implementations must:
//   - return ErrNotFound (from this package) when a missing key is
//     looked up. Not "an error containing the word missing": the
//     service uses errors.Is to decide whether to surface a 404.
//   - tolerate Put of a key that already exists (idempotent overwrite
//     is fine; rejection is fine too — Service.Store generates fresh
//     UUID-shaped keys so collisions shouldn't happen in practice).
//   - not buffer the whole reader into memory if avoidable. The
//     filesystem impl streams via io.Copy.
type Storage interface {
	Put(ctx context.Context, key string, body io.Reader) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
}

// FilesystemStorage stores archive blobs as plain files under Root.
// Keys are interpreted as relative paths (with sanitisation against
// .. traversal) so an operator can `ls` the store and see one file
// per archive.
//
// Concurrency: safe for parallel Put/Get/Delete on different keys.
// Same-key concurrent operations follow filesystem semantics —
// rename-into-place gives Put atomicity, but ordering across keys
// is the caller's problem.
type FilesystemStorage struct {
	Root string
}

// NewFilesystemStorage validates Root and returns a ready impl.
// Root must exist and be a directory — we deliberately don't auto-
// create it: a typo'd config knob shouldn't silently materialise a
// hidden archive directory in the wrong place.
func NewFilesystemStorage(root string) (*FilesystemStorage, error) {
	if root == "" {
		return nil, errors.New("archive: filesystem storage root is empty")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("archive: resolve root: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("archive: stat root %s: %w", abs, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("archive: root %s is not a directory", abs)
	}
	return &FilesystemStorage{Root: abs}, nil
}

// Put streams body into Root/key via a temp file + atomic rename.
// Permissions: file 0600 (encrypted contents are still sensitive
// in aggregate; the wrapped DEK on disk hands the door key to the
// next attacker if they also see the DB).
func (s *FilesystemStorage) Put(ctx context.Context, key string, body io.Reader) error {
	full, err := s.resolve(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		return fmt.Errorf("archive: mkdir for %s: %w", key, err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(full), ".pla.*.tmp")
	if err != nil {
		return fmt.Errorf("archive: create temp: %w", err)
	}
	defer func() {
		// On any non-rename path, clean up the temp.
		_ = os.Remove(tmp.Name())
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("archive: chmod temp: %w", err)
	}
	// Stream with context cancellation. io.Copy doesn't honour ctx
	// directly; check between buffers via a small wrapper.
	if _, err := io.Copy(tmp, &ctxReader{ctx: ctx, r: body}); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("archive: write %s: %w", key, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("archive: fsync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("archive: close temp: %w", err)
	}
	if err := os.Rename(tmp.Name(), full); err != nil {
		return fmt.Errorf("archive: finalise %s: %w", key, err)
	}
	return nil
}

// Get opens Root/key for streaming reads. ErrNotFound if missing.
func (s *FilesystemStorage) Get(_ context.Context, key string) (io.ReadCloser, error) {
	full, err := s.resolve(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("archive: open %s: %w", key, err)
	}
	return f, nil
}

// Delete removes Root/key. Returns ErrNotFound if the key was
// already absent — important: the retention cleaner shouldn't crash
// on a stale DB row whose blob was already cleaned by hand.
func (s *FilesystemStorage) Delete(_ context.Context, key string) error {
	full, err := s.resolve(key)
	if err != nil {
		return err
	}
	if err := os.Remove(full); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ErrNotFound
		}
		return fmt.Errorf("archive: delete %s: %w", key, err)
	}
	return nil
}

// resolve maps an opaque key to an absolute path under Root,
// rejecting anything that would escape via `..` segments or
// absolute paths.
func (s *FilesystemStorage) resolve(key string) (string, error) {
	if key == "" {
		return "", errors.New("archive: empty storage key")
	}
	if strings.ContainsRune(key, 0) {
		return "", errors.New("archive: key contains NUL")
	}
	cleaned := filepath.Clean(key)
	if filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("archive: absolute key %q", key)
	}
	for _, part := range strings.Split(cleaned, string(filepath.Separator)) {
		if part == ".." {
			return "", fmt.Errorf("archive: key %q escapes root via ..", key)
		}
	}
	full := filepath.Join(s.Root, cleaned)
	// Belt-and-braces containment check after Join, since Join
	// itself doesn't reject .. when both components have them.
	rel, err := filepath.Rel(s.Root, full)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("archive: key %q escapes root post-join", key)
	}
	return full, nil
}

// ctxReader interleaves ctx.Done() checks with reads so a long Put
// can be cancelled. io.Copy reads in small chunks, so the check
// fires often enough without us reimplementing the loop.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	select {
	case <-c.ctx.Done():
		return 0, c.ctx.Err()
	default:
	}
	return c.r.Read(p)
}
