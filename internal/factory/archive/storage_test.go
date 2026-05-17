package archive

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func newFS(t *testing.T) *FilesystemStorage {
	t.Helper()
	root := t.TempDir()
	s, err := NewFilesystemStorage(root)
	if err != nil {
		t.Fatalf("NewFilesystemStorage: %v", err)
	}
	return s
}

func TestFilesystemStorage_PutGetRoundTrip(t *testing.T) {
	s := newFS(t)
	ctx := context.Background()
	want := []byte("hello world\n")
	if err := s.Put(ctx, "abc", bytes.NewReader(want)); err != nil {
		t.Fatalf("Put: %v", err)
	}
	rc, err := s.Get(ctx, "abc")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, want) {
		t.Errorf("round-trip mismatch: got %q want %q", got, want)
	}
}

func TestFilesystemStorage_GetMissing_ReturnsErrNotFound(t *testing.T) {
	s := newFS(t)
	_, err := s.Get(context.Background(), "nope")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("missing key error = %v; want ErrNotFound", err)
	}
}

func TestFilesystemStorage_DeleteMissing_ReturnsErrNotFound(t *testing.T) {
	s := newFS(t)
	err := s.Delete(context.Background(), "nope")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("Delete missing = %v; want ErrNotFound", err)
	}
}

func TestFilesystemStorage_DeleteRoundTrip(t *testing.T) {
	s := newFS(t)
	ctx := context.Background()
	if err := s.Put(ctx, "k", bytes.NewReader([]byte("x"))); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := s.Delete(ctx, "k"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	_, err := s.Get(ctx, "k")
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("after Delete, Get = %v; want ErrNotFound", err)
	}
}

func TestFilesystemStorage_RejectsTraversalKeys(t *testing.T) {
	s := newFS(t)
	ctx := context.Background()
	bad := []string{
		"../escape",
		"a/../../escape",
		"/abs",
		"",
		"with\x00nul",
	}
	for _, k := range bad {
		if err := s.Put(ctx, k, bytes.NewReader([]byte("x"))); err == nil {
			t.Errorf("Put with bad key %q succeeded; should have errored", k)
		}
	}
}

func TestFilesystemStorage_NestedKeysCreateDirs(t *testing.T) {
	s := newFS(t)
	ctx := context.Background()
	if err := s.Put(ctx, "y/2026/01/abc", bytes.NewReader([]byte("nested"))); err != nil {
		t.Fatalf("Put nested: %v", err)
	}
	// The file should exist on disk.
	full := filepath.Join(s.Root, "y", "2026", "01", "abc")
	st, err := os.Stat(full)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.Size() != 6 {
		t.Errorf("nested blob size = %d; want 6", st.Size())
	}
	// And mode 0600 — sensitive in aggregate.
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Errorf("nested blob mode = %o; want 0600", perm)
	}
}

func TestFilesystemStorage_PutContextCancellation(t *testing.T) {
	s := newFS(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already done
	body := strings.NewReader("payload")
	if err := s.Put(ctx, "k", body); err == nil {
		t.Errorf("Put with cancelled ctx returned nil; want ctx.Err")
	}
	// The blob must NOT have been left on disk.
	if _, err := os.Stat(filepath.Join(s.Root, "k")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("blob materialised despite ctx cancel: %v", err)
	}
}

func TestNewFilesystemStorage_RejectsBadRoot(t *testing.T) {
	if _, err := NewFilesystemStorage(""); err == nil {
		t.Errorf("empty root should error")
	}
	if _, err := NewFilesystemStorage("/path/that/does/not/exist/xyz"); err == nil {
		t.Errorf("missing root should error")
	}
	// A regular file is not a directory.
	f, err := os.CreateTemp(t.TempDir(), "not-a-dir-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := NewFilesystemStorage(f.Name()); err == nil {
		t.Errorf("non-directory root should error")
	}
}
