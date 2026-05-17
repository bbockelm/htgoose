package glidein

// White-box tests for the cache-dir safety logic. Lives in the
// package proper so we can call the unexported helpers directly.

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestEnsureSafeCacheDir_CreatesMode0700(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fresh")
	if err := ensureSafeCacheDir(dir, true); err != nil {
		t.Fatalf("ensureSafeCacheDir: %v", err)
	}
	st, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if st.Mode().Perm() != 0o700 {
		t.Errorf("mode = %o; want 0700", st.Mode().Perm())
	}
}

func TestEnsureSafeCacheDir_AcceptsExistingOwnedByUs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ours")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := ensureSafeCacheDir(dir, true); err != nil {
		t.Fatalf("ensureSafeCacheDir on our own dir: %v", err)
	}
}

func TestEnsureSafeCacheDir_RejectsNonDir(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := ensureSafeCacheDir(f, true); err == nil {
		t.Errorf("ensureSafeCacheDir accepted a regular file as cache dir")
	}
}

// TestOwnedByCurrentUser exercises the ownership predicate that
// guards reused caches. We can't chown to another user without root,
// so we drive the predicate directly with fabricated Stat_t values
// — the case the helper screens out is "directory exists but is
// owned by uid != euid" (the attacker-pre-created cache).
func TestOwnedByCurrentUser(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("syscall.Stat_t check is unix-only")
	}
	euid := uint32(os.Geteuid())
	if ownedByCurrentUser(fakeStat{uid: euid + 7}) {
		t.Errorf("ownedByCurrentUser said true for a foreign uid")
	}
	if !ownedByCurrentUser(fakeStat{uid: euid}) {
		t.Errorf("ownedByCurrentUser said false for our own uid")
	}
}

// TestChooseCondorCacheDir_PrefersCondorScratch covers the
// preference order: when _CONDOR_SCRATCH_DIR is set we land inside
// it (job-private), bypassing $HOME / $XDG_CACHE_HOME.
func TestChooseCondorCacheDir_PrefersCondorScratch(t *testing.T) {
	scratch := t.TempDir()
	t.Setenv("_CONDOR_SCRATCH_DIR", scratch)
	t.Setenv("XDG_CACHE_HOME", "/nonexistent-should-not-be-used")
	got, err := chooseCondorCacheDir()
	if err != nil {
		t.Fatalf("chooseCondorCacheDir: %v", err)
	}
	if got != filepath.Join(scratch, "htgoose-condor-cache") {
		t.Errorf("got %q; want %q",
			got, filepath.Join(scratch, "htgoose-condor-cache"))
	}
}

// fakeStat is a minimal os.FileInfo whose Sys() returns a
// syscall.Stat_t we control. Used to drive ownedByCurrentUser
// without needing real chown.
type fakeStat struct{ uid uint32 }

func (f fakeStat) Name() string       { return "fake" }
func (f fakeStat) Size() int64        { return 0 }
func (f fakeStat) Mode() os.FileMode  { return os.ModeDir | 0o700 }
func (f fakeStat) ModTime() time.Time { return time.Time{} }
func (f fakeStat) IsDir() bool        { return true }
func (f fakeStat) Sys() any           { return &syscall.Stat_t{Uid: f.uid} }
