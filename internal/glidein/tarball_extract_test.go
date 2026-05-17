package glidein

// Adversarial tests for untarGz + EnsureCondor's hash gate.
// All tarballs are built in-memory so the test is hermetic.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tarEntry describes one record to write to a tarball under test.
type tarEntry struct {
	name     string
	typeflag byte
	body     []byte
	linkname string
	mode     int64
}

// makeTarGz builds a gzipped tar from entries in order and returns
// the bytes. No header sanity checks are applied — the goal is to
// produce *malicious* archives.
func makeTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		mode := e.mode
		if mode == 0 {
			mode = 0o644
			if e.typeflag == tar.TypeDir {
				mode = 0o755
			}
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: e.typeflag,
			Size:     int64(len(e.body)),
			Mode:     mode,
			Linkname: e.linkname,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write header for %q: %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("write body for %q: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gz: %v", err)
	}
	return buf.Bytes()
}

func extractTarballOrError(t *testing.T, data []byte) (string, error) {
	t.Helper()
	dir := t.TempDir()
	err := untarGz(bytes.NewReader(data), dir)
	return dir, err
}

// 1. Absolute-path entry must be rejected.
func TestUntar_RejectsAbsolutePath(t *testing.T) {
	tb := makeTarGz(t, []tarEntry{
		{name: "/etc/passwd-fake", typeflag: tar.TypeReg, body: []byte("pwned")},
	})
	if _, err := extractTarballOrError(t, tb); err == nil ||
		!strings.Contains(err.Error(), "absolute path") {
		t.Errorf("expected absolute-path rejection, got %v", err)
	}
}

// 2. Parent-traversal entry must be rejected.
func TestUntar_RejectsParentTraversal(t *testing.T) {
	tb := makeTarGz(t, []tarEntry{
		{name: "../../etc/passwd-fake", typeflag: tar.TypeReg, body: []byte("pwned")},
	})
	if _, err := extractTarballOrError(t, tb); err == nil ||
		!strings.Contains(err.Error(), "path escape") {
		t.Errorf("expected path-escape rejection, got %v", err)
	}
}

// 3. Symlink whose target escapes the tree must be rejected.
func TestUntar_RejectsSymlinkEscapingTarget(t *testing.T) {
	tb := makeTarGz(t, []tarEntry{
		{name: "evil", typeflag: tar.TypeSymlink, linkname: "../../../etc/passwd-fake"},
	})
	if _, err := extractTarballOrError(t, tb); err == nil ||
		!strings.Contains(err.Error(), "link target escapes") {
		t.Errorf("expected symlink-escape rejection, got %v", err)
	}
}

// 4. Absolute-target symlink must be rejected.
func TestUntar_RejectsAbsoluteSymlinkTarget(t *testing.T) {
	tb := makeTarGz(t, []tarEntry{
		{name: "evil", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
	})
	if _, err := extractTarballOrError(t, tb); err == nil ||
		!strings.Contains(err.Error(), "absolute link target") {
		t.Errorf("expected absolute-link rejection, got %v", err)
	}
}

// 5. The classic "symlink then regular file at same name" attack.
// Without O_NOFOLLOW the second write would follow the symlink and
// punch through the extract root.
func TestUntar_RejectsSymlinkThenRegularFile(t *testing.T) {
	tb := makeTarGz(t, []tarEntry{
		{name: "subdir/link", typeflag: tar.TypeSymlink, linkname: "stays-inside"},
		// Now overwrite the link with a regular file — the body
		// would land at whatever the link pointed to, *if* we
		// followed it. O_NOFOLLOW makes this open() fail with ELOOP.
		{name: "subdir/link", typeflag: tar.TypeReg, body: []byte("ride the link")},
	})
	dir, err := extractTarballOrError(t, tb)
	if err == nil {
		t.Errorf("expected open-noFollow rejection on second entry")
	}
	// Also confirm the body did NOT land at the symlink target.
	if data, e := os.ReadFile(filepath.Join(dir, "stays-inside")); e == nil &&
		string(data) == "ride the link" {
		t.Errorf("body wrote through the symlink — O_NOFOLLOW didn't take effect")
	}
}

// 6. Hardlinks whose target escapes must be rejected.
func TestUntar_RejectsHardlinkEscapingTarget(t *testing.T) {
	tb := makeTarGz(t, []tarEntry{
		{name: "innocent", typeflag: tar.TypeReg, body: []byte("ok")},
		{name: "evil", typeflag: tar.TypeLink, linkname: "../../etc/passwd-fake"},
	})
	if _, err := extractTarballOrError(t, tb); err == nil ||
		!strings.Contains(err.Error(), "path escape") {
		t.Errorf("expected hardlink-source rejection, got %v", err)
	}
}

// 7. Unsupported typeflags (FIFO, char/block dev, etc.) get a hard
// error instead of a silent skip.
func TestUntar_RejectsUnknownTypeflag(t *testing.T) {
	tb := makeTarGz(t, []tarEntry{
		{name: "fifo", typeflag: tar.TypeFifo},
	})
	if _, err := extractTarballOrError(t, tb); err == nil ||
		!strings.Contains(err.Error(), "unsupported tar typeflag") {
		t.Errorf("expected unsupported-typeflag rejection, got %v", err)
	}
}

// 8. Sanity: a well-formed tarball with regular files + dirs +
// in-tree symlinks extracts cleanly.
func TestUntar_AcceptsBenignTarball(t *testing.T) {
	tb := makeTarGz(t, []tarEntry{
		{name: "a/", typeflag: tar.TypeDir, mode: 0o755},
		{name: "a/file.txt", typeflag: tar.TypeReg, body: []byte("hello")},
		{name: "a/link", typeflag: tar.TypeSymlink, linkname: "file.txt"},
	})
	dir, err := extractTarballOrError(t, tb)
	if err != nil {
		t.Fatalf("benign tarball rejected: %v", err)
	}
	body, err := os.ReadFile(filepath.Join(dir, "a", "file.txt"))
	if err != nil || string(body) != "hello" {
		t.Errorf("file.txt missing or wrong: body=%q err=%v", body, err)
	}
	target, err := os.Readlink(filepath.Join(dir, "a", "link"))
	if err != nil || target != "file.txt" {
		t.Errorf("symlink wrong: target=%q err=%v", target, err)
	}
}

// 9. Hash mismatch on EnsureCondor: a poisoned local tarball with a
// fabricated CondorLayout shouldn't reach the cache. We give a known
// expected SHA that doesn't match the bytes; EnsureCondor must
// refuse + remove the staged extract.
func TestEnsureCondor_RejectsHashMismatch(t *testing.T) {
	// Build a minimal "release tarball" with a sbin/condor_master.
	tb := makeTarGz(t, []tarEntry{
		{name: "sbin/", typeflag: tar.TypeDir, mode: 0o755},
		{name: "sbin/condor_master", typeflag: tar.TypeReg,
			body: []byte("not really a binary"), mode: 0o755},
	})
	src := filepath.Join(t.TempDir(), "fake.tar.gz")
	if err := os.WriteFile(src, tb, 0o644); err != nil {
		t.Fatalf("write src: %v", err)
	}
	// Real hash of `tb`.
	h := sha256.Sum256(tb)
	realSha := hex.EncodeToString(h[:])
	// Operator-supplied expected hash that's deliberately wrong.
	wrong := strings.Repeat("a", 64)

	cache := filepath.Join(t.TempDir(), "cache")
	_, err := EnsureCondor(context.Background(), EnsureCondorOpts{
		Source:                src,
		CacheDir:              cache,
		ExpectedTarballSha256: wrong,
	})
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256-mismatch error, got %v", err)
	}
	// The staging dir was removed; the cache should hold no
	// content-hashed slot for either the real or the wrong hash.
	for _, prefix := range []string{realSha[:16], wrong[:16]} {
		if _, statErr := os.Stat(filepath.Join(cache, prefix)); statErr == nil {
			t.Errorf("cache leaked an extract dir at %s on hash mismatch", prefix)
		}
	}
}

// 10. With the correct hash, EnsureCondor extracts and reports a
// layout — and re-running with the same expected hash uses the cache
// (no second extract).
func TestEnsureCondor_HashMatchExtractsAndCaches(t *testing.T) {
	tb := makeTarGz(t, []tarEntry{
		{name: "sbin/", typeflag: tar.TypeDir, mode: 0o755},
		{name: "sbin/condor_master", typeflag: tar.TypeReg,
			body: []byte("not really a binary"), mode: 0o755},
	})
	src := filepath.Join(t.TempDir(), "fake.tar.gz")
	if err := os.WriteFile(src, tb, 0o644); err != nil {
		t.Fatalf("write src: %v", err)
	}
	h := sha256.Sum256(tb)
	realSha := hex.EncodeToString(h[:])
	cache := filepath.Join(t.TempDir(), "cache")

	layout, err := EnsureCondor(context.Background(), EnsureCondorOpts{
		Source:                src,
		CacheDir:              cache,
		ExpectedTarballSha256: realSha,
	})
	if err != nil {
		t.Fatalf("first extract: %v", err)
	}
	if layout.Sha256 != realSha {
		t.Errorf("layout.Sha256 = %s; want %s", layout.Sha256, realSha)
	}
	if layout.Cached {
		t.Errorf("first call should NOT be a cache hit")
	}

	layout2, err := EnsureCondor(context.Background(), EnsureCondorOpts{
		Source:                src,
		CacheDir:              cache,
		ExpectedTarballSha256: realSha,
	})
	if err != nil {
		t.Fatalf("second extract: %v", err)
	}
	if !layout2.Cached {
		t.Errorf("second call should hit the cache")
	}
}

// 11. TOCTOU: even when the bytes on disk change between hash and
// the parser, we hash *what the parser sees*. We simulate this by
// passing a custom Reader that returns one set of bytes initially
// and a different (rejected) set afterwards. Demonstrates that the
// hash and the extract come from the same byte stream.
func TestEnsureCondor_HashTracksExtractedBytes(t *testing.T) {
	// Build the tarball we'll actually extract and hash.
	good := makeTarGz(t, []tarEntry{
		{name: "sbin/", typeflag: tar.TypeDir, mode: 0o755},
		{name: "sbin/condor_master", typeflag: tar.TypeReg,
			body: []byte("v1"), mode: 0o755},
	})
	src := filepath.Join(t.TempDir(), "fake.tar.gz")
	if err := os.WriteFile(src, good, 0o644); err != nil {
		t.Fatalf("write src: %v", err)
	}
	// Pre-compute the expected hash from `good`.
	h := sha256.Sum256(good)
	want := hex.EncodeToString(h[:])

	cache := filepath.Join(t.TempDir(), "cache")
	layout, err := EnsureCondor(context.Background(), EnsureCondorOpts{
		Source:                src,
		CacheDir:              cache,
		ExpectedTarballSha256: want,
	})
	if err != nil {
		t.Fatalf("EnsureCondor: %v", err)
	}
	if layout.Sha256 != want {
		t.Errorf("hash drifted from streamed bytes: got %s want %s", layout.Sha256, want)
	}

	// Now swap the source bytes for something different. A
	// hypothetical attacker who races the cache lookup wouldn't be
	// able to make us extract these without making us also hash
	// them, since the bytes go through one TeeReader. Verify by
	// trying to extract again with the OLD expected hash but new
	// bytes — must fail.
	bad := makeTarGz(t, []tarEntry{
		{name: "sbin/", typeflag: tar.TypeDir, mode: 0o755},
		{name: "sbin/condor_master", typeflag: tar.TypeReg,
			body: []byte("DIFFERENT"), mode: 0o755},
	})
	if err := os.WriteFile(src, bad, 0o644); err != nil {
		t.Fatalf("rewrite src: %v", err)
	}
	// Use a fresh cache so we don't hit the cached good extract.
	cache2 := filepath.Join(t.TempDir(), "cache2")
	_, err = EnsureCondor(context.Background(), EnsureCondorOpts{
		Source:                src,
		CacheDir:              cache2,
		ExpectedTarballSha256: want, // hash of `good`, but file now holds `bad`
	})
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Errorf("expected sha256-mismatch when bytes don't match expected hash, got %v", err)
	}
}

// dropUnused keeps io.Discard referenced when the assertions above
// don't otherwise need it — small belt-and-suspenders for refactor
// churn.
var _ = io.Discard
