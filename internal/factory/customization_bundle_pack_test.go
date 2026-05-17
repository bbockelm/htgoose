package factory

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"
)

// TestPackBundle_ReproducibleSHA is the content-addressed-dedupe
// invariant: two upload sessions that hand PackBundle the same
// (path, bytes) tuples in different orders must produce
// byte-identical tarballs. If this fails, the storage layer's
// "same sha → one file" sharing breaks and every upload duplicates
// bytes on disk.
func TestPackBundle_ReproducibleSHA(t *testing.T) {
	mkEntries := func(swap bool) []PackEntry {
		a := PackEntry{Path: "condor_config", Size: 12, Reader: strings.NewReader("MAX_JOBS=42\n")}
		b := PackEntry{Path: "validate.sh", Size: 7, Reader: strings.NewReader("exit 0\n")}
		c := PackEntry{Path: "files/payload.txt", Size: 5, Reader: strings.NewReader("hello")}
		if swap {
			return []PackEntry{c, a, b}
		}
		return []PackEntry{a, b, c}
	}

	var buf1, buf2 bytes.Buffer
	if err := PackBundle(&buf1, mkEntries(false)); err != nil {
		t.Fatalf("pack 1: %v", err)
	}
	if err := PackBundle(&buf2, mkEntries(true)); err != nil {
		t.Fatalf("pack 2: %v", err)
	}
	h1 := sha256.Sum256(buf1.Bytes())
	h2 := sha256.Sum256(buf2.Bytes())
	if hex.EncodeToString(h1[:]) != hex.EncodeToString(h2[:]) {
		t.Fatalf("packs differ: %x vs %x", h1, h2)
	}
}

// TestPackBundle_RejectsTraversal — the upload handler trusts
// PackBundle to refuse paths that escape the bundle root, since
// the glidein extractor (internal/glidein/customization.go) also
// re-checks but defence in depth matters here.
func TestPackBundle_RejectsTraversal(t *testing.T) {
	cases := []string{
		"../etc/passwd",
		"a/../../b",
		"..",
	}
	for _, p := range cases {
		t.Run(p, func(t *testing.T) {
			err := PackBundle(io.Discard, []PackEntry{
				{Path: p, Size: 1, Reader: strings.NewReader("x")},
			})
			if err == nil {
				t.Fatalf("expected rejection for %q, got nil error", p)
			}
		})
	}
}

// TestPackBundle_StripsDirectoryEntries — browsers sometimes
// include zero-byte trailing-slash entries when uploading a
// directory; we skip them and let tar imply the parent dir.
func TestPackBundle_StripsDirectoryEntries(t *testing.T) {
	var buf bytes.Buffer
	err := PackBundle(&buf, []PackEntry{
		{Path: "files/", Size: 0, Reader: strings.NewReader("")},
		{Path: "files/x", Size: 1, Reader: strings.NewReader("x")},
	})
	if err != nil {
		t.Fatalf("pack: %v", err)
	}
	gz, err := gzip.NewReader(&buf)
	if err != nil {
		t.Fatalf("gzip: %v", err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar: %v", err)
		}
		names = append(names, h.Name)
	}
	if len(names) != 1 || names[0] != "files/x" {
		t.Fatalf("expected only [files/x], got %v", names)
	}
}
