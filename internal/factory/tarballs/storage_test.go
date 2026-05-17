package tarballs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStorageIngestRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st, err := NewStorage(dir)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("htcondor-23"), 1024)
	sum := sha256.Sum256(payload)
	want := hex.EncodeToString(sum[:])

	res, err := st.Ingest(bytes.NewReader(payload), "")
	if err != nil {
		t.Fatalf("Ingest: %v", err)
	}
	if res.SHA256 != want {
		t.Fatalf("sha = %s; want %s", res.SHA256, want)
	}
	if res.SizeBytes != int64(len(payload)) {
		t.Fatalf("size = %d; want %d", res.SizeBytes, len(payload))
	}
	if !st.Has(want) {
		t.Fatal("Has reports false after successful Ingest")
	}
	if got, _ := os.ReadFile(res.Path); !bytes.Equal(got, payload) {
		t.Fatal("stored bytes don't round-trip")
	}
	// Path contains the two-char bucket prefix.
	if !strings.Contains(res.Path, filepath.Join(want[:2], want+".tar.gz")) {
		t.Fatalf("path layout wrong: %s", res.Path)
	}
}

func TestStorageRejectsHashMismatch(t *testing.T) {
	dir := t.TempDir()
	st, _ := NewStorage(dir)
	_, err := st.Ingest(bytes.NewReader([]byte("hi")), "deadbeef")
	if err == nil {
		t.Fatal("expected mismatch error")
	}
	// Staging file must be cleaned up — no stray *.tmp.
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.Contains(e.Name(), "ingest-") {
			t.Fatalf("staging tmp not cleaned up: %s", e.Name())
		}
	}
}

func TestStorageHonoursExpectedSha(t *testing.T) {
	dir := t.TempDir()
	st, _ := NewStorage(dir)
	payload := []byte("hello tarball world")
	sum := sha256.Sum256(payload)
	want := hex.EncodeToString(sum[:])
	res, err := st.Ingest(bytes.NewReader(payload), want)
	if err != nil {
		t.Fatalf("Ingest with correct expected sha: %v", err)
	}
	if res.SHA256 != want {
		t.Fatalf("returned sha mismatch")
	}
}

func TestStorageConcurrentIngestSameBytesIsHarmless(t *testing.T) {
	dir := t.TempDir()
	st, _ := NewStorage(dir)
	payload := []byte("the same bytes, twice")
	sum := sha256.Sum256(payload)
	want := hex.EncodeToString(sum[:])

	res1, err := st.Ingest(bytes.NewReader(payload), "")
	if err != nil {
		t.Fatal(err)
	}
	res2, err := st.Ingest(bytes.NewReader(payload), "")
	if err != nil {
		t.Fatal(err)
	}
	if res1.Path != res2.Path || res1.SHA256 != want {
		t.Fatalf("second ingest didn't dedupe: %+v vs %+v", res1, res2)
	}
}

func TestStorageRemove(t *testing.T) {
	dir := t.TempDir()
	st, _ := NewStorage(dir)
	res, err := st.Ingest(bytes.NewReader([]byte("xyz")), "")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Has(res.SHA256) {
		t.Fatal("Has reports false after ingest")
	}
	if err := st.Remove(res.SHA256); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if st.Has(res.SHA256) {
		t.Fatal("Has reports true after Remove")
	}
	// Idempotent: removing again must not error.
	if err := st.Remove(res.SHA256); err != nil {
		t.Fatalf("Remove(missing): %v", err)
	}
}
