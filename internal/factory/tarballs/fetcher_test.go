package tarballs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func newTestIngester(t *testing.T) *Ingester {
	t.Helper()
	dir := t.TempDir()
	storage, err := NewStorage(filepath.Join(dir, "storage"))
	if err != nil {
		t.Fatal(err)
	}
	return &Ingester{Storage: storage, Store: newTestStore(t)}
}

func TestIngestFromReader(t *testing.T) {
	g := newTestIngester(t)
	payload := []byte("fake condor tarball")
	row, err := g.IngestFromReader(context.Background(),
		bytes.NewReader(payload),
		IngestSpec{
			CondorVersion: "23.0.10",
			OSID:          "almalinux",
			OSVersionID:   "9",
			Arch:          "x86_64",
			Variant:       "stripped",
			FilenameHint:  "condor-23.0.10-x86_64_AlmaLinux9-stripped.tar.gz",
			AddedBy:       "tester",
		})
	if err != nil {
		t.Fatalf("IngestFromReader: %v", err)
	}
	sum := sha256.Sum256(payload)
	want := hex.EncodeToString(sum[:])
	if row.SHA256 != want {
		t.Fatalf("sha mismatch: got %s want %s", row.SHA256, want)
	}
	if row.SourceKind != "upload" {
		t.Fatalf("source kind = %q; want upload", row.SourceKind)
	}
	// File should actually exist on disk.
	if _, err := os.Stat(row.StoragePath); err != nil {
		t.Fatalf("storage path missing: %v", err)
	}
}

func TestIngestFromPath(t *testing.T) {
	g := newTestIngester(t)
	tmp := filepath.Join(t.TempDir(), "condor.tar.gz")
	if err := os.WriteFile(tmp, []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}
	row, err := g.IngestFromPath(context.Background(), tmp,
		IngestSpec{CondorVersion: "10.0.7", Arch: "x86_64"})
	if err != nil {
		t.Fatalf("IngestFromPath: %v", err)
	}
	if row.SourceKind != "path" {
		t.Fatalf("source kind = %q", row.SourceKind)
	}
	if row.SourceURL == "" || row.Filename != "condor.tar.gz" {
		t.Fatalf("missing source/filename info: %+v", row)
	}
}

func TestIngestFromURL(t *testing.T) {
	payload := []byte("urlbody")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	g := newTestIngester(t)
	row, err := g.IngestFromURL(context.Background(), srv.URL+"/condor.tar.gz",
		IngestSpec{CondorVersion: "23.0.10", Arch: "x86_64"})
	if err != nil {
		t.Fatalf("IngestFromURL: %v", err)
	}
	if row.SourceKind != "url" {
		t.Fatalf("source kind = %q", row.SourceKind)
	}
	sum := sha256.Sum256(payload)
	want := hex.EncodeToString(sum[:])
	if row.SHA256 != want {
		t.Fatalf("sha mismatch: got %s want %s", row.SHA256, want)
	}
}

func TestIngestFromURLRejectsBadScheme(t *testing.T) {
	g := newTestIngester(t)
	_, err := g.IngestFromURL(context.Background(), "file:///etc/passwd",
		IngestSpec{CondorVersion: "23.0.10", Arch: "x86_64"})
	if err == nil {
		t.Fatal("expected scheme rejection")
	}
}

func TestIngestValidationFailures(t *testing.T) {
	g := newTestIngester(t)
	if _, err := g.IngestFromReader(context.Background(), bytes.NewReader(nil),
		IngestSpec{Arch: "x86_64"}); err == nil {
		t.Fatal("missing CondorVersion should fail Validate")
	}
	if _, err := g.IngestFromReader(context.Background(), bytes.NewReader(nil),
		IngestSpec{CondorVersion: "23.0.10"}); err == nil {
		t.Fatal("missing Arch should fail Validate")
	}
}

func TestParseHTCSSFilename(t *testing.T) {
	cases := []struct {
		name string
		want IngestSpec
	}{
		{
			name: "condor-23.0.10-x86_64_AlmaLinux9-stripped.tar.gz",
			want: IngestSpec{
				CondorVersion: "23.0.10", Arch: "x86_64",
				OSID: "almalinux", OSVersionID: "9", Variant: "stripped",
			},
		},
		{
			name: "condor-10.0.7-aarch64_RedHat8.tar.gz",
			want: IngestSpec{
				CondorVersion: "10.0.7", Arch: "aarch64",
				OSID: "rhel", OSVersionID: "8", Variant: "",
			},
		},
		{
			name: "condor-24.0.0-x86_64_Debian12-stripped.tar.gz",
			want: IngestSpec{
				CondorVersion: "24.0.0", Arch: "x86_64",
				OSID: "debian", OSVersionID: "12", Variant: "stripped",
			},
		},
	}
	for _, c := range cases {
		got, ok := ParseHTCSSFilename(c.name)
		if !ok {
			t.Errorf("%q: ParseHTCSSFilename returned !ok", c.name)
			continue
		}
		if got.CondorVersion != c.want.CondorVersion ||
			got.Arch != c.want.Arch ||
			got.OSID != c.want.OSID ||
			got.OSVersionID != c.want.OSVersionID ||
			got.Variant != c.want.Variant {
			t.Errorf("%q: got %+v want %+v", c.name, got, c.want)
		}
	}
}

func TestParseHTCSSFilename_NonMatch(t *testing.T) {
	if _, ok := ParseHTCSSFilename("htgoose-binary.tar.gz"); ok {
		t.Fatal("expected non-match")
	}
}
