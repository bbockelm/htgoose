package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// readTarGz reads a gzipped tar stream and returns a name→bytes
// map. Used for asserting on PackLogDir output.
func readTarGz(t *testing.T, raw []byte) map[string][]byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	out := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar.Next: %v", err)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read body for %s: %v", hdr.Name, err)
		}
		out[hdr.Name] = body
	}
	return out
}

func TestPackLogDir_OnlyMatchingSuffixes(t *testing.T) {
	d := t.TempDir()
	files := map[string]string{
		"1.0.log":      "log body",
		"1.0.out":      "stdout",
		"1.0.err":      "stderr",
		"unrelated":    "ignored",
		"another.txt":  "ignored",
		"MasterLog":    "master body",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	n, picked, err := PackLogDir(d, DefaultLogSuffixes, &buf)
	if err != nil {
		t.Fatalf("PackLogDir: %v", err)
	}
	if n <= 0 {
		t.Errorf("bytes written = %d; want > 0", n)
	}
	sort.Strings(picked)
	wantPicked := []string{"1.0.err", "1.0.log", "1.0.out", "MasterLog"}
	if len(picked) != len(wantPicked) {
		t.Fatalf("picked=%v; want %v", picked, wantPicked)
	}
	for i, w := range wantPicked {
		if picked[i] != w {
			t.Errorf("picked[%d]=%q; want %q", i, picked[i], w)
		}
	}

	got := readTarGz(t, buf.Bytes())
	if string(got["1.0.log"]) != "log body" {
		t.Errorf("1.0.log body = %q; want %q", got["1.0.log"], "log body")
	}
	if _, present := got["unrelated"]; present {
		t.Errorf("unrelated file leaked into archive")
	}
}

func TestPackLogDir_NoMatches_StillValidEmptyArchive(t *testing.T) {
	d := t.TempDir()
	// Only an irrelevant file present.
	_ = os.WriteFile(filepath.Join(d, "junk"), []byte("x"), 0o644)
	var buf bytes.Buffer
	n, picked, err := PackLogDir(d, []string{".log"}, &buf)
	if err != nil {
		t.Fatalf("PackLogDir: %v", err)
	}
	if n != 0 {
		t.Errorf("bytes=%d; want 0", n)
	}
	if picked != nil {
		t.Errorf("picked=%v; want nil", picked)
	}
	// Output must still be a valid gzip stream — empty but well-formed.
	if _, err := gzip.NewReader(bytes.NewReader(buf.Bytes())); err != nil {
		t.Errorf("empty archive is not a valid gzip: %v", err)
	}
}

func TestPackLogDir_SkipsDirectoriesAndSymlinks(t *testing.T) {
	d := t.TempDir()
	// Make a regular log + a directory with a .log name + a symlink.
	_ = os.WriteFile(filepath.Join(d, "real.log"), []byte("data"), 0o644)
	_ = os.Mkdir(filepath.Join(d, "subdir.log"), 0o755) // suffix matches but it's a dir
	target := filepath.Join(d, "real.log")
	link := filepath.Join(d, "symlink.log")
	if err := os.Symlink(target, link); err != nil {
		// Filesystems without symlinks can't run this assertion.
		t.Skipf("symlink unsupported: %v", err)
	}
	var buf bytes.Buffer
	_, picked, err := PackLogDir(d, []string{".log"}, &buf)
	if err != nil {
		t.Fatalf("PackLogDir: %v", err)
	}
	got := map[string]bool{}
	for _, p := range picked {
		got[p] = true
	}
	if !got["real.log"] {
		t.Errorf("missing real.log; picked=%v", picked)
	}
	if got["subdir.log"] {
		t.Errorf("directory subdir.log was included")
	}
	if got["symlink.log"] {
		t.Errorf("symlink symlink.log was included; agents should not follow links")
	}
}

func TestPackLogDir_EmptyDir_RejectsEmptyArg(t *testing.T) {
	var buf bytes.Buffer
	if _, _, err := PackLogDir("", []string{".log"}, &buf); err == nil {
		t.Errorf("PackLogDir(\"\") should error")
	}
}
