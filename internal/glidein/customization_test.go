package glidein

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseValidateVerdict(t *testing.T) {
	cases := []struct {
		in      string
		wantOK  bool
		wantMsg string
	}{
		{"success", true, ""},
		{"success worker is healthy", true, "worker is healthy"},
		{"SUCCESS", true, ""},
		{"success\tworker ok", true, "worker ok"},
		{"error", false, ""},
		{"error checksum mismatch", false, "checksum mismatch"},
		{"ERROR  multiple  spaces  preserved", false, "multiple  spaces  preserved"},
		// Out-of-spec lines: treated as failure with the line as
		// the message. Operators see their malformed output back.
		{"hello", false, "hello"},
		{"", false, "validate.sh produced no stdout — cannot determine verdict"},
		{"  ", false, "validate.sh produced no stdout — cannot determine verdict"},
	}
	for _, c := range cases {
		gotOK, gotMsg := parseValidateVerdict(c.in)
		if gotOK != c.wantOK || gotMsg != c.wantMsg {
			t.Errorf("parseValidateVerdict(%q) = (%v, %q); want (%v, %q)",
				c.in, gotOK, gotMsg, c.wantOK, c.wantMsg)
		}
	}
}

func TestApplyCustomization_AppendsCondorConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "condor_config"),
		[]byte("EXTRA_KNOB = hi\nANOTHER = there\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(root, "out_condor_config")
	if err := os.WriteFile(cfg, []byte("ORIGINAL = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	layout, err := ScanCustomization(root)
	if err != nil {
		t.Fatalf("ScanCustomization: %v", err)
	}
	if layout.CondorConfig == "" {
		t.Fatalf("ScanCustomization missed condor_config")
	}
	var log bytes.Buffer
	res, err := ApplyCustomization(context.Background(), layout, ApplyOptions{
		CondorConfigPath: cfg,
		LogWriter:        &log,
	})
	if err != nil {
		t.Fatalf("ApplyCustomization: %v", err)
	}
	if res.Ran {
		t.Errorf("Ran=true with no validate.sh in bundle")
	}
	body, _ := os.ReadFile(cfg)
	if !strings.Contains(string(body), "ORIGINAL = 1") ||
		!strings.Contains(string(body), "EXTRA_KNOB = hi") ||
		!strings.Contains(string(body), "ANOTHER = there") {
		t.Errorf("merged config missing pieces:\n%s", body)
	}
	if !strings.Contains(string(body), "--- htgoose customization") {
		t.Errorf("banner not written:\n%s", body)
	}
}

func TestApplyCustomization_ValidateSuccessLastLine(t *testing.T) {
	root := writeValidateBundle(t, `#!/bin/sh
echo "first line"
echo "second line"
echo "success worker is healthy"
`)
	var log bytes.Buffer
	layout, _ := ScanCustomization(root)
	res, err := ApplyCustomization(context.Background(), layout,
		ApplyOptions{LogWriter: &log})
	if err != nil {
		t.Fatalf("ApplyCustomization: %v", err)
	}
	if !res.OK {
		t.Errorf("OK=false; want true. msg=%q exitErr=%v", res.Message, res.ExitErr)
	}
	if res.Message != "worker is healthy" {
		t.Errorf("Message=%q; want %q", res.Message, "worker is healthy")
	}
	// Log should contain *all* stdout lines, prefixed.
	want := []string{"first line", "second line", "success worker is healthy"}
	for _, w := range want {
		if !strings.Contains(log.String(), w) {
			t.Errorf("log missing %q\n--- log ---\n%s", w, log.String())
		}
	}
}

func TestApplyCustomization_ValidateErrorVerdict(t *testing.T) {
	root := writeValidateBundle(t, `#!/bin/sh
echo "checking…"
echo "error checksum mismatch"
exit 0
`)
	var log bytes.Buffer
	layout, _ := ScanCustomization(root)
	res, _ := ApplyCustomization(context.Background(), layout,
		ApplyOptions{LogWriter: &log})
	if res.OK {
		t.Errorf("OK=true on error verdict")
	}
	if res.Message != "checksum mismatch" {
		t.Errorf("Message=%q; want %q", res.Message, "checksum mismatch")
	}
}

func TestApplyCustomization_NonZeroExitOverridesSuccess(t *testing.T) {
	// A script that claims success but exits non-zero must NOT
	// be reported as healthy — exit code wins.
	root := writeValidateBundle(t, `#!/bin/sh
echo "success ignoring me"
exit 3
`)
	layout, _ := ScanCustomization(root)
	res, _ := ApplyCustomization(context.Background(), layout, ApplyOptions{})
	if res.OK {
		t.Errorf("OK=true despite non-zero exit")
	}
	if res.ExitErr == nil {
		t.Errorf("ExitErr nil despite non-zero exit")
	}
}

func TestApplyCustomization_ValidateTimesOut(t *testing.T) {
	root := writeValidateBundle(t, `#!/bin/sh
sleep 5
echo "success too late"
`)
	layout, _ := ScanCustomization(root)
	res, _ := ApplyCustomization(context.Background(), layout, ApplyOptions{
		ValidateTimeout: 250 * time.Millisecond,
	})
	if res.OK {
		t.Errorf("OK=true on timed-out validate")
	}
}

func TestApplyCustomization_FilesDirSurfaced(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "files"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "files", "ca.pem"), []byte("X"), 0o644); err != nil {
		t.Fatal(err)
	}
	layout, _ := ScanCustomization(root)
	if layout.FilesDir == "" {
		t.Errorf("FilesDir not detected when bundle has files/")
	}
}

func TestEnsureCustomization_RejectsHashMismatch(t *testing.T) {
	src := buildBundleTarGz(t, map[string][]byte{
		"condor_config": []byte("HELLO = 1\n"),
	})
	tmp := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if err := os.WriteFile(tmp, src, 0o644); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(t.TempDir(), "cache")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := EnsureCustomization(context.Background(), EnsureCustomizationOpts{
		Source:                tmp,
		CacheDir:              cache,
		ExpectedTarballSha256: "deadbeef" + strings.Repeat("0", 56),
	})
	if err == nil {
		t.Errorf("expected hash mismatch error")
	}
	if !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Errorf("error doesn't mention sha mismatch: %v", err)
	}
}

func TestEnsureCustomization_EmptySource_NoOp(t *testing.T) {
	layout, err := EnsureCustomization(context.Background(), EnsureCustomizationOpts{})
	if err != nil {
		t.Fatalf("EnsureCustomization(empty source) errored: %v", err)
	}
	if layout != nil {
		t.Errorf("EnsureCustomization(empty source) returned non-nil layout: %+v", layout)
	}
}

func TestEnsureCustomization_RoundTrip(t *testing.T) {
	src := buildBundleTarGz(t, map[string][]byte{
		"condor_config": []byte("FROM_BUNDLE = yes\n"),
		"validate.sh":   []byte("#!/bin/sh\necho success\n"),
		"files/note":    []byte("hi\n"),
	})
	tmp := filepath.Join(t.TempDir(), "bundle.tar.gz")
	_ = os.WriteFile(tmp, src, 0o644)
	cache := filepath.Join(t.TempDir(), "cache")
	_ = os.MkdirAll(cache, 0o700)
	layout, err := EnsureCustomization(context.Background(), EnsureCustomizationOpts{
		Source:   tmp,
		CacheDir: cache,
	})
	if err != nil {
		t.Fatalf("EnsureCustomization: %v", err)
	}
	if layout.CondorConfig == "" || layout.ValidateShell == "" || layout.FilesDir == "" {
		t.Errorf("layout missing pieces: %+v", layout)
	}
}

// --- helpers --------------------------------------------------------

func writeValidateBundle(t *testing.T, body string) string {
	t.Helper()
	root := t.TempDir()
	p := filepath.Join(root, "validate.sh")
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return root
}

func buildBundleTarGz(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		mode := int64(0o644)
		if strings.HasSuffix(name, ".sh") {
			mode = 0o755
		}
		if err := tw.WriteHeader(&tar.Header{
			Name: name, Mode: mode, Size: int64(len(body)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

// silence unused import on builds that don't exercise io.
var _ = io.Discard
