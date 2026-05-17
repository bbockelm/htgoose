package glidein_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bbockelm/htgoose/internal/factory"
	"github.com/bbockelm/htgoose/internal/glidein"
)

func TestBuildHTCondorSubmit_URLTransport(t *testing.T) {
	wd := t.TempDir()
	agent := filepath.Join(wd, "htgoose-remote-agent")
	if err := os.WriteFile(agent, []byte("#!fake\n"), 0o755); err != nil {
		t.Fatalf("write agent: %v", err)
	}
	art, err := glidein.BuildHTCondorSubmit(glidein.SubmitOptions{
		Shape: glidein.ShapeJSON{
			CollectorHost: "cm.example.org:9618",
			Site:          "Foo",
			ResourceName:  "Foo-Test",
			NumCPUs:       4,
			MemoryMB:      8192,
			DiskMB:        20480,
		},
		AgentBinaryPath:  agent,
		Token:            "header.payload.signature",
		TarballTransport: glidein.TarballURL,
		TarballURL:       "https://htgoose.example.org/dl/condor",
		WorkingDir:       filepath.Join(wd, "staging"),
		QueueCount:       2,
	})
	if err != nil {
		t.Fatalf("BuildHTCondorSubmit: %v", err)
	}

	// transfer_input_files must NOT include the tarball in URL mode.
	for _, p := range art.TransferFiles {
		if strings.Contains(p, "condor") && strings.HasSuffix(p, ".tar.gz") {
			t.Errorf("tarball was added to transfer_input_files in URL mode: %s", p)
		}
	}

	// The shape on disk must point the glidein at the URL.
	var sh glidein.ShapeJSON
	body, err := os.ReadFile(art.ShapeFile)
	if err != nil {
		t.Fatalf("read shape: %v", err)
	}
	if err := json.Unmarshal(body, &sh); err != nil {
		t.Fatalf("parse shape: %v", err)
	}
	if sh.CondorTarball != "https://htgoose.example.org/dl/condor" {
		t.Errorf("shape.CondorTarball = %q; want the URL", sh.CondorTarball)
	}
	if sh.Token != "" {
		t.Errorf("shape.Token should be blank; the token is shipped via file")
	}
	if sh.TokenFile != "token" {
		t.Errorf("shape.TokenFile = %q; want 'token'", sh.TokenFile)
	}
	if sh.NumCPUs != 4 {
		t.Errorf("shape.NumCPUs = %d; want 4", sh.NumCPUs)
	}

	// Token file is mode-0600.
	st, err := os.Stat(art.TokenFile)
	if err != nil {
		t.Fatalf("stat token: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("token file mode = %o; want 0600", st.Mode().Perm())
	}

	// Submit file structure.
	sub, _ := os.ReadFile(art.SubmitFile)
	got := string(sub)
	for _, want := range []string{
		"executable          = " + agent, // absolute path
		`arguments           = "glidein --config=shape.json"`,
		"transfer_input_files",
		"request_cpus        = 4",
		"request_memory      = 8192",
		"request_disk        = 20480",
		"queue 2",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("submit description missing %q\n--- got ---\n%s", want, got)
		}
	}
}

func TestBuildHTCondorSubmit_TransferFileTransport(t *testing.T) {
	wd := t.TempDir()
	agent := filepath.Join(wd, "htgoose-remote-agent")
	tarball := filepath.Join(wd, "condor-25.4.tar.gz")
	for _, p := range []string{agent, tarball} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	art, err := glidein.BuildHTCondorSubmit(glidein.SubmitOptions{
		Shape: glidein.ShapeJSON{
			CollectorHost: "cm.example.org:9618",
			Site:          "Foo",
		},
		AgentBinaryPath:  agent,
		Token:            "tok",
		TarballTransport: glidein.TarballTransferFile,
		TarballLocalPath: tarball,
		WorkingDir:       filepath.Join(wd, "staging"),
	})
	if err != nil {
		t.Fatalf("BuildHTCondorSubmit: %v", err)
	}

	// The local tarball MUST be in transfer_input_files.
	found := false
	for _, p := range art.TransferFiles {
		if p == tarball {
			found = true
		}
	}
	if !found {
		t.Errorf("transfer_input_files missing the tarball; got %v", art.TransferFiles)
	}

	// Shape's CondorTarball should be the BASENAME — that's where
	// the file lands on the worker after transfer.
	var sh glidein.ShapeJSON
	body, _ := os.ReadFile(art.ShapeFile)
	_ = json.Unmarshal(body, &sh)
	if sh.CondorTarball != filepath.Base(tarball) {
		t.Errorf("shape.CondorTarball = %q; want %q (basename for scratch-local lookup)",
			sh.CondorTarball, filepath.Base(tarball))
	}
}

func TestCondorTarballHandler_NotConfigured(t *testing.T) {
	h := factory.CondorTarballHandler("")
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d; want 404", resp.StatusCode)
	}
}

func TestCondorTarballHandler_ServesAndETags(t *testing.T) {
	dir := t.TempDir()
	tarball := filepath.Join(dir, "fake.tar.gz")
	body := []byte("not-actually-a-tarball-but-fine-for-the-handler-tests")
	if err := os.WriteFile(tarball, body, 0o644); err != nil {
		t.Fatalf("write tarball: %v", err)
	}
	h := factory.CondorTarballHandler(tarball)
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(got) != string(body) {
		t.Errorf("body mismatch: got %q want %q", got, body)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatalf("missing ETag header")
	}
	if csum := resp.Header.Get("X-Htgoose-Checksum"); csum == "" || `"`+csum+`"` != etag {
		t.Errorf("X-Htgoose-Checksum (%q) doesn't agree with ETag (%q)", csum, etag)
	}

	// Re-request with If-None-Match → 304.
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("If-None-Match", etag)
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("conditional get: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotModified {
		t.Errorf("conditional GET status = %d; want 304", resp2.StatusCode)
	}
}
