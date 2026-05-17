package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/bbockelm/htgoose/internal/factory/archive"
)

// stubArchiveServer accepts POST /api/v1/factory/archive/glidein-logs
// and unpacks the tarball so we can assert on what the agent sent.
type stubArchiveServer struct {
	*httptest.Server
	// Captured per request:
	lastMeta    archive.Metadata
	lastTarBody []byte
	lastFiles   map[string][]byte
	lastBearer  string
}

func newStubArchiveServer(t *testing.T) *stubArchiveServer {
	t.Helper()
	s := &stubArchiveServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/factory/archive/glidein-logs",
		func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				http.Error(w, "method", http.StatusMethodNotAllowed)
				return
			}
			s.lastBearer = r.Header.Get("Authorization")
			metaRaw := r.Header.Get("X-Htgoose-Archive-Metadata")
			if metaRaw == "" {
				http.Error(w, "no meta", http.StatusBadRequest)
				return
			}
			if err := json.Unmarshal([]byte(metaRaw), &s.lastMeta); err != nil {
				http.Error(w, "bad meta: "+err.Error(),
					http.StatusBadRequest)
				return
			}
			body, _ := io.ReadAll(r.Body)
			s.lastTarBody = body
			// Decode tarball for assertions.
			s.lastFiles = decodeTarGz(t, body)
			// Echo a fake Archive response.
			resp := archive.Archive{ID: "fake-archive-id"}
			_ = json.NewEncoder(w).Encode(resp)
		})
	s.Server = httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func decodeTarGz(t *testing.T, raw []byte) map[string][]byte {
	t.Helper()
	if len(raw) == 0 {
		return map[string][]byte{}
	}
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
			t.Fatalf("tar: %v", err)
		}
		b, _ := io.ReadAll(tr)
		out[hdr.Name] = b
	}
	return out
}

func TestActionArchiveGlideinLogs_PacksAndUploads(t *testing.T) {
	wd := t.TempDir()
	for name, body := range map[string]string{
		"1.0.log": "EVENT 0",
		"1.0.out": "stdout",
		"1.0.err": "",
		"unrelated.txt": "should be skipped",
	} {
		if err := os.WriteFile(filepath.Join(wd, name),
			[]byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	s := newStubArchiveServer(t)
	payload, _ := json.Marshal(archiveGlideinLogsPayload{
		WorkingDir:   wd,
		GroupID:      "g1",
		GroupName:    "g1n",
		EntryID:      "e1",
		EntryName:    "e1n",
		ResourceName: "htgoose-glidein-xyz",
		ClusterID:    42,
		ProcID:       0,
		FinalState:   "Completed",
		FactoryURL:   s.URL,
		APIKey:       "test-key",
	})

	res := DispatchAction(context.Background(),
		"archive_glidein_logs", payload)
	if !res.OK {
		t.Fatalf("action failed: %s", res.Error)
	}

	if s.lastBearer != "Bearer test-key" {
		t.Errorf("bearer not forwarded: got %q", s.lastBearer)
	}
	if s.lastMeta.ResourceName != "htgoose-glidein-xyz" ||
		s.lastMeta.ClusterID != 42 ||
		s.lastMeta.FinalState != "Completed" {
		t.Errorf("metadata mangled: %+v", s.lastMeta)
	}
	if _, ok := s.lastFiles["1.0.log"]; !ok {
		t.Errorf("1.0.log missing from upload; got %v", keys(s.lastFiles))
	}
	if _, ok := s.lastFiles["1.0.out"]; !ok {
		t.Errorf("1.0.out missing")
	}
	if _, ok := s.lastFiles["unrelated.txt"]; ok {
		t.Errorf("unrelated.txt leaked into upload")
	}

	// Action result should expose what got packed.
	var data archiveGlideinLogsResult
	jsBytes, _ := json.Marshal(res.Data)
	_ = json.Unmarshal(jsBytes, &data)
	if data.ArchiveID != "fake-archive-id" {
		t.Errorf("ArchiveID not echoed: %s", data.ArchiveID)
	}
	if len(data.Files) < 2 {
		t.Errorf("result.Files=%v; want ≥ 2 log files", data.Files)
	}
}

func TestActionArchiveGlideinLogs_MissingWorkingDir_Errors(t *testing.T) {
	payload, _ := json.Marshal(archiveGlideinLogsPayload{
		FactoryURL: "http://nope",
		APIKey:     "k",
	})
	res := DispatchAction(context.Background(),
		"archive_glidein_logs", payload)
	if res.OK {
		t.Errorf("missing WorkingDir should error")
	}
}

func TestActionArchiveGlideinLogs_FactoryRejection_Surfaces(t *testing.T) {
	wd := t.TempDir()
	_ = os.WriteFile(filepath.Join(wd, "a.log"), []byte("x"), 0o644)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/factory/archive/glidein-logs",
		func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "intentionally unhappy",
				http.StatusInternalServerError)
		})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	payload, _ := json.Marshal(archiveGlideinLogsPayload{
		WorkingDir: wd, FactoryURL: srv.URL, APIKey: "k",
	})
	res := DispatchAction(context.Background(),
		"archive_glidein_logs", payload)
	if res.OK {
		t.Errorf("server 500 should propagate as failure")
	}
}

func TestActionArchiveGlideinLogs_NoConfiguration_Errors(t *testing.T) {
	wd := t.TempDir()
	_ = os.WriteFile(filepath.Join(wd, "x.log"), []byte("x"), 0o644)
	// Clear defaults to make sure they're really required.
	prev := archiveDefaults
	archiveDefaults = archiveAgentDefaults{}
	t.Cleanup(func() { archiveDefaults = prev })

	payload, _ := json.Marshal(archiveGlideinLogsPayload{WorkingDir: wd})
	res := DispatchAction(context.Background(),
		"archive_glidein_logs", payload)
	if res.OK {
		t.Errorf("no factory URL / key should error")
	}
}

func keys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
