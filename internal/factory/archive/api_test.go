package archive_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/bbockelm/htgoose/internal/factory/archive"
)

// newTestAPI returns an httptest.Server fronting an archive.API
// wired to a fresh Service. AuthFn is permissive (returns
// clientID="test") so the test exercises happy paths; tests that
// want to assert auth supply their own.
func newTestAPI(t *testing.T) (string, *archive.Service, *httptest.Server) {
	t.Helper()
	svc, _ := newTestService(t)
	api := &archive.API{
		Service: svc,
		AuthFn: func(r *http.Request) (string, error) {
			return "test-client", nil
		},
	}
	mux := chi.NewMux()
	mux.Mount("/", api.Routes())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, svc, srv
}

// helper: upload a body, return the parsed Archive json.
func upload(t *testing.T, url string, meta archive.Metadata, body []byte) *archive.Archive {
	t.Helper()
	metaJSON, _ := json.Marshal(meta)
	req, _ := http.NewRequest(http.MethodPost, url+"/glidein-logs",
		bytes.NewReader(body))
	req.Header.Set("X-Htgoose-Archive-Metadata", string(metaJSON))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		got, _ := io.ReadAll(resp.Body)
		t.Fatalf("upload: status %d: %s", resp.StatusCode, got)
	}
	var a archive.Archive
	if err := json.NewDecoder(resp.Body).Decode(&a); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	return &a
}

func TestAPI_Upload_ThenDownload(t *testing.T) {
	url, _, _ := newTestAPI(t)
	body := []byte("a tarball of glidein logs, definitely not")
	a := upload(t, url, archive.Metadata{
		GroupID: "g1", GroupName: "g1n",
		EntryID: "e1", EntryName: "e1n",
		ResourceName: "htgoose-glidein-abc",
		ClusterID:    7, ProcID: 0,
		FinalState: "Completed",
	}, body)
	if a.ID == "" {
		t.Fatalf("created archive has empty ID")
	}

	// Download and verify.
	resp, err := http.Get(url + "/glidein-logs/" + a.ID + "/download")
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		got, _ := io.ReadAll(resp.Body)
		t.Fatalf("download: status %d: %s", resp.StatusCode, got)
	}
	got, _ := io.ReadAll(resp.Body)
	if !bytes.Equal(got, body) {
		t.Errorf("download body mismatch: got %q want %q", got, body)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, a.ID) {
		t.Errorf("Content-Disposition missing archive ID: %q", cd)
	}
}

func TestAPI_Upload_MissingMetadataHeader_Returns400(t *testing.T) {
	url, _, _ := newTestAPI(t)
	req, _ := http.NewRequest(http.MethodPost, url+"/glidein-logs",
		bytes.NewReader([]byte("body")))
	// no X-Htgoose-Archive-Metadata
	resp, _ := http.DefaultClient.Do(req)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d; want 400", resp.StatusCode)
	}
}

func TestAPI_Upload_BadMetadata_Returns400(t *testing.T) {
	url, _, _ := newTestAPI(t)
	req, _ := http.NewRequest(http.MethodPost, url+"/glidein-logs",
		bytes.NewReader([]byte("body")))
	req.Header.Set("X-Htgoose-Archive-Metadata", "not json")
	resp, _ := http.DefaultClient.Do(req)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d; want 400", resp.StatusCode)
	}
}

func TestAPI_Upload_AuthRejected_Returns401(t *testing.T) {
	svc, _ := newTestService(t)
	api := &archive.API{
		Service: svc,
		AuthFn: func(r *http.Request) (string, error) {
			return "", &authzError{}
		},
	}
	mux := chi.NewMux()
	mux.Mount("/", api.Routes())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/glidein-logs",
		bytes.NewReader([]byte("body")))
	req.Header.Set("X-Htgoose-Archive-Metadata", "{}")
	resp, _ := http.DefaultClient.Do(req)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status=%d; want 401", resp.StatusCode)
	}
}

type authzError struct{}

func (authzError) Error() string { return "no" }

func TestAPI_List_ByGroup(t *testing.T) {
	url, _, _ := newTestAPI(t)
	for i := 0; i < 3; i++ {
		upload(t, url,
			archive.Metadata{GroupID: "g", EntryID: "e", ResourceName: "r"},
			[]byte("x"))
	}
	// Also one in a different group to confirm filtering.
	upload(t, url,
		archive.Metadata{GroupID: "other", EntryID: "e", ResourceName: "r"},
		[]byte("y"))

	resp, _ := http.Get(url + "/glidein-logs?group_id=g")
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	var rows []archive.Archive
	_ = json.NewDecoder(resp.Body).Decode(&rows)
	if len(rows) != 3 {
		t.Errorf("len=%d; want 3", len(rows))
	}
}

func TestAPI_List_ByEntry(t *testing.T) {
	url, _, _ := newTestAPI(t)
	upload(t, url, archive.Metadata{EntryID: "e1"}, []byte("a"))
	upload(t, url, archive.Metadata{EntryID: "e2"}, []byte("b"))
	resp, _ := http.Get(url + "/glidein-logs?entry_id=e1")
	defer func() { _ = resp.Body.Close() }()
	var rows []archive.Archive
	_ = json.NewDecoder(resp.Body).Decode(&rows)
	if len(rows) != 1 || rows[0].EntryID != "e1" {
		t.Errorf("got %v; want 1 row for e1", rows)
	}
}

func TestAPI_List_RequiresOneOfGroupOrEntry(t *testing.T) {
	url, _, _ := newTestAPI(t)
	for _, q := range []string{"", "?group_id=g&entry_id=e"} {
		resp, _ := http.Get(url + "/glidein-logs" + q)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("query=%q status=%d; want 400", q, resp.StatusCode)
		}
	}
}

func TestAPI_Get_NotFound_Returns404(t *testing.T) {
	url, _, _ := newTestAPI(t)
	resp, _ := http.Get(url + "/glidein-logs/does-not-exist")
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d; want 404", resp.StatusCode)
	}
}

func TestAPI_Delete_RoundTrip(t *testing.T) {
	url, _, _ := newTestAPI(t)
	a := upload(t, url, archive.Metadata{EntryID: "e"}, []byte("x"))
	req, _ := http.NewRequest(http.MethodDelete, url+"/glidein-logs/"+a.ID, nil)
	resp, _ := http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("DELETE status=%d; want 204", resp.StatusCode)
	}
	resp2, _ := http.Get(url + "/glidein-logs/" + a.ID)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Errorf("after DELETE, GET = %d; want 404", resp2.StatusCode)
	}
}

func TestAPI_Upload_BodyExceedsMaxBytes(t *testing.T) {
	svc, _ := newTestService(t)
	api := &archive.API{
		Service: svc,
		AuthFn: func(*http.Request) (string, error) { return "c", nil },
		MaxUploadBytes: 16,
	}
	mux := chi.NewMux()
	mux.Mount("/", api.Routes())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	body := bytes.Repeat([]byte("A"), 1024) // 1 KiB > 16 B cap
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/glidein-logs",
		bytes.NewReader(body))
	req.Header.Set("X-Htgoose-Archive-Metadata", `{}`)
	resp, _ := http.DefaultClient.Do(req)
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusCreated {
		t.Errorf("oversized upload accepted; should have rejected")
	}
}
