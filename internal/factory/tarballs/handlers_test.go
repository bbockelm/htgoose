package tarballs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

func newTestAPI(t *testing.T) *API {
	t.Helper()
	storage, err := NewStorage(filepath.Join(t.TempDir(), "storage"))
	if err != nil {
		t.Fatal(err)
	}
	store := newTestStore(t)
	return &API{
		Store:       store,
		Storage:     storage,
		Ingester:    &Ingester{Storage: storage, Store: store},
		ExternalURL: "https://htgoose.example",
	}
}

func TestHandlers_UploadListSelectDownload(t *testing.T) {
	api := newTestAPI(t)
	payload := []byte("fake condor bytes")
	sum := sha256.Sum256(payload)
	wantSha := hex.EncodeToString(sum[:])

	// upload
	uploadURL := "/upload?" + url.Values{
		"condor_version": []string{"23.0.10"},
		"os_id":          []string{"almalinux"},
		"os_version_id":  []string{"9"},
		"arch":           []string{"x86_64"},
		"variant":        []string{"stripped"},
		"filename":       []string{"condor-23.0.10-x86_64_AlmaLinux9-stripped.tar.gz"},
	}.Encode()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, uploadURL, bytes.NewReader(payload))
	api.AdminRoutes().ServeHTTP(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("upload status = %d; body=%s", w.Code, w.Body.String())
	}
	var created Tarball
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.SHA256 != wantSha {
		t.Fatalf("sha mismatch: %s vs %s", created.SHA256, wantSha)
	}

	// list
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/", nil)
	api.AdminRoutes().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("list status = %d", w.Code)
	}
	var listed []Tarball
	if err := json.Unmarshal(w.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed) != 1 {
		t.Fatalf("listed len = %d", len(listed))
	}

	// select
	selReq := SelectRequest{Platform: Platform{
		Arch: "x86_64", OSID: "almalinux", OSVersionID: "9",
	}}
	body, _ := json.Marshal(selReq)
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodPost, "/select", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	api.AgentRoutes().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("select status = %d; body=%s", w.Code, w.Body.String())
	}
	var sel SelectResponse
	if err := json.Unmarshal(w.Body.Bytes(), &sel); err != nil {
		t.Fatal(err)
	}
	if sel.SHA256 != wantSha {
		t.Fatalf("select sha = %s; want %s", sel.SHA256, wantSha)
	}
	if !strings.HasSuffix(sel.URL, "/dl/condor-tarballs/"+wantSha) {
		t.Fatalf("select URL malformed: %s", sel.URL)
	}
	if sel.Reason != string(MatchReasonExact) {
		t.Fatalf("reason = %s; want exact", sel.Reason)
	}

	// download — invoke the download subrouter directly
	w = httptest.NewRecorder()
	r = httptest.NewRequest(http.MethodGet, "/"+wantSha, nil)
	api.DownloadHandler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("download status = %d; body=%s", w.Code, w.Body.String())
	}
	if !bytes.Equal(w.Body.Bytes(), payload) {
		t.Fatal("download body mismatch")
	}
	if w.Header().Get("ETag") != `"`+wantSha+`"` {
		t.Fatalf("etag wrong: %s", w.Header().Get("ETag"))
	}
}

func TestHandlers_SelectNoMatch(t *testing.T) {
	api := newTestAPI(t)
	// Catalog has only aarch64; ask for x86_64.
	_, err := api.Ingester.IngestFromReader(context.Background(),
		bytes.NewReader([]byte("only-arm")),
		IngestSpec{CondorVersion: "23.0.10", Arch: "aarch64", OSID: "rhel", OSVersionID: "9"})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(SelectRequest{Platform: Platform{
		Arch: "x86_64", OSID: "rhel", OSVersionID: "9",
	}})
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/select", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	api.AgentRoutes().ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d; want 404", w.Code)
	}
}

func TestHandlers_DeleteRemovesBytesWhenLastRef(t *testing.T) {
	api := newTestAPI(t)
	row, err := api.Ingester.IngestFromReader(context.Background(),
		bytes.NewReader([]byte("x")),
		IngestSpec{CondorVersion: "23.0.10", Arch: "x86_64"})
	if err != nil {
		t.Fatal(err)
	}
	if !api.Storage.Has(row.SHA256) {
		t.Fatal("expected bytes on disk after ingest")
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodDelete, "/"+row.ID, nil)
	api.AdminRoutes().ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d; body=%s", w.Code, w.Body.String())
	}
	if api.Storage.Has(row.SHA256) {
		t.Fatal("bytes still on disk after delete with no other refs")
	}
}

func TestHandlers_IngestByURLEnd2End(t *testing.T) {
	api := newTestAPI(t)
	payload := []byte("from url")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	body, _ := json.Marshal(IngestByReferenceRequest{
		URL:           srv.URL + "/condor-23.0.10-x86_64_AlmaLinux9-stripped.tar.gz",
		CondorVersion: "23.0.10", Arch: "x86_64", // explicit metadata
	})
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	api.AdminRoutes().ServeHTTP(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("ingest status = %d; body=%s", w.Code, w.Body.String())
	}
}

func TestHandlers_IngestByURLInfersFromHTCSSName(t *testing.T) {
	api := newTestAPI(t)
	payload := []byte("from url infer")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	// No metadata in body — the URL's filename matches HTCSS
	// convention, so the handler should infer it.
	body, _ := json.Marshal(IngestByReferenceRequest{
		URL: srv.URL + "/condor-23.0.10-x86_64_AlmaLinux9-stripped.tar.gz",
	})
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	api.AdminRoutes().ServeHTTP(w, r)
	if w.Code != http.StatusCreated {
		t.Fatalf("status = %d; body=%s", w.Code, w.Body.String())
	}
	var row Tarball
	if err := json.NewDecoder(io.NopCloser(w.Body)).Decode(&row); err != nil {
		t.Fatal(err)
	}
	if row.CondorVersion != "23.0.10" || row.Arch != "x86_64" || row.OSID != "almalinux" {
		t.Fatalf("inference failed: %+v", row)
	}
}
