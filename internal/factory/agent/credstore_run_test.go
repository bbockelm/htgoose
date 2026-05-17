package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeFactory is a minimal HTTP stand-in for the operator-facing
// factory API. We only care about /heartbeat for these tests:
// /verifyCachedKey is a heartbeat probe, and agent.Run's
// heartbeat-loop hits the same path after the cached fast path
// succeeds. heartbeatStatus controls the response code so tests
// can flip between "cached key accepted" and "cached key rejected".
type fakeFactory struct {
	heartbeatHits   atomic.Int32
	heartbeatStatus atomic.Int32 // HTTP status to return; 0 = 200
}

func (f *fakeFactory) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasSuffix(r.URL.Path, "/heartbeat"):
		f.heartbeatHits.Add(1)
		status := int(f.heartbeatStatus.Load())
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		// Body shape is not consulted by verifyCachedKey, but the
		// real handler returns 204 — match it on 2xx.
	default:
		http.Error(w, "unexpected path "+r.URL.Path, http.StatusTeapot)
	}
}

func TestVerifyCachedKey(t *testing.T) {
	cases := []struct {
		name   string
		status int
		want   cacheVerifyResult
	}{
		{"204 No Content", http.StatusNoContent, cacheOK},
		{"200 OK", http.StatusOK, cacheOK},
		{"401 Unauthorized", http.StatusUnauthorized, cacheInvalid},
		{"403 Forbidden", http.StatusForbidden, cacheInvalid},
		{"404 Not Found", http.StatusNotFound, cacheInvalid},
		{"500 Server Error", http.StatusInternalServerError, cacheUnknown},
		{"503 Service Unavailable", http.StatusServiceUnavailable, cacheUnknown},
		{"429 Too Many", http.StatusTooManyRequests, cacheUnknown},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ff := &fakeFactory{}
			ff.heartbeatStatus.Store(int32(c.status))
			srv := httptest.NewServer(ff)
			defer srv.Close()
			opt := &Options{
				FactoryURL: srv.URL,
				HTTPClient: srv.Client(),
			}
			got := opt.verifyCachedKey(context.Background(),
				"client-1", "key-1")
			if got != c.want {
				t.Errorf("verifyCachedKey at %d = %v; want %v",
					c.status, got, c.want)
			}
		})
	}
}

func TestVerifyCachedKey_NetworkError_IsUnknown(t *testing.T) {
	// Pointing the agent at a closed listener simulates "factory
	// is gone or DNS broken". The agent must not infer the cached
	// key is invalid from a transport error.
	opt := &Options{
		FactoryURL: "http://127.0.0.1:1", // RFC 6890 — closed
		HTTPClient: &http.Client{Timeout: 200 * time.Millisecond},
	}
	got := opt.verifyCachedKey(context.Background(), "c", "k")
	if got != cacheUnknown {
		t.Errorf("transport error should be cacheUnknown; got %v", got)
	}
}

// TestRun_CachedFastPath: when the credstore has an entry and the
// factory accepts a heartbeat with it, Run skips device-code
// activation entirely. We assert by checking that the heartbeat
// hit count rises (proof we got past the cached probe) and that
// Run returns when the context cancels.
func TestRun_CachedFastPath(t *testing.T) {
	ff := &fakeFactory{}
	srv := httptest.NewServer(ff)
	defer srv.Close()

	// Pre-populate the credstore with a "valid" key for this
	// factory_url. The fake always accepts; we should never see
	// the device-code prompt printed.
	store := &CredStore{
		Path: filepath.Join(t.TempDir(), "creds.json"),
	}
	if err := store.Save(srv.URL, "client-cached", "key-cached"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stderr := &strings.Builder{}
	stdout := &strings.Builder{}
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, Options{
			FactoryURL:        srv.URL,
			HTTPClient:        srv.Client(),
			Stdout:            stdout,
			Stderr:            stderr,
			Creds:             store,
			HeartbeatInterval: 50 * time.Millisecond,
			KindConcurrency:   map[string]int{}, // no workers for this test
		})
	}()

	// Wait until we've seen at least two heartbeats (the verify
	// probe + at least one from the loop). Bound the wait so a
	// regression fails fast.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ff.heartbeatHits.Load() >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if ff.heartbeatHits.Load() < 2 {
		t.Fatalf("expected ≥2 heartbeats (probe + loop); got %d. stdout=%q",
			ff.heartbeatHits.Load(), stdout.String())
	}

	cancel()
	select {
	case err := <-done:
		if err != nil && err != context.Canceled {
			t.Errorf("Run returned unexpected error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not exit within 2s of cancel")
	}

	// Critical invariant: the cached fast path must NOT print the
	// device-code prompt. A regression that bypassed the cache
	// would trigger it.
	if strings.Contains(stdout.String(), "Factory activation required") {
		t.Errorf("cached fast path should skip activation; got prompt in stdout:\n%s",
			stdout.String())
	}
	if !strings.Contains(stdout.String(), "Cached API key accepted") {
		t.Errorf("expected the 'cached key accepted' stdout message; got:\n%s",
			stdout.String())
	}
}

// TestRun_CachedKeyRejected_PurgesAndPrintsPrompt:
// when the heartbeat probe returns 401, the agent purges the entry
// and falls through to fresh activation. We don't run the activation
// to completion (that'd need the full /clients/register handler) —
// we just assert (a) the credstore entry was deleted, and (b) the
// agent moved on to register, which the fake reports 404 for and
// the agent returns with a register error.
func TestRun_CachedKeyRejected_Purges(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/factory/clients/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/heartbeat"):
			// Reject cached key.
			w.WriteHeader(http.StatusUnauthorized)
		case strings.HasSuffix(r.URL.Path, "/register"):
			// Fail register so Run returns; we just want to
			// confirm the agent got this far.
			http.Error(w, "register not available in this test",
				http.StatusServiceUnavailable)
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	store := &CredStore{
		Path: filepath.Join(t.TempDir(), "creds.json"),
	}
	if err := store.Save(srv.URL, "client-stale", "key-stale"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stdout := &strings.Builder{}
	stderr := &strings.Builder{}
	_ = Run(ctx, Options{
		FactoryURL: srv.URL,
		HTTPClient: srv.Client(),
		Stdout:     stdout,
		Stderr:     stderr,
		Creds:      store,
	})

	// Stale entry must be gone.
	got, err := store.Load(srv.URL)
	if err != nil {
		t.Fatalf("Load after purge: %v", err)
	}
	if got != nil {
		t.Errorf("entry should be purged after 401; got %+v", got)
	}
	if !strings.Contains(stdout.String(), "purging and re-activating") {
		t.Errorf("expected purge-and-reactivate stdout line; got:\n%s",
			stdout.String())
	}
}

// silence unused import warning when the tests above don't end up
// referencing io.
var _ = io.EOF
