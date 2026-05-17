// End-to-end test that boots a real mini-condor (collector + schedd
// + negotiator, NO startd so jobs stay idle) and exercises the
// htgoose group APIs:
//
//   1. PUT  /api/v1/settings           — point target_pool at the harness.
//   2. GET  /api/v1/pool/schedds       — confirm collector discovery returns the harness schedd.
//   3. POST /api/v1/groups             — persist a group with schedd_mode=all.
//   4. GET  /api/v1/groups/{id}/pressure — empty queue ⇒ jobs_total == 0.
//   5. Submit a sleep job to the schedd directly.
//   6. GET  /api/v1/groups/{id}/pressure — non-empty queue ⇒ jobs_total ≥ 1.
//
// The test is NOT build-tagged — `go test ./...` runs it unconditionally.
// When condor isn't available, golang-htcondor's harness calls t.Skip()
// from inside SetupCondorHarness, so the test self-skips on machines that
// don't have condor_master / condor_collector / etc. on PATH.
//
// ---------------------------------------------------------------------
// Notes on shared_port — easy to get wrong:
//
//   * The harness sets USE_SHARED_PORT=True (HTCondor's default since
//     8.x). Every daemon — collector, schedd, negotiator — listens
//     behind a single condor_shared_port listener that demuxes by the
//     `sock=` suffix on the sinful string.
//
//   * Schedd ads carry MyAddress like
//         <127.0.0.1:33015?addrs=...&sock=schedd_300_5a80>
//     The TCP port (33015) is condor_shared_port's, but the `sock=`
//     names which daemon to forward to. cedar handles this in
//     ConnectAndAuthenticate — DO NOT trim the sinful down to
//     host:port; you'll lose the sock= and connections will dead-end
//     at shared_port.
//
//   * The harness probes for the condor_shared_port binary to set
//     LIBEXEC; the test piggybacks on that, no extra config needed
//     here.
//
//   * For htgoose's target_pool setting we pass the full sinful from
//     GetCollectorAddr(). Production callers may pass plain
//     "host:port" — that works because the collector ad's MyAddress
//     still gets returned correctly; the difference is just whether
//     the first connect uses shared_port routing or a direct dial.
// ---------------------------------------------------------------------
package groups_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	htcondor "github.com/bbockelm/golang-htcondor"
	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/auth"
	"github.com/bbockelm/htgoose/internal/db"
	"github.com/bbockelm/htgoose/internal/groups"
	"github.com/bbockelm/htgoose/internal/httpserver/api"
	"github.com/bbockelm/htgoose/internal/settings"
)

func TestGroupPoolDiscovery_RealCondor(t *testing.T) {
	// Boot mini-condor without a startd so submitted jobs stay idle.
	// SetupCondorHarnessWithConfig appends to the default config; the
	// later DAEMON_LIST line wins per HTCondor's last-value semantics.
	h := htcondor.SetupCondorHarnessWithConfig(t, "DAEMON_LIST = MASTER, COLLECTOR, SCHEDD, NEGOTIATOR\n")

	// Both cedar (used by golang-htcondor for collector + schedd
	// RPCs) and our matcher read CONDOR_CONFIG for auth knobs. Point
	// the test process at the harness's config and force a reload so
	// cedar's lazily-cached default doesn't keep a stale view.
	t.Setenv("CONDOR_CONFIG", h.GetConfigFile())
	htcondor.ReloadDefaultConfig()

	collectorAddr := h.GetCollectorAddr()
	if collectorAddr == "" {
		t.Fatal("harness has no collector address")
	}
	t.Logf("mini-condor collector: %s   schedd: %s", collectorAddr, h.GetScheddName())

	// --- Assemble htgoose's API in-process. The chi router behind
	// api.API.Routes() is the same one server.go mounts under
	// /api/v1; in the test we hit it at the bare paths since there's
	// no parent mount.
	httpsrv := newAPITestServer(t)
	defer httpsrv.Close()

	// (1) Set target_pool to the harness collector.
	settingsBody := fmt.Sprintf(`{"target_pool": %q}`, collectorAddr)
	mustPUT(t, httpsrv, "/settings", settingsBody)

	// (2) Live pool discovery — should return our harness schedd.
	scheddName := h.GetScheddName()
	var scheddAddr string
	if !waitFor(t, 30*time.Second, func() bool {
		var resp struct {
			Schedds []struct {
				Name    string `json:"name"`
				Address string `json:"address"`
			} `json:"schedds"`
		}
		if status := mustGET(t, httpsrv, "/pool/schedds", &resp); status != http.StatusOK {
			t.Logf("/pool/schedds returned %d, will retry", status)
			return false
		}
		for _, s := range resp.Schedds {
			// HTCondor's Schedd ad advertises Name as
			// "<schedd>@<host>"; the harness only knows the
			// "<schedd>" half. Prefix-match accepts either form.
			if s.Name == scheddName || strings.HasPrefix(s.Name, scheddName+"@") {
				if s.Address == "" {
					t.Errorf("schedd %s has empty address in pool/schedds response", s.Name)
				}
				// Stash the fully-qualified name + sinful
				// address so the rest of the test addresses
				// the schedd via what the collector returned.
				scheddName = s.Name
				scheddAddr = s.Address
				return true
			}
		}
		t.Logf("schedd %s not yet in pool (have %v)", scheddName, resp.Schedds)
		return false
	}) {
		t.Fatalf("schedd %s never appeared in /pool/schedds", scheddName)
	}

	// (3) Create a group that pulls in every schedd in the pool.
	var created groups.Group
	mustPOST(t, httpsrv, "/groups", `{
		"name": "it-test",
		"description": "integration-test group",
		"schedd_mode": "all",
		"job_constraint": "JobStatus == 1",
		"enabled": true
	}`, &created)
	if created.ID == "" {
		t.Fatal("created group has no ID")
	}

	// (4) Preview before any jobs are submitted — 0 jobs expected,
	// resolved_schedds should contain our schedd (the matcher should
	// see it through the collector).
	{
		report := previewByID(t, httpsrv, created.ID)
		if report.JobsTotal != 0 {
			t.Errorf("expected 0 idle jobs before submit, got %d", report.JobsTotal)
		}
		if !containsScheddName(report.ResolvedSchedds, scheddName) {
			t.Errorf("expected resolved_schedds to include %s, got %v", scheddName, report.ResolvedSchedds)
		}
		if len(report.ScheddErrors) > 0 {
			t.Errorf("unexpected schedd errors before submit: %v", report.ScheddErrors)
		}
	}

	// (5) Submit a sleep job. With no startd the job stays idle =
	// pressure for htgoose to see.
	submitFile := `
universe   = vanilla
executable = /bin/sleep
arguments  = 600
log        = ` + filepath.Join(t.TempDir(), "sleep.log") + `
output     = ` + filepath.Join(t.TempDir(), "sleep.out") + `
error      = ` + filepath.Join(t.TempDir(), "sleep.err") + `
request_cpus   = 1
request_memory = 256
queue 1
`
	schedd := htcondor.NewSchedd(scheddName, scheddAddr)
	submitCtx, submitCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer submitCancel()
	clusterID, err := schedd.Submit(submitCtx, submitFile)
	if err != nil {
		t.Fatalf("submit sleep job: %v", err)
	}
	t.Logf("submitted sleep job, cluster %s", clusterID)

	// (6) Preview again — eventual consistency, schedd may take a
	// negotiator cycle to settle.
	if !waitFor(t, 30*time.Second, func() bool {
		report := previewByID(t, httpsrv, created.ID)
		if len(report.ScheddErrors) > 0 {
			t.Logf("preview reported schedd errors: %v", report.ScheddErrors)
		}
		if report.JobsTotal >= 1 {
			t.Logf("preview saw %d job(s); resolved_schedds=%v", report.JobsTotal, report.ResolvedSchedds)
			return true
		}
		return false
	}) {
		final := previewByID(t, httpsrv, created.ID)
		t.Fatalf("preview never saw the submitted job; final report: %+v", final)
	}
}

// ---- helpers --------------------------------------------------------------

// newAPITestServer constructs a minimal htgoose API the test can hit.
// SQLite is on a tempdir, no LLM, no factory plumbing — just enough
// for the schedd-discovery + preview endpoints we exercise here.
func newAPITestServer(t *testing.T) *httptest.Server {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "htgoose.sqlite")
	sqlDB, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.Migrate(context.Background(), sqlDB); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	settingsStore := settings.NewStore(sqlDB)
	authStore := auth.NewStore(sqlDB)
	apiHandler := &api.API{
		Groups:   groups.NewStore(sqlDB),
		Matcher:  groups.NewMatcher("", settingsStore, zerolog.Nop()),
		Auth:     authStore,
		Settings: settingsStore,
		Logger:   zerolog.Nop(),
		Version:  "integration-test",
	}

	// The test drives the API with bare http.Get / http.Post — no
	// session cookie. Routes are gated (settings PUT / groups CRUD
	// require admin, the reads require an authenticated session),
	// so we plant an admin user on every request before chi sees
	// it. Mirrors what auth.Store.Middleware does in production
	// when a valid cookie is present; keeps the test focused on
	// the schedd-discovery + pressure code it actually exercises
	// instead of the session-cookie machinery (which has its own
	// tests in internal/auth).
	ctx := context.Background()
	adminUser := &auth.User{
		Username: "it-admin", DisplayName: "integration test admin",
		Email: "it@example.org", Status: "active",
	}
	if err := authStore.CreateUser(ctx, adminUser); err != nil {
		t.Fatalf("create test admin: %v", err)
	}
	if err := authStore.AddRole(ctx, adminUser.ID, auth.RoleAdmin); err != nil {
		t.Fatalf("grant admin role: %v", err)
	}
	router := apiHandler.Routes()
	gated := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		roles, _ := authStore.Roles(r.Context(), adminUser.ID)
		r = r.WithContext(auth.WithUser(r.Context(), adminUser, roles))
		router.ServeHTTP(w, r)
	})
	return httptest.NewServer(gated)
}

func mustGET(t *testing.T, srv *httptest.Server, path string, out any) int {
	t.Helper()
	r, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer func() { _ = r.Body.Close() }()
	body, _ := io.ReadAll(r.Body)
	if out != nil && len(body) > 0 {
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("decode %s: %v (body=%s)", path, err, body)
		}
	}
	return r.StatusCode
}

func mustPOST(t *testing.T, srv *httptest.Server, path, body string, out any) {
	t.Helper()
	r, err := http.Post(srv.URL+path, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = r.Body.Close() }()
	raw, _ := io.ReadAll(r.Body)
	if r.StatusCode/100 != 2 {
		t.Fatalf("POST %s: status %d body=%s", path, r.StatusCode, raw)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("decode POST %s: %v (body=%s)", path, err, raw)
		}
	}
}

func mustPUT(t *testing.T, srv *httptest.Server, path, body string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, srv.URL+path, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("PUT %s: %v", path, err)
	}
	defer func() { _ = r.Body.Close() }()
	raw, _ := io.ReadAll(r.Body)
	if r.StatusCode/100 != 2 {
		t.Fatalf("PUT %s: status %d body=%s", path, r.StatusCode, raw)
	}
}

func previewByID(t *testing.T, srv *httptest.Server, groupID string) groups.PressureReport {
	t.Helper()
	// /groups/{id}/pressure runs Matcher.Discover (looks up the
	// persisted group). Using this endpoint here exercises the same
	// path the UI hits on the detail page.
	r, err := http.Get(srv.URL + "/groups/" + groupID + "/pressure")
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	defer func() { _ = r.Body.Close() }()
	body, _ := io.ReadAll(r.Body)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("preview: status %d body=%s", r.StatusCode, body)
	}
	var report groups.PressureReport
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatalf("preview decode: %v (body=%s)", err, body)
	}
	return report
}

func containsScheddName(list []groups.Schedd, name string) bool {
	for _, s := range list {
		if s.Name == name {
			return true
		}
	}
	return false
}

// waitFor retries fn() until it returns true or the deadline lapses.
// Returns true if fn ever returned true. Used in place of bare
// time.Sleep so flaky negotiator/schedd settling doesn't fail the
// test unnecessarily on slow CI.
func waitFor(t *testing.T, max time.Duration, fn func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(max)
	delay := 500 * time.Millisecond
	for time.Now().Before(deadline) {
		if fn() {
			return true
		}
		time.Sleep(delay)
		if delay < 3*time.Second {
			delay += 500 * time.Millisecond
		}
	}
	return false
}
