// Two-hop end-to-end test for the SciToken credential path: a
// factory-shaped condor schedd grid-universe-submits a job to a
// CE-shaped condor schedd, presenting a SciToken on the wire.
//
// This is the production-shaped flow. scitoken_ce_test.go proves
// the inner hop (client → CE) in isolation; this test proves the
// full two-hop path that htgoose actually drives in production:
//
//	[htgoose] mints SciToken
//	    │ writes to disk + sets +SciTokensFile on the submit
//	    ▼
//	[factory schedd] runs condor_gridmanager, which opens the
//	    SciTokens file and presents it via condor-c protocol
//	    │
//	    ▼
//	[CE schedd] verifies token (OIDC discovery → JWKS),
//	    maps via CERTIFICATE_MAPFILE, accepts the job
//
// We don't care that the job actually runs (no startd on the CE);
// success = the grid-universe job's auth handshake to the CE
// completes under SCITOKENS, which we read from the CE schedd's log.
package groups_test

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	htcondor "github.com/bbockelm/golang-htcondor"

	"github.com/bbockelm/htgoose/internal/scitoken"
)

func TestSciToken_FactoryToCE_GridSubmission(t *testing.T) {
	if _, err := exec.LookPath("condor_submit"); err != nil {
		t.Skip("condor_submit not on PATH; skipping two-hop SciToken test")
	}
	if _, err := exec.LookPath("condor_gridmanager"); err != nil {
		t.Skip("condor_gridmanager not on PATH; cannot run grid-universe test")
	}

	cur, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}

	// 1. Shared TLS material — both harnesses present certs signed
	// by THIS CA, and trust it via AUTH_SSL_CLIENT_CAFILE. The
	// same CA also signs the JWKS HTTPS server so scitokens-cpp
	// trusts it via SCITOKEN_CONFIG_TLS_CA_FILE.
	tlsMat := newTestTLS(t, t.TempDir())
	t.Setenv("SCITOKEN_CONFIG_TLS_CA_FILE", tlsMat.caCert)

	// 2. Mint the SciToken. Scope MUST include condor:/ entries
	// (see scitoken_ce_test.go for why) — for grid submission we
	// need WRITE on the CE schedd to do QMGMT_WRITE_CMD.
	const audience = "test-ce"
	iss, err := scitoken.NewIssuer("https://placeholder")
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	issSrv := httptest.NewUnstartedServer(iss.Handler())
	tlsCert, err := tls.LoadX509KeyPair(tlsMat.serverCert, tlsMat.serverKey)
	if err != nil {
		t.Fatalf("load TLS cert: %v", err)
	}
	issSrv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}}
	issSrv.StartTLS()
	defer issSrv.Close()
	iss.URL = issSrv.URL
	t.Logf("issuer URL: %s", iss.URL)

	tokenStr, err := iss.Mint(scitoken.Claims{
		Subject:  cur.Username,
		Audience: []string{audience},
		Scope:    "condor:/READ condor:/WRITE",
		Duration: 10 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	tokenDir := t.TempDir()
	tokenPath := filepath.Join(tokenDir, "scitoken.jwt")
	if err := os.WriteFile(tokenPath, []byte(tokenStr), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}

	// 3. Stand up the CE harness. Same SCITOKENS configuration as
	// scitoken_ce_test.go: SCITOKENS first in auth methods, AUTH_SSL_*
	// pointing at our test CA, mapfile mapping any `<iss>,<user>`
	// to the local unix user. Schedd name is explicit so the
	// gridmanager can address it via grid_resource.
	mapfilePath := filepath.Join(tokenDir, "ce.mapfile")
	mapfileBody := fmt.Sprintf("SCITOKENS .*,%s %s\n", cur.Username, cur.Username)
	if err := os.WriteFile(mapfilePath, []byte(mapfileBody), 0o644); err != nil {
		t.Fatalf("write mapfile: %v", err)
	}
	ceScheddName := fmt.Sprintf("ce_schedd_%d@127.0.0.1", os.Getpid())
	ceConfig := fmt.Sprintf(`
DAEMON_LIST = MASTER, COLLECTOR, SCHEDD, NEGOTIATOR
SCHEDD_NAME = %s
COLLECTOR_NAME = ce_collector
SEC_DEFAULT_AUTHENTICATION_METHODS = SCITOKENS, IDTOKENS, FS, PASSWORD, CLAIMTOBE
SEC_CLIENT_AUTHENTICATION_METHODS = SCITOKENS, IDTOKENS, FS, PASSWORD, CLAIMTOBE
SCITOKENS_SERVER_AUDIENCE = %s
SCITOKENS_FILE_CACHE_REFRESH = 60
CERTIFICATE_MAPFILE = %s
ALLOW_READ = *
ALLOW_WRITE = *
ALLOW_ADVERTISE_MASTER = *
SCHEDD_DEBUG = D_FULLDEBUG D_SECURITY
COLLECTOR_DEBUG = D_FULLDEBUG D_SECURITY
AUTH_SSL_SERVER_CERTFILE = %s
AUTH_SSL_SERVER_KEYFILE = %s
AUTH_SSL_SERVER_CAFILE = %s
AUTH_SSL_CLIENT_CAFILE = %s
`, ceScheddName, audience, mapfilePath,
		tlsMat.serverCert, tlsMat.serverKey, tlsMat.caCert, tlsMat.caCert)
	ce := htcondor.SetupCondorHarnessWithConfig(t, ceConfig)
	ceCollector := ce.GetCollectorAddr()
	t.Logf("CE harness: schedd=%s collector=%s config=%s",
		ceScheddName, ceCollector, ce.GetConfigFile())

	// Wait for the CE's schedd to register itself with its own
	// collector — gridmanager will look it up there.
	ceColCli := htcondor.NewCollector(ceCollector)
	waitForScheddOn := func(c *htcondor.Collector, label string) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			ads, _ := c.QueryAds(ctx, "Schedd", "")
			cancel()
			if len(ads) > 0 {
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatalf("%s schedd never advertised", label)
	}
	waitForScheddOn(ceColCli, "CE")

	// 4. Stand up the factory harness. The factory's schedd is the
	// *client* to the CE — it doesn't accept SCITOKENS from
	// anywhere, but it needs SCITOKENS in its CLIENT method list
	// so the gridmanager can present a SciToken on outbound condor-c
	// connections to the CE. AUTH_SSL_CLIENT_CAFILE points at the
	// CE's CA so the outbound SSL handshake trusts it.
	//
	// The test process talks to the factory schedd via condor_submit
	// using FS auth — that's why FS stays in the server method list.
	factoryScheddName := fmt.Sprintf("factory_schedd_%d@127.0.0.1", os.Getpid())
	factoryConfig := fmt.Sprintf(`
DAEMON_LIST = MASTER, COLLECTOR, SCHEDD, NEGOTIATOR
SCHEDD_NAME = %s
COLLECTOR_NAME = factory_collector
SEC_DEFAULT_AUTHENTICATION_METHODS = FS, IDTOKENS, PASSWORD, CLAIMTOBE
SEC_CLIENT_AUTHENTICATION_METHODS = SCITOKENS, FS, IDTOKENS, PASSWORD, CLAIMTOBE
ALLOW_READ = *
ALLOW_WRITE = *
SCHEDD_DEBUG = D_FULLDEBUG D_SECURITY
GRIDMANAGER_DEBUG = D_FULLDEBUG D_SECURITY
GRIDMANAGER_LOG = $(LOG)/GridManagerLog.$(USERNAME)
GRIDMANAGER_MAX_PENDING_REQUESTS = 50
AUTH_SSL_SERVER_CERTFILE = %s
AUTH_SSL_SERVER_KEYFILE = %s
AUTH_SSL_SERVER_CAFILE = %s
AUTH_SSL_CLIENT_CAFILE = %s
`, factoryScheddName,
		tlsMat.serverCert, tlsMat.serverKey, tlsMat.caCert, tlsMat.caCert)
	fac := htcondor.SetupCondorHarnessWithConfig(t, factoryConfig)
	t.Logf("Factory harness: schedd=%s collector=%s config=%s",
		factoryScheddName, fac.GetCollectorAddr(), fac.GetConfigFile())

	facColCli := htcondor.NewCollector(fac.GetCollectorAddr())
	waitForScheddOn(facColCli, "factory")

	// 5. Build the grid-universe submit description. Three
	// non-obvious bits:
	//   - `grid_resource = condor <remoteSchedd> <remotePool>` —
	//     gridmanager parses this and uses the pool sinful to look
	//     up the schedd via the collector (condorjob.cpp:208-243).
	//   - `+SciTokensFile = "<path>"` — gridmanager reads this from
	//     the job ad and presents the token on outbound auth.
	//   - `use_x509userproxy = false` — without this the schedd will
	//     try to delegate a (missing) X.509 proxy and reject the
	//     submit.
	submitFile := filepath.Join(tokenDir, "grid_job.sub")
	logFile := filepath.Join(tokenDir, "grid_job.log")
	submitBody := fmt.Sprintf(`
universe       = grid
grid_resource  = condor %s %s
executable     = /bin/true
+SciTokensFile = "%s"
use_x509userproxy = false
log            = %s
notification   = NEVER
queue 1
`, ceScheddName, ceCollector, tokenPath, logFile)
	if err := os.WriteFile(submitFile, []byte(submitBody), 0o644); err != nil {
		t.Fatalf("write submit: %v", err)
	}
	t.Logf("submit description:\n%s", submitBody)

	// 6. Submit to the factory schedd via CONDOR_CONFIG.
	subCmd := exec.Command("condor_submit", submitFile)
	subCmd.Env = append(os.Environ(),
		"CONDOR_CONFIG="+fac.GetConfigFile(),
		"BEARER_TOKEN_FILE="+tokenPath, // condor_submit also needs to auth somewhere
	)
	subOut, subErr := subCmd.CombinedOutput()
	t.Logf("condor_submit output:\n%s", subOut)
	if subErr != nil {
		t.Fatalf("condor_submit failed: %v", subErr)
	}

	// 7. Wait for the gridmanager to forward the job to the CE
	// schedd. The smoking-gun assertion: the CE schedd stamps
	// `AuthTokenIssuer`, `AuthTokenSubject`, `AuthTokenScopes` onto
	// every SCITOKENS-authenticated submission. Those attributes
	// are NEVER set on FS-authenticated submits, so finding them
	// proves the gridmanager presented a SciToken and the CE
	// validated it. Reading them straight off the job ad is more
	// robust than grepping the schedd log (which truncates and
	// uses verbose phrasing).
	var jobAd map[string]string
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		jobAd = queryCEJobAd(t, ce.GetConfigFile())
		if _, ok := jobAd["AuthTokenIssuer"]; ok {
			break
		}
		time.Sleep(1 * time.Second)
	}

	// Always dump diagnostics — useful even on success to see
	// the auth-method ordering and confirm SCITOKENS landed.
	dumpLogTail(t, fac.GetConfigFile(), "GridManagerLog")
	dumpLogTail(t, ce.GetConfigFile(), "ScheddLog")

	if jobAd == nil {
		t.Fatal("gridmanager never forwarded any job to the CE schedd — check GridManagerLog above")
	}
	t.Logf("CE job ad SCITOKENS attrs: AuthTokenIssuer=%q AuthTokenSubject=%q AuthTokenScopes=%q",
		jobAd["AuthTokenIssuer"], jobAd["AuthTokenSubject"], jobAd["AuthTokenScopes"])

	if iss, ok := jobAd["AuthTokenIssuer"]; !ok || iss == "" {
		t.Errorf("CE job has no AuthTokenIssuer attr — submission probably used FS, not SCITOKENS")
	} else if iss != issSrv.URL {
		t.Errorf("AuthTokenIssuer=%q want %q", iss, issSrv.URL)
	}
	if sub := jobAd["AuthTokenSubject"]; sub != cur.Username {
		t.Errorf("AuthTokenSubject=%q want %q", sub, cur.Username)
	}
	if scopes := jobAd["AuthTokenScopes"]; !strings.Contains(scopes, "condor:/WRITE") {
		t.Errorf("AuthTokenScopes=%q does not contain condor:/WRITE", scopes)
	}
}

// queryCEJobAd runs `condor_q` against the CE schedd (rooted at the
// CE's CONDOR_CONFIG so the local collector/schedd resolution works
// out of the box) and returns the AuthToken* attrs of the queued
// job. Returns nil if no job is present yet — the caller polls.
// We use the same tool the operator would, keeping the assertion in
// user-observable terms.
func queryCEJobAd(t *testing.T, ceConfigFile string) map[string]string {
	t.Helper()
	cmd := exec.Command("condor_q",
		"-af:V", "AuthTokenIssuer", "AuthTokenSubject", "AuthTokenScopes", "JobStatus", "ClusterId")
	cmd.Env = append(os.Environ(), "CONDOR_CONFIG="+ceConfigFile)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Logf("condor_q on CE failed (will retry): %v\n%s", err, out)
		return nil
	}
	line := strings.TrimSpace(string(out))
	if line == "" {
		return nil
	}
	fields := strings.Split(line, " ")
	if len(fields) < 5 {
		return nil
	}
	return map[string]string{
		"AuthTokenIssuer":  strings.Trim(fields[0], `"`),
		"AuthTokenSubject": strings.Trim(fields[1], `"`),
		"AuthTokenScopes":  strings.Trim(fields[2], `"`),
		"JobStatus":        fields[3],
		"ClusterId":        fields[4],
	}
}

// readScheddLog returns the contents of $LOG/ScheddLog under the
// given condor config's log root. Empty string on any error — the
// caller polls so transient races are fine.
func readScheddLog(t *testing.T, configFile string) string {
	t.Helper()
	logRoot := filepath.Join(filepath.Dir(configFile), "log")
	b, err := os.ReadFile(filepath.Join(logRoot, "ScheddLog"))
	if err != nil {
		return ""
	}
	return string(b)
}

// dumpLogTail prints the tail of a condor log file under
// <config-dir>/log/<name>. Used for diagnostics — silent on missing
// files so the test stays usable even when a daemon never spun up
// (e.g. gridmanager-not-installed cases that should be skipped earlier).
func dumpLogTail(t *testing.T, configFile, name string) {
	t.Helper()
	logRoot := filepath.Join(filepath.Dir(configFile), "log")
	entries, err := os.ReadDir(logRoot)
	if err != nil {
		t.Logf("log dir missing: %v", err)
		return
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), name) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(logRoot, e.Name()))
		if err != nil || len(b) == 0 {
			continue
		}
		tail := b
		if len(tail) > 8000 {
			tail = tail[len(tail)-8000:]
		}
		t.Logf("=== %s (last 8KB) ===\n%s", e.Name(), tail)
	}
}
