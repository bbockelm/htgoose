// Full-integration test for the SciToken credential path: a real
// `glideFactory.py` daemon consumes htgoose's glideclient ad, writes
// the SciToken to disk, submits a grid-universe glidein to a separate
// CE-shaped condor harness, and the CE accepts the auth via SCITOKENS.
//
// This is the complete production-shaped flow, end to end:
//
//	[htgoose]            mints a real RS256 SciToken via
//	                     internal/scitoken.Issuer; advertises it via
//	                     glideclient ad to the factory's collector
//	      ↓ glideclient (encrypted GlideinEncParamfrontend_scitoken)
//	[glideFactory.py]    decrypts ad, writes
//	                     client-proxies/.../*.scitoken,
//	                     condor_submits a grid-universe glidein with
//	                     +SciTokensFile = $ENV(SCITOKENS_FILE:)
//	      ↓ grid-universe job
//	[factory condor]     schedd spawns condor_gridmanager,
//	                     gridmanager opens the .scitoken file,
//	                     presents it via condor-c to the CE
//	      ↓ SCITOKENS auth over SSL
//	[CE condor]          OIDC-discovers issuer (HTTPS+JWKS), verifies
//	                     RS256 sig, maps via CERTIFICATE_MAPFILE,
//	                     accepts the job — stamps AuthTokenIssuer /
//	                     AuthTokenSubject / AuthTokenScopes on the
//	                     resulting job ad.
//
// Phase 3b proved [htgoose] → [CE] in isolation; Phase 3c-1 proved
// [factory condor] → [CE] without the glideFactory.py loop in the
// middle; THIS test proves the whole chain with the real legacy
// factory daemon driving the submission.
//
// Auto-skips when condor binaries / python3 / glideinwms vendor /
// condor_gridmanager / scitokens-cpp aren't available (each layer's
// Skip surfaces a specific message).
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
	"syscall"
	"testing"
	"time"

	htcondor "github.com/bbockelm/golang-htcondor"

	"github.com/bbockelm/htgoose/internal/condortoken"
	"github.com/bbockelm/htgoose/internal/groups"
	"github.com/bbockelm/htgoose/internal/scitoken"
	"github.com/bbockelm/htgoose/test/factoryfixture"
)

func TestGlideFactoryDaemon_GridSubmission_SciTokenToCE(t *testing.T) {
	if _, err := exec.LookPath("condor_gridmanager"); err != nil {
		t.Skip("condor_gridmanager not on PATH; cannot test factory→CE grid submission")
	}

	hostname, err := os.Hostname()
	if err != nil {
		t.Fatalf("os.Hostname: %v", err)
	}
	cur, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}
	identity := fmt.Sprintf("%s@%s", cur.Username, hostname)

	// 1. Shared TLS material. Both condor harnesses present certs
	// signed by this CA and trust it via AUTH_SSL_CLIENT_CAFILE;
	// scitokens-cpp inside both schedds trusts it via
	// SCITOKEN_CONFIG_TLS_CA_FILE for the JWKS HTTPS fetch.
	tlsMat := newTestTLS(t, t.TempDir())
	t.Setenv("SCITOKEN_CONFIG_TLS_CA_FILE", tlsMat.caCert)

	// 2. In-process HTTPS issuer. The minted SciToken's iss claim
	// points back here; the CE schedd will OIDC-discover via this
	// URL on first token presentation.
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

	// 3. Mint the SciToken. Scope MUST include condor:/<level>
	// entries (not WLCG `compute.read`) — the scitokens-cpp ACL
	// enforcer only picks those up by default; without them the
	// auth handshake succeeds but the authz bounding (LIMIT_AUTHORIZATION)
	// is just ["DENY"] and submission fails with "limited
	// authorization which did not include this command".
	tokenStr, err := iss.Mint(scitoken.Claims{
		Subject:  cur.Username,
		Audience: []string{audience},
		Scope:    "condor:/READ condor:/WRITE",
		Duration: 30 * time.Minute,
	})
	if err != nil {
		t.Fatalf("Mint SciToken: %v", err)
	}

	// 4. CE harness — collector + schedd + negotiator. SCITOKENS
	// first in the server method list; CERTIFICATE_MAPFILE maps
	// `<iss>,<sub>` → the local unix user (regex unwrapped, see
	// MapFile.cpp:308-397 — the /.../ form only works with
	// CERTIFICATE_MAPFILE_ASSUME_HASH_KEYS=true, which defaults off).
	ceDir := t.TempDir()
	mapfilePath := filepath.Join(ceDir, "ce.mapfile")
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
SCHEDD_DEBUG = D_FULLDEBUG D_SECURITY
AUTH_SSL_SERVER_CERTFILE = %s
AUTH_SSL_SERVER_KEYFILE = %s
AUTH_SSL_SERVER_CAFILE = %s
AUTH_SSL_CLIENT_CAFILE = %s
`, ceScheddName, audience, mapfilePath,
		tlsMat.serverCert, tlsMat.serverKey, tlsMat.caCert, tlsMat.caCert)
	ce := htcondor.SetupCondorHarnessWithConfig(t, ceConfig)
	ceCollector := ce.GetCollectorAddr()
	t.Logf("CE harness: schedd=%s collector=%s", ceScheddName, ceCollector)

	// Wait for the CE schedd to advertise on its own collector
	// before we let the factory's gridmanager try to look it up.
	{
		ceColCli := htcondor.NewCollector(ceCollector)
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			ads, _ := ceColCli.QueryAds(ctx, "Schedd", "")
			cancel()
			if len(ads) > 0 {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
	}

	// 5. Factory-side condor harness. The frontend → factory leg
	// uses IDTOKENS (existing pattern from
	// TestGlideFactoryDaemon_GlideinSubmission). The factory schedd's
	// gridmanager is a CLIENT to the CE — needs SCITOKENS in
	// SEC_CLIENT_AUTHENTICATION_METHODS and AUTH_SSL_CLIENT_CAFILE
	// pointing at the same CA the CE uses.
	signingKeysDir := filepath.Join(t.TempDir(), "signing_keys")
	poolKeyPath := filepath.Join(signingKeysDir, "POOL")
	if err := condortoken.GeneratePoolSigningKey(poolKeyPath); err != nil {
		t.Fatalf("generate POOL signing key: %v", err)
	}
	// NOTE: don't override SCHEDD_NAME on the factory harness —
	// glideinwms looks up the schedd via `condorMonitor.CondorQ`
	// using the name stored in the fixture's job.descript, which we
	// pass as `h.GetScheddName()`. The harness's `h.GetScheddName()`
	// returns the default ("test_schedd_<pid>") regardless of what
	// extraConfig says, so any SCHEDD_NAME override here desyncs the
	// fixture from the running daemon and the factory's queryQueued
	// step raises "Schedd '<name>' not found" forever.
	// LANDMINE: condor_c-gahp's worker thread tries to bind a
	// UNIX-domain socket at $LOCK/daemon_sock/c_gahp_worker_thread_<pid>_<hash>.
	// Go's t.TempDir() paths are long enough that the full sun_path
	// blows past the 108-byte limit, the worker dies on bind, the
	// c-gahp's reaper calls DC_Exit(1), and the gridmanager loops
	// forever trying to respawn. Force DAEMON_SOCKET_DIR to a short
	// /tmp path to dodge it. (Real production rarely hits this
	// because /var/lock/condor is short.)
	daemonSockDir, err := os.MkdirTemp("", "htgds")
	if err != nil {
		t.Fatalf("mkdir daemon_sock_dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(daemonSockDir) })

	factoryConfig := fmt.Sprintf(`
DAEMON_LIST = MASTER, COLLECTOR, SCHEDD, NEGOTIATOR
COLLECTOR_NAME = factory_collector
DAEMON_SOCKET_DIR = %s
SEC_DEFAULT_AUTHENTICATION_METHODS = IDTOKENS, FS, PASSWORD, CLAIMTOBE
SEC_CLIENT_AUTHENTICATION_METHODS = SCITOKENS, IDTOKENS, FS, PASSWORD, CLAIMTOBE
SEC_TOKEN_POOL_SIGNING_KEY_FILE = %s
SEC_PASSWORD_DIRECTORY = %s
ALLOW_READ = *
ALLOW_WRITE = *
SCHEDD_DEBUG = D_FULLDEBUG D_SECURITY
GRIDMANAGER_DEBUG = D_FULLDEBUG D_SECURITY
GRIDMANAGER_LOG = $(LOG)/GridManagerLog.$(USERNAME)
AUTH_SSL_SERVER_CERTFILE = %s
AUTH_SSL_SERVER_KEYFILE = %s
AUTH_SSL_SERVER_CAFILE = %s
AUTH_SSL_CLIENT_CAFILE = %s
`, daemonSockDir, poolKeyPath, signingKeysDir,
		tlsMat.serverCert, tlsMat.serverKey, tlsMat.caCert, tlsMat.caCert)
	h := htcondor.SetupCondorHarnessWithConfig(t, factoryConfig)
	t.Setenv("CONDOR_CONFIG", h.GetConfigFile())
	htcondor.ReloadDefaultConfig()

	// Patch TRUST_DOMAIN to the factory collector's host:port —
	// same dance as the simpler factory daemon test; the
	// frontend → factory IDTOKEN's iss claim has to match condor's
	// TRUST_DOMAIN on the verifier side.
	trustDomain := stripSinful(h.GetCollectorAddr())
	{
		f, err := os.OpenFile(h.GetConfigFile(), os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatalf("open factory config for TRUST_DOMAIN: %v", err)
		}
		fmt.Fprintf(f, "\nTRUST_DOMAIN = %s\n", trustDomain)
		_ = f.Close()
	}
	if out, err := exec.Command("condor_reconfig").CombinedOutput(); err != nil {
		t.Fatalf("condor_reconfig: %v\n%s", err, out)
	}

	// 6. Mint the frontend → factory IDTOKEN that htgoose uses to
	// advertise the glideclient ad.
	frontendIDToken, err := condortoken.MintTokenFromFile(poolKeyPath, condortoken.Claims{
		Issuer:   trustDomain,
		Subject:  identity,
		KeyID:    "POOL",
		Scope:    "condor:/READ condor:/ADVERTISE_MASTER",
		Duration: 1 * time.Hour,
	})
	if err != nil {
		t.Fatalf("mint frontend IDTOKEN: %v", err)
	}

	// 7. Stage the factory fixture pointing its entry's gatekeeper
	// at the CE. Format is "<schedd-name> <collector-sinful>" —
	// glideinwms turns this into `Grid_Resource = condor <gk>` on
	// every glidein submit (cgWCreate.py:222).
	scheddNameFull := fmt.Sprintf("%s@%s", h.GetScheddName(), hostname)
	ceGatekeeper := fmt.Sprintf("%s %s", ceScheddName, ceCollector)
	t.Logf("entry gatekeeper = %s", ceGatekeeper)
	fx := factoryfixture.SetupFullWithGatekeeper(t, scheddNameFull, hostname, identity,
		"http://127.0.0.1:0/factory/stage", ceGatekeeper)
	t.Logf("factory fixture: %s", fx.WorkDir)

	// 8. Launch the factory daemon.
	cancelCtx, cancelFactory := context.WithCancel(context.Background())
	defer cancelFactory()
	logPath := filepath.Join(fx.Dir, "factory.stderr")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create log: %v", err)
	}
	defer func() { _ = logFile.Close() }()

	factoryCmd := exec.CommandContext(cancelCtx, "python3",
		"/workspaces/htgoose/reference/glideinwms/factory/glideFactory.py",
		fx.WorkDir)
	factoryCmd.Dir = fx.WorkDir
	factoryCmd.Env = append(os.Environ(),
		"PYTHONPATH=/workspaces/htgoose/reference",
		"CONDOR_CONFIG="+h.GetConfigFile())
	factoryCmd.Stderr = logFile
	factoryCmd.Stdout = logFile
	factoryCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := factoryCmd.Start(); err != nil {
		t.Fatalf("start glideFactory.py: %v", err)
	}
	t.Cleanup(func() {
		if factoryCmd.Process != nil {
			_ = syscall.Kill(-factoryCmd.Process.Pid, syscall.SIGTERM)
			_ = factoryCmd.Wait()
		}
		if t.Failed() {
			if b, _ := os.ReadFile(logPath); len(b) > 0 {
				t.Logf("=== glideFactory.py output ===\n%s", b)
			}
		}
	})

	factoryInfoLog := filepath.Join(fx.Dir, "log", "server", "factory", "factory.info.log")
	if !waitForFactoryReady(t, factoryCmd, factoryInfoLog, logPath, 30*time.Second) {
		t.Fatal("glideFactory.py never reached its main loop")
	}

	// 9. Drive the production-shaped GlideClientDispatcher with the
	// REAL minted SciToken. This is the bit that 3b/3c-1
	// short-circuited with sentinels — here it's an actual
	// RS256-signed JWT delivered via the SAME code path the
	// control loop will use in production.
	//
	// The closures below are the four production-wiring seams the
	// dispatcher leaves open (FactoryPub storage, frontend identity
	// minting, name resolution, scitoken minting). Production wires
	// them via DB-backed resolvers; the test wires the same shapes
	// with fixture-derived values.
	dispatcher := &groups.GlideClientDispatcher{
		MintSciToken: func(_ context.Context, _ groups.GlideinRequest) (string, error) {
			return tokenStr, nil
		},
		FactoryPubKey: func(_ context.Context, _ string) (*groups.FactoryPublicKey, error) {
			return fx.FactoryPub, nil
		},
		FrontendIdentity: func(_ context.Context, _ groups.GlideinRequest) (string, string, error) {
			return identity, frontendIDToken, nil
		},
		AdNames: func(_ groups.GlideinRequest) (groups.GlideClientAdNames, error) {
			return groups.GlideClientAdNames{
				FactoryName:  fx.FactoryName,
				GlideinName:  fx.GlideinName,
				FrontendName: fx.FrontendName,
				GroupName:    fx.GroupName,
			}, nil
		},
	}
	advCtx, cancelAdv := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelAdv()
	dispatchReq := groups.GlideinRequest{
		Factory: groups.Factory{
			ID:       "test-factory",
			Kind:     groups.FactoryKindGlideinWMS,
			Endpoint: h.GetCollectorAddr(),
		},
		Entry: groups.FactoryEntry{
			ID:        "test-entry",
			FactoryID: "test-factory",
			Name:      fx.EntryName,
		},
	}
	if err := dispatcher.DispatchBatch(advCtx, dispatchReq, 1); err != nil {
		t.Fatalf("GlideClientDispatcher.DispatchBatch: %v", err)
	}
	t.Logf("glideclient ad advertised via GlideClientDispatcher (real SciToken in frontend_scitoken)")

	// 10. Wait for the glidein job to land on the factory schedd.
	// Existing helper polls Schedd.Query for a job with a non-empty
	// Environment.
	glidein := waitForGlideinJob(t, h, 60*time.Second)
	if glidein == nil {
		dumpFactoryDiagnostics(t, h, fx, factoryInfoLog)
		t.Fatal("no glidein job appeared on the factory schedd within 60s")
	}

	// 11. Confirm the factory wrote our real SciToken to the
	// client-proxies dir (it'll be the gridmanager's input).
	credsDir := filepath.Join(fx.Dir, "client-proxies")
	scitokenFile := mustFindFile(t, credsDir, ".scitoken")
	assertFileContains(t, scitokenFile, tokenStr)
	t.Logf("factory wrote SciToken to %s (matches minted bytes)", scitokenFile)

	// 12. Wait for the gridmanager to forward the glidein to the CE.
	// The smoking-gun signal is that the CE-side job ad carries
	// AuthTokenIssuer matching our issuer URL — that attribute is
	// stamped only on SCITOKENS-authenticated submissions
	// (condor_auth_ssl.cpp:1138-1166).
	var jobAd map[string]string
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		jobAd = queryCEJobAd(t, ce.GetConfigFile())
		if iss, ok := jobAd["AuthTokenIssuer"]; ok && iss != "" {
			break
		}
		time.Sleep(2 * time.Second)
	}

	dumpLogTail(t, h.GetConfigFile(), "GridManagerLog")
	dumpLogTail(t, ce.GetConfigFile(), "ScheddLog")

	if jobAd == nil || jobAd["AuthTokenIssuer"] == "" {
		t.Fatal("gridmanager never forwarded a SCITOKENS-authenticated job to the CE (check GridManagerLog above)")
	}
	t.Logf("CE job ad SCITOKENS attrs: AuthTokenIssuer=%q AuthTokenSubject=%q AuthTokenScopes=%q",
		jobAd["AuthTokenIssuer"], jobAd["AuthTokenSubject"], jobAd["AuthTokenScopes"])

	if got := jobAd["AuthTokenIssuer"]; got != issSrv.URL {
		t.Errorf("AuthTokenIssuer=%q want %q (the issuer htgoose minted with)", got, issSrv.URL)
	}
	if got := jobAd["AuthTokenSubject"]; got != cur.Username {
		t.Errorf("AuthTokenSubject=%q want %q", got, cur.Username)
	}
	if got := jobAd["AuthTokenScopes"]; !strings.Contains(got, "condor:/WRITE") {
		t.Errorf("AuthTokenScopes=%q missing condor:/WRITE", got)
	}
}
