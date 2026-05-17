// End-to-end test: boot a real `glideFactory.py` against a tempdir
// fixture wired to a mini-condor harness, then have htgoose
// (1) advertise a `glideclient` ad through cedar to the harness's
// collector, and (2) wait for the factory's main loop to consume it
// and drop a glidein submit into the harness's schedd. Asserts the
// glidein's job ad carries the IDTOKEN + SciToken env vars derived
// from htgoose's encrypted ad payload.
//
// Why a second mini-condor was avoided: the factory daemon needs
// exactly one condor pool to read glideclient ads from + submit
// glidein jobs into. The "user pool" (where glideins ultimately
// advertise their startds) is a separate concern that will come in
// a follow-up turn when the glidein actually runs.
//
// Auto-skips when:
//   - condor binaries aren't on PATH (the harness Skip()s)
//   - python3 / vendored glideinwms / M2Crypto aren't available
//     (the fixture Setup Skip()s)
package groups_test

import (
	"bytes"
	"context"
	"fmt"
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
	"github.com/bbockelm/htgoose/test/factoryfixture"
)

func TestGlideFactoryDaemon_GlideinSubmission(t *testing.T) {
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatalf("os.Hostname: %v", err)
	}
	cur, err := user.Current()
	if err != nil {
		t.Fatalf("user.Current: %v", err)
	}
	identity := fmt.Sprintf("%s@%s", cur.Username, hostname)

	// Seed a POOL signing key BEFORE the harness boots. The harness
	// gets configured to verify tokens against it, and our frontend-
	// side advertise uses it to mint the TOKEN it presents to the
	// factory's collector.
	signingKeysDir := filepath.Join(t.TempDir(), "signing_keys")
	poolKeyPath := filepath.Join(signingKeysDir, "POOL")
	if err := condortoken.GeneratePoolSigningKey(poolKeyPath); err != nil {
		t.Fatalf("generate POOL signing key: %v", err)
	}

	// 1. Mini-condor — collector + schedd + negotiator (no startd
	// so glideins stay queued for us to inspect).
	//
	// Override SEC_DEFAULT_AUTHENTICATION_METHODS to put IDTOKENS
	// FIRST. cedar's server-side picks the first method in its OWN
	// preferred order that's also in the client's offer (NOT the
	// other way around) — so leaving FS at position 0 on the server
	// means every client supporting FS authenticates via FS even
	// when it explicitly supplied a token. This reordering is what
	// production deployments do when they migrate off FS; admin
	// tooling within the same process family still works via
	// condor's automatic FAMILY_SESSION (which sits outside the
	// method list entirely).
	h := htcondor.SetupCondorHarnessWithConfig(t, fmt.Sprintf(
		"DAEMON_LIST = MASTER, COLLECTOR, SCHEDD, NEGOTIATOR\n"+
			"SEC_DEFAULT_AUTHENTICATION_METHODS = IDTOKENS, FS, PASSWORD, CLAIMTOBE\n"+
			"SEC_CLIENT_AUTHENTICATION_METHODS = IDTOKENS, FS, PASSWORD, CLAIMTOBE\n"+
			"SEC_TOKEN_POOL_SIGNING_KEY_FILE = %s\n"+
			"SEC_PASSWORD_DIRECTORY = %s\n",
		poolKeyPath, signingKeysDir))
	t.Setenv("CONDOR_CONFIG", h.GetConfigFile())
	htcondor.ReloadDefaultConfig()

	// Patch TRUST_DOMAIN to the collector's host:port. The minted
	// token's `iss` claim has to match the verifier's TRUST_DOMAIN
	// (condor_auth_passwd.cpp:226-238). The collector binds 0 so
	// the address is only knowable post-boot — append + reconfig.
	trustDomain := stripSinful(h.GetCollectorAddr())
	{
		f, err := os.OpenFile(h.GetConfigFile(), os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatalf("open config for TRUST_DOMAIN patch: %v", err)
		}
		fmt.Fprintf(f, "\nTRUST_DOMAIN = %s\n", trustDomain)
		_ = f.Close()
	}
	if out, err := exec.Command("condor_reconfig").CombinedOutput(); err != nil {
		t.Fatalf("condor_reconfig: %v\n%s", err, out)
	}

	// Mint the frontend→factory IDTOKEN. `sub` MUST equal the
	// identity we pass to BuildGlideClientAd as AuthenticatedID —
	// the factory's findGroupWork compares the ad's encrypted
	// ReqEncIdentity against condor's AuthenticatedIdentity (set
	// from the JWT's sub claim, condor_auth_passwd.cpp:2532-2542)
	// and silently drops on mismatch.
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

	// HTCondor advertises a schedd's Name as "<SCHEDD_NAME>@<full-hostname>"
	// unless SCHEDD_NAME already contains "@". Our harness sets
	// SCHEDD_NAME to a bare "test_schedd_<pid>", so the actual Name
	// the collector stores has the host appended. The factory's
	// `Name=?="<scheddName>"` constraint matches that exact string —
	// we must pass the full advertised name to the fixture, not the
	// configured one.
	scheddName := fmt.Sprintf("%s@%s", h.GetScheddName(), hostname)

	// 2. Stage the real factory fixture. SetupFull invokes
	// `create_glidein` to populate glidein.descript /
	// frontend.descript / rsa.key / entry_<NAME>/ — same files a
	// production gwms-factory reconfig produces.
	// factoryWebURL is unused in this test (we never run the actual
	// glidein, so glidein_startup.sh never tries to fetch from it).
	// A bogus URL is enough to satisfy create_glidein's XML schema.
	fx := factoryfixture.SetupFull(t, scheddName, hostname, identity, "http://127.0.0.1:0/factory/stage")
	t.Logf("factory fixture: %s", fx.WorkDir)
	t.Logf("schedd_name:     %s", scheddName)
	t.Logf("identity:        %s", identity)

	// 3. Launch glideFactory.py as a subprocess. It loops every 10s
	// (set in the template) consuming glideclient ads, so we want
	// it running BEFORE we advertise. Capture stderr to a file the
	// test can dump on failure.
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
	// glideFactory.py reads `frontend.descript` with a RELATIVE path
	// in FrontendDescript() before its main() reaches its `os.chdir`
	// call — so the subprocess CWD has to be work-dir from the
	// outset. (Footgun: glidein.descript is loaded with an absolute
	// path, so the symptom is a "no such file: frontend.descript"
	// despite glidein.descript loading fine.)
	factoryCmd.Dir = fx.WorkDir
	factoryCmd.Env = append(os.Environ(),
		"PYTHONPATH=/workspaces/htgoose/reference",
		"CONDOR_CONFIG="+h.GetConfigFile())
	factoryCmd.Stderr = logFile
	factoryCmd.Stdout = logFile
	// New session so killing the parent cleanly drops the entry
	// subprocesses the daemon forks.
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

	// 4. Wait for the factory to log "Available Entries:" in its own
	// info.log — that line lands AFTER all the descript-loading and
	// just before EntryGroup spawn, so it's a reliable marker that
	// the daemon is in steady state and polling the collector.
	factoryInfoLog := filepath.Join(fx.Dir, "log", "server", "factory", "factory.info.log")
	if !waitForFactoryReady(t, factoryCmd, factoryInfoLog, logPath, 30*time.Second) {
		t.Fatal("glideFactory.py never reached its main loop")
	}

	// 5. Build + advertise the glideclient ad. The factory will pick
	// it up on its next iteration of findGroupWork (~10s later).
	const (
		sentinelIDToken  = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.daemon-idtoken-sentinel.signature"
		sentinelSciToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.daemon-scitoken-sentinel.signature"
	)
	ad, err := groups.BuildGlideClientAd(groups.GlideClientAd{
		FactoryName:     fx.FactoryName,
		GlideinName:     fx.GlideinName,
		EntryName:       fx.EntryName,
		FrontendName:    fx.FrontendName,
		GroupName:       fx.GroupName,
		AuthenticatedID: identity,
		IdleGlideins:    1,
		MaxGlideins:     1,
		RemoveExcess:    false,
		IDToken:         sentinelIDToken,
		SciToken:        sentinelSciToken,
	}, fx.FactoryPub)
	if err != nil {
		t.Fatalf("BuildGlideClientAd: %v", err)
	}

	// TCP advertise without synchronous ack. The harness collector
	// advertises `noUDP` (BIND_ALL_INTERFACES=False), so UDP would
	// be silently dropped. Skipping the ack avoids the
	// "context deadline exceeded reading frame header" the binding
	// hits when waiting for an UPDATE_AD_GENERIC reply that never
	// comes — real OSG frontends use TCP-fire-and-forget the same way.
	advCtx, cancelAdv := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelAdv()
	if err := groups.AdvertiseGlideClient(advCtx, h.GetCollectorAddr(), ad, groups.AdvertiseGlideClientOptions{
		UseTCP:  true,
		WithAck: false,
		Token:   frontendIDToken,
	}); err != nil {
		t.Fatalf("AdvertiseGlideClient: %v", err)
	}
	t.Logf("glideclient ad advertised to %s", h.GetCollectorAddr())

	// 5b. Verify the collector saw the advertise via IDTOKENS, not
	// FS. cedar's NewClientSecurityConfig prepends TOKEN to the
	// client's auth-method list whenever a token is supplied, so a
	// successful advertise should record AuthenticationMethod=IDTOKENS
	// on the resulting glideclient ad. If this regresses to "FS",
	// production deployments (which can't rely on shared UID) will
	// break, and this assertion catches it locally.
	//
	// Query as "Master" — the glideclient ad rides UPDATE_MASTER_AD
	// (see AdvertiseGlideClient comment), so the collector indexes
	// it in the Master hashtable. QUERY_GENERIC_ADS with
	// adType="glideclient" hits the Generic hashtable and finds
	// nothing.
	// The glideclient ad's Name is "<entry>@<glidein>@<factory>.<frontend>@<group>"
	// (BuildGlideClientAd:227). Match on the entry name — the
	// harness's own Master ad never contains it.
	assertAdvertiseUsedToken(t, h, "Master", fx.EntryName)

	// 6. Wait up to 45s for a glidein job to land on the schedd.
	glidein := waitForGlideinJob(t, h, 45*time.Second)
	if glidein == nil {
		// Diagnostic dump — surface the factory's view of the world.
		dumpFactoryDiagnostics(t, h, fx, factoryInfoLog)
		t.Fatal("no glidein job appeared on the schedd within 45s")
	}

	// 7. The glidein's Environment must reference the IDTOKEN file the
	// factory derived from our encrypted GlideinEncParam. (The
	// factory passes the entry name via the executable Arguments —
	// glidein_startup.sh -name <entry> — not via env, so we cross-
	// check Arguments instead of expecting a GLIDEIN_ENTRY_NAME var.)
	env, _ := glidein.EvaluateAttrString("Environment")
	args, _ := glidein.EvaluateAttrString("Arguments")
	t.Logf("glidein environment: %s", env)
	t.Logf("glidein arguments:   %s", args)

	if !strings.Contains(env, "IDTOKENS_FILE=") {
		t.Errorf("glidein Environment missing IDTOKENS_FILE: %q", env)
	}
	if !strings.Contains(env, fx.EntryName) && !strings.Contains(args, fx.EntryName) {
		t.Errorf("glidein Environment+Arguments missing entry name %q\n  env: %q\n  args: %q",
			fx.EntryName, env, args)
	}

	// 8. Walk the client-proxies dir for the credential files; their
	// contents should equal our sentinels.
	credsDir := filepath.Join(fx.Dir, "client-proxies")
	idtokenFile := mustFindFile(t, credsDir, ".idtoken")
	scitokenFile := mustFindFile(t, credsDir, ".scitoken")
	assertFileContains(t, idtokenFile, sentinelIDToken)
	assertFileContains(t, scitokenFile, sentinelSciToken)
}

// waitForFactoryReady polls factoryInfoLog (the daemon's own log
// file under <work-dir>/log/server/factory/factory.info.log) for the
// "Available Entries" marker — that line is the last init step
// before EntryGroups start polling, so it's a reliable readiness
// signal. Falls back to subprocess stdout/stderr (capturedLog) and
// the daemon's err.log when the process crashed before either
// marker landed.
func waitForFactoryReady(t *testing.T, cmd *exec.Cmd, factoryInfoLog, capturedLog string, max time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		if cmd.ProcessState != nil && cmd.ProcessState.Exited() {
			if b, _ := os.ReadFile(capturedLog); len(b) > 0 {
				t.Logf("glideFactory.py exited; subprocess output:\n%s", b)
			}
			if b, _ := os.ReadFile(factoryInfoLog); len(b) > 0 {
				t.Logf("factory info.log:\n%s", b)
			}
			errLog := strings.TrimSuffix(factoryInfoLog, "info.log") + "err.log"
			if b, _ := os.ReadFile(errLog); len(b) > 0 {
				t.Logf("factory err.log:\n%s", b)
			}
			return false
		}
		if b, _ := os.ReadFile(factoryInfoLog); bytes.Contains(b, []byte("Available Entries:")) {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

// waitForGlideinJob polls the harness's schedd for a queued job with
// a non-empty Environment.
func waitForGlideinJob(t *testing.T, h *htcondor.CondorTestHarness, max time.Duration) *_classadProjection {
	t.Helper()
	// Find the schedd's sinful so Submit/Query work through
	// shared_port; same gotcha as the existing schedd-discovery test.
	col := htcondor.NewCollector(h.GetCollectorAddr())
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		// Discover schedd address each iteration (cheap; survives
		// schedd restarts).
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ads, _ := col.QueryAds(ctx, "Schedd", "")
		cancel()
		if len(ads) == 0 {
			time.Sleep(500 * time.Millisecond)
			continue
		}
		scheddAddr, _ := ads[0].EvaluateAttrString("MyAddress")
		scheddName, _ := ads[0].EvaluateAttrString("Name")
		schedd := htcondor.NewSchedd(scheddName, scheddAddr)

		qctx, qcancel := context.WithTimeout(context.Background(), 10*time.Second)
		jobs, err := schedd.Query(qctx, "", []string{"ClusterId", "ProcId", "Environment", "Owner"})
		qcancel()
		if err == nil && len(jobs) > 0 {
			env, _ := jobs[0].EvaluateAttrString("Environment")
			if env != "" {
				return &_classadProjection{ad: jobs[0]}
			}
		}
		time.Sleep(1 * time.Second)
	}
	return nil
}

// _classadProjection is a typed wrapper around the classad pointer
// so the test can call EvaluateAttrString without re-importing the
// classad package at the call site.
type _classadProjection struct {
	ad classadAd
}

// classadAd describes the bits of *classad.ClassAd we use.
type classadAd interface {
	EvaluateAttrString(name string) (string, bool)
}

func (p *_classadProjection) EvaluateAttrString(name string) (string, bool) {
	return p.ad.EvaluateAttrString(name)
}

// mustFindFile returns the first file under root whose basename ends
// with suffix. Fails the test if none exists.
func mustFindFile(t *testing.T, root, suffix string) string {
	t.Helper()
	var found string
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if strings.HasSuffix(path, suffix) {
			found = path
		}
		return nil
	})
	if found == "" {
		t.Fatalf("no file with suffix %q under %s", suffix, root)
	}
	return found
}

// dumpFactoryDiagnostics surfaces everything we'd want to know on a
// "factory didn't pick up the ad" failure: was the ad on the
// collector? what did the entry-group log say? what's in the
// client-proxies dir?
func dumpFactoryDiagnostics(t *testing.T, h *htcondor.CondorTestHarness, fx *factoryfixture.Fixture, factoryInfoLog string) {
	t.Helper()
	t.Logf("=== diagnostics for failed daemon test ===")

	// What ads are on the collector? Include Schedd because that's
	// the daemon the factory's submit path needs to reach.
	col := htcondor.NewCollector(h.GetCollectorAddr())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, adType := range []string{"glideclient", "glidefactory", "Master", "Schedd"} {
		ads, err := col.QueryAds(ctx, adType, "")
		if err != nil {
			t.Logf("  collector QueryAds(%s): %v", adType, err)
			continue
		}
		t.Logf("  collector has %d %s ad(s)", len(ads), adType)
		for _, ad := range ads {
			n, _ := ad.EvaluateAttrString("Name")
			addr, _ := ad.EvaluateAttrString("MyAddress")
			authID, _ := ad.EvaluateAttrString("AuthenticatedIdentity")
			authMethod, _ := ad.EvaluateAttrString("AuthenticationMethod")
			t.Logf("    - %s  addr=%s  authID=%q  authMethod=%q", n, addr, authID, authMethod)
		}
	}

	// Walk the entire log/server/ tree — the entry-group subprocess
	// writes group_0.{info,err,dbg}.log alongside factory.*.log, and
	// the entry subprocess writes <NAME>.{info,err,dbg}.log under
	// entry_<NAME>/. We want every log file regardless of which
	// process produced it so iterate_one chatter doesn't hide in
	// a corner we don't look at.
	logRoot := filepath.Join(fx.Dir, "log", "server")
	t.Logf("=== log tree under %s ===", logRoot)
	_ = filepath.Walk(logRoot, func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			t.Logf("    %s  (%d bytes)", path, info.Size())
		}
		return nil
	})
	_ = filepath.Walk(logRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || !strings.HasSuffix(path, ".log") {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil || len(b) == 0 {
			return nil
		}
		tail := b
		if len(tail) > 5000 {
			tail = tail[len(tail)-5000:]
		}
		t.Logf("=== %s (last 5KB) ===\n%s", path, tail)
		// Dump the FIRST python traceback in full — they're the
		// signal we usually need when the factory silently fails a
		// step (condor_q, condor_submit). Tracebacks span multiple
		// log lines and get truncated by the tail. Only one because
		// the FactoryStatusData:fetchData monitor errors repeat
		// forever and would drown out anything else.
		if idx := strings.Index(string(b), "Traceback"); idx >= 0 {
			end := idx + 4000
			if end > len(b) {
				end = len(b)
			}
			t.Logf("=== FIRST TRACEBACK in %s ===\n%s", path, b[idx:end])
		}
		return nil
	})
}

func assertFileContains(t *testing.T, path, want string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !strings.Contains(string(b), want) {
		t.Errorf("file %s does not contain %q\n  contents: %q", path, want, string(b))
	}
}

// assertAdvertiseUsedToken polls the harness collector until it sees
// an ad of the given type whose Name contains nameSubstring (the
// collector likely has multiple ads of this type — the harness's own
// daemons plus ours — and we only care about ours). Asserts the
// matched ad's AuthenticationMethod is "IDTOKENS" or "TOKEN" (condor
// uses both — the config-language name IDTOKENS maps to wire-protocol
// TOKEN; see golang-htcondor/security.go:403-416).
//
// This is the regression rail for "production deployments use TOKEN,
// not FS." If a future change drops the Token field on
// AdvertiseGlideClientOptions or breaks cedar's
// NewClientSecurityConfig integration, the collector will silently
// fall back to FS (because both client and harness still support it)
// — and only this assertion catches that.
//
// The poll is generous (30s) because condor populates
// AuthenticationMethod when the collector promotes the ad from its
// "pending" hashtable, which can lag the advertise by a full UPDATE
// interval on a busy collector.
func assertAdvertiseUsedToken(t *testing.T, h *htcondor.CondorTestHarness, adType, nameSubstring string) {
	t.Helper()
	col := htcondor.NewCollector(h.GetCollectorAddr())
	deadline := time.Now().Add(30 * time.Second)
	var lastMethod, lastSeen string
	var sawAd bool
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ads, err := col.QueryAds(ctx, adType, "")
		cancel()
		if err != nil {
			lastErr = err
		}
		for _, ad := range ads {
			name, _ := ad.EvaluateAttrString("Name")
			if nameSubstring != "" && !strings.Contains(name, nameSubstring) {
				continue
			}
			sawAd = true
			lastSeen = name
			method, _ := ad.EvaluateAttrString("AuthenticationMethod")
			lastMethod = method
			if method == "IDTOKENS" || method == "TOKEN" {
				t.Logf("%s ad %q authenticated via %s (✓)", adType, name, method)
				return
			}
			if method != "" {
				t.Errorf("%s ad %q AuthenticationMethod=%q, want IDTOKENS/TOKEN (cedar fell back to FS or similar — token plumbing regressed)", adType, name, method)
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !sawAd {
		t.Errorf("no %s ad with Name containing %q on collector within 30s (lastErr: %v)", adType, nameSubstring, lastErr)
	} else {
		t.Errorf("%s ad %q on collector but AuthenticationMethod never set (last value: %q) — collector may not be capturing it", adType, lastSeen, lastMethod)
	}
}
