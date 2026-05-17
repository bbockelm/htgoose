// End-to-end test: stage a real factory + an htgoose-served frontend
// web area, get the factory to submit a glidein, then RUN that glidein's
// executable (glidein_startup.sh) directly as a subprocess in a clean
// work-dir — emulating what a batch system would do inside a job
// sandbox without actually depending on one.
//
// Why direct-spawn (not via the harness's startd): the integration
// target is the glideinwms wire format, not condor's file-transfer
// path. Bypassing the startd shortens the loop and isolates failures
// to the glidein's own logic.
//
// Two HTTP servers are stood up:
//   - factory   →  serves <fx.Dir>/web-area/stage  (signed descripts
//                  + condor binaries that create_glidein staged)
//   - frontend  →  serves the htgoose-built bundles (main + group)
//                  produced by `internal/glideinweb`
//
// Success criterion: the spawned glidein gets far enough to launch
// condor_master, which advertises a Master ad into our harness's
// collector. (We don't require the glidein to actually run jobs —
// that's the next iteration.)
package groups_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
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
	"github.com/bbockelm/htgoose/internal/glideinweb"
	"github.com/bbockelm/htgoose/internal/groups"
	"github.com/bbockelm/htgoose/test/factoryfixture"
)

func TestGlideinStartup_AdvertisesToCollector(t *testing.T) {
	for _, bin := range []string{"bash", "sha1sum", "tar", "gzip"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not on PATH; glidein_startup.sh needs it", bin)
		}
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

	// 1a. Seed a POOL signing key OUTSIDE the harness's tempdir so
	// the harness's collector AND our token minter can both reach
	// it via SEC_TOKEN_POOL_SIGNING_KEY_FILE.
	signingKeysDir := filepath.Join(t.TempDir(), "signing_keys")
	poolKeyPath := filepath.Join(signingKeysDir, "POOL")
	if err := condortoken.GeneratePoolSigningKey(poolKeyPath); err != nil {
		t.Fatalf("generate POOL signing key: %v", err)
	}

	// 1. Mini-condor. Same shape as the glidein-submission test —
	// collector + schedd + negotiator, no startd. The glidein's own
	// condor_master will spawn its own startd later.
	//
	// SEC_TOKEN_POOL_SIGNING_KEY_FILE: where the collector reads
	// the kid="POOL" key from. Without it, even a perfectly-signed
	// token gets dropped at signature verification.
	// SEC_PASSWORD_DIRECTORY: same idea for non-POOL kids.
	// TRUST_DOMAIN can't be set here yet — the value has to be the
	// collector's actual address, which we only learn AFTER the
	// harness boots (collector binds 127.0.0.1:0). We patch it in
	// via condor_reconfig below.
	// Put IDTOKENS first in both auth-method lists. cedar's server
	// picks the first method in its OWN order that's in the
	// client's offer — leaving FS first means clients with a token
	// still authenticate via FS, which defeats the purpose of
	// supplying a token and isn't what production deployments do.
	extraConfig := fmt.Sprintf(
		"DAEMON_LIST = MASTER, COLLECTOR, SCHEDD, NEGOTIATOR\n"+
			"SEC_DEFAULT_AUTHENTICATION_METHODS = IDTOKENS, FS, PASSWORD, CLAIMTOBE\n"+
			"SEC_CLIENT_AUTHENTICATION_METHODS = IDTOKENS, FS, PASSWORD, CLAIMTOBE\n"+
			"SEC_TOKEN_POOL_SIGNING_KEY_FILE = %s\n"+
			"SEC_PASSWORD_DIRECTORY = %s\n",
		poolKeyPath, signingKeysDir)
	h := htcondor.SetupCondorHarnessWithConfig(t, extraConfig)
	t.Setenv("CONDOR_CONFIG", h.GetConfigFile())
	htcondor.ReloadDefaultConfig()

	// 1b. Patch TRUST_DOMAIN to the collector's <host:port>. The
	// glidein's setup_x509.sh derives its OWN TRUST_DOMAIN from the
	// GlideinParam GLIDEIN_Collector we set below (stripSinful of
	// h.GetCollectorAddr()), and condor's token verifier
	// (condor_io/condor_auth_passwd.cpp:226-238) rejects any token
	// whose `iss` claim doesn't match the verifier's TRUST_DOMAIN.
	// Both sides have to agree on the exact same string — so we
	// mint the token with iss=trustDomain AND make the harness
	// collector verify against that same trustDomain.
	trustDomain := stripSinful(h.GetCollectorAddr())
	cfgPath := h.GetConfigFile()
	{
		f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatalf("open config for TRUST_DOMAIN patch: %v", err)
		}
		fmt.Fprintf(f, "\nTRUST_DOMAIN = %s\n", trustDomain)
		_ = f.Close()
	}
	if out, err := exec.Command("condor_reconfig").CombinedOutput(); err != nil {
		t.Fatalf("condor_reconfig: %v\n%s", err, out)
	}
	t.Logf("trust domain: %s", trustDomain)

	scheddName := fmt.Sprintf("%s@%s", h.GetScheddName(), hostname)

	// 2. Pre-bind two HTTP listeners on ephemeral ports so we know
	// the URLs BEFORE create_glidein bakes them into signed
	// descripts. The actual http.Serve happens after the fixture is
	// done so we don't race with the test setup.
	factoryLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen factory: %v", err)
	}
	t.Cleanup(func() { _ = factoryLn.Close() })
	frontendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen frontend: %v", err)
	}
	t.Cleanup(func() { _ = frontendLn.Close() })
	factoryURL := "http://" + factoryLn.Addr().String()
	frontendURL := "http://" + frontendLn.Addr().String()
	t.Logf("factory web URL:  %s", factoryURL)
	t.Logf("frontend web URL: %s", frontendURL)

	// 3. Build the frontend stage. NewMinimal returns the smallest
	// bundle glidein_startup.sh will accept (signed descript +
	// empty file lists); WriteTo dumps it on disk for FileServer.
	mainBundle := glideinweb.NewMinimal("main00")
	groupBundle := glideinweb.NewMinimal("grp001")
	frontendDir := t.TempDir()
	if err := mainBundle.WriteTo(filepath.Join(frontendDir, "main")); err != nil {
		t.Fatalf("write main bundle: %v", err)
	}
	if err := groupBundle.WriteTo(filepath.Join(frontendDir, "group_main")); err != nil {
		t.Fatalf("write group bundle: %v", err)
	}

	// 4. Stage the factory fixture. The factoryURL gets baked into
	// signed descripts as the stage's web_base_url, so the URL must
	// be stable before this call returns.
	fx := factoryfixture.SetupFull(t, scheddName, hostname, identity, factoryURL)
	t.Logf("factory fixture: %s", fx.WorkDir)

	// 5. Start HTTP servers now that both stage dirs exist.
	factoryStageDir := filepath.Join(fx.Dir, "web-area", "stage")
	if _, err := os.Stat(factoryStageDir); err != nil {
		t.Fatalf("factory stage dir missing: %v", err)
	}
	factorySrv := &http.Server{Handler: loggingFS(t, factoryStageDir, "factory")}
	frontendSrv := &http.Server{Handler: loggingFS(t, frontendDir, "frontend")}
	go func() { _ = factorySrv.Serve(factoryLn) }()
	go func() { _ = frontendSrv.Serve(frontendLn) }()
	t.Cleanup(func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = factorySrv.Shutdown(shCtx)
		_ = frontendSrv.Shutdown(shCtx)
	})

	// Sanity: fetch one signed file each so any HTTP-side
	// misconfig fails LOUDLY here, not buried in glidein_startup.sh.
	for _, u := range []string{
		factoryURL + "/description." + readDescriptID(t, factoryStageDir) + ".cfg",
		frontendURL + "/main/" + mainBundle.DescriptName(),
		frontendURL + "/group_main/" + groupBundle.DescriptName(),
	} {
		if resp, err := http.Get(u); err != nil {
			t.Fatalf("preflight GET %s: %v", u, err)
		} else {
			_ = resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("preflight GET %s: status %d", u, resp.StatusCode)
			}
		}
	}

	// 6. Boot glideFactory.py (same as the glidein-submission test).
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

	// 7. Mint TWO IDTOKENs against the harness's POOL signing key:
	//
	//   frontendIDToken — htgoose presents this to the factory's
	//   collector when calling AdvertiseGlideClient. Scope is
	//   ADVERTISE_MASTER only (glideclient ads ride UPDATE_MASTER_AD).
	//
	//   glideinIDToken — embedded in the glideclient ad's encrypted
	//   params; the factory writes it to a credential file that the
	//   glidein's condor_master + condor_startd then use to
	//   authenticate to the user pool's collector. Needs both
	//   ADVERTISE_MASTER (for the master) and ADVERTISE_STARTD (for
	//   the startd that the master spawns).
	//
	// Both `sub` claims MUST equal `identity` because:
	//   (a) the factory's findGroupWork verifies the glideclient ad's
	//   encrypted ReqEncIdentity against condor's AuthenticatedIdentity
	//   (which under TOKEN auth comes from the JWT's sub —
	//   condor_auth_passwd.cpp:231-238 + :2532-2542); and
	//   (b) frontend.descript binds this exact identity to the
	//   frontend's security_class, so a mismatch is dropped silently.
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
	idtoken, err := condortoken.MintTokenFromFile(poolKeyPath, condortoken.Claims{
		Issuer:   trustDomain,
		Subject:  identity,
		KeyID:    "POOL",
		Scope:    "condor:/READ condor:/ADVERTISE_MASTER condor:/ADVERTISE_STARTD",
		Duration: 6 * time.Hour,
	})
	if err != nil {
		t.Fatalf("mint glidein IDTOKEN: %v", err)
	}
	// SciToken is still a sentinel — htgoose doesn't speak SciToken
	// minting yet, and the entry's auth_method="scitoken" means the
	// factory accepts whatever bytes we hand it without verifying.
	const sentinelSciToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.glidein-scitoken-sentinel.signature"
	ad, err := groups.BuildGlideClientAd(groups.GlideClientAd{
		FactoryName:          fx.FactoryName,
		GlideinName:          fx.GlideinName,
		EntryName:            fx.EntryName,
		FrontendName:         fx.FrontendName,
		GroupName:            fx.GroupName,
		AuthenticatedID:      identity,
		IdleGlideins:         1,
		MaxGlideins:          1,
		IDToken:              idtoken,
		SciToken:             sentinelSciToken,
		WebURL:               frontendURL + "/main",
		WebDescriptFile:      mainBundle.DescriptName(),
		WebDescriptSign:      mainBundle.DescriptSign(),
		WebGroupURL:          frontendURL + "/group_main",
		WebGroupDescriptFile: groupBundle.DescriptName(),
		WebGroupDescriptSign: groupBundle.DescriptSign(),
		PlainParams: map[string]string{
			// GLIDEIN_Collector → HEAD_NODE → COLLECTOR_HOST in the
			// glidein's condor_config (where the startd advertises).
			// GLIDEIN_Master_Collector → MASTER.COLLECTOR_HOST (where
			// the master itself advertises). Both are marked REQUIRED
			// in the factory's condor_vars.lst; missing either leaves
			// the corresponding daemon with an empty target address.
			"GLIDEIN_Collector":        stripSinful(h.GetCollectorAddr()),
			"GLIDEIN_Master_Collector": stripSinful(h.GetCollectorAddr()),
		},
	}, fx.FactoryPub)
	if err != nil {
		t.Fatalf("BuildGlideClientAd: %v", err)
	}
	advCtx, cancelAdv := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelAdv()
	if err := groups.AdvertiseGlideClient(advCtx, h.GetCollectorAddr(), ad, groups.AdvertiseGlideClientOptions{
		UseTCP:  true,
		WithAck: false,
		Token:   frontendIDToken,
	}); err != nil {
		t.Fatalf("AdvertiseGlideClient: %v", err)
	}
	// Verify the advertise actually used TOKEN auth, not FS. If
	// this regresses, production deployments break silently — see
	// the helper for full reasoning.
	assertAdvertiseUsedToken(t, h, "Master", fx.EntryName)

	// 8. Wait for the glidein job. We need the FULL job ad this time —
	// Arguments, Environment, Cmd, Iwd — so we can re-run it.
	glidein := waitForGlideinJobFull(t, h, 30*time.Second)
	if glidein == nil {
		dumpFactoryDiagnostics(t, h, fx, factoryInfoLog)
		t.Fatal("no glidein job appeared on the schedd within 30s")
	}
	cmdPath, _ := glidein.EvaluateAttrString("Cmd")
	// Grid-universe glideins stash the argv under `Args` (V1), not
	// `Arguments` (V2). condor_submit converts on parse but the
	// schedd preserves whichever the submit file used.
	argv, _ := glidein.EvaluateAttrString("Args")
	env, _ := glidein.EvaluateAttrString("Environment")
	// TransferInput holds the absolute path to the IDTOKEN credential
	// the factory wrote out of our encrypted glideclient param. The
	// schedd would copy this into the job sandbox; we replicate that.
	idtokenSrc, _ := glidein.EvaluateAttrString("TransferInput")
	t.Logf("glidein Cmd:    %s", cmdPath)
	t.Logf("glidein Args:   %s", argv)
	t.Logf("glidein Env:    %s", env)
	t.Logf("glidein IDTokenSrc: %s", idtokenSrc)

	if argv == "" || cmdPath == "" {
		t.Fatalf("glidein missing Cmd or Args (Cmd=%q Args=%q)", cmdPath, argv)
	}

	// 9. Emulate the batch system's job sandbox. The factory submits
	// the glidein as a grid-universe job that the schedd would forward
	// to a remote condor pool, which would copy glidein_startup.sh +
	// the IDTOKEN into a fresh sandbox before exec'ing. We do that
	// dance ourselves in a tempdir so the run is hermetic.
	sandbox := t.TempDir()
	if err := copyFile(cmdPath, filepath.Join(sandbox, filepath.Base(cmdPath))); err != nil {
		t.Fatalf("copy glidein_startup.sh into sandbox: %v", err)
	}
	if err := os.Chmod(filepath.Join(sandbox, filepath.Base(cmdPath)), 0o755); err != nil {
		t.Fatalf("chmod glidein_startup.sh: %v", err)
	}
	if idtokenSrc != "" {
		dst := filepath.Join(sandbox, filepath.Base(idtokenSrc))
		if err := copyFile(idtokenSrc, dst); err != nil {
			t.Fatalf("copy IDTOKEN: %v", err)
		}
		// IDTOKEN must be mode 0600. condor_master's
		// `read_secure_file` refuses to load any auth credential
		// readable by other users — drops to FAMILY auth, which the
		// harness collector rejects ("not in the same family of
		// Condor daemon processes"). copyFile defaults to 0644.
		if err := os.Chmod(dst, 0o600); err != nil {
			t.Fatalf("chmod IDTOKEN: %v", err)
		}
	}

	// 10. Run glidein_startup.sh. Parse argv with shell-aware
	// splitting because the factory writes "-foo bar" pairs with
	// plain whitespace — no quoting, no shell metachars.
	glideinArgs := strings.Fields(argv)
	t.Logf("running glidein_startup.sh with %d args in %s", len(glideinArgs), sandbox)

	runCtx, runCancel := context.WithTimeout(context.Background(), 600*time.Second)
	defer runCancel()
	glideinCmd := exec.CommandContext(runCtx, "./"+filepath.Base(cmdPath), glideinArgs...)
	glideinCmd.Dir = sandbox
	// -dir OSG in the args resolves work_dir against $OSG_WN_TMP at
	// runtime (glidein_startup.sh:1715). On a real OSG worker that's
	// set by site startup; in our hermetic sandbox we point it at a
	// scratch dir under sandbox so the script's mktemp succeeds.
	osgScratch := filepath.Join(sandbox, "scratch")
	if err := os.MkdirAll(osgScratch, 0o755); err != nil {
		t.Fatalf("mkdir scratch: %v", err)
	}
	glideinCmd.Env = append(os.Environ(),
		"IDTOKENS_FILE="+filepath.Base(idtokenSrc), // relative; sandbox-local
		"OSG_WN_TMP="+osgScratch,
		// cvmfs_helper_funcs.sh:171 short-circuits the broken CVMFS
		// probe when GWMS_IS_CVMFS_MNT is already set. The probe
		// itself is the bash command-substitution fd-leak gotcha:
		//   `RESULT="$(run_with_timeout -s KILL 120 ls /cvmfs/...)"`
		// The inner `( sleep 120; kill ) &` subshell inherits the
		// $(...)-captured stdout fd; even after the outer subshell
		// exits, bash blocks reading the substitution until that
		// background sleep closes stdout — a 120-second wall-clock
		// no matter how fast ls returns. Pre-setting GWMS_IS_CVMFS_MNT
		// to "not mounted" (any non-empty value works; the script
		// uses `[[ -z ... ]]`) skips the probe entirely.
		"GWMS_IS_CVMFS_MNT=1",
	)
	glideinCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdoutFile, err := os.Create(filepath.Join(sandbox, "glidein.stdout"))
	if err != nil {
		t.Fatalf("create stdout: %v", err)
	}
	defer func() { _ = stdoutFile.Close() }()
	stderrFile, err := os.Create(filepath.Join(sandbox, "glidein.stderr"))
	if err != nil {
		t.Fatalf("create stderr: %v", err)
	}
	defer func() { _ = stderrFile.Close() }()
	glideinCmd.Stdout = stdoutFile
	glideinCmd.Stderr = stderrFile

	// Snapshot existing Master ad Names BEFORE starting the glidein
	// so step 11 can detect a *new* one. Our glideclient ad is
	// advertised via UPDATE_MASTER_AD and so already shows up as a
	// "Master" — a naive `count >= 2` check would pass trivially.
	preNames := snapshotMasterNames(t, h)
	t.Logf("Master ads before glidein run: %v", preNames)

	if err := glideinCmd.Start(); err != nil {
		t.Fatalf("start glidein_startup.sh: %v", err)
	}

	// Race the glidein's work-dir creation: as soon as
	// <sandbox>/scratch/glide_*/condor_config.d/ exists (created by
	// glidein_startup.sh:1733-1749 right after mktemp), drop a
	// config snippet that disables family-session auth. Both our
	// glidein's master and the harness's master live under the same
	// go-test parent, so condor's family-session inheritance fools
	// the master into presenting a cached family-session-id that
	// the harness collector rejects (condor_secman.cpp:2296-2300).
	// Without this snippet, the first advertise fails and we'd have
	// to wait 270-330s (MASTER_UPDATE_INTERVAL) for the retry to
	// use fresh TOKEN auth — longer than tests typically tolerate.
	// `_CONDOR_*` env vars don't work here: condor_startup.sh:50-53
	// explicitly unsets them.
	configDropDone := make(chan struct{})
	go func() {
		defer close(configDropDone)
		deadline := time.Now().Add(120 * time.Second)
		for time.Now().Before(deadline) {
			matches, _ := filepath.Glob(filepath.Join(sandbox, "scratch", "glide_*", "condor_config.d"))
			if len(matches) > 0 {
				snippet := filepath.Join(matches[0], "99-no-family-session.conf")
				body := "# htgoose test: skip family-session, use TOKEN auth on first try\n" +
					"SEC_USE_FAMILY_SESSION = False\n"
				if err := os.WriteFile(snippet, []byte(body), 0o644); err == nil {
					t.Logf("dropped %s", snippet)
				}
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Logf("warning: condor_config.d never appeared under %s/scratch/", sandbox)
	}()
	t.Cleanup(func() {
		if glideinCmd.Process != nil {
			// SIGTERM the whole process group. condor_master and
			// condor_startup.sh have on_die traps that forward
			// SIGQUIT to condor_master for graceful shutdown — give
			// them a few seconds, then escalate to SIGKILL so the
			// test doesn't leak orphan condor_master processes (those
			// outlive the test if reaped only via SIGTERM and then
			// get reparented to init, blocking subsequent runs on
			// the same ports).
			pgid := -glideinCmd.Process.Pid
			_ = syscall.Kill(pgid, syscall.SIGTERM)
			done := make(chan struct{})
			go func() { _ = glideinCmd.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = syscall.Kill(pgid, syscall.SIGKILL)
				<-done
			}
			// Belt-and-suspenders: condor_master may double-fork (it
			// shouldn't with `-f`, but if condor's own setsid kicks
			// in for any reason it'll escape the pgid). Walk the
			// sandbox for *.pid files and SIGKILL anything still
			// alive.
			_ = filepath.Walk(sandbox, func(path string, info os.FileInfo, err error) error {
				if err != nil || info.IsDir() || !strings.HasSuffix(path, ".pid") {
					return nil
				}
				b, _ := os.ReadFile(path)
				pid := 0
				_, _ = fmt.Sscanf(string(b), "%d", &pid)
				if pid > 1 {
					_ = syscall.Kill(pid, syscall.SIGKILL)
				}
				return nil
			})
		}
		// Always dump glidein output — TempDir is wiped right after
		// this hook so we can't grep the files later. If it's huge
		// (untar progress etc.), tail the last 12KB which is where
		// the actual failure usually lives.
		for _, name := range []string{"glidein.stdout", "glidein.stderr"} {
			p := filepath.Join(sandbox, name)
			b, err := os.ReadFile(p)
			if err != nil || len(b) == 0 {
				continue
			}
			tail := b
			if len(tail) > 12000 {
				tail = tail[len(tail)-12000:]
			}
			t.Logf("=== %s (size=%d, last 12KB) ===\n%s", name, len(b), tail)
		}
		// Dump the glidein's condor MasterLog too — that's where
		// auth rejections / successes get logged. Without this we
		// can't tell whether the IDTOKEN was accepted; the only
		// signal at the collector side is whether a Master ad
		// appeared, which has many failure modes.
		_ = filepath.Walk(sandbox, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			base := filepath.Base(path)
			if base != "MasterLog" && base != "CollectorLog" && base != "StartdLog" {
				return nil
			}
			b, _ := os.ReadFile(path)
			if len(b) == 0 {
				return nil
			}
			tail := b
			if len(tail) > 8000 {
				tail = tail[len(tail)-8000:]
			}
			rel, _ := filepath.Rel(sandbox, path)
			t.Logf("=== %s (last 8KB) ===\n%s", rel, tail)
			return nil
		})
	})

	// 11. Wait until the glidein's condor_master registers a NEW
	// Master ad on our harness collector. With a real IDTOKEN
	// signed by the harness's POOL key + family-session disabled
	// via the dropped condor_config.d snippet, the master's first
	// advertise attempt should authenticate via TOKEN and land a
	// new Master ad within ~10s of condor_master spawn.
	if !waitForNewMaster(t, h, preNames, 180*time.Second) {
		t.Fatal("glidein's condor_master did not register a new Master ad within 180s")
	}
	<-configDropDone

	// 12. Once the master's in, the startd should follow shortly —
	// proves the IDTOKEN we minted carries ADVERTISE_STARTD scope
	// too, not just ADVERTISE_MASTER. A glidein with no Startd
	// can't run user jobs, so this is the load-bearing assertion
	// for "the pool is actually useful."
	if !waitForGlideinStartd(t, h, 60*time.Second) {
		t.Fatal("glidein's condor_startd did not register a Startd ad within 60s")
	}
}

// waitForGlideinStartd polls the collector for a Startd ad whose
// MyAddress doesn't look like the harness's own (no STARTD in the
// harness daemon list, so any startd ad must be the glidein's).
func waitForGlideinStartd(t *testing.T, h *htcondor.CondorTestHarness, max time.Duration) bool {
	t.Helper()
	col := htcondor.NewCollector(h.GetCollectorAddr())
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ads, _ := col.QueryAds(ctx, "Startd", "")
		cancel()
		if len(ads) > 0 {
			n, _ := ads[0].EvaluateAttrString("Name")
			addr, _ := ads[0].EvaluateAttrString("MyAddress")
			t.Logf("Startd ad: %s  addr=%s", n, addr)
			return true
		}
		time.Sleep(2 * time.Second)
	}
	return false
}

// waitForNewMaster polls the collector for a Master ad whose Name
// isn't in the pre-run snapshot — the glidein's master should appear
// here once its IDTOKEN auth succeeds.
func waitForNewMaster(t *testing.T, h *htcondor.CondorTestHarness, preNames map[string]bool, max time.Duration) bool {
	t.Helper()
	col := htcondor.NewCollector(h.GetCollectorAddr())
	deadline := time.Now().Add(max)
	lastReport := time.Now()
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ads, _ := col.QueryAds(ctx, "Master", "")
		cancel()
		for _, a := range ads {
			n, _ := a.EvaluateAttrString("Name")
			if !preNames[n] {
				addr, _ := a.EvaluateAttrString("MyAddress")
				t.Logf("new Master ad: %s  addr=%s", n, addr)
				return true
			}
		}
		if time.Since(lastReport) > 15*time.Second {
			names := make([]string, 0, len(ads))
			for _, a := range ads {
				n, _ := a.EvaluateAttrString("Name")
				names = append(names, n)
			}
			t.Logf("still waiting for new Master ad; current=%v", names)
			lastReport = time.Now()
		}
		time.Sleep(2 * time.Second)
	}
	return false
}

// snapshotMasterNames returns the set of Name attrs of every Master
// ad currently on the collector.
func snapshotMasterNames(t *testing.T, h *htcondor.CondorTestHarness) map[string]bool {
	t.Helper()
	col := htcondor.NewCollector(h.GetCollectorAddr())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out := map[string]bool{}
	ads, _ := col.QueryAds(ctx, "Master", "")
	for _, a := range ads {
		n, _ := a.EvaluateAttrString("Name")
		out[n] = true
	}
	return out
}

// copyFile copies src to dst with mode-preservation skipped (caller
// chmod's explicitly when needed).
func copyFile(src, dst string) error {
	body, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, body, 0o644)
}

// waitForGlideinJobFull is the same poll loop as waitForGlideinJob but
// asks for the attrs we need to actually re-run the glidein.
func waitForGlideinJobFull(t *testing.T, h *htcondor.CondorTestHarness, max time.Duration) *_classadProjection {
	t.Helper()
	col := htcondor.NewCollector(h.GetCollectorAddr())
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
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
		jobs, err := schedd.Query(qctx, "", []string{
			"ClusterId", "ProcId", "Cmd", "Iwd",
			"Arguments", "Args", "Environment", "Env", "TransferInput",
		})
		qcancel()
		if err == nil && len(jobs) > 0 {
			// Cmd is always set as soon as the job lands in the
			// queue; Arguments may or may not be (depending on the
			// submit file). Wait on Cmd to know there's at least one
			// real glidein ad ready to inspect.
			cmd, _ := jobs[0].EvaluateAttrString("Cmd")
			if cmd != "" {
				return &_classadProjection{ad: jobs[0]}
			}
		}
		time.Sleep(1 * time.Second)
	}
	return nil
}

// loggingFS wraps http.FileServer with per-request t.Logf so a
// failing test shows which URLs the glidein actually pulled. Logs
// hit count + status; full path is in the log line.
func loggingFS(t *testing.T, dir, tag string) http.Handler {
	t.Helper()
	fs := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lrw := &statusRecorder{ResponseWriter: w, status: 200}
		fs.ServeHTTP(lrw, r)
		t.Logf("[%s] %s %s -> %d", tag, r.Method, r.URL.Path, lrw.status)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// readDescriptID extracts the 6-char id create_glidein embedded in
// the staged factory descript so the preflight URL can address the
// right filename. The factory always produces exactly one
// description.<id>.cfg at the stage root.
func readDescriptID(t *testing.T, stageDir string) string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(stageDir, "description.*.cfg"))
	if err != nil || len(matches) == 0 {
		t.Fatalf("no description.*.cfg under %s", stageDir)
	}
	base := filepath.Base(matches[0])
	// "description.<id>.cfg" -> "<id>"
	parts := strings.SplitN(strings.TrimSuffix(base, ".cfg"), ".", 2)
	if len(parts) != 2 {
		t.Fatalf("unexpected descript filename %q", base)
	}
	return parts[1]
}

// stripSinful collapses an HTCondor sinful "<host:port?addrs=...&...>"
// to "host:port" — the form GLIDEIN_Collector expects when it gets
// substituted into COLLECTOR_HOST. The full sinful would confuse
// the glidein's condor_config parser.
func stripSinful(s string) string {
	s = strings.TrimPrefix(s, "<")
	s = strings.TrimSuffix(s, ">")
	if i := strings.Index(s, "?"); i >= 0 {
		s = s[:i]
	}
	return s
}
