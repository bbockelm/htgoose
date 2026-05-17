package glidein_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bbockelm/cedar/commands"
	"github.com/bbockelm/golang-htcondor"
)

// TestGlideinAgainstMiniCondor stands up a single-host condor pool —
// one master running just the collector — mints an IDTOKEN signed by
// the pool's own password file, then spawns the
// `htgoose-remote-agent glidein` binary in a way that mimics how SLURM
// or HTCondor-CE would launch a glidein (env vars only, no GWMS
// scaffolding). Test passes when `condor_status` against the pool
// shows a startd named for the glidein's GLIDEIN_ResourceName.
//
// Requires:
//   - condor_master, condor_collector, condor_token_create,
//     condor_status, condor_store_cred on PATH (skipped otherwise).
//   - Linux (we use Setpgid; the glidein's lifecycle assumes a unix-ish
//     condor distribution anyway).
func TestGlideinAgainstMiniCondor(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("integration test runs on linux only")
	}
	for _, bin := range []string{"condor_master", "condor_token_create", "condor_store_cred"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not on PATH; install HTCondor and re-run", bin)
		}
	}

	// Our hand-rolled CONDOR_CONFIG overrides the system one, which
	// is normally where LIBEXEC=/usr/libexec/condor (vs. the
	// compiled default of /usr/libexec) is set. Without it the
	// master can't exec condor_shared_port and the collector never
	// comes up. Probe it once using the system's own condor.
	libexec := probeSystemCondor(t, "LIBEXEC")
	sbin := probeSystemCondor(t, "SBIN")

	// Build a fake "release tarball" from the system condor install
	// so the test exercises the same EnsureCondor → unpack → run
	// path a real glidein does, without depending on a network
	// download. The glidein picks up LIBEXEC/SBIN/RELEASE_DIR from the
	// extracted tree.
	tarballPath := buildFakeCondorTarball(t, libexec, sbin)

	root := t.TempDir()
	poolDir := filepath.Join(root, "pool")
	if err := os.MkdirAll(poolDir, 0o755); err != nil {
		t.Fatalf("mkdir pool: %v", err)
	}

	collectorPort := pickFreePort(t)

	// Pool password file used for IDTOKEN signing. condor_store_cred
	// is the supported way to write it with the right format/perms.
	passwordDir := filepath.Join(poolDir, "condor", "passwords.d")
	if err := os.MkdirAll(passwordDir, 0o700); err != nil {
		t.Fatalf("mkdir passwords.d: %v", err)
	}
	poolKey := hexBytes(t, 32)

	poolCfg := poolConfigText(poolDir, collectorPort, libexec, sbin)
	poolCfgPath := filepath.Join(poolDir, "condor_config")
	if err := os.WriteFile(poolCfgPath, []byte(poolCfg), 0o644); err != nil {
		t.Fatalf("write pool config: %v", err)
	}
	for _, sub := range []string{"log", "spool", "execute", "lock", "run"} {
		if err := os.MkdirAll(filepath.Join(poolDir, sub), 0o755); err != nil {
			t.Fatalf("mkdir pool/%s: %v", sub, err)
		}
	}

	// Install the pool signing password as a `condor_store_cred`
	// pool-password file. The cred tool obfuscates it on disk in the
	// format condor_token_create / IDTOKENS auth both read.
	if out, err := runWithCfg(poolCfgPath, nil, nil,
		"condor_store_cred", "add",
		"-p", poolKey,
		"-f", filepath.Join(passwordDir, "POOL")); err != nil {
		t.Fatalf("condor_store_cred (pool signing): %v: %s", err, out)
	}
	if err := os.Chmod(filepath.Join(passwordDir, "POOL"), 0o600); err != nil {
		t.Fatalf("chmod POOL: %v", err)
	}

	// Start the pool's condor_master (collector-only) in the
	// background.
	masterCmd := exec.Command("condor_master", "-f")
	masterCmd.Env = append(os.Environ(),
		"CONDOR_CONFIG="+poolCfgPath,
		"_CONDOR_CONDOR_CONFIG="+poolCfgPath,
	)
	masterCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var masterOut bytes.Buffer
	masterCmd.Stdout = io.MultiWriter(&masterOut, &testWriter{t, "master"})
	masterCmd.Stderr = io.MultiWriter(&masterOut, &testWriter{t, "master"})
	if err := masterCmd.Start(); err != nil {
		t.Fatalf("start collector master: %v", err)
	}
	t.Cleanup(func() {
		if masterCmd.Process != nil {
			_ = syscall.Kill(-masterCmd.Process.Pid, syscall.SIGTERM)
			done := make(chan struct{})
			go func() { _, _ = masterCmd.Process.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = syscall.Kill(-masterCmd.Process.Pid, syscall.SIGKILL)
				<-done
			}
		}
	})

	// Wait for the collector to bind.
	if !waitForTCP(net.JoinHostPort("127.0.0.1", strconv.Itoa(collectorPort)), 20*time.Second) {
		t.Fatalf("collector never opened tcp:%d\nmaster stdout/err:\n%s\n--- pool logs ---\n%s",
			collectorPort, masterOut.String(), dumpLogs(filepath.Join(poolDir, "log")))
	}

	// Mint an IDTOKEN for the glidein's identity.
	tokenOut, err := runWithCfg(poolCfgPath, nil, nil,
		"condor_token_create", "-identity", "glidein@htgoose.test",
		"-authz", "READ", "-authz", "WRITE", "-authz", "DAEMON", "-authz", "ADVERTISE_STARTD",
	)
	if err != nil {
		t.Fatalf("condor_token_create: %v: %s", err, tokenOut)
	}
	token := strings.TrimSpace(tokenOut)
	if token == "" {
		t.Fatalf("empty token from condor_token_create")
	}

	// Build the agent binary fresh into the test's temp dir.
	binPath := filepath.Join(root, "htgoose-remote-agent")
	build := exec.Command("go", "build", "-o", binPath, "./cmd/htgoose-remote-agent")
	build.Dir = projectRoot(t)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build remote-agent: %v\n%s", err, string(out))
	}

	// Launch the glidein. CONDOR_HOST / TOKEN env mirror what a
	// pyglidein-style batch job would set on the execute node.
	resource := "htgoose-test-" + hex.EncodeToString(randBytes(t, 4))
	glideinDir := filepath.Join(root, "glidein")
	if err := os.MkdirAll(glideinDir, 0o755); err != nil {
		t.Fatalf("mkdir glidein: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	glidein := exec.CommandContext(ctx, binPath, "glidein",
		"--tarball="+tarballPath,
		"--cache-dir="+filepath.Join(root, "condor-cache"),
	)
	glidein.Env = append(os.Environ(),
		"CONDOR_HOST=127.0.0.1:"+strconv.Itoa(collectorPort),
		"TOKEN="+token,
		"GLIDEIN_Site=htgoose-test",
		"GLIDEIN_ResourceName="+resource,
		"NUM_CPUS=2",
		"MEMORY=512",
		"ACCEPT_JOBS_FOR_HOURS=1",
		"ACCEPT_IDLE_MINUTES=15",
		"LOCAL_DIR="+glideinDir,
		// TRUST_DOMAIN must match the pool's, otherwise condor
		// silently skips the IDTOKEN we dropped and the startd
		// advertises with no auth (→ collector "DENIED").
		// MASTER_DAEMON_SHUTDOWN_FAST is loosened so the test doesn't
		// race the 60s grace window.
		"GLIDEIN_EXTRA_CONFIG=TRUST_DOMAIN = htgoose.test\n"+
			"MASTER_DAEMON_SHUTDOWN_FAST = FALSE\n",
	)
	glidein.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var glideinOut bytes.Buffer
	glidein.Stdout = io.MultiWriter(&glideinOut, &testWriter{t, "glidein"})
	glidein.Stderr = io.MultiWriter(&glideinOut, &testWriter{t, "glidein"})
	if err := glidein.Start(); err != nil {
		t.Fatalf("start glidein: %v", err)
	}
	t.Cleanup(func() {
		if glidein.Process != nil {
			_ = syscall.Kill(-glidein.Process.Pid, syscall.SIGTERM)
			done := make(chan struct{})
			go func() { _, _ = glidein.Process.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = syscall.Kill(-glidein.Process.Pid, syscall.SIGKILL)
				<-done
			}
		}
	})

	// Poll the collector via golang-htcondor's Collector.QueryAds —
	// no shell-out. We need an IDTOKEN with READ authz to query; we
	// already minted DAEMON/READ/WRITE/ADVERTISE_STARTD for the
	// glidein identity, so the same token works for the test reader
	// too.
	collector := htcondor.NewCollector("127.0.0.1:" + strconv.Itoa(collectorPort))
	secCfg, err := htcondor.NewClientSecurityConfig(
		context.Background(),
		token,
		"htgoose.test",            // peerName / trust domain
		commands.QUERY_STARTD_ADS, // command being issued
		"CLIENT",
		nil,
	)
	if err != nil {
		t.Fatalf("build security config: %v", err)
	}
	queryCtx := htcondor.WithSecurityConfig(context.Background(), secCfg)
	constraint := fmt.Sprintf("GLIDEIN_ResourceName == %q", resource)

	deadline := time.Now().Add(75 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatalf("glidein never advertised slot to collector\n--- master stdout/err ---\n%s\n--- pool logs ---\n%s\n--- glidein stdout/err ---\n%s\n--- glidein logs ---\n%s",
				masterOut.String(),
				dumpLogs(filepath.Join(poolDir, "log")),
				glideinOut.String(),
				dumpLogsRecursive(glideinDir))
		}
		ads, err := collector.QueryAds(queryCtx, "Startd", constraint)
		if err == nil && len(ads) > 0 {
			t.Logf("glidein advertised: %d ad(s) for %s", len(ads), resource)
			if name, ok := ads[0].EvaluateAttrString("Name"); ok {
				t.Logf("  startd Name=%s", name)
			}
			return
		}
		if err != nil {
			t.Logf("collector query: %v", err)
		}
		time.Sleep(2 * time.Second)
	}
}

// poolConfigText is the minicondor's condor_config: collector only,
// pool-password auth, IDTOKEN issuer = collector, files anchored in
// poolDir.
func poolConfigText(poolDir string, port int, libexec, sbin string) string {
	return fmt.Sprintf(`# minicondor for the glidein integration test
DAEMON_LIST = MASTER, COLLECTOR
CONDOR_HOST = 127.0.0.1
COLLECTOR_HOST = $(CONDOR_HOST):%[2]d

LIBEXEC = %[3]s
SBIN = %[4]s
RELEASE_DIR = /usr

LOCAL_DIR = %[1]s
LOG = $(LOCAL_DIR)/log
SPOOL = $(LOCAL_DIR)/spool
EXECUTE = $(LOCAL_DIR)/execute
LOCK = $(LOCAL_DIR)/lock
RUN = $(LOCAL_DIR)/run

SEC_PASSWORD_DIRECTORY = $(LOCAL_DIR)/condor/passwords.d
SEC_TOKEN_ISSUER_KEY = POOL
TRUST_DOMAIN = htgoose.test

SEC_DEFAULT_AUTHENTICATION_METHODS = IDTOKENS,PASSWORD,FS
SEC_CLIENT_AUTHENTICATION_METHODS = IDTOKENS,PASSWORD,FS
SEC_DEFAULT_INTEGRITY = REQUIRED
SEC_DEFAULT_ENCRYPTION = OPTIONAL

ALLOW_DAEMON = condor_pool@*/* glidein@*/* *@$(HOSTNAME)
ALLOW_ADVERTISE = condor_pool@*/* glidein@*/*
ALLOW_ADMINISTRATOR = *@*

COLLECTOR.SHARED_PORT_PORT = 0
SHARED_PORT_PORT = 0

# Real files — the test reads them on timeout to surface failures.
ALL_DEBUG = D_ALWAYS D_FAILURE
MAX_DEFAULT_LOG = 50 MB
`, poolDir, port, libexec, sbin)
}

// runWithCfg runs `cmd args...` with CONDOR_CONFIG pinned to cfgPath
// and extra env entries appended. Returns combined stdout+stderr.
func runWithCfg(cfgPath string, extraEnv []string, stdin []byte, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(),
		"CONDOR_CONFIG="+cfgPath,
		"_CONDOR_CONDOR_CONFIG="+cfgPath,
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// pickFreePort asks the OS for an unused TCP port.
func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// dumpLogsRecursive walks dir and dumps every file (htgoose-glidein-*
// subdirs in particular). Used to surface glidein-side logs on failure.
func dumpLogsRecursive(dir string) string {
	var b strings.Builder
	_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil {
			return nil
		}
		if info.IsDir() {
			return nil
		}
		// Only interesting files.
		base := filepath.Base(path)
		if !(strings.HasSuffix(base, "Log") ||
			strings.HasSuffix(base, ".log") ||
			base == "condor_config") {
			return nil
		}
		body, err := os.ReadFile(path)
		fmt.Fprintf(&b, "\n=== %s ===\n", path)
		if err != nil {
			fmt.Fprintf(&b, "(read error: %v)\n", err)
			return nil
		}
		const tail = 4 << 10
		if len(body) > tail {
			body = body[len(body)-tail:]
		}
		b.Write(body)
		return nil
	})
	return b.String()
}

// dumpLogs concatenates every file in dir with a header — used to
// surface condor daemon logs when the test fails.
func dumpLogs(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Sprintf("(could not read %s: %v)", dir, err)
	}
	var b strings.Builder
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		full := filepath.Join(dir, e.Name())
		body, err := os.ReadFile(full)
		fmt.Fprintf(&b, "\n=== %s ===\n", e.Name())
		if err != nil {
			fmt.Fprintf(&b, "(read error: %v)\n", err)
			continue
		}
		// Tail-ish: last 4 KB to keep test output manageable.
		const tail = 4 << 10
		if len(body) > tail {
			body = body[len(body)-tail:]
		}
		b.Write(body)
	}
	return b.String()
}

// buildFakeCondorTarball makes a tar.gz that mimics the layout of an
// HTCondor release tarball using the system install. We symlink (not
// copy) the binaries so the tarball stays small; on extract those
// symlinks point back at the real install. The resulting archive is
// what a production glidein would receive from a factory.
func buildFakeCondorTarball(t *testing.T, libexec, sbin string) string {
	t.Helper()
	dir := t.TempDir()
	stage := filepath.Join(dir, "stage")
	if err := os.MkdirAll(filepath.Join(stage, "sbin"), 0o755); err != nil {
		t.Fatalf("stage sbin: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(stage, "libexec"), 0o755); err != nil {
		t.Fatalf("stage libexec: %v", err)
	}
	// Symlink only the condor_* entries from sbin (the rest of
	// /usr/sbin has setuid binaries we can't read), plus the whole
	// libexec/condor tree which is already condor-only.
	sbinEntries, err := os.ReadDir(sbin)
	if err != nil {
		t.Fatalf("read %s: %v", sbin, err)
	}
	for _, e := range sbinEntries {
		if !strings.HasPrefix(e.Name(), "condor") {
			continue
		}
		_ = os.Symlink(filepath.Join(sbin, e.Name()),
			filepath.Join(stage, "sbin", e.Name()))
	}
	libexecEntries, err := os.ReadDir(libexec)
	if err != nil {
		t.Fatalf("read %s: %v", libexec, err)
	}
	for _, e := range libexecEntries {
		_ = os.Symlink(filepath.Join(libexec, e.Name()),
			filepath.Join(stage, "libexec", e.Name()))
	}

	tarPath := filepath.Join(dir, "condor-release.tar.gz")
	cmd := exec.Command("tar", "-czhf", tarPath, "-C", stage, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("tar build: %v: %s", err, string(out))
	}
	return tarPath
}

// probeSystemCondor asks the system condor_config_val (NOT our test
// override) for a knob. Used at startup to discover the LIBEXEC /
// SBIN paths the local condor installation expects.
func probeSystemCondor(t *testing.T, knob string) string {
	t.Helper()
	cmd := exec.Command("condor_config_val", knob)
	// Scrub CONDOR_CONFIG so we hit the system default.
	cmd.Env = nil
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "CONDOR_CONFIG=") ||
			strings.HasPrefix(e, "_CONDOR_CONDOR_CONFIG=") {
			continue
		}
		cmd.Env = append(cmd.Env, e)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("probe condor_config_val %s: %v: %s", knob, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func waitForTCP(addr string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return true
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
}

func projectRoot(t *testing.T) string {
	t.Helper()
	cwd, _ := os.Getwd()
	for d := cwd; d != "/"; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d
		}
	}
	t.Fatalf("no go.mod found from %s", cwd)
	return ""
}

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return b
}

func hexBytes(t *testing.T, n int) string {
	return hex.EncodeToString(randBytes(t, n))
}

type testWriter struct {
	t    *testing.T
	name string
}

func (w *testWriter) Write(p []byte) (int, error) {
	w.t.Logf("%s: %s", w.name, strings.TrimRight(string(p), "\n"))
	return len(p), nil
}
