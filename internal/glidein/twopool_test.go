package glidein_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bbockelm/cedar/commands"
	htcondor "github.com/bbockelm/golang-htcondor"

	"github.com/bbockelm/htgoose/internal/factory/agent"
)

// TestSubmitGlidein_TwoPools exercises the full glidein-submission flow:
//
//  1. Stand up two minicondor pools side by side:
//       - "user" pool — collector only; this is where the operator's
//         users would submit their jobs and where our glidein eventually
//         advertises as a slot.
//       - "site" pool — full pool (master + collector + schedd +
//         negotiator + startd). The glidein job we submit lands here.
//  2. Mint an IDTOKEN on the user pool that grants the glidein the
//     ADVERTISE_STARTD authz needed to register a slot.
//  3. Dispatch the agent's `submit_glidein` action with a payload that
//     points the glidein at the user pool. The action assembles a
//     submit description (transfer_input_files: agent binary, shape
//     JSON, token, tarball), runs condor_submit against the site
//     pool, and polls the site schedd for the job to start running.
//  4. Once the job is running, poll the user pool's collector via
//     the Go API for the glidein's startd ad — that's the proof the
//     glidein connected back.
//
// All of the work is on localhost; the two collectors live on
// different random ports. The site startd runs jobs as our test uid
// so no privilege boundary is exercised.
func TestSubmitGlidein_TwoPools(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("integration test runs on linux only")
	}
	for _, bin := range []string{
		"condor_master", "condor_token_create", "condor_store_cred",
		"condor_submit", "condor_q", "condor_history",
	} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not on PATH; install HTCondor and re-run", bin)
		}
	}

	libexec := probeSystemCondor(t, "LIBEXEC")
	sbin := probeSystemCondor(t, "SBIN")
	tarballPath := buildFakeCondorTarball(t, libexec, sbin)
	tarballBytes, err := os.ReadFile(tarballPath)
	if err != nil {
		t.Fatalf("read tarball: %v", err)
	}
	tarballSum := sha256.Sum256(tarballBytes)
	tarballSha := hex.EncodeToString(tarballSum[:])

	// --- Pool 1: the user pool. Collector only. ---
	userPool := startMiniCondor(t, "user", "htgoose.user",
		`DAEMON_LIST = MASTER, COLLECTOR
# No startd here — the only slots in this pool should be the ones
# that glideins advertise.
`,
		libexec, sbin)

	// --- Pool 2: the site pool. Full pool: schedd, negotiator, startd. ---
	//
	// ALLOW_WRITE is extended to accept the TOKEN-authenticated
	// submitter identity (currentUser@htgoose.site) that the agent
	// presents when calling Schedd.Submit via golang-htcondor. The
	// base ALLOW_WRITE from startMiniCondor only covers FS-auth
	// principals (user@$(HOSTNAME)); without this override, the
	// schedd rejects QMGMT_WRITE_CMD from a TOKEN-authed peer.
	sitePool := startMiniCondor(t, "site", "htgoose.site",
		fmt.Sprintf(`DAEMON_LIST = MASTER, COLLECTOR, SCHEDD, NEGOTIATOR, STARTD

NUM_CPUS = 4
MEMORY = 4096
SLOT_TYPE_1 = cpus=100%%,disk=100%%,swap=100%%
SLOT_TYPE_1_PARTITIONABLE = TRUE
NUM_SLOTS = 1
NUM_SLOTS_TYPE_1 = 1

# Take any job.
START = TRUE
SUSPEND = FALSE
PREEMPT = FALSE
KILL = FALSE

# Schedd / negotiator can talk freely to the local startd.
QUEUE_SUPER_USERS = $(USER)
NEGOTIATOR_INTERVAL = 5

# Accept TOKEN-authed submits from the agent.
ALLOW_WRITE = $(ALLOW_WRITE) %[1]s@htgoose.site %[1]s@htgoose.site/*
ALLOW_DAEMON = $(ALLOW_DAEMON) %[1]s@htgoose.site %[1]s@htgoose.site/*
`, currentUser()),
		libexec, sbin)

	// Wait until the site negotiator has matched the startd into the
	// collector; condor_submit needs the schedd advertised before it
	// can submit successfully.
	if !awaitSiteScheddReady(t, sitePool, 30*time.Second) {
		t.Fatalf("site schedd never registered\n--- site logs ---\n%s",
			dumpLogs(sitePool.LogDir()))
	}

	// Mint two tokens on the USER pool:
	//   * one the glidein carries to advertise its startd ad
	//   * a separate one the test uses to read the user pool's
	//     collector via the Go API.
	glideinToken := userPool.MintToken(t, "glidein@htgoose.user",
		"READ", "WRITE", "DAEMON", "ADVERTISE_STARTD")
	readToken := userPool.MintToken(t, "operator@htgoose.user", "READ")

	// Mint a SITE pool token so the agent can locate the site schedd
	// (READ on the collector) and submit to it (WRITE on the schedd
	// via QMGMT_WRITE_CMD). The identity matches our extended
	// ALLOW_WRITE pattern above.
	siteSubmitToken := sitePool.MintToken(t,
		currentUser()+"@htgoose.site",
		"READ", "WRITE", "DAEMON")

	resourceName := "htgoose-glidein-" + hexBytes(t, 4)
	wd := filepath.Join(t.TempDir(), "submit-staging")

	// Build the real agent binary — os.Executable() inside `go test`
	// returns the test binary, which has no `glidein` subcommand and
	// would run as a no-op glidein. Tell the action to use this one
	// instead via agent_binary_path.
	agentBin := filepath.Join(t.TempDir(), "htgoose-remote-agent")
	build := exec.Command("go", "build", "-o", agentBin,
		"./cmd/htgoose-remote-agent")
	build.Dir = projectRoot(t)
	if out, berr := build.CombinedOutput(); berr != nil {
		t.Fatalf("build htgoose-remote-agent: %v\n%s", berr, string(out))
	}

	payload := submitGlideinPayloadJSON(t,
		"htcondor",
		sitePool.CollectorAddr, sitePool.TrustDomain, siteSubmitToken,
		userPool.CollectorAddr, userPool.TrustDomain, glideinToken,
		resourceName, tarballPath, tarballSha,
		wd, agentBin)

	// CONDOR_CONFIG is still set so the agent's golang-htcondor
	// security stack picks up SEC_CLIENT_AUTHENTICATION_METHODS from
	// a known config; the *site* config is fine here since the agent
	// only talks to remote daemons (no local schedd lookups).
	t.Setenv("CONDOR_CONFIG", sitePool.ConfigPath)
	t.Setenv("_CONDOR_CONDOR_CONFIG", sitePool.ConfigPath)

	actCtx, actCancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer actCancel()
	t.Log("dispatching submit_glidein…")
	result := agent.DispatchAction(actCtx, "submit_glidein", payload)
	if !result.OK {
		t.Fatalf("submit_glidein failed: %s\nresult: %+v\n--- site logs ---\n%s\n--- user logs ---\n%s",
			result.Error, result.Data,
			dumpLogs(sitePool.LogDir()),
			dumpLogs(userPool.LogDir()))
	}
	t.Logf("submit_glidein OK: %s", marshal(result.Data))

	// Verify the glidein registered with the user pool. Query its
	// collector via the Go API using the read token.
	queryCtx, queryCancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer queryCancel()
	if err := awaitStartdAd(queryCtx, t, userPool, readToken, resourceName); err != nil {
		t.Fatalf("user pool never saw the glidein: %v\n--- site logs ---\n%s\n--- user logs ---\n%s",
			err, dumpLogs(sitePool.LogDir()), dumpLogs(userPool.LogDir()))
	}
	t.Logf("glidein landed and advertised back: GLIDEIN_ResourceName=%s", resourceName)
}

// submitGlideinPayloadJSON builds the JSON the agent action expects.
// Kept as JSON (not the action's Go struct) so this stays a pure
// boundary test: anything we ship to a remote agent goes through the
// same encoding.
func submitGlideinPayloadJSON(t *testing.T,
	batchSystem,
	sitePoolCollector, sitePoolTrustDomain, sitePoolToken,
	userPoolCollector, userPoolTrustDomain, userPoolToken,
	resourceName, tarballPath, tarballSha,
	workingDir, agentBinaryPath string,
) json.RawMessage {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"batch_system":           batchSystem,
		"site_pool_collector":    sitePoolCollector,
		"site_pool_trust_domain": sitePoolTrustDomain,
		"site_pool_token":        sitePoolToken,
		"user_pool_collector":    userPoolCollector,
		"user_pool_trust_domain": userPoolTrustDomain,
		"user_pool_token":        userPoolToken,
		"glidein_site":           "TestSite",
		"glidein_resource_name":  resourceName,
		"condor_tarball":         tarballPath,
		"condor_tarball_sha256":  tarballSha,
		"cpus":                   2,
		"memory_mb":              512,
		"disk_mb":                1024,
		"working_dir":            workingDir,
		"agent_binary_path":      agentBinaryPath,
		"poll_interval_seconds":  2,
		"timeout_seconds":        90,
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return body
}

// awaitSiteScheddReady waits for the site pool's schedd to register
// with its own collector. We shell out to condor_status; we're
// already in HTCondor-test territory and don't need a separate
// security session for this check.
func awaitSiteScheddReady(t *testing.T, mc *miniCondor, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out, _ := runWithCfg(mc.ConfigPath, nil, nil,
			"condor_status", "-pool", mc.CollectorAddr,
			"-schedd", "-af", "Name")
		if strings.TrimSpace(out) != "" {
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}

// awaitStartdAd polls the given collector via the Go htcondor client
// for a Startd ad whose GLIDEIN_ResourceName matches.
func awaitStartdAd(ctx context.Context, t *testing.T,
	mc *miniCondor, token, resourceName string) error {
	t.Helper()
	collector := htcondor.NewCollector(mc.CollectorAddr)
	secCfg, err := htcondor.NewClientSecurityConfig(
		ctx, token, mc.TrustDomain, commands.QUERY_STARTD_ADS, "CLIENT", nil,
	)
	if err != nil {
		return fmt.Errorf("build security config: %w", err)
	}
	qCtx := htcondor.WithSecurityConfig(ctx, secCfg)
	constraint := fmt.Sprintf("GLIDEIN_ResourceName == %q", resourceName)

	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("deadline: never saw startd ad for %s", resourceName)
		default:
		}
		ads, err := collector.QueryAds(qCtx, "Startd", constraint)
		if err == nil && len(ads) > 0 {
			if name, ok := ads[0].EvaluateAttrString("Name"); ok {
				t.Logf("user pool sees startd Name=%s for resource %s", name, resourceName)
			}
			return nil
		}
		if err != nil {
			t.Logf("collector query: %v", err)
		}
		time.Sleep(2 * time.Second)
	}
}

func marshal(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

// silence unused-import warnings on builds where each helper isn't
// exercised; the action e2e test always uses them.
var (
	_ = strconv.Atoi
	_ = io.Discard
)
