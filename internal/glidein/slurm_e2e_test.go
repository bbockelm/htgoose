// End-to-end SLURM glidein test.
//
// What this exercises:
//
//  1. A mini-SLURM cluster (slurmctld + slurmd, AuthType=auth/none)
//     stands up locally — the "site" where glideins run.
//  2. A mini-HTCondor "user pool" (collector + schedd + negotiator)
//     stands up too. This is where the glidein must advertise back
//     and where the user job runs.
//  3. The `submit_glidein` action dispatches with batch_system=slurm:
//     it builds an sbatch script, runs sbatch, and registers the
//     resulting JobID with the bulk-query SLURMGlideinTracker (the
//     same code path production would use).
//  4. The glidein runs on the SLURM compute node, executes
//     `htgoose-remote-agent glidein`, unpacks the HTCondor tarball,
//     starts condor_master, and advertises a startd into the user
//     pool.
//  5. The user-pool negotiator matches the queued user job to the
//     glidein's startd, the job runs, JobStatus=4.
//
// Success: every user job reaches JobStatus=4 within the timeout.
// Skips when SLURM or HTCondor binaries are missing.
package glidein_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/bbockelm/cedar/commands"
	htcondor "github.com/bbockelm/golang-htcondor"

	"github.com/bbockelm/htgoose/internal/factory/agent"
)

func TestSubmitGlidein_SLURM_E2E(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("integration test runs on linux only")
	}
	for _, bin := range []string{
		"condor_master", "condor_token_create", "condor_store_cred",
		"slurmctld", "slurmd", "sbatch", "squeue", "scontrol",
	} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not on PATH; install SLURM + HTCondor and re-run", bin)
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

	// User pool: full HTCondor pool (collector + schedd + negotiator),
	// no startd — the glidein supplies that.
	userPool := startMiniCondor(t, "slurmuser", "htgoose.slurmuser",
		fmt.Sprintf(`DAEMON_LIST = MASTER, COLLECTOR, SCHEDD, NEGOTIATOR

ALLOW_WRITE = $(ALLOW_WRITE) %[1]s@htgoose.slurmuser %[1]s@htgoose.slurmuser/*
ALLOW_DAEMON = $(ALLOW_DAEMON) %[1]s@htgoose.slurmuser %[1]s@htgoose.slurmuser/*

SCHEDD_INTERVAL = 5
NEGOTIATOR_INTERVAL = 5
`, currentUser()),
		libexec, sbin)
	if !awaitSiteScheddReady(t, userPool, 30*time.Second) {
		t.Fatalf("user schedd never registered\n%s",
			dumpLogs(userPool.LogDir()))
	}

	// Site = SLURM cluster sized for one glidein (2 cpu / 1 GB).
	siteSlurm := startMiniSlurm(t, "site", 4, 4096)

	glideinToken := userPool.MintToken(t, "glidein@htgoose.slurmuser",
		"READ", "WRITE", "DAEMON", "ADVERTISE_STARTD")
	userSubmitToken := userPool.MintToken(t,
		currentUser()+"@htgoose.slurmuser",
		"READ", "WRITE", "DAEMON")

	agentBin := filepath.Join(t.TempDir(), "htgoose-remote-agent")
	build := exec.Command("go", "build", "-o", agentBin,
		"./cmd/htgoose-remote-agent")
	build.Dir = projectRoot(t)
	if out, berr := build.CombinedOutput(); berr != nil {
		t.Fatalf("build htgoose-remote-agent: %v\n%s", berr, string(out))
	}

	// Submit a user job to the user-pool schedd, sized to match
	// the entry (2 cpu / 512 MB).
	t.Setenv("CONDOR_CONFIG", userPool.ConfigPath)
	t.Setenv("_CONDOR_CONDOR_CONFIG", userPool.ConfigPath)
	htcondor.ReloadDefaultConfig()
	userScheddAddr := locateScheddViaCollector(t, userPool, userSubmitToken)
	jobCluster := submitUserJob(t, userScheddAddr,
		userSubmitToken, userPool.TrustDomain)
	t.Logf("user job cluster %d queued on user-pool schedd", jobCluster)

	// Build the submit_glidein payload. WorkingDir is set so the
	// sbatch script + shape + token end up somewhere both the
	// (in-process) submit_glidein and the SLURM worker can see
	// — same host, so any writable path works.
	wd := filepath.Join(t.TempDir(), "slurm-glidein")
	payload := slurmSubmitGlideinPayloadJSON(t,
		userPool.CollectorAddr, userPool.TrustDomain, glideinToken,
		"htgoose-glidein-slurm-"+hexBytes(t, 4),
		tarballPath, tarballSha,
		wd, agentBin)

	// The agent's task loop normally stamps the tag on ctx; here
	// we call DispatchAction directly so we need to do it.
	actCtx, actCancel := context.WithTimeout(
		agent.WithAgentTag(context.Background(), "e2e-slurm-agent"),
		4*time.Minute)
	defer actCancel()
	t.Log("dispatching SLURM submit_glidein…")
	result := agent.DispatchAction(actCtx, "submit_glidein", payload)
	if !result.OK {
		t.Fatalf("submit_glidein failed: %s\nresult: %+v\n--- slurm logs ---\n%s\n--- user-pool logs ---\n%s",
			result.Error, result.Data,
			dumpLogs(siteSlurm.LogDir()),
			dumpLogs(userPool.LogDir()))
	}
	t.Logf("submit_glidein OK: %s", marshal(result.Data))

	// Wait for the user job to complete via the glidein's startd.
	jobCtx, jobCancel := context.WithTimeout(context.Background(),
		4*time.Minute)
	defer jobCancel()
	if err := awaitJobCompletion(jobCtx, t, userScheddAddr,
		userSubmitToken, userPool.TrustDomain, jobCluster); err != nil {
		t.Fatalf("user job did not complete: %v\n--- slurm logs ---\n%s\n--- user-pool logs ---\n%s",
			err,
			dumpLogs(siteSlurm.LogDir()),
			dumpLogs(userPool.LogDir()))
	}
	t.Logf("user job %d completed on SLURM-hosted glidein 🎉", jobCluster)
}

// slurmSubmitGlideinPayloadJSON builds the SLURM-flavoured payload.
// Different field set from the HTCondor version: no
// site_pool_collector / token (SLURM doesn't authenticate via
// IDTOKEN), instead operator knobs like SLURM partition / account.
func slurmSubmitGlideinPayloadJSON(t *testing.T,
	userPoolCollector, userPoolTrustDomain, userPoolToken,
	resourceName, tarballPath, tarballSha,
	workingDir, agentBinaryPath string,
) json.RawMessage {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"batch_system":           "slurm",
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
		"walltime_seconds":       3600,
		"slurm_partition":        "debug",
		"working_dir":            workingDir,
		"agent_binary_path":      agentBinaryPath,
		"poll_interval_seconds":  2,
		"timeout_seconds":        180,
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return body
}

// silence unused-import warnings on builds where commands isn't
// referenced from this file (it is from twopool_test.go in the
// same package, but Go's per-file linter checks each file).
var _ = commands.QUERY_STARTD_ADS
