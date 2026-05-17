// End-to-end controller-loop test.
//
// Setup:
//
//  1. user pool — full 4-daemon condor (MASTER, COLLECTOR, SCHEDD,
//     NEGOTIATOR, *no* STARTD). The user-side schedd is where a
//     user job lives; the negotiator matches it against startd ads
//     a glidein eventually publishes back.
//
//  2. site pool — full pool with STARTD. The submit_glidein action
//     queues into the site schedd; the glidein lands on the site
//     startd, configures a condor_master, and joins the user pool.
//
//  3. control loop — wired to:
//        - a PressureSource that queries the user pool's schedd
//          directly via the Go library (no factory.Matcher / no
//          settings.Store: keeps the test fixture small)
//        - the pressure.Controller (ramp=1 so a single tick covers
//          all of the deficit)
//        - an InProcessDispatcher that bypasses factory_tasks +
//          SSH and calls agent.DispatchAction("submit_glidein", ...)
//          directly. The SSH-tunneled path is exercised by the
//          factory's SSH tests; this one focuses on the
//          matcher→pressure→glidein chain.
//
//  4. one Group, one Factory, one Entry — wired via StaticBindings
//     and StaticUserPools.
//
//  5. one user job (a /bin/sleep 5) submitted to the user pool's
//     schedd via the Go library.
//
// Success: the user job reaches JobStatus=4 (Completed) within the
// timeout and its LastRemoteHost references the glidein resource
// name we asked for.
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
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/bbockelm/cedar/commands"
	htcondor "github.com/bbockelm/golang-htcondor"
	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/factory/agent"
	"github.com/bbockelm/htgoose/internal/groups"
	"github.com/bbockelm/htgoose/internal/pressure"
)

// TestControlLoop_E2E is the bookend test for the whole stack: an
// idle user-pool job kicks off a glidein via the control loop, the
// glidein lands and advertises back, and the user pool's negotiator
// completes the job on the glidein.
func TestControlLoop_E2E(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("integration test runs on linux only")
	}
	for _, bin := range []string{
		"condor_master", "condor_token_create", "condor_store_cred",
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

	// User pool: schedd + negotiator + collector. ALLOW patterns
	// extended to accept the test user's TOKEN-authed submitter
	// identity for QMGMT submits, plus the glidein identity for
	// advertise + execute. HTCondor wires NEGOTIATOR perms off the
	// in-pool config automatically — we don't need to whitelist it.
	userPool := startMiniCondor(t, "user", "htgoose.user",
		fmt.Sprintf(`DAEMON_LIST = MASTER, COLLECTOR, SCHEDD, NEGOTIATOR

# Accept TOKEN-authed identities from the test process (submitter)
# and from the glidein (advertise + start the daemon session).
ALLOW_WRITE = $(ALLOW_WRITE) %[1]s@htgoose.user %[1]s@htgoose.user/*
ALLOW_DAEMON = $(ALLOW_DAEMON) %[1]s@htgoose.user %[1]s@htgoose.user/*

# Tight cycles so the test doesn't have to wait minutes for the
# schedd's submitter ad / negotiator's match cycle.
SCHEDD_INTERVAL = 5
NEGOTIATOR_INTERVAL = 5
`, currentUser()),
		libexec, sbin)

	sitePool := startMiniCondor(t, "site", "htgoose.site",
		fmt.Sprintf(`DAEMON_LIST = MASTER, COLLECTOR, SCHEDD, NEGOTIATOR, STARTD

NUM_CPUS = 4
MEMORY = 4096
SLOT_TYPE_1 = cpus=100%%,disk=100%%,swap=100%%
SLOT_TYPE_1_PARTITIONABLE = TRUE
NUM_SLOTS = 1
NUM_SLOTS_TYPE_1 = 1

START = TRUE
SUSPEND = FALSE
PREEMPT = FALSE
KILL = FALSE

QUEUE_SUPER_USERS = $(USER)
NEGOTIATOR_INTERVAL = 5

ALLOW_WRITE = $(ALLOW_WRITE) %[1]s@htgoose.site %[1]s@htgoose.site/*
ALLOW_DAEMON = $(ALLOW_DAEMON) %[1]s@htgoose.site %[1]s@htgoose.site/*
`, currentUser()),
		libexec, sbin)

	if !awaitSiteScheddReady(t, sitePool, 30*time.Second) {
		t.Fatalf("site schedd never registered\n%s",
			dumpLogs(sitePool.LogDir()))
	}
	if !awaitSiteScheddReady(t, userPool, 30*time.Second) {
		t.Fatalf("user schedd never registered\n%s",
			dumpLogs(userPool.LogDir()))
	}

	// Tokens.
	glideinToken := userPool.MintToken(t, "glidein@htgoose.user",
		"READ", "WRITE", "DAEMON", "ADVERTISE_STARTD")
	siteSubmitToken := sitePool.MintToken(t,
		currentUser()+"@htgoose.site",
		"READ", "WRITE", "DAEMON")
	userSubmitToken := userPool.MintToken(t,
		currentUser()+"@htgoose.user",
		"READ", "WRITE", "DAEMON")

	// Build the htgoose-remote-agent binary so the in-process
	// dispatcher can hand its path to the glidein. (os.Executable()
	// under `go test` is the test binary, which has no glidein
	// subcommand.)
	agentBin := filepath.Join(t.TempDir(), "htgoose-remote-agent")
	build := exec.Command("go", "build", "-o", agentBin,
		"./cmd/htgoose-remote-agent")
	build.Dir = projectRoot(t)
	if out, berr := build.CombinedOutput(); berr != nil {
		t.Fatalf("build htgoose-remote-agent: %v\n%s", berr, string(out))
	}

	// Submit the user job to the user-pool schedd.
	t.Setenv("CONDOR_CONFIG", userPool.ConfigPath)
	t.Setenv("_CONDOR_CONDOR_CONFIG", userPool.ConfigPath)
	htcondor.ReloadDefaultConfig()
	userScheddAddr := locateScheddViaCollector(t, userPool, userSubmitToken)
	jobClusterID := submitUserJob(t, userScheddAddr,
		userSubmitToken, userPool.TrustDomain)
	t.Logf("user job cluster %d queued on user-pool schedd", jobClusterID)

	// Configure the control loop. One group, one factory, one entry.
	group := &groups.Group{
		ID: "g-e2e", Name: "g-e2e", Enabled: true,
		// match anything
	}
	entry := groups.FactoryEntry{
		ID: "e-e2e", Name: "e-e2e",
		Site:     "TestSite",
		CPUs:     2,
		MemoryMB: 1024,
		DiskMB:   2048,
		Arch:     "X86_64",
		OpSys:    "LINUX",
		Enabled:  true,
	}
	factoryRec := groups.Factory{
		ID: "f-e2e", Name: "f-e2e",
		Entries: []groups.FactoryEntry{entry},
	}
	group.Factories = []groups.Factory{factoryRec}

	stubStore := &e2eStubStore{groups: []*groups.Group{group}}
	pressureSource := &userPoolPressureSource{
		ScheddAddr:  userScheddAddr,
		ReadToken:   userSubmitToken,
		TrustDomain: userPool.TrustDomain,
	}
	dispatcher := &inProcessDispatcher{
		AgentBinary:         agentBin,
		CondorTarball:       tarballPath,
		CondorTarballSha256: tarballSha,
		// site pool sits behind CONDOR_CONFIG=userPool.ConfigPath,
		// so the submit_glidein action's golang-htcondor wiring needs
		// the site coordinates via the payload (it doesn't fall back
		// to CONDOR_CONFIG for the schedd).
	}
	bindings := &groups.StaticBindings{M: map[string]groups.EntryBinding{
		entry.ID: {
			EntryID:             entry.ID,
			TargetID:            "t-e2e",
			ClientID:            "c-e2e",
			SitePoolCollector:   sitePool.CollectorAddr,
			SitePoolTrustDomain: sitePool.TrustDomain,
			SitePoolToken:       siteSubmitToken,
			CondorTarball:       tarballPath,
			CondorTarballSha256: tarballSha,
		},
	}}
	userPools := &groups.StaticUserPools{M: map[string]groups.GroupUserPool{
		group.ID: {
			GroupID:     group.ID,
			Collector:   userPool.CollectorAddr,
			TrustDomain: userPool.TrustDomain,
			Token:       glideinToken,
		},
	}}

	loop := &groups.ControlLoop{
		Store:      stubStore,
		Matcher:    pressureSource,
		Controller: pressure.NewController(),
		Dispatcher: dispatcher,
		Bindings:   bindings,
		UserPools:  userPools,
		Options: groups.ControlLoopOptions{
			Limits: pressure.Limits{
				MaxRunningGlideinsPerEntry: 4,
				MaxIdleGlideinsPerEntry:    4,
				RampUpAttenuation:          1, // ask the whole deficit
			},
			LogEachAsk: true,
		},
		Logger: zerolog.New(zerolog.NewTestWriter(t)).
			With().Timestamp().Logger(),
	}

	// Pre-flight: confirm the matcher actually sees the queued job
	// before we ask the loop to act on it. Catches "schedd hasn't
	// processed the submit yet" race separately from "loop made the
	// wrong decision".
	preCtx, preCancel := context.WithTimeout(context.Background(),
		30*time.Second)
	defer preCancel()
	var initialReport *groups.PressureReport
	for {
		r, derr := pressureSource.Discover(preCtx, group)
		if derr == nil && r.JobsTotal > 0 {
			initialReport = r
			break
		}
		select {
		case <-preCtx.Done():
			t.Fatalf("matcher never saw the queued job: last=%v err=%v",
				r, derr)
		case <-time.After(500 * time.Millisecond):
		}
	}
	t.Logf("matcher sees %d idle job(s) before tick", initialReport.JobsTotal)

	// Tick synchronously — the loop's dispatcher blocks until the
	// glidein reaches Running (or fails), so this returns ~30s in.
	tickCtx, tickCancel := context.WithTimeout(context.Background(),
		3*time.Minute)
	defer tickCancel()
	tickStart := time.Now()
	if err := loop.Tick(tickCtx); err != nil {
		t.Fatalf("loop.Tick: %v\n--- site logs ---\n%s\n--- user logs ---\n%s",
			err,
			dumpLogs(sitePool.LogDir()),
			dumpLogs(userPool.LogDir()))
	}
	t.Logf("loop.Tick returned after %s", time.Since(tickStart).Round(time.Second))

	// Now wait for the user-pool negotiator to match the (still-idle)
	// job to the glidein's startd ad.
	jobCtx, jobCancel := context.WithTimeout(context.Background(),
		3*time.Minute)
	defer jobCancel()
	if err := awaitJobCompletion(jobCtx, t, userScheddAddr,
		userSubmitToken, userPool.TrustDomain, jobClusterID); err != nil {
		t.Fatalf("user job did not complete: %v\n--- site logs ---\n%s\n--- user logs ---\n%s",
			err,
			dumpLogs(sitePool.LogDir()),
			dumpLogs(userPool.LogDir()))
	}
	t.Logf("user job %d completed on a glidein slot 🎉", jobClusterID)
}

// --- Helpers ---------------------------------------------------------

// e2eStubStore is a ControlStore impl with a fixed group list.
type e2eStubStore struct {
	groups []*groups.Group
}

func (s *e2eStubStore) ListGroupsForLoop(_ context.Context) ([]*groups.Group, error) {
	return s.groups, nil
}
func (s *e2eStubStore) GetGroupFactories(_ context.Context, gid string) ([]groups.Factory, error) {
	for _, g := range s.groups {
		if g.ID == gid {
			return g.Factories, nil
		}
	}
	return nil, nil
}

// userPoolPressureSource implements groups.PressureSource by
// querying the user pool's schedd directly. Bypasses
// groups.Matcher's settings/auth infrastructure — keeps the e2e
// test focused on the loop.
type userPoolPressureSource struct {
	ScheddAddr  string
	ReadToken   string
	TrustDomain string
}

func (p *userPoolPressureSource) Discover(ctx context.Context,
	g *groups.Group) (*groups.PressureReport, error) {
	secCfg, err := htcondor.NewClientSecurityConfig(ctx,
		p.ReadToken, p.TrustDomain,
		commands.QUERY_JOB_ADS, "CLIENT", nil)
	if err != nil {
		return nil, fmt.Errorf("build security config: %w", err)
	}
	qctx := htcondor.WithSecurityConfig(ctx, secCfg)
	s := htcondor.NewSchedd("user-schedd", p.ScheddAddr)
	constraint := g.JobConstraint
	if constraint == "" {
		constraint = "true"
	}
	ads, err := s.Query(qctx, constraint, []string{
		"ClusterId", "ProcId", "Owner", "JobStatus",
		"RequestCpus", "RequestMemory", "RequestDisk",
	})
	if err != nil {
		return nil, fmt.Errorf("query schedd: %w", err)
	}
	report := &groups.PressureReport{
		GroupID:        g.ID,
		GroupName:      g.Name,
		GeneratedAt:    time.Now().UTC(),
		JobsTotal:      len(ads),
		JobsByCPUs:     map[int]int{},
		JobsByMemoryGB: map[int]int{},
	}
	for _, ad := range ads {
		js := scheddJobAdToSummary(ad)
		report.Jobs = append(report.Jobs, js)
		report.JobsByCPUs[js.RequestCPUs]++
	}
	return report, nil
}

func scheddJobAdToSummary(ad *classad.ClassAd) groups.JobSummary {
	cluster, _ := ad.EvaluateAttrInt("ClusterId")
	proc, _ := ad.EvaluateAttrInt("ProcId")
	status, _ := ad.EvaluateAttrInt("JobStatus")
	cpus, _ := ad.EvaluateAttrInt("RequestCpus")
	mem, _ := ad.EvaluateAttrInt("RequestMemory")
	if cpus == 0 {
		cpus = 1
	}
	if mem == 0 {
		mem = 128
	}
	return groups.JobSummary{
		ClusterID:   int(cluster),
		ProcID:      int(proc),
		JobStatus:   int(status),
		RequestCPUs: int(cpus),
		RequestMem:  int(mem),
	}
}

// inProcessDispatcher implements groups.Dispatcher by calling
// agent.DispatchAction("submit_glidein", ...) directly. Production
// would write to factory_tasks instead.
type inProcessDispatcher struct {
	AgentBinary         string
	CondorTarball       string
	CondorTarballSha256 string
}

func (d *inProcessDispatcher) Dispatch(ctx context.Context,
	req groups.GlideinRequest) error {
	// The production worker pool stamps the agent's client_id onto
	// ctx via agent.WithAgentTag; submit_glidein reads it and uses
	// the tag-based GlideinTracker query path. The e2e bypasses the
	// worker pool, so we stamp a stable test tag here to exercise
	// the tagged path rather than the OR-chain fallback.
	ctx = agent.WithAgentTag(ctx, "e2e-agent")
	payload := map[string]any{
		"batch_system": "htcondor",

		"site_pool_collector":    req.Binding.SitePoolCollector,
		"site_pool_trust_domain": req.Binding.SitePoolTrustDomain,
		"site_pool_token":        req.Binding.SitePoolToken,

		"user_pool_collector":    req.GroupPool.Collector,
		"user_pool_trust_domain": req.GroupPool.TrustDomain,
		"user_pool_token":        req.GroupPool.Token,

		"glidein_site":          req.Entry.Site,
		"glidein_resource_name": req.ResourceName,

		"condor_tarball":        d.CondorTarball,
		"condor_tarball_sha256": d.CondorTarballSha256,

		"cpus":      req.Shape.CPUs,
		"memory_mb": req.Shape.MemoryMB,
		"disk_mb":   req.Entry.DiskMB,

		"poll_interval_seconds": 2,
		// Generous in-glidein timeout so a slow startd benchmark on
		// loaded CI doesn't fail the action while the glidein is
		// still ramping up. Beyond this point we'd rather the
		// caller's context kill us.
		"timeout_seconds": 240,

		"agent_binary_path": d.AgentBinary,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	result := agent.DispatchAction(ctx, "submit_glidein", body)
	if !result.OK {
		return fmt.Errorf("submit_glidein: %s", result.Error)
	}
	return nil
}

// locateScheddViaCollector returns the schedd's MyAddress by
// asking the pool's collector. The token authenticates the lookup;
// for our test pools any READ-bearing token works.
func locateScheddViaCollector(t *testing.T, mc *miniCondor, token string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	secCfg, err := htcondor.NewClientSecurityConfig(ctx, token,
		mc.TrustDomain, commands.QUERY_STARTD_ADS, "CLIENT", nil)
	if err != nil {
		t.Fatalf("[%s] sec cfg: %v", mc.Name, err)
	}
	qctx := htcondor.WithSecurityConfig(ctx, secCfg)
	coll := htcondor.NewCollector(mc.CollectorAddr)
	loc, err := coll.LocateDaemon(qctx, "Schedd", "")
	if err != nil {
		t.Fatalf("[%s] locate schedd: %v", mc.Name, err)
	}
	return loc.Address
}

// submitUserJob queues a /bin/sleep job via Schedd.Submit. Returns
// the cluster id. The job's resource requests deliberately fit
// within the entry's 2-cpu / 1 GB shape used by the loop.
func submitUserJob(t *testing.T, scheddAddr, token, trustDomain string) int {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	secCfg, err := htcondor.NewClientSecurityConfig(ctx, token, trustDomain,
		commands.QMGMT_READ_CMD, "CLIENT", nil)
	if err != nil {
		t.Fatalf("user submit sec cfg: %v", err)
	}
	qctx := htcondor.WithSecurityConfig(ctx, secCfg)
	s := htcondor.NewSchedd("user-schedd", scheddAddr)

	// /bin/sleep is on every reasonable Linux; we ask the schedd to
	// run it without transferring the executable. 5 seconds is long
	// enough to give the negotiator a real cycle to act on.
	wd := t.TempDir()
	body := strings.Join([]string{
		"executable = /bin/sleep",
		"transfer_executable = false",
		`arguments = "5"`,
		"universe = vanilla",
		"output = " + filepath.Join(wd, "$(Cluster).$(Process).out"),
		"error = " + filepath.Join(wd, "$(Cluster).$(Process).err"),
		"log = " + filepath.Join(wd, "$(Cluster).$(Process).log"),
		// Size the job to exactly fill one glidein of the entry's
		// shape (2 cpu / 1 GB) so the controller's demand-to-glidein
		// math quantizes cleanly to 1 — fractional demand would
		// floor to 0 and the loop would idle while waiting for
		// leftovers to roll over.
		"request_cpus = 2",
		"request_memory = 512",
		"request_disk = 512",
		"should_transfer_files = NO",
		"queue 1",
	}, "\n") + "\n"
	clusterStr, err := s.Submit(qctx, body)
	if err != nil {
		t.Fatalf("user schedd submit: %v", err)
	}
	cluster, _ := strconv.Atoi(strings.TrimSpace(clusterStr))

	// Poke the schedd so its submitter ad lands at the collector
	// faster than SCHEDD_INTERVAL. Reuse the authenticated context
	// — Reschedule otherwise falls back to CONDOR_CONFIG defaults
	// and ends up trying PASSWORD auth.
	rctx, rcancel := context.WithTimeout(qctx, 10*time.Second)
	defer rcancel()
	_ = s.RescheduleWithOptions(rctx,
		&htcondor.RescheduleOptions{Force: true})
	return cluster
}

// TestControlLoop_E2E_MultiGlidein stresses the parallel control
// loop + bulk glidein tracker: submit N user jobs, tick once, expect
// the loop to fan out N glideins concurrently and the tracker to
// collapse their status polls.
//
// Success criterion: every user job reaches JobStatus=4 within
// the timeout. We deliberately don't reach inside the action to
// assert bulk-query counts here — the tracker unit test does
// that; the e2e proves the *integration* delivers.
func TestControlLoop_E2E_MultiGlidein(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("integration test runs on linux only")
	}
	for _, bin := range []string{
		"condor_master", "condor_token_create", "condor_store_cred",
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

	userPool := startMiniCondor(t, "user", "htgoose.user",
		fmt.Sprintf(`DAEMON_LIST = MASTER, COLLECTOR, SCHEDD, NEGOTIATOR

ALLOW_WRITE = $(ALLOW_WRITE) %[1]s@htgoose.user %[1]s@htgoose.user/*
ALLOW_DAEMON = $(ALLOW_DAEMON) %[1]s@htgoose.user %[1]s@htgoose.user/*

SCHEDD_INTERVAL = 5
NEGOTIATOR_INTERVAL = 5
`, currentUser()),
		libexec, sbin)

	// Big enough to host N glideins of 2 cpus each.
	sitePool := startMiniCondor(t, "site", "htgoose.site",
		fmt.Sprintf(`DAEMON_LIST = MASTER, COLLECTOR, SCHEDD, NEGOTIATOR, STARTD

NUM_CPUS = 8
MEMORY = 8192
SLOT_TYPE_1 = cpus=100%%,disk=100%%,swap=100%%
SLOT_TYPE_1_PARTITIONABLE = TRUE
NUM_SLOTS = 1
NUM_SLOTS_TYPE_1 = 1

START = TRUE
SUSPEND = FALSE
PREEMPT = FALSE
KILL = FALSE

QUEUE_SUPER_USERS = $(USER)
NEGOTIATOR_INTERVAL = 5

ALLOW_WRITE = $(ALLOW_WRITE) %[1]s@htgoose.site %[1]s@htgoose.site/*
ALLOW_DAEMON = $(ALLOW_DAEMON) %[1]s@htgoose.site %[1]s@htgoose.site/*
`, currentUser()),
		libexec, sbin)

	if !awaitSiteScheddReady(t, sitePool, 30*time.Second) {
		t.Fatalf("site schedd never registered\n%s",
			dumpLogs(sitePool.LogDir()))
	}
	if !awaitSiteScheddReady(t, userPool, 30*time.Second) {
		t.Fatalf("user schedd never registered\n%s",
			dumpLogs(userPool.LogDir()))
	}

	glideinToken := userPool.MintToken(t, "glidein@htgoose.user",
		"READ", "WRITE", "DAEMON", "ADVERTISE_STARTD")
	siteSubmitToken := sitePool.MintToken(t,
		currentUser()+"@htgoose.site",
		"READ", "WRITE", "DAEMON")
	userSubmitToken := userPool.MintToken(t,
		currentUser()+"@htgoose.user",
		"READ", "WRITE", "DAEMON")

	agentBin := filepath.Join(t.TempDir(), "htgoose-remote-agent")
	build := exec.Command("go", "build", "-o", agentBin,
		"./cmd/htgoose-remote-agent")
	build.Dir = projectRoot(t)
	if out, berr := build.CombinedOutput(); berr != nil {
		t.Fatalf("build htgoose-remote-agent: %v\n%s", berr, string(out))
	}

	t.Setenv("CONDOR_CONFIG", userPool.ConfigPath)
	t.Setenv("_CONDOR_CONDOR_CONFIG", userPool.ConfigPath)
	htcondor.ReloadDefaultConfig()
	userScheddAddr := locateScheddViaCollector(t, userPool, userSubmitToken)

	// Submit N jobs.
	const N = 3
	clusterIDs := make([]int, 0, N)
	for i := 0; i < N; i++ {
		c := submitUserJob(t, userScheddAddr,
			userSubmitToken, userPool.TrustDomain)
		clusterIDs = append(clusterIDs, c)
	}
	t.Logf("queued %d user jobs: %v", N, clusterIDs)

	// One group, one entry. The pressure controller will see N
	// matched idle jobs, demand=N glideins, ramp=1, ask=N.
	group := &groups.Group{ID: "g-multi", Name: "g-multi", Enabled: true}
	entry := groups.FactoryEntry{
		ID: "e-multi", Name: "e-multi",
		Site: "TestSite", CPUs: 2, MemoryMB: 1024, DiskMB: 2048,
		Arch: "X86_64", OpSys: "LINUX", Enabled: true,
	}
	group.Factories = []groups.Factory{{ID: "f", Entries: []groups.FactoryEntry{entry}}}

	stubStore := &e2eStubStore{groups: []*groups.Group{group}}
	pressureSource := &userPoolPressureSource{
		ScheddAddr:  userScheddAddr,
		ReadToken:   userSubmitToken,
		TrustDomain: userPool.TrustDomain,
	}
	dispatcher := &inProcessDispatcher{
		AgentBinary:         agentBin,
		CondorTarball:       tarballPath,
		CondorTarballSha256: tarballSha,
	}
	bindings := &groups.StaticBindings{M: map[string]groups.EntryBinding{
		entry.ID: {
			EntryID:             entry.ID,
			TargetID:            "t-multi", ClientID: "c-multi",
			SitePoolCollector:   sitePool.CollectorAddr,
			SitePoolTrustDomain: sitePool.TrustDomain,
			SitePoolToken:       siteSubmitToken,
			CondorTarball:       tarballPath,
			CondorTarballSha256: tarballSha,
		},
	}}
	userPools := &groups.StaticUserPools{M: map[string]groups.GroupUserPool{
		group.ID: {GroupID: group.ID,
			Collector:   userPool.CollectorAddr,
			TrustDomain: userPool.TrustDomain,
			Token:       glideinToken,
		},
	}}

	loop := &groups.ControlLoop{
		Store:      stubStore,
		Matcher:    pressureSource,
		Controller: pressure.NewController(),
		Dispatcher: dispatcher,
		Bindings:   bindings,
		UserPools:  userPools,
		Options: groups.ControlLoopOptions{
			Limits: pressure.Limits{
				MaxRunningGlideinsPerEntry: N + 2,
				MaxIdleGlideinsPerEntry:    N + 2,
				RampUpAttenuation:          1,
			},
			GroupConcurrency:         2,
			EntryDispatchConcurrency: N, // dispatch all N glideins in parallel
			LogEachAsk:               true,
		},
		Logger: zerolog.New(zerolog.NewTestWriter(t)).
			With().Timestamp().Logger(),
	}

	// Wait for matcher to see all N jobs.
	preCtx, preCancel := context.WithTimeout(context.Background(),
		30*time.Second)
	defer preCancel()
	for {
		r, derr := pressureSource.Discover(preCtx, group)
		if derr == nil && r.JobsTotal >= N {
			break
		}
		select {
		case <-preCtx.Done():
			t.Fatalf("matcher never saw all %d jobs", N)
		case <-time.After(500 * time.Millisecond):
		}
	}

	// One tick fires all N glideins in parallel.
	tickCtx, tickCancel := context.WithTimeout(context.Background(),
		3*time.Minute)
	defer tickCancel()
	tickStart := time.Now()
	if err := loop.Tick(tickCtx); err != nil {
		t.Fatalf("Tick: %v\n--- site logs ---\n%s\n--- user logs ---\n%s",
			err,
			dumpLogs(sitePool.LogDir()),
			dumpLogs(userPool.LogDir()))
	}
	tickDur := time.Since(tickStart).Round(time.Second)
	t.Logf("Tick returned after %s (dispatched %d glideins in parallel)",
		tickDur, N)

	// Wait for all user jobs to complete.
	jobCtx, jobCancel := context.WithTimeout(context.Background(),
		3*time.Minute)
	defer jobCancel()
	var wg sync.WaitGroup
	var (
		errsMu sync.Mutex
		errs   []error
	)
	for _, cl := range clusterIDs {
		cl := cl
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := awaitJobCompletion(jobCtx, t, userScheddAddr,
				userSubmitToken, userPool.TrustDomain, cl); err != nil {
				errsMu.Lock()
				errs = append(errs,
					fmt.Errorf("cluster %d: %w", cl, err))
				errsMu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		t.Fatalf("%d user job(s) did not complete: %v\n--- site ---\n%s\n--- user ---\n%s",
			len(errs), errs,
			dumpLogs(sitePool.LogDir()),
			dumpLogs(userPool.LogDir()))
	}
	t.Logf("all %d user jobs completed on glidein slots 🎉", N)
}

// awaitJobCompletion polls the user schedd until the job's
// JobStatus == 4 (Completed) or the deadline fires.
func awaitJobCompletion(ctx context.Context, t *testing.T,
	scheddAddr, token, trustDomain string, cluster int) error {
	t.Helper()
	secCfg, err := htcondor.NewClientSecurityConfig(ctx, token, trustDomain,
		commands.QUERY_JOB_ADS, "CLIENT", nil)
	if err != nil {
		return fmt.Errorf("build security config: %w", err)
	}
	qctx := htcondor.WithSecurityConfig(ctx, secCfg)
	s := htcondor.NewSchedd("user-schedd", scheddAddr)
	constraint := fmt.Sprintf("ClusterId == %d", cluster)
	lastStatus := -1
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		ads, qerr := s.Query(qctx, constraint, []string{
			"ClusterId", "ProcId", "JobStatus", "LastRemoteHost",
			"RemoteHost",
		})
		if qerr == nil {
			if len(ads) == 0 {
				// Job has rolled off the queue — check history.
				hist, herr := s.QueryHistory(qctx, constraint, []string{
					"ClusterId", "JobStatus", "LastRemoteHost",
				})
				if herr == nil && len(hist) > 0 {
					if js, ok := hist[0].EvaluateAttrInt("JobStatus"); ok && js == 4 {
						return nil
					}
					if js, ok := hist[0].EvaluateAttrInt("JobStatus"); ok {
						return fmt.Errorf("job ended with JobStatus=%d", js)
					}
				}
			} else {
				if js, ok := ads[0].EvaluateAttrInt("JobStatus"); ok {
					if int(js) != lastStatus {
						lastStatus = int(js)
						t.Logf("user job %d: JobStatus=%d", cluster, js)
					}
					if js == 4 {
						return nil
					}
					if js == 5 {
						return fmt.Errorf("job %d entered Held state", cluster)
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("deadline; last status=%d: %w",
				lastStatus, ctx.Err())
		case <-tick.C:
		}
	}
}
