// submit_glidein action.
//
// Submits a glidein glidein job into a site's batch system. The glidein,
// once running on the site's startd, connects back to the operator's
// "user pool" collector via IDTOKEN and advertises its startd ad —
// at which point the user pool sees a slot it didn't itself manage.
//
// Wire shape:
//
//   factory → enqueue Task{kind: "submit_glidein", payload: submitGlideinPayload}
//   agent task loop → DispatchAction("submit_glidein", payload) → this fn
//
// The agent's running binary doubles as the glidein — the staged
// transfer_input_files include a copy of itself (os.Executable()).
//
// All HTCondor RPCs go through the golang-htcondor library; there is
// no shell-out to condor_submit / condor_q / condor_history. The
// schedd's address is resolved by locating it via the site pool's
// collector with the supplied IDTOKEN.
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bbockelm/cedar/commands"
	htcondor "github.com/bbockelm/golang-htcondor"

	"github.com/bbockelm/htgoose/internal/glidein"
	"github.com/bbockelm/htgoose/internal/schedrl"
)

// submitGlideinPayload is the factory-side schema for one glidein
// submission. Two host coordinates live here: the *site* (where the
// glidein job goes — the schedd we submit to) and the *user pool*
// (where the glidein advertises back).
type submitGlideinPayload struct {
	// --- site coordinates (where the glidein job is queued) ---
	BatchSystem string `json:"batch_system"` // "htcondor" supported
	Queue       string `json:"queue,omitempty"`

	// SitePoolCollector locates the site schedd. The agent queries
	// this collector for a Schedd ad and uses its MyAddress. Required
	// unless SiteScheddAddress is set directly.
	SitePoolCollector string `json:"site_pool_collector,omitempty"`
	// SiteScheddName optionally narrows the schedd lookup (Name ==
	// SiteScheddName). Empty matches the first ad — fine in the
	// common single-schedd-per-pool case.
	SiteScheddName string `json:"site_schedd_name,omitempty"`
	// SiteScheddAddress lets the caller bypass collector lookup and
	// hand us a sinful string directly. Mostly an escape hatch for
	// out-of-band discovery.
	SiteScheddAddress string `json:"site_schedd_address,omitempty"`
	// SitePoolToken authenticates the agent to the site schedd for
	// QMGMT_WRITE_CMD (submit) and to the site collector for
	// LocateDaemon. Needs READ + WRITE in the schedd's ALLOW lists.
	SitePoolToken string `json:"site_pool_token"`
	// SitePoolTrustDomain is the iss of the SitePoolToken; cedar uses
	// this as the peer name when negotiating auth. Empty falls back
	// to SiteScheddAddress / SitePoolCollector for SSL hostname
	// verification (rare on TOKEN-auth pools).
	SitePoolTrustDomain string `json:"site_pool_trust_domain,omitempty"`

	// --- user pool (the glidein's CONDOR_HOST + token) ---
	UserPoolCollector   string `json:"user_pool_collector"`
	UserPoolToken       string `json:"user_pool_token"`
	UserPoolTrustDomain string `json:"user_pool_trust_domain,omitempty"`

	// --- glidein knobs ---
	GlideinSite         string `json:"glidein_site"`
	GlideinResourceName string `json:"glidein_resource_name"`

	// --- HTCondor tarball ---
	CondorTarball       string `json:"condor_tarball"`
	CondorTarballSha256 string `json:"condor_tarball_sha256"`

	// --- optional customization bundle ---
	// CustomizationBundle is the URL or path of a gzipped tar the
	// glidein unpacks alongside the condor install. Supported
	// entries: `condor_config` (appended to the condor_config),
	// `validate.sh` (run at startup; stdout/stderr tee'd to the
	// glidein log), `files/` (made available). Empty → skip the
	// customization step entirely.
	CustomizationBundle       string `json:"customization_bundle,omitempty"`
	CustomizationBundleSha256 string `json:"customization_bundle_sha256,omitempty"`

	// --- glidein resource shape ---
	CPUs            int `json:"cpus"`
	MemoryMB        int `json:"memory_mb"`
	DiskMB          int `json:"disk_mb"`
	WalltimeSeconds int `json:"walltime_seconds"`

	// --- SLURM-only knobs (ignored by the htcondor path) ---
	// SLURMPartition is `--partition=`; empty → site default.
	SLURMPartition string `json:"slurm_partition,omitempty"`
	// SLURMAccount is `--account=`.
	SLURMAccount string `json:"slurm_account,omitempty"`
	// SLURMExtraSBatch are operator-supplied `#SBATCH` lines (e.g.
	// `--qos=normal`, `--constraint=haswell`) emitted verbatim.
	SLURMExtraSBatch []string `json:"slurm_extra_sbatch,omitempty"`
	// SLURMControllerID is a stable identifier for the slurmctld
	// instance — used to dedup GlideinTracker instances across
	// concurrent submit_glidein calls. Falls back to "slurmctld" when
	// unset (single-cluster sites). For SLURM-specific schedrl
	// gating, this also becomes the per-host key.
	SLURMControllerID string `json:"slurm_controller_id,omitempty"`

	// --- where the agent assembles submit artifacts ---
	WorkingDir string `json:"working_dir,omitempty"`

	// AgentBinaryPath overrides the glidein executable. Production
	// leaves this empty so the agent ships its own running binary
	// (os.Executable()); the integration test sets it to a
	// freshly-built htgoose-remote-agent because os.Executable()
	// under `go test` is the test binary, not a glidein.
	AgentBinaryPath string `json:"agent_binary_path,omitempty"`

	// --- polling controls ---
	PollIntervalSeconds int `json:"poll_interval_seconds,omitempty"`
	TimeoutSeconds      int `json:"timeout_seconds,omitempty"`
}

// submitGlideinResult is the JSON the agent posts back as Task.result.
type submitGlideinResult struct {
	Cluster       int            `json:"cluster"`
	Proc          int            `json:"proc"`
	SubmitCommand string         `json:"submit_command,omitempty"`
	SubmitOutput  string         `json:"submit_output,omitempty"`
	SubmitErr     string         `json:"submit_err,omitempty"`
	ScheddAddress string         `json:"schedd_address,omitempty"`
	StateLog      []statusSample `json:"state_log,omitempty"`
	FinalState    string         `json:"final_state,omitempty"`
	TimedOut      bool           `json:"timed_out,omitempty"`
	SubmitFile    string         `json:"submit_file,omitempty"`
}

func actionSubmitGlidein(ctx context.Context, raw ActionPayload) ActionResult {
	var p submitGlideinPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return ActionResult{OK: false, Error: "invalid payload: " + err.Error()}
	}
	switch p.BatchSystem {
	case "htcondor":
		return submitGlideinHTCondor(ctx, p)
	case "slurm":
		return submitGlideinSLURM(ctx, p)
	case "":
		return ActionResult{OK: false, Error: "submit_glidein: batch_system is required"}
	default:
		return ActionResult{
			OK:    false,
			Error: fmt.Sprintf("submit_glidein not yet implemented for batch_system=%q (only htcondor / slurm so far)", p.BatchSystem),
		}
	}
}

// submitGlideinHTCondor drives the HTCondor submission path:
//
//  1. Build the on-disk artifacts (submit description, shape JSON,
//     token file) via glidein.BuildHTCondorSubmit.
//  2. Locate the site schedd via the site pool's collector
//     (LocateDaemon "Schedd").
//  3. Open a QMGMT connection to the schedd with the site-pool
//     IDTOKEN and submit the description via Schedd.Submit.
//  4. Poll the schedd for JobStatus via Schedd.Query (live queue) and
//     fall back to Schedd.QueryHistory once the job leaves the queue.
//
// "Success" for this action = the schedd accepted the job AND it
// reached Running or Completed. Whether the running glidein actually
// connected back to the user pool is verified out-of-band by the
// operator (or by the integration test, which queries the user pool's
// collector directly).
func submitGlideinHTCondor(ctx context.Context, p submitGlideinPayload) ActionResult {
	res := submitGlideinResult{}

	if p.UserPoolCollector == "" {
		return ActionResult{OK: false, Error: "user_pool_collector required", Data: res}
	}
	if p.UserPoolToken == "" {
		return ActionResult{OK: false, Error: "user_pool_token required", Data: res}
	}
	// SitePoolToken is optional: when the agent is co-located with
	// the target schedd (the common SSH-mode case), cedar's FS auth
	// succeeds against the local schedd's sinful without a token.
	// SitePoolCollector / SiteScheddAddress are also optional: we
	// fall back to the same auto-discovery path submit_test uses.
	if p.CondorTarball == "" {
		return ActionResult{OK: false, Error: "condor_tarball required", Data: res}
	}
	if p.GlideinResourceName == "" {
		return ActionResult{OK: false, Error: "glidein_resource_name required", Data: res}
	}

	var err error
	exe := p.AgentBinaryPath
	if exe == "" {
		exe, err = os.Executable()
		if err != nil {
			return ActionResult{OK: false, Error: "locate self: " + err.Error(), Data: res}
		}
	}

	wd := p.WorkingDir
	if wd == "" {
		wd, err = os.MkdirTemp("", "htgoose-glidein-")
		if err != nil {
			return ActionResult{OK: false, Error: "mkdtemp: " + err.Error(), Data: res}
		}
	}

	// Shape that the glidein reads on the worker. UserPoolTrustDomain
	// is folded into GLIDEIN_EXTRA_CONFIG so the glidein's startd uses
	// the same trust domain as the user pool's collector — without
	// that, IDTOKENS silently aren't offered.
	shape := glidein.ShapeJSON{
		CollectorHost: p.UserPoolCollector,
		Site:          p.GlideinSite,
		ResourceName:  p.GlideinResourceName,
		NumCPUs:       p.CPUs,
		MemoryMB:      p.MemoryMB,
		DiskMB:        p.DiskMB,
	}
	if p.WalltimeSeconds > 0 {
		hours := p.WalltimeSeconds / 3600
		if hours < 1 {
			hours = 1
		}
		shape.AcceptJobsForHours = hours
	}
	if p.UserPoolTrustDomain != "" {
		shape.Extra = "TRUST_DOMAIN = " + p.UserPoolTrustDomain + "\n" +
			"MASTER_DAEMON_SHUTDOWN_FAST = FALSE\n"
	}

	// The agent's identity tag (its factory client_id when run by
	// the worker pool; empty in tests that call DispatchAction
	// directly) gets stamped onto the glidein's job ad as a custom
	// ClassAd attribute. The GlideinTracker uses this for its bulk
	// status queries — one constant-sized constraint covers every
	// glidein this agent has submitted, instead of an OR-chain that
	// grows with the in-flight count.
	agentTag := AgentTagFromContext(ctx)
	extra := map[string]string{}
	if agentTag != "" {
		// condor_submit's `+Foo = ...` syntax injects Foo as a
		// custom ClassAd attribute; we quote the string so it lands
		// as a string literal, not an unresolved identifier.
		extra["+"+HTCondorAgentTagAttr] = strconv.Quote(agentTag)
	}
	artifacts, err := glidein.BuildHTCondorSubmit(glidein.SubmitOptions{
		Shape:                     shape,
		AgentBinaryPath:           exe,
		Token:                     p.UserPoolToken,
		TarballTransport:          tarballTransportFor(p.CondorTarball),
		TarballURL:                p.CondorTarball, // when transport=URL
		TarballLocalPath:          p.CondorTarball, // when transport=File (the builder only reads the one matching transport)
		TarballSha256:             p.CondorTarballSha256,
		CustomizationBundleURL:    p.CustomizationBundle,
		CustomizationBundleSha256: p.CustomizationBundleSha256,
		WorkingDir:                wd,
		ExtraSubmit:               extra,
	})
	if err != nil {
		return ActionResult{OK: false, Error: "build submit: " + err.Error(), Data: res}
	}
	res.SubmitFile = artifacts.SubmitFile

	body, err := os.ReadFile(artifacts.SubmitFile)
	if err != nil {
		return ActionResult{OK: false, Error: "read submit file: " + err.Error(), Data: res}
	}

	// Build one security config and reuse it for the collector lookup
	// and the schedd connection. cedar negotiates per-command on the
	// wire — the `command` arg here only seeds the session cache key.
	peerName := p.SitePoolTrustDomain
	if peerName == "" {
		peerName = p.SitePoolCollector
	}
	secCfg, err := htcondor.NewClientSecurityConfig(
		ctx, p.SitePoolToken, peerName,
		commands.QMGMT_READ_CMD, "CLIENT", nil)
	if err != nil {
		return ActionResult{OK: false,
			Error: "build site security config: " + err.Error(), Data: res}
	}
	siteCtx := htcondor.WithSecurityConfig(ctx, secCfg)

	// All schedd RPCs for this site go through one per-address
	// schedrl.Scheduler. Concurrent submit_glidein actions targeting
	// the same site share the schedd's concurrency and rate budgets
	// — Submits serialise to SubmitConcurrency, queries fan out to
	// QueryConcurrency, etc. This is the only path that should touch
	// the underlying *htcondor.Schedd; bypassing it forfeits the
	// daemon-protection guarantees.
	gate := schedrl.Default().For(p.SitePoolCollector)

	scheddAddr := p.SiteScheddAddress
	if scheddAddr == "" && p.SitePoolCollector != "" {
		// Operator-supplied collector path: ask it where the schedd
		// is. Requires the supplied token to have READ on the
		// collector.
		coll := htcondor.NewCollector(p.SitePoolCollector)
		locCtx, locCancel := context.WithTimeout(siteCtx, 30*time.Second)
		loc, lerr := gate.LocateSchedd(locCtx, coll, p.SiteScheddName)
		locCancel()
		if lerr != nil {
			return ActionResult{OK: false,
				Error: "locate site schedd via collector " + p.SitePoolCollector + ": " + lerr.Error(),
				Data:  res}
		}
		scheddAddr = loc.Address
	}
	if scheddAddr == "" {
		// No explicit address, no collector configured: auto-
		// discover the local schedd the same way submit_test does
		// (SCHEDD_ADDRESS_FILE → condor_config_val COLLECTOR_HOST).
		// This is the desired path on a target whose ssh-agent runs
		// on the schedd host itself — the operator doesn't have to
		// know the schedd's sinful.
		addr, err := locateLocalSchedd(ctx)
		if err != nil {
			return ActionResult{OK: false,
				Error: "auto-locate site schedd: " + err.Error(),
				Data:  res}
		}
		scheddAddr = addr
	}
	res.ScheddAddress = scheddAddr
	res.SubmitCommand = "htcondor.Schedd.Submit(" + scheddAddr + ")"

	scheddName := p.SiteScheddName
	if scheddName == "" {
		scheddName = "schedd"
	}
	schedd := htcondor.NewSchedd(scheddName, scheddAddr)

	subCtx, subCancel := context.WithTimeout(siteCtx, 60*time.Second)
	clusterStr, err := gate.Submit(subCtx, schedd, string(body))
	subCancel()
	if err != nil {
		res.SubmitErr = err.Error()
		return ActionResult{OK: false,
			Error: "schedd submit: " + err.Error(), Data: res}
	}
	res.SubmitOutput = "cluster " + clusterStr

	// Best-effort poke: the schedd otherwise waits SCHEDD_INTERVAL
	// (default 300s) before pushing a fresh submitter ad to the
	// collector, which keeps the negotiator from matching the job.
	// Schedd.Reschedule rate-limits itself to one call per 5s per
	// schedd address process-wide, so even tight submit loops can
	// call this on every Submit without DoSing the schedd.
	rsCtx, rsCancel := context.WithTimeout(siteCtx, 10*time.Second)
	_ = gate.Reschedule(rsCtx, schedd)
	rsCancel()
	cluster, perr := strconv.Atoi(strings.TrimSpace(clusterStr))
	if perr != nil {
		return ActionResult{OK: false,
			Error: "parse cluster id " + strconv.Quote(clusterStr) + ": " + perr.Error(),
			Data:  res}
	}
	res.Cluster = cluster
	res.Proc = 0 // BuildHTCondorSubmit emits a single `queue` line.
	jobID := JobID{Cluster: res.Cluster, Proc: res.Proc}

	// Wait for the glidein to start running (or terminally fail) by
	// subscribing to the per-schedd GlideinTracker. The tracker
	// collapses N concurrent submit_glidein polls into ONE bulk
	// Schedd.Query per cycle. Without this, M glideins in flight
	// would forkbomb the schedd with M parallel condor_q-style
	// queries.
	timeout := time.Duration(p.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	pollEvery := time.Duration(p.PollIntervalSeconds) * time.Second
	if pollEvery <= 0 {
		pollEvery = 3 * time.Second
	}

	tracker := TrackerFor(TrackerKey{
		Address:   scheddAddr,
		TokenHash: hashToken(p.SitePoolToken),
		AgentTag:  agentTag,
	}, func() *GlideinTracker {
		t := NewGlideinTracker(schedd, gate, siteCtx, pollEvery)
		t.AgentTag = agentTag
		return t
	})
	statusCh := tracker.Register(jobID)
	defer tracker.Unregister(jobID)

	waitCtx, waitCancel := context.WithTimeout(siteCtx, timeout)
	defer waitCancel()
	for {
		select {
		case <-waitCtx.Done():
			res.TimedOut = true
			return ActionResult{OK: false,
				Error: "timed out waiting for job to start; last state: " + res.FinalState,
				Data:  res}
		case ps, ok := <-statusCh:
			if !ok {
				// Tracker closed under us — treat as terminal.
				return ActionResult{OK: false,
					Error: "tracker closed before terminal state; last: " + res.FinalState,
					Data:  res}
			}
			if ps.State == "" {
				continue
			}
			res.StateLog = append(res.StateLog,
				statusSample{At: ps.UpdatedAt, State: ps.State})
			res.FinalState = ps.State
			switch ps.State {
			case "Running", "Completed":
				return ActionResult{OK: true, Data: res}
			case "Held":
				return ActionResult{OK: false,
					Error: "job entered Held state", Data: res}
			}
		}
	}
}

// hashToken produces a short, stable fingerprint of an IDTOKEN for
// use as a tracker key. We must not put the raw token in a map
// key — both for memory hygiene and to prevent it appearing in
// debug dumps.
func hashToken(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:8])
}

// tarballTransportFor picks the right transport based on the URL/
// path shape. http(s) URLs → URL transport; everything else is a
// local file ride-along in transfer_input_files.
func tarballTransportFor(s string) glidein.TarballTransport {
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		return glidein.TarballURL
	}
	return glidein.TarballTransferFile
}

// All status-text translation now lives in glidein_tracker.go's
// statusCodeToText; submit_glidein consumes already-textual states
// from GlideinStatus.
