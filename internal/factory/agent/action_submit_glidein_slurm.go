package agent

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bbockelm/htgoose/internal/glidein"
	"github.com/bbockelm/htgoose/internal/schedrl"
)

// submitGlideinSLURM is the SLURM analogue of submitGlideinHTCondor.
// Pipeline:
//
//  1. Build the sbatch script + shape JSON + token file in
//     WorkingDir via glidein.BuildSLURMSubmit. The script
//     references the agent binary by absolute path (shared-FS
//     assumption) and embeds --wckey=<agent-tag> so the bulk
//     tracker can find the resulting job.
//  2. Run `sbatch --parsable script.sbatch` through the
//     per-controller schedrl gate. Parsable output is just the
//     job ID (or "jobid;cluster") on stdout.
//  3. Register the resulting JobID with the per-controller bulk
//     SLURMGlideinTracker. The tracker's single squeue (and on
//     fallback, sacct) call per cycle covers every in-flight
//     glidein from this agent.
//  4. Wait for the tracker to surface Running or a terminal state.
//
// SLURM has no out-of-band reschedule equivalent: slurmctld
// schedules continuously on its own (SchedulerType=sched/backfill
// or sched/builtin). We don't call anything after sbatch.
func submitGlideinSLURM(ctx context.Context, p submitGlideinPayload) ActionResult {
	res := submitGlideinResult{}

	if p.UserPoolCollector == "" {
		return ActionResult{OK: false, Error: "user_pool_collector required", Data: res}
	}
	if p.UserPoolToken == "" {
		return ActionResult{OK: false, Error: "user_pool_token required", Data: res}
	}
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

	// The agent's identity tag (its factory client_id when run
	// from the worker pool; empty in raw-DispatchAction tests) is
	// the SLURM WCKey. Tracker uses it for bulk squeue/sacct.
	agentTag := AgentTagFromContext(ctx)

	artifacts, err := glidein.BuildSLURMSubmit(glidein.SLURMSubmitOptions{
		Shape:               shape,
		AgentBinaryPath:     exe,
		Token:               p.UserPoolToken,
		CondorTarball:       p.CondorTarball,
		CondorTarballSha256: p.CondorTarballSha256,
		WorkingDir:          wd,
		JobName:             p.GlideinResourceName,
		Partition:           p.SLURMPartition,
		Account:             p.SLURMAccount,
		CPUsPerTask:         p.CPUs,
		MemoryMB:            p.MemoryMB,
		WalltimeSeconds:     p.WalltimeSeconds,
		WCKey:               agentTag,
		ExtraSBatch:         p.SLURMExtraSBatch,
	})
	if err != nil {
		return ActionResult{OK: false, Error: "build sbatch: " + err.Error(), Data: res}
	}
	res.SubmitFile = artifacts.SBatchScript

	// Routes sbatch / squeue / sacct through the same per-host
	// gate. Controller ID is the dedup key; falls back to a
	// constant when the operator hasn't named the cluster, which
	// is fine for the single-cluster case (everything ends up in
	// the same Scheduler).
	controller := p.SLURMControllerID
	if controller == "" {
		controller = "slurmctld"
	}
	gate := schedrl.Default().For("slurm://" + controller)

	// sbatch: write-gate (slurmctld serialises submits internally).
	submitBin := "sbatch"
	res.SubmitCommand = submitBin + " --parsable " + artifacts.SBatchScript

	var sbatchOut, sbatchErr string
	submitFn := func(ctx context.Context) error {
		subCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(subCtx, submitBin, "--parsable",
			artifacts.SBatchScript)
		// Slurm honours the env when picking config; preserve it.
		cmd.Env = os.Environ()
		stdout, runErr := cmd.Output()
		sbatchOut = string(stdout)
		if ee, ok := runErr.(*exec.ExitError); ok {
			sbatchErr = string(ee.Stderr)
		}
		return runErr
	}
	if err := gate.DoSubmit(ctx, submitFn); err != nil {
		res.SubmitOutput = sbatchOut
		res.SubmitErr = sbatchErr + err.Error()
		return ActionResult{OK: false,
			Error: "sbatch: " + err.Error() + " " + strings.TrimSpace(sbatchErr),
			Data:  res}
	}
	res.SubmitOutput = sbatchOut

	jobID, perr := parseSBatchJobID(sbatchOut)
	if perr != nil {
		return ActionResult{OK: false,
			Error: "parse sbatch output: " + perr.Error() + " (raw: " + strings.TrimSpace(sbatchOut) + ")",
			Data:  res}
	}
	res.Cluster, _ = strconv.Atoi(jobID) // best effort: array form leaves Cluster=0

	// One shared tracker per (controller, wckey). Lazy-create on
	// first use so multiple concurrent submit_glideins cooperate on
	// a single squeue call.
	pollEvery := time.Duration(p.PollIntervalSeconds) * time.Second
	if pollEvery <= 0 {
		pollEvery = 3 * time.Second
	}
	tracker := SLURMTrackerFor(SLURMTrackerKey{
		Controller: controller,
		WCKey:      agentTag,
	}, func() *SLURMGlideinTracker {
		return NewSLURMGlideinTracker(agentTag, gate, pollEvery)
	})
	statusCh := tracker.Register(jobID)
	defer tracker.Unregister(jobID)

	timeout := time.Duration(p.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	waitCtx, waitCancel := context.WithTimeout(ctx, timeout)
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
			case "Failed", "Held", "Removed":
				return ActionResult{OK: false,
					Error: "job entered terminal failure state " + ps.State,
					Data:  res}
			}
		}
	}
}

// sbatchParsableRE matches the --parsable form: "<jobid>" or
// "<jobid>;<cluster>". The cluster suffix appears when SLURM is
// federated; we only care about the JobID.
var sbatchParsableRE = regexp.MustCompile(`^([0-9]+)(?:_[0-9]+)?(?:;.*)?$`)

// sbatchFreeTextRE catches the non-parsable form, in case sbatch
// drops --parsable support or the operator's site has it disabled:
// "Submitted batch job <N>".
var sbatchFreeTextRE = regexp.MustCompile(`Submitted batch job ([0-9]+)`)

// parseSBatchJobID extracts the JobID from sbatch stdout. The
// --parsable form is the primary path; the freetext form is the
// fallback. Returns the JobID string suitable for sacct/squeue
// (array-element form preserved if present).
func parseSBatchJobID(out string) (string, error) {
	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if m := sbatchParsableRE.FindStringSubmatch(line); m != nil {
			return line, nil // keep array form e.g. "123_4" intact
		}
		if m := sbatchFreeTextRE.FindStringSubmatch(line); m != nil {
			return m[1], nil
		}
	}
	return "", fmt.Errorf("no job id in sbatch output")
}
