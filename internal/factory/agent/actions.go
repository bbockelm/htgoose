// Agent action registry.
//
// Mirrors the probe registry shape: a fixed, named set of operations
// the factory can ask an agent to perform. The factory enqueues a
// Task with a recognized kind; the agent's poll loop claims it,
// dispatches to the registered handler, and POSTs the result.
//
// The factory cannot ask the agent to run anything that isn't in
// this registry — no general "exec arbitrary command" path. Each
// handler is plain Go code defining exactly which binaries it runs
// (sbatch, squeue, sacct, etc.).
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bbockelm/cedar/commands"
	htcondor "github.com/bbockelm/golang-htcondor"
)

// ActionPayload is the JSON the factory hands to a handler.
type ActionPayload = json.RawMessage

// ActionResult is the JSON the agent posts back as a Task.result.
// Per-kind fields live under Data; OK/Error are the universal status
// surface that the UI reads.
type ActionResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	Data  any    `json:"data,omitempty"`
}

type actionFn func(ctx context.Context, payload ActionPayload) ActionResult

var actions = map[string]actionFn{}

func registerAction(name string, fn actionFn) {
	actions[name] = fn
}

// ActionNames returns the sorted list of registered action kinds.
func ActionNames() []string {
	out := make([]string, 0, len(actions))
	for k := range actions {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1] > out[j]; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// DispatchAction looks up name in the registry and runs it. Returns a
// failed ActionResult if the kind is unknown.
func DispatchAction(ctx context.Context, name string, payload ActionPayload) ActionResult {
	fn, ok := actions[name]
	if !ok {
		return ActionResult{OK: false, Error: "unknown action kind: " + name}
	}
	return fn(ctx, payload)
}

// ---- submit_test ------------------------------------------------------

func init() {
	registerAction("submit_test", actionSubmitTest)
	registerAction("submit_glidein", actionSubmitGlidein)
	registerAction("run_probe", actionRunProbe)
}

// submitTestPayload is the factory-side schema for a submit_test task.
// The fields mirror the relevant TargetShape columns; the agent does
// not need to know about the rest of the shape.
type submitTestPayload struct {
	ShapeID         string   `json:"shape_id"`
	ShapeName       string   `json:"shape_name"`
	BatchSystem     string   `json:"batch_system"`
	SubmitCommand   string   `json:"submit_command"`
	Queue           string   `json:"queue"`
	Account         string   `json:"account"`
	CPUs            int      `json:"cpus"`
	MemoryMB        int      `json:"memory_mb"`
	WalltimeSeconds int      `json:"walltime_seconds"`
	WorkingDir      string   `json:"working_dir"`
	SubmitArgs      []string `json:"submit_args"`
	// PollInterval and Timeout cap how long the agent watches the job
	// before giving up. Zero means use defaults.
	PollIntervalSeconds int `json:"poll_interval_seconds"`
	TimeoutSeconds      int `json:"timeout_seconds"`
}

// submitTestResult is the agent-side schema returned in Task.result.
type submitTestResult struct {
	BatchSystem    string `json:"batch_system"`
	JobID          string `json:"job_id"`
	SubmitCommand  string `json:"submit_command"`
	SubmitStdout   string `json:"submit_stdout,omitempty"`
	SubmitStderr   string `json:"submit_stderr,omitempty"`
	Script         string `json:"script"`
	ScriptPath     string `json:"script_path"`
	FinalState     string `json:"final_state,omitempty"`
	FinalExitCode  string `json:"final_exit_code,omitempty"`
	Elapsed        string `json:"elapsed,omitempty"`
	QueriedAtFinal string `json:"queried_at_final,omitempty"`
	TimedOut       bool   `json:"timed_out,omitempty"`
	StatusLog      []statusSample `json:"status_log,omitempty"`
}

type statusSample struct {
	At    time.Time `json:"at"`
	State string    `json:"state"`
}

func actionSubmitTest(ctx context.Context, raw ActionPayload) ActionResult {
	var p submitTestPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return ActionResult{OK: false, Error: "invalid payload: " + err.Error()}
	}
	switch p.BatchSystem {
	case "slurm":
		return submitTestSlurm(ctx, p)
	case "htcondor":
		return submitTestHTCondor(ctx, p)
	case "":
		return ActionResult{OK: false, Error: "shape has no batch_system set"}
	default:
		return ActionResult{
			OK: false,
			Error: fmt.Sprintf("submit_test not yet implemented for batch_system=%q",
				p.BatchSystem),
		}
	}
}

// submitTestHTCondor exercises the local HTCondor schedd end-to-
// end without shelling out: we use the embedded golang-htcondor
// library (same path action_submit_glidein.go takes) to locate
// the local schedd via its collector, submit a tiny `/bin/sleep`
// job under FS auth (the agent IS the local user, so cedar's FS
// method works), poll the schedd for JobStatus, and report each
// transition as a progress frame so the operator UI sees the
// state machine advance in real time.
//
// The shape's submit_command field is intentionally ignored —
// HTCondor has no submit binary to override here; everything goes
// over QMGMT_WRITE_CMD. The agent's CONDOR_CONFIG is the only
// configuration knob.
func submitTestHTCondor(ctx context.Context, p submitTestPayload) ActionResult {
	res := submitTestResult{BatchSystem: "htcondor"}

	scheddAddr, locErr := locateLocalSchedd(ctx)
	if locErr != nil {
		return failure(res, locErr.Error())
	}
	res.SubmitCommand = "htcondor.Schedd.Submit(" + scheddAddr + ")"
	// Tell the UI the schedd is located before we attempt submit.
	PostProgress(ctx, ActionResult{OK: true, Data: res})

	// FS auth: the agent IS the local user and the schedd's sinful
	// is on the same host, so cedar's FS method will succeed.
	secCfg, err := htcondor.NewClientSecurityConfig(ctx, "", scheddAddr,
		commands.QMGMT_WRITE_CMD, "CLIENT", nil)
	if err != nil {
		return failure(res, "build security config: "+err.Error())
	}
	secCtx := htcondor.WithSecurityConfig(ctx, secCfg)

	wd := p.WorkingDir
	if wd != "" {
		// Best-effort; if the dir doesn't exist we fall back to
		// a temp dir below. Don't fail the test on mkdir.
		_ = os.MkdirAll(wd, 0o755)
	}
	if wd == "" {
		var werr error
		wd, werr = os.MkdirTemp("", "htgoose-test-")
		if werr != nil {
			return failure(res, "mkdtemp: "+werr.Error())
		}
	}
	res.ScriptPath = "/bin/sleep"
	res.Script = `executable=/bin/sleep arguments="2"`

	body := buildHTCondorTestSubmit(wd, p)
	schedd := htcondor.NewSchedd("schedd", scheddAddr)

	subCtx, subCancel := context.WithTimeout(secCtx, 30*time.Second)
	clusterStr, serr := schedd.Submit(subCtx, body)
	subCancel()
	if serr != nil {
		return failure(res, "schedd submit: "+serr.Error())
	}
	cluster, perr := strconv.Atoi(strings.TrimSpace(clusterStr))
	if perr != nil {
		return failure(res, "parse cluster id "+strconv.Quote(clusterStr)+
			": "+perr.Error())
	}
	res.JobID = strconv.Itoa(cluster) + ".0"
	PostProgress(ctx, ActionResult{OK: true, Data: res})

	// Best-effort poke so the schedd advertises a submitter ad
	// without waiting SCHEDD_INTERVAL. Rate-limited library-side.
	rsCtx, rsCancel := context.WithTimeout(secCtx, 10*time.Second)
	_ = schedd.Reschedule(rsCtx)
	rsCancel()

	pollEvery := time.Duration(p.PollIntervalSeconds) * time.Second
	if pollEvery <= 0 {
		pollEvery = 3 * time.Second
	}
	timeout := time.Duration(p.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	waitCtx, waitCancel := context.WithTimeout(secCtx, timeout)
	defer waitCancel()
	constraint := fmt.Sprintf("ClusterId == %d && ProcId == 0", cluster)
	proj := []string{"ClusterId", "ProcId", "JobStatus", "ExitCode"}
	lastState := ""
	for {
		state, exit := htcondorPollState(waitCtx, schedd, constraint, proj)
		if state != "" && state != lastState {
			lastState = state
			res.StatusLog = append(res.StatusLog,
				statusSample{At: time.Now().UTC(), State: state})
			PostProgress(ctx, ActionResult{OK: true, Data: res})
		}
		switch state {
		case "Completed":
			res.FinalState = "Completed"
			res.FinalExitCode = exit
		case "Held":
			res.FinalState = "Held"
		case "Removed":
			res.FinalState = "Removed"
		}
		if res.FinalState != "" {
			break
		}
		select {
		case <-waitCtx.Done():
			res.TimedOut = true
			return failure(res, "timed out waiting for job "+res.JobID+
				" (last state: "+lastState+")")
		case <-time.After(pollEvery):
		}
	}
	res.QueriedAtFinal = time.Now().UTC().Format(time.RFC3339)

	ok := res.FinalState == "Completed" &&
		(res.FinalExitCode == "" || res.FinalExitCode == "0")
	return ActionResult{
		OK:    ok,
		Data:  res,
		Error: ifNot(ok, "job final state: "+res.FinalState),
	}
}

// locateLocalSchedd returns the sinful string of the schedd
// running on the same host as the agent. The lookup prefers
// channels that don't require us to authenticate to a remote
// central manager:
//
//  1. SCHEDD_ADDRESS_FILE — a local file the schedd writes its
//     sinful into on startup. Most reliable: file I/O only, no
//     network, and the resulting sinful is local so FS auth works
//     when we connect. This is the right answer on any host that
//     IS the schedd (login node, CE, single-host pool).
//
//  2. COLLECTOR_HOST — fall back to asking the configured
//     collector(s) where the schedd is. Handles the case where
//     the agent isn't co-located with the schedd, at the cost
//     of needing READ on the collector (often gated by IDTOKENS
//     on production pools — we don't have one, so this path
//     will silently fail on locked-down pools, and the operator
//     gets the SCHEDD_ADDRESS_FILE path's error message instead).
//
// COLLECTOR_HOST supports comma- or whitespace-separated values
// (OSG ships e.g. "cm-1,cm-2" for redundancy); we try each in
// order until one returns an answer.
//
// Both lookups use `condor_config_val` because the embedded
// golang-htcondor config loader doesn't follow LOCAL_CONFIG_DIR
// includes (where many distros ship the real values).
func locateLocalSchedd(ctx context.Context) (string, error) {
	if addr := readScheddAddressFile(ctx); addr != "" {
		return addr, nil
	}
	hosts := readCollectorHosts(ctx)
	if len(hosts) == 0 {
		return "", errors.New(
			"no SCHEDD_ADDRESS_FILE on disk and COLLECTOR_HOST is empty; cannot locate schedd")
	}
	secCfg, err := htcondor.NewClientSecurityConfig(ctx, "", hosts[0],
		commands.QUERY_SCHEDD_ADS, "CLIENT", nil)
	if err != nil {
		return "", fmt.Errorf("build collector security config: %w", err)
	}
	secCtx := htcondor.WithSecurityConfig(ctx, secCfg)
	var lastErr error
	for _, h := range hosts {
		coll := htcondor.NewCollector(h)
		cctx, cancel := context.WithTimeout(secCtx, 15*time.Second)
		loc, err := coll.LocateDaemon(cctx, "Schedd", "")
		cancel()
		if err == nil {
			return loc.Address, nil
		}
		lastErr = err
	}
	return "", fmt.Errorf("locate schedd via collectors %v: %w",
		hosts, lastErr)
}

// readScheddAddressFile reads SCHEDD_ADDRESS_FILE (resolved via
// `condor_config_val`) and returns the first non-empty line,
// which by HTCondor convention is the schedd's sinful. Empty
// string on any failure — caller falls back to collector lookup.
func readScheddAddressFile(ctx context.Context) string {
	path := strings.TrimSpace(condorConfigVal(ctx, "SCHEDD_ADDRESS_FILE"))
	if path == "" {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			return line
		}
	}
	return ""
}

// readCollectorHosts parses COLLECTOR_HOST into a list. HTCondor
// accepts comma- and whitespace-separated entries for failover;
// we honour both. Caller tries each in order until one answers.
func readCollectorHosts(ctx context.Context) []string {
	raw := strings.TrimSpace(condorConfigVal(ctx, "COLLECTOR_HOST"))
	if raw == "" {
		return nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// condorConfigVal shells out to `condor_config_val KEY`. We use
// the system tool rather than the embedded Go config loader
// because the latter doesn't follow LOCAL_CONFIG_DIR includes,
// which is where most distros (OSG, plain RPM, etc.) put the
// COLLECTOR_HOST / SCHEDD_ADDRESS_FILE entries. Returns the empty
// string on any failure (binary missing, key unset, etc.).
func condorConfigVal(ctx context.Context, key string) string {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, _, _, err := runCmd(cctx, "condor_config_val", key)
	if err != nil {
		return ""
	}
	// condor_config_val returns "Not defined: KEY" on stdout when
	// the key isn't set; tolerate by treating any line starting
	// with that prefix as empty.
	out = strings.TrimSpace(out)
	if strings.HasPrefix(out, "Not defined:") {
		return ""
	}
	return out
}

// buildHTCondorTestSubmit composes the tiny submit description.
// transfer_executable=false so we don't try to ship /bin/sleep
// across the wire; it's on every Linux execute node.
//
// Column padding is intentionally absent — the embedded
// golang-htcondor lexer's whitespace-lookahead is bounded, and
// `error`/`warning` keys with wide padding can be misclassified
// as ERROR/WARNING directives. See action_submit_glidein.go for
// the full story.
func buildHTCondorTestSubmit(wd string, p submitTestPayload) string {
	var b strings.Builder
	b.WriteString("# htgoose submit_test — generated\n")
	b.WriteString("executable = /bin/sleep\n")
	b.WriteString("transfer_executable = false\n")
	b.WriteString(`arguments = "2"` + "\n")
	b.WriteString("universe = vanilla\n")
	b.WriteString("should_transfer_files = NO\n")
	fmt.Fprintf(&b, "output = %s\n",
		filepath.Join(wd, "$(Cluster).$(Process).out"))
	fmt.Fprintf(&b, "error = %s\n",
		filepath.Join(wd, "$(Cluster).$(Process).err"))
	fmt.Fprintf(&b, "log = %s\n",
		filepath.Join(wd, "$(Cluster).$(Process).log"))
	if p.CPUs > 0 {
		fmt.Fprintf(&b, "request_cpus = %d\n", p.CPUs)
	}
	if p.MemoryMB > 0 {
		fmt.Fprintf(&b, "request_memory = %d\n", p.MemoryMB)
	}
	b.WriteString("queue 1\n")
	return b.String()
}

// htcondorPollState resolves the job's current state, returning the
// human-readable text + the ExitCode (if Completed). When the live
// queue is empty we fall back to QueryHistory — jobs roll off fast.
// A genuinely-vanished row (neither in queue nor history) reports
// "Completed" so the watcher doesn't loop forever on a manually-
// removed job.
func htcondorPollState(ctx context.Context, s *htcondor.Schedd,
	constraint string, proj []string,
) (string, string) {
	qctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ads, _ := s.Query(qctx, constraint, proj)
	if len(ads) > 0 {
		js, _ := ads[0].EvaluateAttrInt("JobStatus")
		ex, _ := ads[0].EvaluateAttrInt("ExitCode")
		return htcondorJobStatusText(int(js)), strconv.FormatInt(ex, 10)
	}
	hctx, hcancel := context.WithTimeout(ctx, 15*time.Second)
	defer hcancel()
	hist, _ := s.QueryHistory(hctx, constraint, proj)
	if len(hist) > 0 {
		js, _ := hist[0].EvaluateAttrInt("JobStatus")
		ex, _ := hist[0].EvaluateAttrInt("ExitCode")
		return htcondorJobStatusText(int(js)), strconv.FormatInt(ex, 10)
	}
	return "Completed", ""
}

func htcondorJobStatusText(code int) string {
	switch code {
	case 1:
		return "Idle"
	case 2:
		return "Running"
	case 3:
		return "Removed"
	case 4:
		return "Completed"
	case 5:
		return "Held"
	case 6:
		return "Transferring Output"
	case 7:
		return "Suspended"
	default:
		return fmt.Sprintf("Code%d", code)
	}
}

// submitTestSlurm submits a tiny script via sbatch, polls squeue for
// completion, and reads the final state via sacct.
func submitTestSlurm(ctx context.Context, p submitTestPayload) ActionResult {
	res := submitTestResult{BatchSystem: "slurm"}

	// 1. Make a temp directory + script. We do NOT pull the working
	//    directory from the shape for the script itself — a one-line
	//    sleep should land somewhere predictable that we can clean up.
	dir, err := os.MkdirTemp(p.WorkingDir, "htgoose-test-")
	if err != nil {
		// WorkingDir may not exist (or be unwritable). Fall back.
		dir, err = os.MkdirTemp("", "htgoose-test-")
		if err != nil {
			return failure(res, "mkdtemp: "+err.Error())
		}
	}
	res.ScriptPath = filepath.Join(dir, "test.sh")
	res.Script = "#!/bin/sh\necho HTGOOSE_SUBMIT_TEST_OK\nsleep 2\n"
	if err := os.WriteFile(res.ScriptPath, []byte(res.Script), 0o755); err != nil {
		return failure(res, "write script: "+err.Error())
	}

	// 2. Build sbatch argv. Use --parsable so stdout is just the job
	//    ID (with optional cluster suffix after a semicolon).
	submitBin := p.SubmitCommand
	if submitBin == "" {
		submitBin = "sbatch"
	}
	argv := []string{submitBin, "--parsable"}
	if p.Queue != "" {
		argv = append(argv, "-p", p.Queue)
	}
	if p.Account != "" {
		argv = append(argv, "-A", p.Account)
	}
	if p.CPUs > 0 {
		argv = append(argv, "-c", strconv.Itoa(p.CPUs))
	}
	if p.MemoryMB > 0 {
		argv = append(argv, "--mem", fmt.Sprintf("%dM", p.MemoryMB))
	}
	if p.WalltimeSeconds > 0 {
		argv = append(argv, "-t", formatSlurmMinutes(p.WalltimeSeconds))
	}
	// Keep the test job's own logs in the temp dir.
	argv = append(argv, "-o", filepath.Join(dir, "stdout.log"))
	argv = append(argv, "-e", filepath.Join(dir, "stderr.log"))
	argv = append(argv, "-J", "htgoose-test")
	for _, a := range p.SubmitArgs {
		if a != "" {
			argv = append(argv, a)
		}
	}
	argv = append(argv, res.ScriptPath)
	res.SubmitCommand = strings.Join(argv, " ")

	// 3. Run sbatch. 30s budget.
	subCtx, subCancel := context.WithTimeout(ctx, 30*time.Second)
	stdout, stderr, _, err := runCmd(subCtx, argv...)
	subCancel()
	res.SubmitStdout = stdout
	res.SubmitStderr = stderr
	if err != nil {
		return failure(res, "sbatch: "+err.Error())
	}
	jobID := strings.TrimSpace(stdout)
	if i := strings.IndexByte(jobID, ';'); i >= 0 {
		jobID = jobID[:i]
	}
	if jobID == "" || !slurmJobIDRE.MatchString(jobID) {
		return failure(res, "could not parse job id from sbatch output: "+stdout)
	}
	res.JobID = jobID
	// Push the job id + submit command up to the factory so the UI
	// stops showing "Agent is running the test" before the first
	// squeue poll fires.
	PostProgress(ctx, ActionResult{OK: true, Data: res})

	// 4. Poll squeue until the job leaves the queue or we time out.
	pollEvery := time.Duration(p.PollIntervalSeconds) * time.Second
	if pollEvery <= 0 {
		pollEvery = 3 * time.Second
	}
	timeout := time.Duration(p.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	waitCtx, waitCancel := context.WithTimeout(ctx, timeout)
	defer waitCancel()
	lastState := ""
	for {
		out, _, _, _ := runCmd(waitCtx, "squeue", "-j", jobID, "-h", "-o", "%T")
		state := strings.TrimSpace(out)
		if state != "" {
			res.StatusLog = append(res.StatusLog,
				statusSample{At: time.Now().UTC(), State: state})
			// Only push a progress frame when the state actually
			// changes — squeue tends to repeat e.g. "RUNNING" once
			// per poll and we don't want to spam the factory with
			// no-op writes.
			if state != lastState {
				lastState = state
				PostProgress(ctx, ActionResult{OK: true, Data: res})
			}
		}
		if state == "" {
			// Not in queue anymore — proceed to sacct.
			break
		}
		select {
		case <-waitCtx.Done():
			res.TimedOut = true
			return failure(res, "timed out waiting for job "+jobID+" (last state: "+state+")")
		case <-time.After(pollEvery):
		}
	}

	// 5. sacct for the final disposition. Format chosen for stable parsing.
	out, _, _, _ := runCmd(ctx, "sacct", "-j", jobID, "-P", "-n",
		"-o", "JobID,State,ExitCode,Elapsed,Start,End")
	parseSacct(&res, jobID, out)
	res.QueriedAtFinal = time.Now().UTC().Format(time.RFC3339)

	// 6. Best-effort cleanup of the test dir. Keep logs around for the
	//    operator? We discard for now — the result already carries
	//    the salient fields.
	_ = os.RemoveAll(dir)

	ok := res.FinalState == "COMPLETED" || strings.HasPrefix(res.FinalState, "COMPLETED")
	return ActionResult{OK: ok, Data: res, Error: ifNot(ok, "job final state: "+res.FinalState)}
}

func failure(res submitTestResult, msg string) ActionResult {
	return ActionResult{OK: false, Error: msg, Data: res}
}

func ifNot(ok bool, s string) string {
	if ok {
		return ""
	}
	return s
}

var slurmJobIDRE = regexp.MustCompile(`^[0-9]+(?:_[0-9]+)?$`)

// formatSlurmMinutes converts a seconds count into SLURM's "MM:SS" or
// "HH:MM:SS" format. SLURM accepts both; we use HH:MM:SS for clarity.
func formatSlurmMinutes(sec int) string {
	if sec < 60 {
		return fmt.Sprintf("00:%02d", sec)
	}
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
}

// parseSacct pulls the first row whose JobID equals jobID (sacct can
// emit step rows like "12345.batch", we want the parent row).
func parseSacct(res *submitTestResult, jobID, raw string) {
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		fields := strings.Split(line, "|")
		if len(fields) < 6 {
			continue
		}
		if fields[0] != jobID {
			continue
		}
		res.FinalState = fields[1]
		res.FinalExitCode = fields[2]
		res.Elapsed = fields[3]
		return
	}
	// Fall back to the last-known squeue state if sacct didn't return
	// a row (some sites disable accounting).
	if len(res.StatusLog) > 0 {
		res.FinalState = res.StatusLog[len(res.StatusLog)-1].State
	}
}

// errUnusedActionFnSentinel keeps actionFn referenced even when the
// only registration is in init() so the linter doesn't flag the
// helper as unused in a hypothetical empty build.
var errUnusedActionFnSentinel = errors.New("unused")
var _ = errUnusedActionFnSentinel
