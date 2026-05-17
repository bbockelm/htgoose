package agent

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bbockelm/htgoose/internal/schedrl"
)

// SLURMGlideinTracker is the SLURM analogue of GlideinTracker. Same
// shape — a single bulk query per cycle covering every in-flight
// glidein via a shared workload-characterization key — implemented
// against subprocess calls to squeue/sacct instead of a Go library.
//
// Why bulk: SLURM's slurmctld serializes every RPC behind a single
// thread (controller is single-threaded by design; the only
// parallelism comes from slurmdbd offloading accounting). Running
// one squeue per in-flight glidein blocks the controller for the
// duration of N forks + N RPCs. Bulk via --wckeys returns every
// glidein in one round-trip.
//
// History asymmetry mirrors the HTCondor tracker: live queries use
// the WCKey filter (one call, constant size); QueryHistory falls
// back to a job-id list (bounded by the missing-from-live set) so
// `sacct` doesn't return every completed glidein since the agent
// activated. When sacct itself is unavailable (sites that disable
// accounting), we treat "disappeared from squeue" as terminal
// COMPLETED — best-effort but no worse than what the operator gets
// from squeue alone.
type SLURMGlideinTracker struct {
	WCKey     string                  // --wckeys filter; usually the agent tag
	squeueBin string                  // overridable for tests
	sacctBin  string                  // overridable for tests
	gate      *schedrl.Scheduler      // shared with the SLURM action's sbatch
	pollEvery time.Duration

	mu       sync.Mutex
	watchers map[string]*slurmWatcher
	// disappeared tracks job IDs we've previously seen in squeue
	// (and thus know SLURM accepted) but are no longer visible.
	// The "missing from live" set only counts these — fresh jobs
	// that haven't shown up yet stay in "Idle/UNKNOWN" without
	// triggering an sacct lookup.
	seen    map[string]bool
	running bool
	stop    chan struct{}
	stopped chan struct{}
}

// slurmWatcher tracks one in-flight glidein. SLURM identifies jobs by
// JobID strings ("12345" or array form "12345_0"); we key watchers
// by the string verbatim.
type slurmWatcher struct {
	jobID string
	ch    chan GlideinStatus
}

// NewSLURMGlideinTracker builds a tracker for one slurmctld + WCKey
// pair. Callers should obtain instances via SLURMTrackerFor so
// concurrent code paths share one tracker (and thus one squeue
// call per cycle) for the same target.
func NewSLURMGlideinTracker(wckey string, gate *schedrl.Scheduler,
	pollEvery time.Duration) *SLURMGlideinTracker {
	if pollEvery <= 0 {
		pollEvery = 5 * time.Second
	}
	return &SLURMGlideinTracker{
		WCKey:     wckey,
		squeueBin: "squeue",
		sacctBin:  "sacct",
		gate:      gate,
		pollEvery: pollEvery,
		watchers:  map[string]*slurmWatcher{},
		seen:      map[string]bool{},
		stop:      make(chan struct{}),
		stopped:   make(chan struct{}),
	}
}

// Register subscribes to status updates for jobID. Returns the
// channel the caller reads from. Repeated registrations for the
// same jobID return the same channel.
func (t *SLURMGlideinTracker) Register(jobID string) <-chan GlideinStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	if w, ok := t.watchers[jobID]; ok {
		return w.ch
	}
	w := &slurmWatcher{jobID: jobID, ch: make(chan GlideinStatus, 1)}
	t.watchers[jobID] = w
	if !t.running {
		t.running = true
		go t.run()
	}
	return w.ch
}

// Unregister tears down the watcher; subsequent reads from its
// channel return the zero value.
func (t *SLURMGlideinTracker) Unregister(jobID string) {
	t.mu.Lock()
	w, ok := t.watchers[jobID]
	if ok {
		delete(t.watchers, jobID)
		delete(t.seen, jobID)
	}
	t.mu.Unlock()
	if w != nil {
		close(w.ch)
	}
}

// Close stops the polling goroutine and closes every watcher.
func (t *SLURMGlideinTracker) Close() {
	t.mu.Lock()
	if !t.running {
		for jid, w := range t.watchers {
			delete(t.watchers, jid)
			close(w.ch)
		}
		t.mu.Unlock()
		return
	}
	t.running = false
	t.mu.Unlock()
	close(t.stop)
	<-t.stopped
	t.mu.Lock()
	for jid, w := range t.watchers {
		delete(t.watchers, jid)
		close(w.ch)
	}
	t.mu.Unlock()
}

func (t *SLURMGlideinTracker) run() {
	defer close(t.stopped)
	tick := time.NewTicker(t.pollEvery)
	defer tick.Stop()
	for {
		select {
		case <-t.stop:
			return
		case <-tick.C:
		}
		t.pollOnce()
	}
}

func (t *SLURMGlideinTracker) pollOnce() {
	t.mu.Lock()
	if len(t.watchers) == 0 {
		t.mu.Unlock()
		return
	}
	registered := make(map[string]bool, len(t.watchers))
	for jid := range t.watchers {
		registered[jid] = true
	}
	t.mu.Unlock()

	live := t.runSqueue(context.Background())
	// Track which previously-seen jobs are still in the queue.
	t.mu.Lock()
	for jid := range live {
		t.seen[jid] = true
	}
	missing := []string{}
	for jid := range registered {
		_, isLive := live[jid]
		if !isLive && t.seen[jid] {
			missing = append(missing, jid)
		}
	}
	t.mu.Unlock()

	hist := map[string]string{}
	if len(missing) > 0 {
		hist = t.runSacct(context.Background(), missing)
	}

	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	for jid := range registered {
		w, ok := t.watchers[jid]
		if !ok {
			continue
		}
		ps := GlideinStatus{UpdatedAt: now}
		if state, ok := live[jid]; ok {
			ps.State = normaliseSLURMState(state)
		} else if state, ok := hist[jid]; ok {
			ps.State = normaliseSLURMState(state)
			ps.FromHistory = true
		} else if t.seen[jid] {
			// We saw it in squeue earlier but neither live nor
			// history has it now. With sacct disabled this is
			// the optimistic-completion fallback: SLURM doesn't
			// distinguish, so we report Completed.
			ps.State = "Completed"
			ps.FromHistory = true
		} else {
			// Never seen in squeue — sbatch may have failed or
			// the job hasn't reached the controller yet. Emit
			// nothing and let the next poll try again.
			continue
		}
		deliver(w.ch, ps)
	}
}

// runSqueue calls `squeue --wckeys=<key> -h -o '%i|%T'` and returns
// {jobID: state}. The bulk-by-wckey contract is the whole point of
// this tracker: one fork+exec per cycle no matter how many glideins
// are in flight.
//
// `-h` suppresses the header; `-o '%i|%T'` emits JobID|JobState
// with a `|` separator immune to whitespace-in-state oddities.
// Empty output (no rows) is a normal "nothing matches yet" result.
func (t *SLURMGlideinTracker) runSqueue(ctx context.Context) map[string]string {
	out := map[string]string{}
	if t.WCKey == "" || t.squeueBin == "" {
		return out
	}
	args := []string{
		"--wckeys=" + t.WCKey,
		"-h",
		"-o", "%i|%T",
	}
	var raw string
	queryFn := func(ctx context.Context) error {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cctx, t.squeueBin, args...)
		b, _ := cmd.Output()
		raw = string(b)
		return nil
	}
	if t.gate != nil {
		_ = t.gate.DoQuery(ctx, queryFn)
	} else {
		_ = queryFn(ctx)
	}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "|", 2)
		if len(fields) != 2 {
			continue
		}
		out[fields[0]] = fields[1]
	}
	return out
}

// runSacct calls `sacct --jobs=<comma-list> -P -n -o 'JobID,State'`
// for the missing-from-live set. We could also pass --wckeys=<key>
// for an extra safety filter, but the explicit job-id list is
// already bounded.
//
// Returns {jobID: state} for jobs sacct knew about; absent keys
// mean sacct returned nothing for that job (either accounting is
// disabled or the job's record hasn't been written yet). The
// caller treats missing as "fall back to optimistic Completed
// via the seen-then-disappeared heuristic".
func (t *SLURMGlideinTracker) runSacct(ctx context.Context,
	jobIDs []string) map[string]string {
	out := map[string]string{}
	if len(jobIDs) == 0 || t.sacctBin == "" {
		return out
	}
	args := []string{
		"--jobs=" + strings.Join(jobIDs, ","),
		"-P", "-n", // parsable, no header
		"-o", "JobID,State",
	}
	var raw string
	queryFn := func(ctx context.Context) error {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(cctx, t.sacctBin, args...)
		b, _ := cmd.Output()
		raw = string(b)
		return nil
	}
	if t.gate != nil {
		_ = t.gate.DoQuery(ctx, queryFn)
	} else {
		_ = queryFn(ctx)
	}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "|", 2)
		if len(fields) != 2 {
			continue
		}
		// sacct emits one row per step (e.g. "12345.batch") plus
		// the parent. Skip step rows by requiring the JobID to be
		// purely numeric or array-form (numeric_numeric).
		if !isParentJobID(fields[0]) {
			continue
		}
		out[fields[0]] = fields[1]
	}
	return out
}

// isParentJobID matches "12345" and "12345_67" (array element) but
// rejects step rows like "12345.batch" or "12345.0" that sacct
// emits one-per-step.
func isParentJobID(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			continue
		}
		if c == '_' {
			// Array element: rest must be numeric.
			_, err := strconv.Atoi(s[i+1:])
			return err == nil
		}
		return false
	}
	return true
}

// normaliseSLURMState maps SLURM's many state strings to the
// shared GlideinStatus vocabulary used by the HTCondor tracker so
// submit_glidein can switch on the same constants.
//
// SLURM has more granularity than HTCondor's 1..7 codes. We
// collapse:
//
//   PENDING, CONFIGURING               → Idle
//   RUNNING, COMPLETING                → Running
//   COMPLETED                          → Completed
//   FAILED, NODE_FAIL, TIMEOUT,
//     BOOT_FAIL, OUT_OF_MEMORY, etc.   → Failed
//   CANCELLED                          → Removed
//   SUSPENDED, REQUEUED                → Suspended
//   else                               → the raw string
//
// "Failed" isn't a standard GlideinStatus state in the HTCondor side
// (it uses "Held" for held-by-error). The shared submit_glidein
// switch treats both as terminal-non-OK.
func normaliseSLURMState(state string) string {
	state = strings.ToUpper(strings.TrimSpace(state))
	// SLURM may suffix reasons in parentheses, e.g.
	// "PENDING (Priority)". Strip the suffix.
	if i := strings.IndexByte(state, ' '); i >= 0 {
		state = state[:i]
	}
	switch state {
	case "PENDING", "CONFIGURING", "RESV_DEL_HOLD", "RESERVED":
		return "Idle"
	case "RUNNING", "COMPLETING", "STAGE_OUT":
		return "Running"
	case "COMPLETED":
		return "Completed"
	case "FAILED", "NODE_FAIL", "TIMEOUT",
		"BOOT_FAIL", "OUT_OF_MEMORY", "DEADLINE",
		"SPECIAL_EXIT":
		return "Failed"
	case "CANCELLED":
		return "Removed"
	case "SUSPENDED", "REQUEUED", "REQUEUE_HOLD",
		"REQUEUE_FED", "RESIZING", "REVOKED":
		return "Suspended"
	default:
		return state
	}
}

// --- per-tracker registry --------------------------------------------

// SLURMTrackerKey identifies a SLURM tracker by everything that
// changes its semantics. Different WCKeys = different trackers
// even on the same slurmctld so two agents sharing a controller
// don't alias each other's bulk queries.
type SLURMTrackerKey struct {
	// Controller is a stable identifier for the slurmctld host
	// (CONDOR_CONFIG isn't a thing here; usually $SLURM_CLUSTER
	// name or a sanitised "host:port"). Used purely for dedup.
	Controller string
	WCKey      string
}

var (
	slurmTrackerMu sync.Mutex
	slurmTrackers  = map[SLURMTrackerKey]*SLURMGlideinTracker{}
)

// SLURMTrackerFor returns the process-wide tracker for the
// (controller, wckey) pair. factory runs at most once per key.
func SLURMTrackerFor(key SLURMTrackerKey,
	factory func() *SLURMGlideinTracker) *SLURMGlideinTracker {
	slurmTrackerMu.Lock()
	defer slurmTrackerMu.Unlock()
	if t, ok := slurmTrackers[key]; ok {
		return t
	}
	t := factory()
	slurmTrackers[key] = t
	return t
}

// ResetSLURMTrackerRegistry drops cached trackers. Tests use this
// to isolate state between cases; callers are responsible for
// closing their own trackers.
func ResetSLURMTrackerRegistry() {
	slurmTrackerMu.Lock()
	slurmTrackers = map[SLURMTrackerKey]*SLURMGlideinTracker{}
	slurmTrackerMu.Unlock()
}

// errSLURMTrackerInit silences the linter when no caller imports
// the type but the package still wants the symbol exported.
var _ = fmt.Sprintf
