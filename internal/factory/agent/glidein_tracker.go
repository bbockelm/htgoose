package agent

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	htcondor "github.com/bbockelm/golang-htcondor"

	"github.com/bbockelm/htgoose/internal/schedrl"
)

// scheddQuerier is the subset of Schedd we need. Pulled behind an
// interface so the tracker is unit-testable without a real schedd;
// production uses the gatedQuerier adapter that routes through a
// schedrl.Scheduler.
type scheddQuerier interface {
	Query(ctx context.Context, constraint string, projection []string) ([]*classad.ClassAd, error)
	QueryHistory(ctx context.Context, constraint string, projection []string) ([]*classad.ClassAd, error)
}

// gatedQuerier wraps a Schedd through a schedrl gate so every
// Query/QueryHistory pays the per-schedd concurrency + rate budget.
type gatedQuerier struct {
	schedd *htcondor.Schedd
	gate   *schedrl.Scheduler
}

func (g *gatedQuerier) Query(ctx context.Context, c string, p []string) ([]*classad.ClassAd, error) {
	return g.gate.Query(ctx, g.schedd, c, p)
}

func (g *gatedQuerier) QueryHistory(ctx context.Context, c string, p []string) ([]*classad.ClassAd, error) {
	return g.gate.QueryHistory(ctx, g.schedd, c, p)
}

// GlideinTracker is the per-schedd background poller that turns N
// concurrent "what's my glidein doing?" callers into one bulk
// Schedd.Query (plus a Schedd.QueryHistory for jobs that have
// rolled off the queue) per poll interval.
//
// Why this matters: the HTCondor schedd has to fork() to answer
// each Query. With M in-flight submit_glidein actions each polling
// their own (cluster,proc), the schedd forks M×(1/pollInterval)
// times per second just to answer "is my job running yet" — and
// that fork() blocks against the same global lock Submit needs.
// A single tracker collapses M parallel polls into 1.
//
// Lifecycle: one GlideinTracker per schedd address, created lazily
// via TrackerFor. The first watcher to register against an address
// starts the polling goroutine; the tracker keeps polling forever
// once started so subsequent registrations don't pay the
// goroutine-startup latency. (Trackers don't reclaim themselves
// when watchers go to zero — the per-process count is bounded by
// the number of distinct schedds we talk to, which is small.)
type GlideinTracker struct {
	querier   scheddQuerier
	secCtx    context.Context // long-lived; carries the auth config
	pollEvery time.Duration

	// AgentTag, when non-empty, is the identifying string that
	// every glidein this agent submits has stamped on its job ad as
	// HTGooseAgentTag. pollOnce uses it for live queries —
	// `HTGooseAgentTag == "<tag>"` is constant-sized regardless of
	// how many glideins are in flight, and lets the schedd answer
	// with whatever index it has rather than evaluating an
	// arbitrary-length OR-chain across every job in the queue.
	//
	// When empty, the tracker falls back to building an OR-chain
	// over registered (cluster, proc) pairs. The fallback is
	// correct but quadratic in queue size; production should
	// always set AgentTag.
	//
	// QueryHistory always uses the OR-chain even when AgentTag is
	// set: history would otherwise return every completed glidein
	// since the agent was first activated, which is exactly the
	// unbounded-result problem we're trying to avoid.
	AgentTag string

	mu       sync.Mutex
	watchers map[JobID]*glideinWatcher
	running  bool

	stop    chan struct{}
	stopped chan struct{}
}

// JobID is the schedd-side identifier for a job, scoped within a
// single schedd. The tracker keys watchers by this.
type JobID struct {
	Cluster int
	Proc    int
}

// String returns the canonical "<cluster>.<proc>" form.
func (j JobID) String() string {
	return strconv.Itoa(j.Cluster) + "." + strconv.Itoa(j.Proc)
}

// GlideinStatus is what each watcher receives on each tracker poll.
// State is one of: "Idle", "Running", "Completed", "Removed",
// "Held", "TransferringOutput", "Suspended", or "" (no info yet).
// FromHistory is true when the latest update came from
// QueryHistory rather than the live queue — i.e. the job has left
// the queue. The action treats either Completed-state-while-live
// or any-state-from-history as terminal Completed.
type GlideinStatus struct {
	State       string
	FromHistory bool
	UpdatedAt   time.Time
}

type glideinWatcher struct {
	jobID JobID
	// ch is buffered len=1 with last-value semantics: the tracker
	// always non-blockingly delivers the latest status, even if
	// the consumer is slow. Consumers see at-least-the-final state.
	ch chan GlideinStatus
}

// NewGlideinTracker constructs a tracker for the given schedd and
// auth context. The caller owns secCtx — typically build it once
// with htcondor.NewClientSecurityConfig and
// htcondor.WithSecurityConfig, pass the resulting context here.
//
// Production callers should prefer TrackerFor: it dedups by
// address and is the only thing that keeps the schedd from being
// hit by N parallel pollers.
func NewGlideinTracker(schedd *htcondor.Schedd, gate *schedrl.Scheduler,
	secCtx context.Context, pollEvery time.Duration) *GlideinTracker {
	return newTrackerWith(&gatedQuerier{schedd: schedd, gate: gate},
		secCtx, pollEvery)
}

// newTrackerWith is the test-friendly constructor: it accepts any
// scheddQuerier, so unit tests can plug in a fake without needing
// a real schedd or schedrl gate.
func newTrackerWith(q scheddQuerier, secCtx context.Context,
	pollEvery time.Duration) *GlideinTracker {
	if pollEvery <= 0 {
		pollEvery = 5 * time.Second
	}
	return &GlideinTracker{
		querier:   q,
		secCtx:    secCtx,
		pollEvery: pollEvery,
		watchers:  map[JobID]*glideinWatcher{},
		stop:      make(chan struct{}),
		stopped:   make(chan struct{}),
	}
}

// Register subscribes for status updates on jobID. The returned
// channel delivers a GlideinStatus on each tracker poll that finds a
// matching ad (or its history record). Caller must Unregister when
// done — typically via defer.
//
// The tracker starts polling on the first Register call. Repeated
// calls for the same jobID return the same channel.
func (t *GlideinTracker) Register(jobID JobID) <-chan GlideinStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	if w, ok := t.watchers[jobID]; ok {
		return w.ch
	}
	w := &glideinWatcher{
		jobID: jobID,
		ch:    make(chan GlideinStatus, 1),
	}
	t.watchers[jobID] = w
	if !t.running {
		t.running = true
		go t.run()
	}
	return w.ch
}

// Unregister tears down the watcher and closes its channel so a
// blocked range over the channel returns.
func (t *GlideinTracker) Unregister(jobID JobID) {
	t.mu.Lock()
	w, ok := t.watchers[jobID]
	if ok {
		delete(t.watchers, jobID)
	}
	t.mu.Unlock()
	if w != nil {
		close(w.ch)
	}
}

// Close stops the polling goroutine and unregisters all watchers.
// Idempotent.
func (t *GlideinTracker) Close() {
	t.mu.Lock()
	if !t.running {
		// Never started, or already stopped.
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
	// Final sweep: close any watcher channels left around.
	t.mu.Lock()
	for jid, w := range t.watchers {
		delete(t.watchers, jid)
		close(w.ch)
	}
	t.mu.Unlock()
}

// run is the long-running polling goroutine. Wakes every
// pollEvery, snapshots the watcher set, issues ONE Schedd.Query
// with a constraint covering them all, then a single
// Schedd.QueryHistory for any missing from the live queue.
func (t *GlideinTracker) run() {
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

func (t *GlideinTracker) pollOnce() {
	t.mu.Lock()
	if len(t.watchers) == 0 {
		t.mu.Unlock()
		return
	}
	jobs := make([]JobID, 0, len(t.watchers))
	for jid := range t.watchers {
		jobs = append(jobs, jid)
	}
	t.mu.Unlock()

	// Live query: prefer the tag-based constraint when the tracker
	// has an AgentTag. One constant-sized predicate covers every
	// glidein this agent has in flight; the schedd doesn't pay the
	// O(N) cost of evaluating an OR-chain over registered job IDs.
	// Result ads carry both (ClusterId, ProcId), so we map back to
	// watchers below without needing to threadlock the constraint
	// to the watcher set.
	//
	// The tag query may return more rows than we have watchers
	// for: jobs registered by an earlier process incarnation (still
	// queued, but we've forgotten about them locally) come back
	// too. We ignore unmatched results — they're not harmful, just
	// wasted bytes on the wire.
	var constraint string
	if t.AgentTag != "" {
		constraint = constraintForTag(t.AgentTag)
	} else {
		constraint = constraintForJobs(jobs)
	}
	projection := []string{"ClusterId", "ProcId", "JobStatus"}

	queryCtx, cancel := context.WithTimeout(t.secCtx, 30*time.Second)
	ads, err := t.querier.Query(queryCtx, constraint, projection)
	cancel()
	live := map[JobID]int{}
	registered := map[JobID]bool{}
	for _, jid := range jobs {
		registered[jid] = true
	}
	if err == nil {
		for _, ad := range ads {
			jid, status, ok := extractJobStatus(ad)
			if !ok {
				continue
			}
			// With AgentTag we may see job ads we don't care about
			// (orphans from a previous process). Filter to the
			// watchers actually registered so we don't deliver
			// updates to nobody and don't pollute the missing-set
			// calculation below.
			if !registered[jid] {
				continue
			}
			live[jid] = status
		}
	}

	missing := []JobID{}
	for _, jid := range jobs {
		if _, ok := live[jid]; !ok {
			missing = append(missing, jid)
		}
	}
	hist := map[JobID]int{}
	if len(missing) > 0 {
		hctx, hcancel := context.WithTimeout(t.secCtx, 30*time.Second)
		hads, herr := t.querier.QueryHistory(hctx,
			constraintForJobs(missing), projection)
		hcancel()
		if herr == nil {
			for _, ad := range hads {
				jid, status, ok := extractJobStatus(ad)
				if ok {
					hist[jid] = status
				}
			}
		}
	}

	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, jid := range jobs {
		w, ok := t.watchers[jid]
		if !ok {
			continue // unregistered mid-poll
		}
		ps := GlideinStatus{UpdatedAt: now}
		if code, ok := live[jid]; ok {
			ps.State = statusCodeToText(code)
		} else if code, ok := hist[jid]; ok {
			ps.State = statusCodeToText(code)
			ps.FromHistory = true
		} else {
			// Neither live nor history: emit empty state so callers
			// can decide whether to wait or treat as "left the
			// queue with no record".
			ps.State = ""
		}
		deliver(w.ch, ps)
	}
}

// deliver pushes ps onto ch with last-value semantics: if a value is
// already pending, drop it and put the new one.
func deliver(ch chan GlideinStatus, ps GlideinStatus) {
	select {
	case ch <- ps:
	default:
		// drop oldest, push newest
		select {
		case <-ch:
		default:
		}
		select {
		case ch <- ps:
		default:
		}
	}
}

// constraintForJobs builds a single ClassAd expression matching any
// of the given (cluster, proc) pairs. Empty list returns "false"
// rather than "true" — we want zero results, not all jobs in the
// queue.
func constraintForJobs(jobs []JobID) string {
	if len(jobs) == 0 {
		return "false"
	}
	parts := make([]string, 0, len(jobs))
	for _, j := range jobs {
		parts = append(parts,
			fmt.Sprintf("(ClusterId == %d && ProcId == %d)",
				j.Cluster, j.Proc))
	}
	return strings.Join(parts, " || ")
}

// constraintForTag builds the ClassAd predicate used by the live
// query when an AgentTag is configured. We use a single equality
// on HTGooseAgentTag — schedds with a default index on string
// attrs answer this in O(log N); even without an index the
// evaluation is one comparison per job rather than the per-watcher
// OR-chain. Strings are double-quoted with %q so embedded quotes
// or backslashes in a pathological tag don't unbalance the expr.
func constraintForTag(tag string) string {
	return fmt.Sprintf("%s == %q", HTCondorAgentTagAttr, tag)
}

func extractJobStatus(ad *classad.ClassAd) (JobID, int, bool) {
	cluster, ok1 := ad.EvaluateAttrInt("ClusterId")
	proc, ok2 := ad.EvaluateAttrInt("ProcId")
	status, ok3 := ad.EvaluateAttrInt("JobStatus")
	if !ok1 || !ok2 || !ok3 {
		return JobID{}, 0, false
	}
	return JobID{Cluster: int(cluster), Proc: int(proc)}, int(status), true
}

func statusCodeToText(code int) string {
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
		return strconv.Itoa(code)
	}
}

// --- per-address tracker registry -----------------------------------

// TrackerKey identifies a tracker instance by everything that
// changes its semantics. Different auth contexts → different
// trackers, because two unrelated submit_glideins may legitimately
// use different tokens against the same schedd (e.g., dev vs
// production tenants colocated). In practice production has one
// (address, token, tag) triple per agent and the dedup folds
// correctly.
type TrackerKey struct {
	Address string
	// TokenHash is a stable hash of the IDTOKEN so we don't pin
	// the raw secret in a map key. Callers compute this from
	// their security config.
	TokenHash string
	// AgentTag separates trackers for the same (address, token)
	// pair when different agent identities are reading the same
	// schedd. Without this distinction, two agents sharing a
	// schedd would alias to one tracker and the tag-based query
	// would only honour whichever agent's tag won the race to
	// initialise the tracker.
	AgentTag string
}

var (
	trackerMu   sync.Mutex
	trackerByID = map[TrackerKey]*GlideinTracker{}
)

// TrackerFor returns the process-wide tracker for the given
// (address, tokenHash) pair, creating it on first use. The factory
// callback is invoked with the lock held, so it must be cheap and
// non-blocking.
func TrackerFor(key TrackerKey, factory func() *GlideinTracker) *GlideinTracker {
	trackerMu.Lock()
	defer trackerMu.Unlock()
	if t, ok := trackerByID[key]; ok {
		return t
	}
	t := factory()
	trackerByID[key] = t
	return t
}

// ResetTrackerRegistry drops all cached trackers without closing
// them. Tests use this to isolate per-test state without leaking
// goroutines (callers should Close trackers they take ownership
// of).
func ResetTrackerRegistry() {
	trackerMu.Lock()
	trackerByID = map[TrackerKey]*GlideinTracker{}
	trackerMu.Unlock()
}
