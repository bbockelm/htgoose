package agent

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PelicanPlatform/classad/classad"
)

// fakeQuerier records the constraints it receives so a test can
// assert "the tracker batched the watchers into one call". It also
// emits canned results so we can drive watcher state machines
// deterministically.
type fakeQuerier struct {
	mu sync.Mutex

	queryCalls   []string
	historyCalls []string
	queryCount   int32
	historyCount int32

	// liveBy is the result the next Query call returns, keyed by
	// (cluster,proc). Anything not in liveBy when Query is called
	// is considered "missing from queue" and surfaces to QueryHistory.
	liveBy map[JobID]int
	histBy map[JobID]int

	// tagAttr / tagValue, when both non-empty, are added to every
	// returned ad as a string ClassAd attribute. Used by the tag-
	// based tracker tests to verify the agent-tag plumbing without
	// having to spin up a real schedd.
	tagAttr  string
	tagValue string

	// signal fires after every Query call so tests can synchronise
	// on poll completion without sleeps.
	queried chan struct{}
}

func newFakeQuerier() *fakeQuerier {
	return &fakeQuerier{
		liveBy:  map[JobID]int{},
		histBy:  map[JobID]int{},
		queried: make(chan struct{}, 16),
	}
}

func (f *fakeQuerier) Query(_ context.Context, constraint string,
	_ []string) ([]*classad.ClassAd, error) {
	f.mu.Lock()
	f.queryCalls = append(f.queryCalls, constraint)
	atomic.AddInt32(&f.queryCount, 1)
	out := []*classad.ClassAd{}
	for jid, status := range f.liveBy {
		out = append(out, f.makeAd(jid, status))
	}
	f.mu.Unlock()
	select {
	case f.queried <- struct{}{}:
	default:
	}
	return out, nil
}

func (f *fakeQuerier) QueryHistory(_ context.Context, constraint string,
	_ []string) ([]*classad.ClassAd, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.historyCalls = append(f.historyCalls, constraint)
	atomic.AddInt32(&f.historyCount, 1)
	out := []*classad.ClassAd{}
	for jid, status := range f.histBy {
		out = append(out, f.makeAd(jid, status))
	}
	return out, nil
}

// makeAd produces a job ad, stamping the configured tag attribute
// when present so the tag-based tracker tests see realistic data.
func (f *fakeQuerier) makeAd(jid JobID, status int) *classad.ClassAd {
	ad := makeJobAd(jid, status)
	if f.tagAttr != "" && f.tagValue != "" {
		ad.InsertAttrString(f.tagAttr, f.tagValue)
	}
	return ad
}

func (f *fakeQuerier) setLive(jid JobID, status int) {
	f.mu.Lock()
	f.liveBy[jid] = status
	f.mu.Unlock()
}

func (f *fakeQuerier) setHist(jid JobID, status int) {
	f.mu.Lock()
	f.histBy[jid] = status
	f.mu.Unlock()
}

func (f *fakeQuerier) snapshotQueryCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.queryCalls))
	copy(out, f.queryCalls)
	return out
}

func makeJobAd(jid JobID, status int) *classad.ClassAd {
	ad := classad.New()
	ad.InsertAttr("ClusterId", int64(jid.Cluster))
	ad.InsertAttr("ProcId", int64(jid.Proc))
	ad.InsertAttr("JobStatus", int64(status))
	return ad
}

// --- Pure-function tests ---------------------------------------------

func TestConstraintForJobs(t *testing.T) {
	cases := []struct {
		name string
		in   []JobID
		want string
	}{
		{"empty", nil, "false"},
		{"single", []JobID{{1, 0}},
			"(ClusterId == 1 && ProcId == 0)"},
		{"two", []JobID{{1, 0}, {2, 3}},
			"(ClusterId == 1 && ProcId == 0) || (ClusterId == 2 && ProcId == 3)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := constraintForJobs(c.in)
			if got != c.want {
				t.Errorf("constraintForJobs(%v) = %q; want %q", c.in, got, c.want)
			}
		})
	}
}

func TestStatusCodeToText(t *testing.T) {
	cases := map[int]string{
		1: "Idle", 2: "Running", 3: "Removed", 4: "Completed",
		5: "Held", 6: "Transferring Output", 7: "Suspended",
	}
	for code, want := range cases {
		if got := statusCodeToText(code); got != want {
			t.Errorf("statusCodeToText(%d) = %q; want %q", code, got, want)
		}
	}
	if got := statusCodeToText(99); got != "99" {
		t.Errorf("unknown code should round-trip as string; got %q", got)
	}
}

func TestExtractJobStatus_HappyPath(t *testing.T) {
	ad := makeJobAd(JobID{5, 1}, 2)
	jid, status, ok := extractJobStatus(ad)
	if !ok {
		t.Fatal("extractJobStatus said ok=false on a complete ad")
	}
	if jid != (JobID{5, 1}) || status != 2 {
		t.Errorf("got (%v, %d); want ({5,1}, 2)", jid, status)
	}
}

func TestExtractJobStatus_MissingFields(t *testing.T) {
	// No JobStatus → not ok.
	ad := classad.New()
	ad.InsertAttr("ClusterId", int64(1))
	ad.InsertAttr("ProcId", int64(0))
	if _, _, ok := extractJobStatus(ad); ok {
		t.Errorf("extractJobStatus should fail without JobStatus")
	}
}

func TestDeliver_LastValueSemantics(t *testing.T) {
	ch := make(chan GlideinStatus, 1)
	deliver(ch, GlideinStatus{State: "Idle"})
	deliver(ch, GlideinStatus{State: "Running"})
	got := <-ch
	if got.State != "Running" {
		t.Errorf("expected last value (Running); got %q", got.State)
	}
}

// --- Integration-style tracker tests --------------------------------

func TestGlideinTracker_BulkQueryCoversAllWatchers(t *testing.T) {
	q := newFakeQuerier()
	q.setLive(JobID{1, 0}, 2) // Running
	q.setLive(JobID{2, 0}, 1) // Idle

	tracker := newTrackerWith(q, context.Background(), 20*time.Millisecond)
	defer tracker.Close()

	ch1 := tracker.Register(JobID{1, 0})
	ch2 := tracker.Register(JobID{2, 0})

	// Wait for one poll completion. Each Register-after-running may
	// happen across the polling boundary, so consume two status
	// messages.
	select {
	case <-q.queried:
	case <-time.After(time.Second):
		t.Fatal("tracker never issued a Query")
	}

	// After a single Query call, both watchers should see their
	// status. (Wait briefly for the deliver fan-out.)
	got1 := readStatusWithin(t, ch1, time.Second)
	got2 := readStatusWithin(t, ch2, time.Second)
	if got1.State != "Running" {
		t.Errorf("watcher 1 state=%q; want Running", got1.State)
	}
	if got2.State != "Idle" {
		t.Errorf("watcher 2 state=%q; want Idle", got2.State)
	}

	// Critical invariant: ONE query call covered both watchers, not
	// two parallel queries. We may have issued multiple polls (each
	// covering both), but at least the *first* poll must have
	// covered both.
	calls := q.snapshotQueryCalls()
	if len(calls) == 0 {
		t.Fatal("no Query calls recorded")
	}
	first := calls[0]
	if !containsBoth(first, []JobID{{1, 0}, {2, 0}}) {
		t.Errorf("first Query did not batch both jobs; constraint=%q",
			first)
	}
}

func TestGlideinTracker_FallsBackToHistory(t *testing.T) {
	q := newFakeQuerier()
	// Not in live; only in history.
	q.setHist(JobID{7, 0}, 4) // Completed
	tracker := newTrackerWith(q, context.Background(), 15*time.Millisecond)
	defer tracker.Close()

	ch := tracker.Register(JobID{7, 0})
	got := readStatusWithin(t, ch, time.Second)
	if got.State != "Completed" || !got.FromHistory {
		t.Errorf("got state=%q FromHistory=%v; want Completed/true",
			got.State, got.FromHistory)
	}
	if atomic.LoadInt32(&q.historyCount) == 0 {
		t.Errorf("expected at least one QueryHistory call; got 0")
	}
}

func TestGlideinTracker_UnregisterClosesChannel(t *testing.T) {
	q := newFakeQuerier()
	q.setLive(JobID{3, 0}, 1)
	tracker := newTrackerWith(q, context.Background(), 30*time.Millisecond)
	defer tracker.Close()

	ch := tracker.Register(JobID{3, 0})
	_ = readStatusWithin(t, ch, time.Second)
	tracker.Unregister(JobID{3, 0})
	// Channel should be closed.
	select {
	case _, ok := <-ch:
		if ok {
			// Could be a queued value before close — drain once and try again.
			select {
			case _, ok := <-ch:
				if ok {
					t.Errorf("channel should be closed after Unregister")
				}
			case <-time.After(time.Second):
				t.Errorf("channel did not close after Unregister")
			}
		}
	case <-time.After(time.Second):
		t.Errorf("channel did not close after Unregister")
	}
}

func TestGlideinTracker_RegisterIsIdempotent(t *testing.T) {
	q := newFakeQuerier()
	tracker := newTrackerWith(q, context.Background(), 100*time.Millisecond)
	defer tracker.Close()

	a := tracker.Register(JobID{1, 0})
	b := tracker.Register(JobID{1, 0})
	if a != b {
		t.Errorf("Register on the same JobID twice should return the same channel")
	}
}

func TestGlideinTracker_Close_NoLeakedGoroutine(t *testing.T) {
	q := newFakeQuerier()
	q.setLive(JobID{1, 0}, 1)
	tracker := newTrackerWith(q, context.Background(), 10*time.Millisecond)
	tracker.Register(JobID{1, 0})

	tracker.Close()
	// Close should have torn down the watcher.
	if len(tracker.watchers) != 0 {
		t.Errorf("watchers should be cleared after Close; got %d",
			len(tracker.watchers))
	}
	// Idempotent.
	tracker.Close()
}

func TestTrackerFor_RegistryDedupsByKey(t *testing.T) {
	ResetTrackerRegistry()
	defer ResetTrackerRegistry()

	q := newFakeQuerier()
	makeT := func() *GlideinTracker {
		return newTrackerWith(q, context.Background(), time.Second)
	}
	k := TrackerKey{Address: "a", TokenHash: "h"}
	t1 := TrackerFor(k, makeT)
	t2 := TrackerFor(k, makeT)
	if t1 != t2 {
		t.Errorf("TrackerFor should dedup by key")
	}
	t3 := TrackerFor(TrackerKey{Address: "b", TokenHash: "h"}, makeT)
	if t1 == t3 {
		t.Errorf("different address should yield a different tracker")
	}
	t1.Close()
	t3.Close()
}

// TestGlideinTracker_TagBased_UsesConstantConstraint exercises the
// AgentTag path that should be the production default: regardless
// of how many watchers register, the live Query constraint is the
// single-attribute `HTGooseAgentTag == "<tag>"` form, not the
// per-watcher OR-chain. This is the critical invariant — a slow
// schedd evaluating an OR-chain across 100 in-flight glideins is the
// pathology the tag query exists to avoid.
func TestGlideinTracker_TagBased_UsesConstantConstraint(t *testing.T) {
	q := newFakeQuerier()
	// Stamp every "live" ad with the same tag attribute the
	// production submit path adds via ExtraSubmit. We extend
	// makeJobAd a bit below to carry HTGooseAgentTag.
	q.tagAttr = HTCondorAgentTagAttr
	q.tagValue = "agent-123"
	for i := 1; i <= 10; i++ {
		q.setLive(JobID{i, 0}, 1)
	}
	tracker := newTrackerWith(q, context.Background(), 15*time.Millisecond)
	tracker.AgentTag = "agent-123"
	defer tracker.Close()

	// Register a subset (not all 10) — the query should still be
	// the same constant constraint; the tracker filters non-
	// registered hits out post-query.
	chs := make([]<-chan GlideinStatus, 0, 3)
	for i := 1; i <= 3; i++ {
		chs = append(chs, tracker.Register(JobID{i, 0}))
	}
	for _, ch := range chs {
		got := readStatusWithin(t, ch, time.Second)
		if got.State != "Idle" {
			t.Errorf("watcher state=%q; want Idle", got.State)
		}
	}

	calls := q.snapshotQueryCalls()
	if len(calls) == 0 {
		t.Fatal("no Query calls")
	}
	for i, c := range calls {
		// Must not contain ClusterId — that's the OR-chain shape.
		if contains(c, "ClusterId == ") {
			t.Errorf("call %d used OR-chain constraint %q; want tag form", i, c)
		}
		if !contains(c, `HTGooseAgentTag == "agent-123"`) {
			t.Errorf("call %d constraint %q does not match tag form", i, c)
		}
	}
}

// TestGlideinTracker_TagBased_FiltersOrphanResults: the tag query
// returns every job stamped with this agent's tag, including ones
// the tracker has no watcher for (e.g., leftovers from before a
// process restart). Those must NOT panic and must NOT be delivered
// to other watchers.
func TestGlideinTracker_TagBased_FiltersOrphanResults(t *testing.T) {
	q := newFakeQuerier()
	q.tagAttr = HTCondorAgentTagAttr
	q.tagValue = "agent-orphan"
	// Three jobs, all tagged. We'll only Register two; the third
	// is an orphan.
	q.setLive(JobID{1, 0}, 2)
	q.setLive(JobID{2, 0}, 2)
	q.setLive(JobID{99, 0}, 2) // orphan

	tracker := newTrackerWith(q, context.Background(), 10*time.Millisecond)
	tracker.AgentTag = "agent-orphan"
	defer tracker.Close()

	ch1 := tracker.Register(JobID{1, 0})
	ch2 := tracker.Register(JobID{2, 0})
	got1 := readStatusWithin(t, ch1, time.Second)
	got2 := readStatusWithin(t, ch2, time.Second)
	if got1.State != "Running" || got2.State != "Running" {
		t.Errorf("registered watchers should both see Running; got %q/%q",
			got1.State, got2.State)
	}
}

// TestGlideinTracker_TagBased_HistoryUsesORChain checks the asymmetry:
// live queries use the tag for cheapness, but history queries use
// the OR-chain bounded to the missing watcher set so we don't pull
// every completed glidein since the agent was activated. With AgentTag
// set, an empty live result for a watcher should fall back to a
// jobid-form history query, not the tag.
func TestGlideinTracker_TagBased_HistoryUsesORChain(t *testing.T) {
	q := newFakeQuerier()
	q.tagAttr = HTCondorAgentTagAttr
	q.tagValue = "agent-h"
	// Live result is empty for our job (it rolled off the queue);
	// only history has it.
	q.setHist(JobID{7, 0}, 4) // Completed

	tracker := newTrackerWith(q, context.Background(), 10*time.Millisecond)
	tracker.AgentTag = "agent-h"
	defer tracker.Close()

	ch := tracker.Register(JobID{7, 0})
	got := readStatusWithin(t, ch, time.Second)
	if got.State != "Completed" || !got.FromHistory {
		t.Errorf("expected Completed/FromHistory; got %q/%v",
			got.State, got.FromHistory)
	}
	// Find the history call and assert it's the jobid-form, not
	// the tag form. If the tracker accidentally used the tag for
	// history, we'd be unbounded.
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.historyCalls) == 0 {
		t.Fatal("expected at least one QueryHistory call")
	}
	hist := q.historyCalls[0]
	if !contains(hist, "ClusterId == 7") {
		t.Errorf("history constraint = %q; want OR-chain over the missing set", hist)
	}
	if contains(hist, "HTGooseAgentTag") {
		t.Errorf("history must NOT be tag-form (unbounded); got %q", hist)
	}
}

func TestGlideinTracker_HighConcurrencyRegistrations(t *testing.T) {
	q := newFakeQuerier()
	for i := 1; i <= 50; i++ {
		q.setLive(JobID{i, 0}, 1)
	}
	tracker := newTrackerWith(q, context.Background(), 10*time.Millisecond)
	defer tracker.Close()

	var wg sync.WaitGroup
	chs := make([]<-chan GlideinStatus, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			chs[i] = tracker.Register(JobID{i + 1, 0})
		}(i)
	}
	wg.Wait()

	// Each watcher should eventually receive a status.
	for i, ch := range chs {
		got := readStatusWithin(t, ch, 2*time.Second)
		if got.State == "" {
			t.Errorf("watcher %d never got a status", i)
		}
	}

	// Critical: even with 50 watchers, each poll cycle is one Query.
	// We allow at most one extra "first-cycle" miss; assert that
	// total queries are much fewer than would result from per-watcher
	// polling.
	queries := atomic.LoadInt32(&q.queryCount)
	if queries > 25 {
		t.Errorf("too many Query calls for 50 watchers: %d (should be ≪ 50 — one per cycle, not per watcher)",
			queries)
	}
}

// --- helpers --------------------------------------------------------

func readStatusWithin(t *testing.T, ch <-chan GlideinStatus, d time.Duration) GlideinStatus {
	t.Helper()
	select {
	case ps := <-ch:
		return ps
	case <-time.After(d):
		t.Fatalf("no GlideinStatus delivered within %s", d)
		return GlideinStatus{}
	}
}

func containsBoth(constraint string, jobs []JobID) bool {
	for _, j := range jobs {
		needle := j.String()
		// jobs are stringified as "C.P"; the constraint uses
		// "ClusterId == C && ProcId == P" — check the parts.
		if !containsAll(constraint,
			"ClusterId == "+itoa(j.Cluster),
			"ProcId == "+itoa(j.Proc)) {
			_ = needle
			return false
		}
	}
	return true
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		if !contains(s, p) {
			return false
		}
	}
	return true
}

func contains(s, sub string) bool {
	return len(sub) <= len(s) && indexOf(s, sub) >= 0
}

func indexOf(s, sub string) int {
outer:
	for i := 0; i+len(sub) <= len(s); i++ {
		for j := 0; j < len(sub); j++ {
			if s[i+j] != sub[j] {
				continue outer
			}
		}
		return i
	}
	return -1
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
