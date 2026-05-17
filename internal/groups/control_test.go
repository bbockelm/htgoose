package groups

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/pressure"
)

// --- Test doubles -----------------------------------------------------

type stubStore struct {
	groups    []*Group
	factories map[string][]Factory
}

func (s *stubStore) ListGroupsForLoop(_ context.Context) ([]*Group, error) {
	return s.groups, nil
}
func (s *stubStore) GetGroupFactories(_ context.Context, gid string) ([]Factory, error) {
	return s.factories[gid], nil
}

type stubMatcher struct {
	report *PressureReport
}

func (m *stubMatcher) Discover(_ context.Context, _ *Group) (*PressureReport, error) {
	return m.report, nil
}

type recordingDispatcher struct {
	mu       sync.Mutex
	requests []GlideinRequest
	errOnce  bool // return error on the first Dispatch call
}

func (d *recordingDispatcher) Dispatch(_ context.Context, req GlideinRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.requests = append(d.requests, req)
	if d.errOnce {
		d.errOnce = false
		return errors.New("simulated dispatcher failure")
	}
	return nil
}

func (d *recordingDispatcher) snapshot() []GlideinRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]GlideinRequest, len(d.requests))
	copy(out, d.requests)
	return out
}

// --- Helpers ----------------------------------------------------------

func makeLoop(t *testing.T,
	store ControlStore, matcher PressureSource,
	bindings BindingResolver, userPools UserPoolResolver,
	dispatcher Dispatcher,
) *ControlLoop {
	t.Helper()
	return &ControlLoop{
		Store:      store,
		Matcher:    matcher,
		Controller: pressure.NewController(),
		Dispatcher: dispatcher,
		Bindings:   bindings,
		UserPools:  userPools,
		Options: ControlLoopOptions{
			Limits: pressure.Limits{
				MaxRunningGlideinsPerEntry: 100,
				MaxIdleGlideinsPerEntry:    100,
				RampUpAttenuation:          1, // no attenuation in tests
			},
		},
		Logger: zerolog.New(zerolog.NewTestWriter(t)),
	}
}

func idleJobs(n, cpus, memMB int, schedd string) []JobSummary {
	out := make([]JobSummary, n)
	for i := 0; i < n; i++ {
		out[i] = JobSummary{
			ClusterID:   i + 1,
			Schedd:      schedd,
			JobStatus:   1,
			RequestCPUs: cpus,
			RequestMem:  memMB,
		}
	}
	return out
}

// --- Tests ------------------------------------------------------------

func TestControlLoop_HappyPath(t *testing.T) {
	g := &Group{ID: "g", Name: "g", Enabled: true}
	e := entry("e", 4, 16384, "")
	store := &stubStore{
		groups:    []*Group{g},
		factories: map[string][]Factory{"g": {{ID: "f", Name: "f", Entries: []FactoryEntry{e}}}},
	}
	matcher := &stubMatcher{report: &PressureReport{
		GroupID:   "g",
		JobsTotal: 4,
		Jobs:      idleJobs(4, 1, 4096, "user-schedd"),
	}}
	bindings := &StaticBindings{M: map[string]EntryBinding{
		"e": {EntryID: "e", TargetID: "t", ClientID: "c",
			SitePoolCollector: "site.example:9618"},
	}}
	pools := &StaticUserPools{M: map[string]GroupUserPool{
		"g": {GroupID: "g", Collector: "user.example:9618"},
	}}
	dispatcher := &recordingDispatcher{}

	loop := makeLoop(t, store, matcher, bindings, pools, dispatcher)
	if err := loop.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}

	// 4 idle jobs × 1 cpu / 4 cpus per entry = 1 glidein. Ramp=1, no caps → ask 1.
	got := dispatcher.snapshot()
	if len(got) != 1 {
		t.Fatalf("want 1 dispatched glidein; got %d (%+v)", len(got), got)
	}
	req := got[0]
	if req.GroupName != "g" || req.Entry.ID != "e" {
		t.Errorf("dispatched glidein mis-routed: %+v", req)
	}
	if req.Binding.ClientID != "c" {
		t.Errorf("binding not passed through: %+v", req.Binding)
	}
	if req.GroupPool.Collector != "user.example:9618" {
		t.Errorf("user-pool not passed through: %+v", req.GroupPool)
	}
	if req.ResourceName == "" {
		t.Errorf("ResourceName not set")
	}
}

func TestControlLoop_NoPressure_NoDispatch(t *testing.T) {
	g := &Group{ID: "g", Name: "g", Enabled: true}
	e := entry("e", 4, 16384, "")
	store := &stubStore{
		groups:    []*Group{g},
		factories: map[string][]Factory{"g": {{ID: "f", Entries: []FactoryEntry{e}}}},
	}
	matcher := &stubMatcher{report: &PressureReport{GroupID: "g", JobsTotal: 0}}
	dispatcher := &recordingDispatcher{}
	loop := makeLoop(t, store, matcher,
		&StaticBindings{M: map[string]EntryBinding{"e": {ClientID: "c"}}},
		&StaticUserPools{M: map[string]GroupUserPool{"g": {GroupID: "g"}}},
		dispatcher)

	if err := loop.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if len(dispatcher.snapshot()) != 0 {
		t.Errorf("expected no dispatches on zero pressure; got %d",
			len(dispatcher.snapshot()))
	}
}

func TestControlLoop_NoBinding_SkipsButContinues(t *testing.T) {
	// Two entries; one has a binding, the other doesn't. The bound
	// one should still get dispatched even though the loop logs and
	// skips the unbound.
	g := &Group{ID: "g", Name: "g", Enabled: true}
	e1 := entry("e1", 4, 16384, "")
	e2 := entry("e2", 4, 16384, "")
	store := &stubStore{
		groups: []*Group{g},
		factories: map[string][]Factory{"g": {
			{ID: "f", Entries: []FactoryEntry{e1, e2}},
		}},
	}
	matcher := &stubMatcher{report: &PressureReport{
		GroupID: "g", JobsTotal: 4,
		Jobs: idleJobs(4, 1, 4096, "s"),
	}}
	dispatcher := &recordingDispatcher{}
	loop := makeLoop(t, store, matcher,
		&StaticBindings{M: map[string]EntryBinding{
			"e1": {EntryID: "e1", ClientID: "c1"}, // e2 deliberately missing
		}},
		&StaticUserPools{M: map[string]GroupUserPool{"g": {GroupID: "g"}}},
		dispatcher)

	if err := loop.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	got := dispatcher.snapshot()
	if len(got) != 1 || got[0].Entry.ID != "e1" {
		t.Errorf("bound entry should have been dispatched; got %v", got)
	}
}

func TestControlLoop_DispatchErrorHaltsThisEntryOnly(t *testing.T) {
	g := &Group{ID: "g", Name: "g", Enabled: true}
	e := entry("e", 4, 16384, "")
	store := &stubStore{
		groups:    []*Group{g},
		factories: map[string][]Factory{"g": {{ID: "f", Entries: []FactoryEntry{e}}}},
	}
	// 16 idle jobs × 1 cpu / 4 = 4 glideins of demand; with err on
	// first dispatch we should record only the first call and bail.
	matcher := &stubMatcher{report: &PressureReport{
		GroupID: "g", JobsTotal: 16,
		Jobs: idleJobs(16, 1, 4096, "s"),
	}}
	dispatcher := &recordingDispatcher{errOnce: true}
	loop := makeLoop(t, store, matcher,
		&StaticBindings{M: map[string]EntryBinding{"e": {EntryID: "e", ClientID: "c"}}},
		&StaticUserPools{M: map[string]GroupUserPool{"g": {GroupID: "g"}}},
		dispatcher)

	if err := loop.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	got := dispatcher.snapshot()
	if len(got) != 1 {
		t.Errorf("dispatcher error should halt entry; got %d records", len(got))
	}
}

func TestControlLoop_MatchFiltersOutEntries(t *testing.T) {
	g := &Group{ID: "g", Name: "g", Enabled: true,
		MatchExpr: `TARGET.GLIDEIN_Site == "WantSite"`}
	good := entry("good", 4, 16384, "")
	good.Site = "WantSite"
	bad := entry("bad", 4, 16384, "")
	bad.Site = "OtherSite"
	store := &stubStore{
		groups: []*Group{g},
		factories: map[string][]Factory{"g": {
			{ID: "f", Entries: []FactoryEntry{good, bad}},
		}},
	}
	matcher := &stubMatcher{report: &PressureReport{
		GroupID: "g", JobsTotal: 4,
		Jobs: idleJobs(4, 1, 4096, "s"),
	}}
	dispatcher := &recordingDispatcher{}
	loop := makeLoop(t, store, matcher,
		&StaticBindings{M: map[string]EntryBinding{
			"good": {EntryID: "good", ClientID: "cg"},
			"bad":  {EntryID: "bad", ClientID: "cb"},
		}},
		&StaticUserPools{M: map[string]GroupUserPool{"g": {GroupID: "g"}}},
		dispatcher)

	if err := loop.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	got := dispatcher.snapshot()
	if len(got) != 1 || got[0].Entry.ID != "good" {
		t.Errorf("expected only 'good' entry to dispatch; got %v", got)
	}
}

func TestControlLoop_LeftoverCarriesAcrossTicks(t *testing.T) {
	// Single entry, demand=6 cores/cycle, shape=4 cpu → 1.5 glideins
	// per cycle with ramp=1. Tick 1 asks 1, leftover 0.5. Tick 2
	// (same demand) sees 1 outstanding glidein in "running", deficit
	// is 2 cores → 0.5 + leftover 0.5 = 1 → asks 1, leftover 0.
	//
	// But with our current loop the "running glideins" counter is
	// not yet wired — we always pass 0. So tick 2's input is the
	// same as tick 1's. That makes the leftover the only progress
	// vector. We assert that two cycles of (asked + leftover-saved)
	// converges to the same totals the controller's unit test
	// already validates.
	g := &Group{ID: "g", Name: "g", Enabled: true}
	e := entry("e", 4, 16384, "")
	store := &stubStore{
		groups:    []*Group{g},
		factories: map[string][]Factory{"g": {{ID: "f", Entries: []FactoryEntry{e}}}},
	}
	matcher := &stubMatcher{report: &PressureReport{
		GroupID: "g", JobsTotal: 6,
		Jobs: idleJobs(6, 1, 4096, "s"),
	}}
	dispatcher := &recordingDispatcher{}
	loop := makeLoop(t, store, matcher,
		&StaticBindings{M: map[string]EntryBinding{"e": {EntryID: "e", ClientID: "c"}}},
		&StaticUserPools{M: map[string]GroupUserPool{"g": {GroupID: "g"}}},
		dispatcher)

	if err := loop.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := len(dispatcher.snapshot()); got != 1 {
		t.Fatalf("tick 1 asked %d; want 1", got)
	}
	// Second tick: ledger reaches 2 total (the carried-over 0.5 +
	// new 1.5 = 2.0; ask 2, leftover 0). Since the loop currently
	// doesn't subtract outstanding glideins (GlideinsRunning=0),
	// the controller sees 1.5 demand again + 0.5 leftover.
	if err := loop.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := len(dispatcher.snapshot())
	if got != 3 {
		t.Errorf("after tick 2 total dispatches = %d; want 3 (tick1=1, tick2=2)", got)
	}
}

func TestControlLoop_Run_StopsOnContextCancel(t *testing.T) {
	g := &Group{ID: "g", Name: "g", Enabled: true}
	e := entry("e", 4, 16384, "")
	store := &stubStore{
		groups:    []*Group{g},
		factories: map[string][]Factory{"g": {{ID: "f", Entries: []FactoryEntry{e}}}},
	}
	matcher := &stubMatcher{report: &PressureReport{GroupID: "g"}}
	loop := makeLoop(t, store, matcher,
		&StaticBindings{M: map[string]EntryBinding{"e": {EntryID: "e", ClientID: "c"}}},
		&StaticUserPools{M: map[string]GroupUserPool{"g": {GroupID: "g"}}},
		&recordingDispatcher{})
	loop.Options.Interval = 5 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- loop.Run(ctx) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Run returned %v; want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run did not stop on cancel within 1s")
	}
}

func TestControlLoop_Run_RejectsZeroInterval(t *testing.T) {
	loop := &ControlLoop{
		Controller: pressure.NewController(),
	}
	if err := loop.Run(context.Background()); err == nil {
		t.Errorf("Run with zero interval should error")
	}
}

// blockingDispatcher counts in-flight Dispatch calls and exposes
// the peak. Lets us assert "the loop actually fans out".
type blockingDispatcher struct {
	mu       sync.Mutex
	inFlight int
	peak     int
	hold     time.Duration
}

func (d *blockingDispatcher) Dispatch(ctx context.Context, _ GlideinRequest) error {
	d.mu.Lock()
	d.inFlight++
	if d.inFlight > d.peak {
		d.peak = d.inFlight
	}
	d.mu.Unlock()
	time.Sleep(d.hold)
	d.mu.Lock()
	d.inFlight--
	d.mu.Unlock()
	return nil
}

func (d *blockingDispatcher) Peak() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.peak
}

// TestControlLoop_GroupConcurrency_ParallelisesGroups exercises the
// group-level fan-out: with N groups all wanting one glidein each and
// a slow dispatcher, the peak-in-flight count should reflect the
// configured GroupConcurrency.
func TestControlLoop_GroupConcurrency_ParallelisesGroups(t *testing.T) {
	const N = 6
	gs := make([]*Group, N)
	facMap := map[string][]Factory{}
	bindings := map[string]EntryBinding{}
	pools := map[string]GroupUserPool{}
	for i := 0; i < N; i++ {
		gid := fmt.Sprintf("g%d", i)
		eid := fmt.Sprintf("e%d", i)
		e := entry(eid, 2, 1024, "")
		gs[i] = &Group{ID: gid, Name: gid, Enabled: true}
		gs[i].Factories = []Factory{{ID: "f" + gid, Entries: []FactoryEntry{e}}}
		facMap[gid] = gs[i].Factories
		bindings[eid] = EntryBinding{EntryID: eid, ClientID: "c"}
		pools[gid] = GroupUserPool{GroupID: gid}
	}
	matcher := &perGroupMatcher{
		report: func(gid string) *PressureReport {
			return &PressureReport{GroupID: gid, JobsTotal: 1,
				Jobs: idleJobs(1, 2, 512, "s")}
		},
	}
	disp := &blockingDispatcher{hold: 50 * time.Millisecond}

	loop := &ControlLoop{
		Store:      &stubStore{groups: gs, factories: facMap},
		Matcher:    matcher,
		Controller: pressure.NewController(),
		Dispatcher: disp,
		Bindings:   &StaticBindings{M: bindings},
		UserPools:  &StaticUserPools{M: pools},
		Options: ControlLoopOptions{
			Limits: pressure.Limits{
				MaxRunningGlideinsPerEntry: 10,
				MaxIdleGlideinsPerEntry:    10,
				RampUpAttenuation:          1,
			},
			GroupConcurrency:         4,
			EntryDispatchConcurrency: 1,
		},
		Logger: zerolog.New(zerolog.NewTestWriter(t)),
	}

	if err := loop.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if disp.Peak() < 2 {
		t.Errorf("peak in-flight=%d; expected ≥2 with GroupConcurrency=4",
			disp.Peak())
	}
	if disp.Peak() > 4 {
		t.Errorf("peak in-flight=%d exceeds GroupConcurrency=4", disp.Peak())
	}
}

// TestControlLoop_EntryDispatchConcurrency_ParallelisesEntries shows
// that a single group with multiple matched entries dispatches them
// in parallel up to EntryDispatchConcurrency.
func TestControlLoop_EntryDispatchConcurrency_ParallelisesEntries(t *testing.T) {
	const N = 5
	g := &Group{ID: "g", Name: "g", Enabled: true}
	entries := make([]FactoryEntry, N)
	bindings := map[string]EntryBinding{}
	for i := 0; i < N; i++ {
		entries[i] = entry(fmt.Sprintf("e%d", i), 2, 1024, "")
		bindings[entries[i].ID] = EntryBinding{
			EntryID: entries[i].ID, ClientID: "c"}
	}
	g.Factories = []Factory{{ID: "f", Entries: entries}}

	matcher := &stubMatcher{report: &PressureReport{
		GroupID: "g", JobsTotal: 1,
		Jobs: idleJobs(1, 2, 512, "s"),
	}}
	disp := &blockingDispatcher{hold: 50 * time.Millisecond}

	loop := &ControlLoop{
		Store:      &stubStore{groups: []*Group{g}, factories: map[string][]Factory{"g": g.Factories}},
		Matcher:    matcher,
		Controller: pressure.NewController(),
		Dispatcher: disp,
		Bindings:   &StaticBindings{M: bindings},
		UserPools:  &StaticUserPools{M: map[string]GroupUserPool{"g": {GroupID: "g"}}},
		Options: ControlLoopOptions{
			Limits: pressure.Limits{
				MaxRunningGlideinsPerEntry: 10,
				MaxIdleGlideinsPerEntry:    10,
				RampUpAttenuation:          1,
			},
			GroupConcurrency:         1,
			EntryDispatchConcurrency: 3,
		},
		Logger: zerolog.New(zerolog.NewTestWriter(t)),
	}

	if err := loop.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if disp.Peak() < 2 {
		t.Errorf("peak in-flight=%d; expected ≥2 with EntryDispatchConcurrency=3",
			disp.Peak())
	}
	if disp.Peak() > 3 {
		t.Errorf("peak in-flight=%d exceeds EntryDispatchConcurrency=3",
			disp.Peak())
	}
}

// recordingBatchDispatcher captures DispatchBatch calls and the
// counts they were called with. Satisfies BOTH Dispatcher (so the
// fallback path is also valid if a test mis-wires) and the new
// BatchDispatcher — the latter is the path we expect the loop to
// pick for FactoryKindGlideinWMS.
type recordingBatchDispatcher struct {
	mu      sync.Mutex
	batches []batchCall
	calls   []GlideinRequest // single-shot Dispatch calls (should be empty in routing tests)
}

type batchCall struct {
	req   GlideinRequest
	count int
}

func (d *recordingBatchDispatcher) Dispatch(_ context.Context, req GlideinRequest) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, req)
	return nil
}

func (d *recordingBatchDispatcher) DispatchBatch(_ context.Context, req GlideinRequest, count int) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.batches = append(d.batches, batchCall{req: req, count: count})
	return nil
}

func (d *recordingBatchDispatcher) batchSnapshot() []batchCall {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]batchCall, len(d.batches))
	copy(out, d.batches)
	return out
}

// TestControlLoop_RoutesByFactoryKind proves the per-Factory.Kind
// fork: a group with two factories — one kind=agent, one
// kind=glideinwms — should send each entry to its own dispatcher,
// and the glideinwms factory's plan should land via DispatchBatch
// (not the N×Dispatch loop), with the full Ask in the count.
func TestControlLoop_RoutesByFactoryKind(t *testing.T) {
	g := &Group{ID: "g", Name: "g", Enabled: true}
	eAgent := entry("e-agent", 4, 16384, "")
	eGWMS := entry("e-gwms", 4, 16384, "")

	store := &stubStore{
		groups: []*Group{g},
		factories: map[string][]Factory{
			"g": {
				{ID: "f-agent", Name: "f-agent",
					Kind: FactoryKindAgent, Entries: []FactoryEntry{eAgent}},
				{ID: "f-gwms", Name: "f-gwms",
					Kind: FactoryKindGlideinWMS, Endpoint: "factory.example:9618",
					Entries: []FactoryEntry{eGWMS}},
			},
		},
	}
	// 8 idle 1-cpu jobs → 4 cpus per entry → 2 glideins each
	matcher := &stubMatcher{report: &PressureReport{
		GroupID: "g", JobsTotal: 8,
		Jobs: idleJobs(8, 1, 4096, "user-schedd"),
	}}
	bindings := &StaticBindings{M: map[string]EntryBinding{
		"e-agent": {EntryID: "e-agent", TargetID: "t1", ClientID: "c1",
			SitePoolCollector: "site.example:9618"},
		"e-gwms": {EntryID: "e-gwms", TargetID: "t2", ClientID: "c2",
			SitePoolCollector: "site.example:9618"},
	}}
	pools := &StaticUserPools{M: map[string]GroupUserPool{
		"g": {GroupID: "g", Collector: "user.example:9618"},
	}}

	agentDisp := &recordingDispatcher{}      // Dispatcher only
	gwmsDisp := &recordingBatchDispatcher{}  // Dispatcher + BatchDispatcher

	loop := &ControlLoop{
		Store:      store,
		Matcher:    matcher,
		Controller: pressure.NewController(),
		Dispatchers: map[FactoryKind]Dispatcher{
			FactoryKindAgent:      agentDisp,
			FactoryKindGlideinWMS: gwmsDisp,
		},
		Bindings:  bindings,
		UserPools: pools,
		Options: ControlLoopOptions{
			Limits: pressure.Limits{
				MaxRunningGlideinsPerEntry: 100,
				MaxIdleGlideinsPerEntry:    100,
				RampUpAttenuation:          1,
			},
		},
		Logger: zerolog.New(zerolog.NewTestWriter(t)),
	}

	if err := loop.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}

	// Agent entry: N=2 1-by-1 Dispatch calls.
	agentCalls := agentDisp.snapshot()
	if len(agentCalls) != 2 {
		t.Errorf("agent dispatcher: want 2 Dispatch calls, got %d", len(agentCalls))
	}
	for _, c := range agentCalls {
		if c.Entry.ID != "e-agent" {
			t.Errorf("agent dispatcher saw non-agent entry %q", c.Entry.ID)
		}
		if c.Factory.Kind != FactoryKindAgent {
			t.Errorf("agent dispatcher got Factory.Kind=%q, want agent", c.Factory.Kind)
		}
	}

	// glideinwms entry: ONE DispatchBatch call with count=2 (NOT
	// 2 individual Dispatch calls — the BatchDispatcher path
	// should bypass the N-iteration loop).
	gwmsBatches := gwmsDisp.batchSnapshot()
	if len(gwmsBatches) != 1 {
		t.Fatalf("glideinwms dispatcher: want 1 DispatchBatch call, got %d", len(gwmsBatches))
	}
	if got := gwmsBatches[0].count; got != 2 {
		t.Errorf("DispatchBatch count=%d, want 2", got)
	}
	if gwmsBatches[0].req.Entry.ID != "e-gwms" {
		t.Errorf("glideinwms dispatcher saw entry %q, want e-gwms", gwmsBatches[0].req.Entry.ID)
	}
	if gwmsBatches[0].req.Factory.Kind != FactoryKindGlideinWMS {
		t.Errorf("glideinwms dispatcher got Factory.Kind=%q, want glideinwms", gwmsBatches[0].req.Factory.Kind)
	}
	if gwmsBatches[0].req.Factory.Endpoint != "factory.example:9618" {
		t.Errorf("glideinwms dispatcher got Factory.Endpoint=%q, want factory.example:9618",
			gwmsBatches[0].req.Factory.Endpoint)
	}
	// And the BatchDispatcher's plain Dispatch path must NOT have
	// been called for this run — the loop should prefer the batch
	// path whenever the type assertion succeeds.
	if len(gwmsDisp.calls) != 0 {
		t.Errorf("glideinwms dispatcher: got %d non-batched Dispatch calls, want 0 (loop should prefer DispatchBatch)",
			len(gwmsDisp.calls))
	}
}

// TestControlLoop_FallsBackToSingleDispatcher proves backwards
// compat: a test setup that wires only the legacy single
// .Dispatcher (no per-kind map) still works for both kinds,
// because dispatcherFor falls back to it.
func TestControlLoop_FallsBackToSingleDispatcher(t *testing.T) {
	g := &Group{ID: "g", Name: "g", Enabled: true}
	e := entry("e", 4, 16384, "")
	store := &stubStore{
		groups: []*Group{g},
		factories: map[string][]Factory{
			"g": {{ID: "f", Name: "f", Kind: FactoryKindGlideinWMS, Entries: []FactoryEntry{e}}},
		},
	}
	matcher := &stubMatcher{report: &PressureReport{
		GroupID: "g", JobsTotal: 4,
		Jobs: idleJobs(4, 1, 4096, "user-schedd"),
	}}
	bindings := &StaticBindings{M: map[string]EntryBinding{
		"e": {EntryID: "e", TargetID: "t", ClientID: "c"},
	}}
	pools := &StaticUserPools{M: map[string]GroupUserPool{
		"g": {GroupID: "g", Collector: "user.example:9618"},
	}}
	disp := &recordingDispatcher{}
	loop := makeLoop(t, store, matcher, bindings, pools, disp)

	if err := loop.Tick(context.Background()); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	if len(disp.snapshot()) != 1 {
		t.Errorf("want 1 Dispatch call via fallback; got %d", len(disp.snapshot()))
	}
}

// perGroupMatcher returns a different PressureReport per group;
// useful for testing the parallel-groups path where each group
// should see its own pressure.
type perGroupMatcher struct {
	report func(groupID string) *PressureReport
}

func (m *perGroupMatcher) Discover(_ context.Context, g *Group) (*PressureReport, error) {
	return m.report(g.ID), nil
}
