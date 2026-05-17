package schedrl

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The Schedd-bound methods on Scheduler take a *htcondor.Schedd
// and dial out — too heavy for a unit test. We exercise the gates
// directly via acquireQuery / acquireSubmit / release*, which is
// what those methods all reduce to.

func TestScheduler_QueryConcurrencyCap(t *testing.T) {
	r := NewRegistry(Limits{QueryConcurrency: 2}, nil)
	s := r.For("test")

	// Acquire twice; the third should block until a release.
	ctx := context.Background()
	if err := s.acquireQuery(ctx); err != nil {
		t.Fatalf("acquire 1: %v", err)
	}
	if err := s.acquireQuery(ctx); err != nil {
		t.Fatalf("acquire 2: %v", err)
	}

	// Third acquire times out via context.
	tCtx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	if err := s.acquireQuery(tCtx); err == nil {
		s.releaseQuery() // cleanup if the cap silently let us in
		t.Fatalf("third acquire should have blocked")
	}

	// Release one slot and prove a follow-up acquire succeeds.
	s.releaseQuery()
	if err := s.acquireQuery(ctx); err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	s.releaseQuery()
	s.releaseQuery()
}

func TestScheduler_SubmitConcurrencyCapDefaultsToOne(t *testing.T) {
	// Mirror production: SubmitConcurrency=1 means at most one
	// in-flight Submit; the second waits on the first.
	r := NewRegistry(Limits{SubmitConcurrency: 1}, nil)
	s := r.For("submit-cap")

	if err := s.acquireSubmit(context.Background()); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	tCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := s.acquireSubmit(tCtx); err == nil {
		t.Errorf("second acquire should block while first holds the slot")
		s.releaseSubmit()
	}
	s.releaseSubmit()
	// And we can take it again now.
	if err := s.acquireSubmit(context.Background()); err != nil {
		t.Errorf("acquire after release: %v", err)
	}
	s.releaseSubmit()
}

func TestScheduler_ZeroConcurrencyMeansNoCap(t *testing.T) {
	// Sentinel: a zero value for *Concurrency should disable the
	// gate, not "deny everything". This is the Go-idiom safety net
	// for callers that forget to set defaults.
	r := NewRegistry(Limits{}, nil)
	s := r.For("uncapped")
	for i := 0; i < 100; i++ {
		if err := s.acquireQuery(context.Background()); err != nil {
			t.Fatalf("acquire %d: %v", i, err)
		}
	}
	// Don't bother releasing — the sem is nil, releases are no-ops.
}

func TestScheduler_QueryRateLimiter(t *testing.T) {
	// 4 tokens/sec with a burst of 1 → first call immediate, second
	// call waits ~250ms.
	r := NewRegistry(Limits{
		QueryConcurrency: 100,
		QueryRate:        4,
		QueryBurst:       1,
	}, nil)
	s := r.For("rate")

	t0 := time.Now()
	for i := 0; i < 3; i++ {
		if err := s.acquireQuery(context.Background()); err != nil {
			t.Fatalf("iter %d: %v", i, err)
		}
		s.releaseQuery()
	}
	elapsed := time.Since(t0)
	// 3 tokens at 4/sec ≈ 500ms minimum (burst=1 means the first is
	// free, the next two each cost ~250ms). Allow some slack on
	// slow CI.
	if elapsed < 400*time.Millisecond {
		t.Errorf("rate limiter let 3 acquires through in %s; expected ≥ 400ms",
			elapsed)
	}
	if elapsed > 2*time.Second {
		t.Errorf("rate limiter is too slow: %s", elapsed)
	}
}

func TestScheduler_AcquireTimeout(t *testing.T) {
	r := NewRegistry(Limits{
		QueryConcurrency: 1,
		AcquireTimeout:   25 * time.Millisecond,
	}, nil)
	s := r.For("timeout")
	if err := s.acquireQuery(context.Background()); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	defer s.releaseQuery()

	t0 := time.Now()
	err := s.acquireQuery(context.Background())
	if err == nil {
		t.Errorf("acquire should have timed out")
		s.releaseQuery()
	}
	elapsed := time.Since(t0)
	if elapsed < 20*time.Millisecond || elapsed > 200*time.Millisecond {
		t.Errorf("AcquireTimeout elapsed=%s; want ~25ms", elapsed)
	}
}

func TestScheduler_ConcurrentLoad_RespectsConcurrencyCap(t *testing.T) {
	// Spawn many workers; track the maximum number in flight at
	// any moment.
	r := NewRegistry(Limits{QueryConcurrency: 3}, nil)
	s := r.For("load")

	const workers = 32
	const opsPerWorker = 10
	var inFlight int32
	var peak int32
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < opsPerWorker; i++ {
				if err := s.acquireQuery(context.Background()); err != nil {
					t.Errorf("acquire: %v", err)
					return
				}
				now := atomic.AddInt32(&inFlight, 1)
				for {
					p := atomic.LoadInt32(&peak)
					if now <= p || atomic.CompareAndSwapInt32(&peak, p, now) {
						break
					}
				}
				time.Sleep(time.Millisecond)
				atomic.AddInt32(&inFlight, -1)
				s.releaseQuery()
			}
		}()
	}
	wg.Wait()
	if peak > 3 {
		t.Errorf("peak in-flight=%d exceeds cap of 3", peak)
	}
}

func TestRegistry_SameAddressReturnsSameScheduler(t *testing.T) {
	r := NewRegistry(DefaultLimits(), nil)
	a := r.For("alpha")
	b := r.For("alpha")
	c := r.For("beta")
	if a != b {
		t.Errorf("registry should dedup by address: got two Schedulers for 'alpha'")
	}
	if a == c {
		t.Errorf("different addresses should yield different Schedulers")
	}
}

func TestRegistry_SetLimitsFor(t *testing.T) {
	r := NewRegistry(Limits{QueryConcurrency: 100}, nil)
	// Pre-register; SetLimitsFor should replace the entry.
	_ = r.For("addr")
	r.SetLimitsFor("addr", Limits{QueryConcurrency: 1})
	s := r.For("addr")
	if got := s.Limits().QueryConcurrency; got != 1 {
		t.Errorf("Limits().QueryConcurrency = %d; want 1 after override", got)
	}
}

func TestRegistry_Snapshot(t *testing.T) {
	r := NewRegistry(DefaultLimits(), nil)
	_ = r.For("one")
	_ = r.For("two")
	got := r.Snapshot()
	if len(got) != 2 {
		t.Errorf("Snapshot len=%d; want 2", len(got))
	}
	sawOne, sawTwo := false, false
	for _, a := range got {
		switch a {
		case "one":
			sawOne = true
		case "two":
			sawTwo = true
		}
	}
	if !sawOne || !sawTwo {
		t.Errorf("Snapshot missing addresses; got %v", got)
	}
}

func TestScheduler_CancelledContextCancelsAcquire(t *testing.T) {
	r := NewRegistry(Limits{QueryConcurrency: 1}, nil)
	s := r.For("cancel")
	if err := s.acquireQuery(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.releaseQuery()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately
	if err := s.acquireQuery(ctx); err == nil {
		t.Errorf("acquire with cancelled context should error")
		s.releaseQuery()
	}
}

// TestScheduler_DoQuery_GatesClosure: the closure-style entry point
// shares the same query gate as the typed Query() method, so two
// concurrent closures with QueryConcurrency=1 must serialise.
func TestScheduler_DoQuery_GatesClosure(t *testing.T) {
	r := NewRegistry(Limits{QueryConcurrency: 1}, nil)
	s := r.For("do-query")

	releaseFirst := make(chan struct{})
	firstStarted := make(chan struct{})
	go func() {
		_ = s.DoQuery(context.Background(), func(_ context.Context) error {
			close(firstStarted)
			<-releaseFirst
			return nil
		})
	}()
	<-firstStarted
	tCtx, cancel := context.WithTimeout(context.Background(),
		20*time.Millisecond)
	defer cancel()
	err := s.DoQuery(tCtx, func(_ context.Context) error {
		t.Fatal("second closure should not have acquired the gate")
		return nil
	})
	if err == nil {
		t.Errorf("second DoQuery should have timed out")
	}
	close(releaseFirst)
}

// TestScheduler_DoSubmit_GatesIndependentOfDoQuery: DoSubmit uses
// the SubmitConcurrency budget, separate from query gate. A held
// query gate must not block a fresh DoSubmit.
func TestScheduler_DoSubmit_GatesIndependentOfDoQuery(t *testing.T) {
	r := NewRegistry(Limits{
		QueryConcurrency: 1,
		SubmitConcurrency: 1,
	}, nil)
	s := r.For("indep")

	// Hold the query gate.
	holdCtx, holdCancel := context.WithCancel(context.Background())
	defer holdCancel()
	queryHeld := make(chan struct{})
	go func() {
		_ = s.DoQuery(context.Background(), func(_ context.Context) error {
			close(queryHeld)
			<-holdCtx.Done()
			return nil
		})
	}()
	<-queryHeld

	// DoSubmit should succeed immediately.
	done := make(chan struct{})
	go func() {
		_ = s.DoSubmit(context.Background(), func(_ context.Context) error {
			close(done)
			return nil
		})
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Errorf("DoSubmit blocked while only the query gate was held")
	}
}
