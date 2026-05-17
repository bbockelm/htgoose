// Package schedrl is the rate-limit + concurrency-cap layer that
// sits between htgoose code and the bare golang-htcondor Schedd /
// Collector calls. It exists because:
//
//   - The HTCondor schedd has a single global write lock; concurrent
//     Submit calls serialise inside the daemon and pile up backpressure
//     on the client. Capping at one Submit-in-flight per schedd
//     matches the actual contention point.
//
//   - Queries fork/exec inside the schedd. Concurrent queries multiply
//     daemon CPU and can starve the same daemon's RPC thread that
//     answers Submits. Capping at a low concurrency keeps the daemon
//     responsive.
//
//   - When the htgoose process talks to a given schedd from many
//     places — control loop, frontend matcher, agent submit_glideins —
//     they should all share the same limiter so the *schedd* sees a
//     coherent ceiling, not 3×N independent fan-out.
//
// The package is intentionally thin: it wraps Schedd's existing
// methods with semaphore + token-bucket gates. Callers still hold a
// *htcondor.Schedd and get classad.ClassAd results; semantics are
// unchanged on success.
package schedrl

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/PelicanPlatform/classad/classad"
	htcondor "github.com/bbockelm/golang-htcondor"
	"golang.org/x/time/rate"
)

// Limits define a single schedd's per-operation-class budget.
//
// Two classes: queries (Schedd.Query, Schedd.QueryHistory,
// Collector.LocateDaemon) and writes (Schedd.Submit,
// Schedd.Reschedule). Writes are the painful one — they take the
// schedd's global write lock — but queries are also bounded because
// each one forks inside the schedd.
//
// Zero or negative values disable the corresponding control. A
// concurrency of zero means "no cap" (NOT "deny everything") to
// match Go's "zero value is usable" convention.
type Limits struct {
	// QueryConcurrency caps in-flight Query/QueryHistory/Locate
	// calls. 0 = no cap.
	QueryConcurrency int
	// QueryRate caps Query/QueryHistory/Locate calls per second.
	// 0 = no cap.
	QueryRate float64
	// QueryBurst is the token bucket size for QueryRate. 0
	// defaults to int(QueryRate)+1.
	QueryBurst int

	// SubmitConcurrency caps in-flight Submit calls. 0 = no cap;
	// production almost always wants 1.
	SubmitConcurrency int
	// SubmitRate caps Submit calls per second. 0 = no cap.
	SubmitRate float64
	// SubmitBurst is the token bucket size for SubmitRate. 0
	// defaults to int(SubmitRate)+1.
	SubmitBurst int

	// AcquireTimeout caps how long Acquire-style methods will wait
	// for a slot/token before returning an error. Zero means "wait
	// as long as the caller's context allows". Useful when the
	// control loop wants to skip rather than queue.
	AcquireTimeout time.Duration
}

// DefaultLimits is a conservative starting point for a healthy
// single-schedd workload. Cleared by operator override at start-up
// (we'll plumb that later); kept here so a missing config doesn't
// produce zero-cap behaviour.
func DefaultLimits() Limits {
	return Limits{
		QueryConcurrency:  4,
		QueryRate:         8, // 8 queries/sec
		SubmitConcurrency: 1,
		SubmitRate:        4, // 4 submits/sec
	}
}

// Scheduler is the per-schedd gate. Constructed via Registry.For;
// callers should not instantiate directly because the *address* is
// the contention key and dedup happens in the registry.
type Scheduler struct {
	address string
	limits  Limits
	logger  Logger

	querySem  chan struct{} // buffered len=concurrency; nil = no cap
	submitSem chan struct{}

	queryRL  *rate.Limiter
	submitRL *rate.Limiter
}

// Logger is the minimal interface we use so callers can plug in
// zerolog/log/anything. Keep it tiny so we don't make this package
// depend on a specific logger.
type Logger interface {
	Debugf(format string, args ...any)
	Warnf(format string, args ...any)
}

type nopLogger struct{}

func (nopLogger) Debugf(string, ...any) {}
func (nopLogger) Warnf(string, ...any)  {}

// Address returns the schedd sinful this Scheduler gates.
func (s *Scheduler) Address() string { return s.address }

// Limits returns a copy of the configured limits.
func (s *Scheduler) Limits() Limits { return s.limits }

// DoQuery runs fn under the query gate (concurrency + rate limit).
// Use this for non-HTCondor query-class operations — e.g. SLURM's
// squeue/sacct subprocesses — that don't fit the htcondor.Schedd
// type signatures the Query/QueryHistory wrappers expect.
//
// The closure executes inside the gate; release happens when fn
// returns regardless of error. fn should accept ctx and honour it
// for cancellation/timeout; the wait for a slot is itself bounded
// by ctx (or Limits.AcquireTimeout, whichever is sooner).
func (s *Scheduler) DoQuery(ctx context.Context, fn func(ctx context.Context) error) error {
	if err := s.acquireQuery(ctx); err != nil {
		return err
	}
	defer s.releaseQuery()
	return fn(ctx)
}

// DoSubmit is the write-class equivalent of DoQuery. Routes SLURM
// sbatch (and other batch systems' submit equivalents) through the
// same per-host write semaphore + rate bucket the HTCondor Submit
// path uses, so concurrent code paths can't collectively oversubmit.
func (s *Scheduler) DoSubmit(ctx context.Context, fn func(ctx context.Context) error) error {
	if err := s.acquireSubmit(ctx); err != nil {
		return err
	}
	defer s.releaseSubmit()
	return fn(ctx)
}

// Query runs Schedd.Query under the query gate.
func (s *Scheduler) Query(ctx context.Context, schedd *htcondor.Schedd,
	constraint string, projection []string) ([]*classad.ClassAd, error) {
	if err := s.acquireQuery(ctx); err != nil {
		return nil, err
	}
	defer s.releaseQuery()
	return schedd.Query(ctx, constraint, projection)
}

// QueryHistory runs Schedd.QueryHistory under the query gate.
func (s *Scheduler) QueryHistory(ctx context.Context, schedd *htcondor.Schedd,
	constraint string, projection []string) ([]*classad.ClassAd, error) {
	if err := s.acquireQuery(ctx); err != nil {
		return nil, err
	}
	defer s.releaseQuery()
	return schedd.QueryHistory(ctx, constraint, projection)
}

// LocateSchedd runs Collector.LocateDaemon("Schedd", name) under
// the query gate. The collector is at a *different* address from
// the schedd, but in practice it's the same daemon-host load: when
// the schedd is hot, the collector is too. Sharing the query gate
// is a deliberate simplification.
func (s *Scheduler) LocateSchedd(ctx context.Context, coll *htcondor.Collector,
	name string) (*htcondor.DaemonLocation, error) {
	if err := s.acquireQuery(ctx); err != nil {
		return nil, err
	}
	defer s.releaseQuery()
	return coll.LocateDaemon(ctx, "Schedd", name)
}

// Submit runs Schedd.Submit under the write gate. Returns the
// cluster string the underlying call produces.
func (s *Scheduler) Submit(ctx context.Context, schedd *htcondor.Schedd,
	submitFile string) (string, error) {
	if err := s.acquireSubmit(ctx); err != nil {
		return "", err
	}
	defer s.releaseSubmit()
	return schedd.Submit(ctx, submitFile)
}

// Reschedule runs Schedd.Reschedule under the write gate.
// Reschedule itself has a per-address 5s rate limiter in
// golang-htcondor; this gate adds the *concurrency* cap so two
// goroutines don't both try to issue at once if the underlying
// limiter happens to permit them.
func (s *Scheduler) Reschedule(ctx context.Context, schedd *htcondor.Schedd) error {
	if err := s.acquireSubmit(ctx); err != nil {
		return err
	}
	defer s.releaseSubmit()
	return schedd.Reschedule(ctx)
}

// acquireQuery waits for one of QueryConcurrency in-flight slots and
// one rate-bucket token. Returns ctx.Err() if cancelled, or an
// AcquireTimeout error if configured and exceeded.
func (s *Scheduler) acquireQuery(ctx context.Context) error {
	return s.acquire(ctx, s.querySem, s.queryRL, "query")
}

func (s *Scheduler) releaseQuery() {
	if s.querySem != nil {
		<-s.querySem
	}
}

func (s *Scheduler) acquireSubmit(ctx context.Context) error {
	return s.acquire(ctx, s.submitSem, s.submitRL, "submit")
}

func (s *Scheduler) releaseSubmit() {
	if s.submitSem != nil {
		<-s.submitSem
	}
}

// acquire is the shared semaphore + token-bucket implementation.
// Order: take the semaphore slot first (so the token-bucket wait
// doesn't burn a token while we're queued for concurrency), then
// the rate token. On rate-token failure release the slot.
func (s *Scheduler) acquire(ctx context.Context, sem chan struct{},
	rl *rate.Limiter, kind string) error {
	acquireCtx := ctx
	if s.limits.AcquireTimeout > 0 {
		var cancel context.CancelFunc
		acquireCtx, cancel = context.WithTimeout(ctx, s.limits.AcquireTimeout)
		defer cancel()
	}
	if sem != nil {
		select {
		case sem <- struct{}{}:
		case <-acquireCtx.Done():
			return fmt.Errorf("schedrl: %s wait at %s: %w",
				kind, s.address, acquireCtx.Err())
		}
	}
	if rl != nil {
		if err := rl.Wait(acquireCtx); err != nil {
			if sem != nil {
				<-sem
			}
			return fmt.Errorf("schedrl: %s rate limit at %s: %w",
				kind, s.address, err)
		}
	}
	return nil
}

// --- Registry --------------------------------------------------------

// Registry is the process-wide map (schedd address → *Scheduler).
// Every package that wants to talk to a schedd goes through a
// Registry so the same limiter is shared by control loop, matcher,
// agent action, etc.
type Registry struct {
	mu          sync.Mutex
	limits      Limits
	logger      Logger
	schedulers  map[string]*Scheduler
}

// NewRegistry returns an empty Registry that hands out Schedulers
// configured from the supplied default Limits. Per-address overrides
// are applied via SetLimitsFor.
func NewRegistry(limits Limits, logger Logger) *Registry {
	if logger == nil {
		logger = nopLogger{}
	}
	return &Registry{
		limits:     limits,
		logger:     logger,
		schedulers: map[string]*Scheduler{},
	}
}

// DefaultRegistry returns a process-global Registry with
// DefaultLimits. Convenience for callers that don't want to thread
// a Registry through every layer.
var defaultRegistry = NewRegistry(DefaultLimits(), nil)

// Default returns the global default Registry.
func Default() *Registry { return defaultRegistry }

// For returns the Scheduler for the given schedd address, creating
// it on first use. Safe for concurrent callers.
func (r *Registry) For(address string) *Scheduler {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sc, ok := r.schedulers[address]; ok {
		return sc
	}
	sc := newScheduler(address, r.limits, r.logger)
	r.schedulers[address] = sc
	return sc
}

// SetDefaultLimits adjusts the defaults applied to *new* Schedulers.
// Existing ones are not retroactively reconfigured — callers can
// SetLimitsFor each address explicitly if needed.
func (r *Registry) SetDefaultLimits(l Limits) {
	r.mu.Lock()
	r.limits = l
	r.mu.Unlock()
}

// SetLimitsFor reconfigures a specific Scheduler. Creates one if
// absent (so an operator can set per-address overrides before any
// traffic flows).
func (r *Registry) SetLimitsFor(address string, l Limits) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.schedulers[address]; !ok {
		r.schedulers[address] = newScheduler(address, l, r.logger)
		return
	}
	// Replace with a freshly-configured Scheduler. In-flight gates
	// in the old one continue to drain; new callers see new limits.
	r.schedulers[address] = newScheduler(address, l, r.logger)
}

// Snapshot returns the addresses we've seen — useful for surfacing
// "which schedds is this process actually talking to" in
// observability endpoints.
func (r *Registry) Snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.schedulers))
	for k := range r.schedulers {
		out = append(out, k)
	}
	return out
}

func newScheduler(address string, l Limits, logger Logger) *Scheduler {
	if logger == nil {
		logger = nopLogger{}
	}
	s := &Scheduler{
		address: address,
		limits:  l,
		logger:  logger,
	}
	if l.QueryConcurrency > 0 {
		s.querySem = make(chan struct{}, l.QueryConcurrency)
	}
	if l.SubmitConcurrency > 0 {
		s.submitSem = make(chan struct{}, l.SubmitConcurrency)
	}
	if l.QueryRate > 0 {
		burst := l.QueryBurst
		if burst <= 0 {
			burst = int(l.QueryRate) + 1
		}
		s.queryRL = rate.NewLimiter(rate.Limit(l.QueryRate), burst)
	}
	if l.SubmitRate > 0 {
		burst := l.SubmitBurst
		if burst <= 0 {
			burst = int(l.SubmitRate) + 1
		}
		s.submitRL = rate.NewLimiter(rate.Limit(l.SubmitRate), burst)
	}
	return s
}
