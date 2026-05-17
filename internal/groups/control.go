package groups

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/auth"
	"github.com/bbockelm/htgoose/internal/factory"
	"github.com/bbockelm/htgoose/internal/pressure"
)

// EntryBinding is the link between a groups.FactoryEntry and the
// factory subsystem's (target, remote-client) pair that actually
// runs the glidein submission. The control loop needs this bridge
// because:
//
//   - the matcher half thinks in groups+entries+ads (logical pool
//     topology the operator sets up),
//   - the factory half thinks in targets+clients (physical SSH
//     endpoints actually wired up).
//
// For now the binding is supplied by the caller of the control
// loop — there is no FK between the two halves in the DB. Once
// we're confident in the abstraction we'll persist it. The
// e2e test hand-wires this for the same reason.
type EntryBinding struct {
	EntryID  string // groups.FactoryEntry.ID
	TargetID string // factory.Target.ID
	ClientID string // factory.RemoteClient.ID — agent that runs the task

	// Site credentials. Each entry/target needs an IDTOKEN scoped
	// to the *site* schedd's collector so the agent can call
	// LocateDaemon there and submit via QMGMT. We don't store
	// these on factory.Target today.
	SitePoolCollector   string
	SitePoolTrustDomain string
	SitePoolToken       string

	// CondorTarball + sha256 the glidein will fetch / unpack. Path
	// or URL is fine — action_submit_glidein.go decides transport.
	CondorTarball       string
	CondorTarballSha256 string
}

// GroupUserPool is the user-pool side of a group: the collector
// the glidein advertises back to, plus the IDTOKEN it presents.
// Held by the loop, separate from the group ad's "logical" identity
// so a single group can move pools without rewriting its rules.
type GroupUserPool struct {
	GroupID       string
	Collector     string
	TrustDomain   string
	Token         string
}

// Dispatcher abstracts "go submit a glidein for this entry now". The
// production implementation queues a Task in factory_tasks; an SSH-
// tunneled agent claims it. A test implementation can short-circuit
// to in-process action dispatch.
//
// Returning an error halts further requests for the same entry this
// cycle so a bad target doesn't burn through MaxIdleGlideinsPerEntry.
type Dispatcher interface {
	Dispatch(ctx context.Context, req GlideinRequest) error
}

// GlideinRequest is what the loop hands the dispatcher. The dispatcher
// is responsible for converting this into the action_submit_glidein
// payload (or, for the InProcessDispatcher used by tests, calling
// agent.DispatchAction directly).
type GlideinRequest struct {
	GroupID     string
	GroupName   string
	GroupPool   GroupUserPool
	// Factory is the entry's parent factory, surfaced so per-
	// Factory dispatchers (FactoryKindGlideinWMS in particular)
	// can read Endpoint without doing a round-trip lookup.
	Factory      Factory
	Entry        FactoryEntry
	Binding      EntryBinding
	Shape        pressure.EntryShape
	ResourceName string // unique per request, surfaces on the slot ad
}

// UserPoolMinter produces a fresh IDTOKEN for a single glidein's
// startd → user pool authentication. Cadence is per-glidein for
// the built-in factory path: each `FactoryTaskDispatcher.Dispatch`
// call invokes the minter once with the dispatching entry's name,
// so the token's `sub` is `<entry>@<trust_domain>` and the JTI is
// unique to the row.
//
// Production wiring (cmd/htgoose/main.go) backs this with
// `UserPoolStore.MintGlideinToken`. Tests can pass a closure that
// returns deterministic values.
type UserPoolMinter func(ctx context.Context, entryName string) (token, collector, trustDomain string, err error)

// FactoryTaskDispatcher is the production Dispatcher for the
// built-in factory path (Factory.Kind = "agent"). It writes rows
// to factory_tasks; an SSH-tunneled agent picks them up and runs
// the submit_glidein action against the site batch system.
//
// The dispatcher is intentionally thin — all of the action's
// per-payload structure lives in action_submit_glidein.go. Here
// we just JSON-encode the union of group-side + entry-side data.
//
// Per-glidein user-pool mint: when Minter is set, every Dispatch
// call mints a fresh token (per entry, fresh JTI). When Minter is
// nil, the dispatcher falls back to req.GroupPool.Token —
// preserves existing test wiring (StaticUserPools-based fixtures
// that pass literal tokens through).
type FactoryTaskDispatcher struct {
	Store  *factory.Store
	Minter UserPoolMinter
}

func NewFactoryTaskDispatcher(store *factory.Store) *FactoryTaskDispatcher {
	return &FactoryTaskDispatcher{Store: store}
}

// WithMinter binds a UserPoolMinter to an existing dispatcher.
// Returns the same pointer so the call chains cleanly in main.go.
func (d *FactoryTaskDispatcher) WithMinter(m UserPoolMinter) *FactoryTaskDispatcher {
	d.Minter = m
	return d
}

// Dispatch writes a single submit_glidein task. Errors propagate; the
// caller halts that entry for the cycle. We treat duplicate-key
// errors as fatal — the resource name carries randomness so a
// collision means something's broken in upstream UUID generation.
func (d *FactoryTaskDispatcher) Dispatch(ctx context.Context, req GlideinRequest) error {
	if d == nil || d.Store == nil {
		return errors.New("FactoryTaskDispatcher not initialised")
	}
	if req.Binding.ClientID == "" {
		return fmt.Errorf("entry %s has no bound client", req.Entry.ID)
	}

	// Per-glidein user-pool mint (production path). When Minter
	// is set, ignore req.GroupPool.Token and produce a fresh
	// token here so each glidein gets a unique JTI + entry-scoped
	// subject. The Collector + TrustDomain returned by the
	// minter SHOULD match req.GroupPool's values when the loop
	// is fully wired; we trust the minter as the source of truth
	// since it queries settings.Store directly.
	userPoolToken := req.GroupPool.Token
	userPoolCollector := req.GroupPool.Collector
	userPoolTrustDomain := req.GroupPool.TrustDomain
	if d.Minter != nil {
		tok, coll, td, err := d.Minter(ctx, req.Entry.Name)
		if err != nil {
			return fmt.Errorf("FactoryTaskDispatcher: mint user-pool token for entry %s: %w", req.Entry.Name, err)
		}
		userPoolToken = tok
		userPoolCollector = coll
		userPoolTrustDomain = td
	}

	payload := map[string]any{
		"batch_system": "htcondor",

		"site_pool_collector":    req.Binding.SitePoolCollector,
		"site_pool_trust_domain": req.Binding.SitePoolTrustDomain,
		"site_pool_token":        req.Binding.SitePoolToken,

		"user_pool_collector":    userPoolCollector,
		"user_pool_trust_domain": userPoolTrustDomain,
		"user_pool_token":        userPoolToken,

		"glidein_site":          req.Entry.Site,
		"glidein_resource_name": req.ResourceName,
		// Attribution: stamped onto the lifecycle row by the
		// GlideinResultHook when the submit_glidein result comes
		// back. Empty fields would leave the row's group/entry
		// columns blank.
		"group_id":   req.GroupID,
		"group_name": req.GroupName,
		"entry_id":   req.Entry.ID,
		"entry_name": req.Entry.Name,

		"condor_tarball":        req.Binding.CondorTarball,
		"condor_tarball_sha256": req.Binding.CondorTarballSha256,

		"cpus":      req.Shape.CPUs,
		"memory_mb": req.Shape.MemoryMB,
		"disk_mb":   req.Entry.DiskMB,

		"poll_interval_seconds": 3,
		"timeout_seconds":       180,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal glidein payload: %w", err)
	}
	task := &factory.Task{
		ClientID: req.Binding.ClientID,
		Kind:     factory.TaskKindSubmitGlidein,
		Payload:  string(body),
	}
	return d.Store.CreateTask(ctx, task)
}

// ControlLoopOptions configures the per-cycle behavior of the
// control loop. The zero value is unhelpful (Interval=0 spins);
// callers should at least set Interval.
type ControlLoopOptions struct {
	// Interval between cycles. <= 0 disables Run (Tick still works).
	Interval time.Duration

	// Limits used for *every* (group, entry) tick — operator
	// per-group overrides aren't wired yet; this is enough to make
	// the loop testable end-to-end and gives a sane production
	// default until per-group limits land.
	Limits pressure.Limits

	// LogEachAsk, if true, logs at info level when an entry is asked
	// for one or more glideins; false logs at debug.
	LogEachAsk bool

	// GroupConcurrency caps how many groups Tick processes in
	// parallel within one cycle. Each group worker does its own
	// Discover (one schedd query per pool) and its own dispatch
	// fan-out, so high values mostly buy frontend-side parallelism.
	// 0 → process groups sequentially (legacy behavior).
	GroupConcurrency int

	// EntryDispatchConcurrency caps in-flight Dispatch calls per
	// group. Each Dispatch may write a row to factory_tasks (cheap)
	// or call an action directly (potentially blocking); concurrent
	// Dispatches within a group are bounded so a slow entry can't
	// starve other entries in the same group. 0 → dispatch entries
	// sequentially.
	EntryDispatchConcurrency int
}

// ControlLoop ties the matcher, the pressure controller, and a
// dispatcher together. One per process; one cycle per Interval.
type ControlLoop struct {
	Store   ControlStore // group lookup + factory entries
	Matcher PressureSource
	// Dispatcher is the fallback used when Dispatchers has no
	// entry for a request's Factory.Kind. Existing callers wire
	// only this field; new callers can opt into per-Kind routing
	// via Dispatchers below.
	Dispatcher Dispatcher
	// Dispatchers, when non-nil, supplies a per-FactoryKind
	// dispatcher. Lookup precedence: Dispatchers[req.Factory.Kind]
	// → Dispatcher. Production wires both:
	//   Dispatchers[FactoryKindAgent]      = FactoryTaskDispatcher
	//   Dispatchers[FactoryKindGlideinWMS] = GlideClientDispatcher
	// and may leave Dispatcher as nil. Tests that don't care about
	// routing just set Dispatcher.
	Dispatchers map[FactoryKind]Dispatcher
	Controller  *pressure.Controller
	Bindings    BindingResolver
	UserPools   UserPoolResolver
	// FactoryMetadata, when non-nil, is refreshed at the top of
	// every Tick — it backs GlideClientDispatcher's pubkey + ad-
	// name lookups. Per the design memo this cadence is
	// deliberate (transient state, refresh-with-loop, never
	// on-demand). Leave nil in tests that don't exercise the
	// glideinwms routing fork.
	FactoryMetadata *FactoryMetadataCache
	Options         ControlLoopOptions
	Logger          zerolog.Logger
}

// refreshMetadata collects every glideinwms-bound factory across
// the enabled groups (deduped on Factory.ID) and hands them to the
// FactoryMetadataCache for one batched refresh. Done once per Tick
// so groups sharing a factory don't double-query.
func (l *ControlLoop) refreshMetadata(ctx context.Context, enabled []*Group) {
	seen := make(map[string]bool)
	var glideinwms []Factory
	for _, g := range enabled {
		// Hydrate factories the same way tickGroup does; tolerate
		// per-group hydration failure (the per-group Tick will
		// surface the same error and skip the group cleanly).
		facs := g.Factories
		if len(facs) == 0 {
			loaded, err := l.Store.GetGroupFactories(ctx, g.ID)
			if err != nil {
				l.Logger.Warn().Err(err).Str("group", g.Name).
					Msg("metadata refresh: cannot hydrate factories; will retry next tick")
				continue
			}
			facs = loaded
		}
		for _, f := range facs {
			if f.Kind != FactoryKindGlideinWMS || seen[f.ID] {
				continue
			}
			seen[f.ID] = true
			glideinwms = append(glideinwms, f)
		}
	}
	if len(glideinwms) == 0 {
		return
	}
	l.FactoryMetadata.Refresh(ctx, glideinwms)
}

// dispatcherFor returns the Dispatcher to use for a given Factory's
// kind. Falls back to the legacy single .Dispatcher if no per-kind
// entry is registered. Returns nil only when neither is set, which
// is a wiring bug we surface at Dispatch time.
func (l *ControlLoop) dispatcherFor(kind FactoryKind) Dispatcher {
	if l.Dispatchers != nil {
		if d, ok := l.Dispatchers[kind]; ok && d != nil {
			return d
		}
	}
	return l.Dispatcher
}

// ControlStore is the slice of groups.Store the loop needs. Kept
// narrow so a test can stub it without standing up SQLite.
type ControlStore interface {
	ListGroupsForLoop(ctx context.Context) ([]*Group, error)
	GetGroupFactories(ctx context.Context, groupID string) ([]Factory, error)
}

// StoreAdapter wraps a *Store so it satisfies ControlStore. Lives
// next to the loop so production wiring is one line.
type StoreAdapter struct {
	S *Store
}

func (a StoreAdapter) ListGroupsForLoop(ctx context.Context) ([]*Group, error) {
	return a.S.ListGroups(ctx)
}

func (a StoreAdapter) GetGroupFactories(ctx context.Context, groupID string) ([]Factory, error) {
	return a.S.factoriesForGroup(ctx, groupID)
}

// PressureSource produces a PressureReport for a group. The real
// implementation is the matcher's Discover. Stubbed in tests.
type PressureSource interface {
	Discover(ctx context.Context, g *Group) (*PressureReport, error)
}

// BindingResolver maps an entry to its factory-side bits (target,
// client, site-pool creds, tarball). Populated by the daemon at
// startup from operator config. Returns ErrNoBinding when the
// caller asks for an entry that hasn't been wired up — the loop
// skips that entry and logs.
type BindingResolver interface {
	ResolveBinding(entryID string) (EntryBinding, error)
}

// UserPoolResolver maps a group to its user-pool credentials. The
// frontend already knows the collector via the target_pool setting;
// only the token + trust domain are per-group.
type UserPoolResolver interface {
	ResolveUserPool(groupID string) (GroupUserPool, error)
}

// ErrNoBinding is returned by BindingResolver when an entry has no
// factory binding configured. Surfaced as a normal "skip and log",
// not a hard error.
var ErrNoBinding = errors.New("no factory binding for entry")

// ErrNoUserPool mirrors ErrNoBinding for the user-pool side.
var ErrNoUserPool = errors.New("no user-pool credentials for group")

// Run is the long-running control loop. Cancel ctx to stop. Returns
// ctx.Err() when ctx is done.
func (l *ControlLoop) Run(ctx context.Context) error {
	interval := l.Options.Interval
	if interval <= 0 {
		return errors.New("ControlLoop.Run: interval must be > 0")
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if err := l.Tick(ctx); err != nil {
				l.Logger.Warn().Err(err).Msg("control loop tick failed")
			}
		}
	}
}

// Tick runs one cycle. Errors are returned aggregated; the caller
// in Run logs them but doesn't stop the loop, since one bad group
// shouldn't starve the others.
//
// Group-level parallelism is bounded by Options.GroupConcurrency.
// Zero falls back to sequential, which matches the original
// single-threaded semantics — useful in tests that assert on
// deterministic order. Production should set GroupConcurrency >= 2.
func (l *ControlLoop) Tick(ctx context.Context) error {
	groups, err := l.Store.ListGroupsForLoop(ctx)
	if err != nil {
		return fmt.Errorf("list groups: %w", err)
	}

	enabled := groups[:0]
	for _, g := range groups {
		if g.Enabled {
			enabled = append(enabled, g)
		}
	}

	// Refresh the FactoryMetadataCache once per Tick — the
	// GlideClientDispatcher reads pubkeys + ad-names from it,
	// and per-design-memo this is the right cadence (not on
	// demand). We collect every glideinwms factory across all
	// enabled groups and dedupe so we don't double-query a
	// factory bound to multiple groups.
	if l.FactoryMetadata != nil {
		l.refreshMetadata(ctx, enabled)
	}

	concurrency := l.Options.GroupConcurrency
	if concurrency <= 1 || len(enabled) <= 1 {
		// Sequential path. errors.Join preserves the "one bad group
		// shouldn't starve the others" semantics.
		var errs []error
		for _, g := range enabled {
			if err := l.tickGroup(ctx, g); err != nil {
				errs = append(errs, fmt.Errorf("group %s: %w", g.Name, err))
			}
		}
		return errors.Join(errs...)
	}

	// Parallel path. Bounded fan-out via a semaphore. Errors are
	// collected under a mutex; cardinality is small (≤ groups) so
	// allocation cost is negligible compared to network I/O each
	// group does.
	sem := make(chan struct{}, concurrency)
	var (
		mu   sync.Mutex
		errs []error
		wg   sync.WaitGroup
	)
	for _, g := range enabled {
		g := g
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if err := l.tickGroup(ctx, g); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("group %s: %w", g.Name, err))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// tickGroup runs one group's slice of the cycle: ask the matcher
// for pressure, run match against all enabled entries, and dispatch
// glidein requests up to the controller's per-entry ask.
func (l *ControlLoop) tickGroup(ctx context.Context, g *Group) error {
	// Hydrate factory entries: the group's persisted Factories
	// slice may be empty if the API didn't pre-load them.
	if len(g.Factories) == 0 {
		facs, err := l.Store.GetGroupFactories(ctx, g.ID)
		if err != nil {
			return fmt.Errorf("hydrate factories: %w", err)
		}
		g.Factories = facs
	}

	userPool, err := l.UserPools.ResolveUserPool(g.ID)
	if err != nil {
		l.Logger.Warn().Str("group", g.Name).Err(err).
			Msg("skipping group: no user-pool credentials")
		return nil
	}

	report, err := l.Matcher.Discover(ctx, g)
	if err != nil {
		return fmt.Errorf("discover: %w", err)
	}
	if report.JobsTotal == 0 {
		// Still tick the controllers so they reset leftovers,
		// then bail.
		for _, f := range g.Factories {
			for _, e := range f.Entries {
				l.Controller.Tick(controllerKey(g.ID, e.ID),
					pressure.EntryShape{CPUs: e.CPUs, MemoryMB: e.MemoryMB},
					pressure.Demand{}, l.Options.Limits)
			}
		}
		return nil
	}

	agg := SummariseJobs(report.Jobs)
	// Build (entry, parent-factory) tuples once so the plan phase
	// can route per-factory without a second pass over g.Factories.
	type entryWithFactory struct {
		entry   FactoryEntry
		factory Factory
	}
	allEntries := []entryWithFactory{}
	plainEntries := []FactoryEntry{}
	for _, f := range g.Factories {
		for _, e := range f.Entries {
			allEntries = append(allEntries, entryWithFactory{entry: e, factory: f})
			plainEntries = append(plainEntries, e)
		}
	}
	matched := MatchGroupEntries(g, agg, plainEntries)
	matchedByID := map[string]bool{}
	for _, e := range matched {
		matchedByID[e.ID] = true
	}

	// Phase 1: tick the pressure controller for every entry, even
	// unmatched ones (so leftovers reset). This is pure in-memory
	// math — fast, no point parallelising. Collect the work the
	// next phase needs to do.
	type entryDispatchPlan struct {
		factory  Factory // routing key — drives dispatcherFor()
		entry    FactoryEntry
		shape    pressure.EntryShape
		decision pressure.Decision
		binding  EntryBinding
	}
	plans := make([]entryDispatchPlan, 0, len(allEntries))
	for _, ef := range allEntries {
		e := ef.entry
		shape := pressure.EntryShape{CPUs: e.CPUs, MemoryMB: e.MemoryMB}
		key := controllerKey(g.ID, e.ID)
		if !matchedByID[e.ID] {
			l.Controller.Tick(key, shape, pressure.Demand{}, l.Options.Limits)
			continue
		}
		demand := computeEntryDemand(e, report.Jobs)
		decision := l.Controller.Tick(key, shape, demand, l.Options.Limits)
		if decision.Ask <= 0 {
			continue
		}
		binding, berr := l.Bindings.ResolveBinding(e.ID)
		if berr != nil {
			l.Logger.Warn().Err(berr).
				Str("group", g.Name).Str("entry", e.Name).
				Msg("skipping entry: no factory binding")
			continue
		}
		plans = append(plans, entryDispatchPlan{
			factory: ef.factory, entry: e, shape: shape, decision: decision, binding: binding,
		})
	}

	// Phase 2: dispatch. Each plan owns its own goroutine; glideins
	// within a plan dispatch serially because the per-entry
	// dispatcher error rule ("first failure aborts this entry's
	// remaining glideins this cycle") is easier to reason about
	// without inter-glidein interleaving.
	//
	// We share one semaphore across the whole group so the same
	// EntryDispatchConcurrency budget bounds the cycle's total
	// fan-out regardless of how it splits between entries.
	cap := l.Options.EntryDispatchConcurrency
	if cap <= 0 || cap > len(plans) {
		cap = len(plans)
	}
	if cap == 0 {
		return nil
	}
	sem := make(chan struct{}, cap)
	var wg sync.WaitGroup
	for _, plan := range plans {
		plan := plan
		ev := l.Logger.Info()
		if !l.Options.LogEachAsk {
			ev = l.Logger.Debug()
		}
		ev.Str("group", g.Name).Str("entry", plan.entry.Name).
			Int("ask", plan.decision.Ask).
			Float64("demand_glideins", plan.decision.DemandGlideins).
			Str("limit_reason", plan.decision.LimitReason).
			Msg("dispatching glideins")

		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			// Resolve the dispatcher per plan, not per glidein —
			// the routing key (Factory.Kind) is stable within an
			// entry, so the lookup is once-per-plan overhead.
			disp := l.dispatcherFor(plan.factory.Kind)
			if disp == nil {
				l.Logger.Warn().
					Str("group", g.Name).Str("entry", plan.entry.Name).
					Str("factory_kind", string(plan.factory.Kind)).
					Msg("no Dispatcher registered for factory kind; skipping entry")
				return
			}

			baseReq := GlideinRequest{
				GroupID:      g.ID,
				GroupName:    g.Name,
				GroupPool:    userPool,
				Factory:      plan.factory,
				Entry:        plan.entry,
				Binding:      plan.binding,
				Shape:        plan.shape,
				ResourceName: ResourceName(g.Name, plan.entry.Name),
			}

			// Batch path: dispatchers whose natural unit is "one
			// advertise of N" (glideclient ads) get the whole
			// Ask in a single call. Queue-shaped dispatchers
			// (factory_tasks rows) fall through to the N×Dispatch
			// loop below.
			if bd, ok := disp.(BatchDispatcher); ok {
				if err := bd.DispatchBatch(ctx, baseReq, plan.decision.Ask); err != nil {
					l.Logger.Warn().Err(err).
						Str("group", g.Name).Str("entry", plan.entry.Name).
						Int("count", plan.decision.Ask).
						Msg("dispatcher.DispatchBatch failed; entry retried next cycle")
				}
				return
			}
			for i := 0; i < plan.decision.Ask; i++ {
				if err := disp.Dispatch(ctx, baseReq); err != nil {
					l.Logger.Warn().Err(err).
						Str("group", g.Name).Str("entry", plan.entry.Name).
						Msg("dispatcher.Dispatch failed; aborting entry this cycle")
					return
				}
			}
		}()
	}
	wg.Wait()
	return nil
}

// computeEntryDemand projects the report's jobs onto the entry's
// resource footprint: sum the idle jobs that could land on this
// entry. This is the input to the pressure controller.
//
// We deliberately don't reach for the report.Entries pre-computed
// matches because those are an unfiltered "could match any" count;
// for ask math we want only the idle subset, since running jobs
// are already absorbed and shouldn't drive more glideins.
func computeEntryDemand(e FactoryEntry, jobs []JobSummary) pressure.Demand {
	d := pressure.Demand{}
	for _, j := range jobs {
		if j.JobStatus != 1 { // 1 = Idle
			continue
		}
		// Quick resource fit gate. We don't redo the full
		// classad evaluate here — that's the matcher's job for
		// the entry-level granular match — but we do filter out
		// jobs that obviously don't fit so demand math doesn't
		// over-ask for impossible glideins.
		cpu := j.RequestCPUs
		if cpu < 1 {
			cpu = 1
		}
		mem := j.RequestMem
		if mem < 1 {
			mem = 1
		}
		if cpu > e.CPUs || mem > e.MemoryMB {
			continue
		}
		d.IdleCores += cpu
		d.IdleMemoryMB += mem
	}
	// GlideinsRunning/Idle are 0 until we wire factory-side
	// telemetry back to the loop. The pressure controller's
	// ramp-up + MaxIdleGlideinsPerEntry caps keep this from
	// exploding while telemetry catches up.
	return d
}

// controllerKey makes a stable string key for the pressure
// controller's per-(group, entry) state.
func controllerKey(groupID, entryID string) string {
	return groupID + "/" + entryID
}

// ResourceName produces a short, unique GLIDEIN_ResourceName for
// one glidein. The shape is "htgoose-glidein-<sanitised group>-<sanitised entry>-<id>"
// so an operator can grep for a particular group+entry's slots on
// the user pool without having to look up the UUID.
func ResourceName(groupName, entryName string) string {
	return strings.Join([]string{
		"htgoose-glidein",
		sanitise(groupName),
		sanitise(entryName),
		shortID(),
	}, "-")
}

func sanitise(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			out = append(out, c)
		case c >= 'A' && c <= 'Z':
			out = append(out, c+32)
		case c >= '0' && c <= '9':
			out = append(out, c)
		case c == '-' || c == '_':
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return "x"
	}
	return string(out)
}

func shortID() string {
	u := auth.NewUUID()
	if len(u) >= 8 {
		return u[:8]
	}
	return u
}

// StaticBindings is a BindingResolver backed by an in-memory map.
// Production will eventually persist these; for now the daemon
// boots with a fixed table and the e2e test hand-populates one.
type StaticBindings struct {
	M map[string]EntryBinding
}

func (s *StaticBindings) ResolveBinding(entryID string) (EntryBinding, error) {
	if b, ok := s.M[entryID]; ok {
		return b, nil
	}
	return EntryBinding{}, ErrNoBinding
}

// StaticUserPools is the equivalent for GroupUserPool.
type StaticUserPools struct {
	M map[string]GroupUserPool
}

func (s *StaticUserPools) ResolveUserPool(groupID string) (GroupUserPool, error) {
	if p, ok := s.M[groupID]; ok {
		return p, nil
	}
	return GroupUserPool{}, ErrNoUserPool
}
