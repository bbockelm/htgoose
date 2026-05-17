// Package pressure converts a group's demand for compute (idle jobs,
// in cores and memory) plus the current supply (running and idle
// glideins already provisioned) into a "how many glideins to request
// this cycle" decision for each factory entry.
//
// The model is loosely based on glideinwms's
// glideinFrontendElement.compute_glidein_min_idle/max_run, with two
// deliberate simplifications:
//
//   - One leftover per entry, tracked in glidein units, lets us
//     correctly aggregate sub-glidein demand across cycles without
//     systematic under-request. (glideinwms doesn't carry leftovers
//     forward; it accepts the rounding loss.)
//   - The bin-packing reality — a glidein has both a CPU and a
//     memory budget; demand uses whichever fills first — is
//     approximated by taking max(cpu-glideins, mem-glideins). This
//     over-requests for badly-packing job mixes; the negotiator
//     simply won't match the surplus, so over- is preferred to
//     under-.
//
// The package is intentionally standalone: it depends only on the
// stdlib, takes plain-Go inputs (no classad / no condor), and is
// fully deterministic given its inputs. The control loop wraps it.
package pressure

import (
	"math"
	"sync"
)

// EntryShape captures the per-glidein resource budget that a factory
// entry provides. One requested glidein, once running, brings
// (CPUs, MemoryMB) of slot to the user pool.
type EntryShape struct {
	CPUs     int
	MemoryMB int
}

// Demand summarises the per-(group, entry) state at the start of a
// cycle. Cores/memory are the *job-side* numbers (sum of RequestCpus
// and RequestMemory across idle, matched jobs). GlideinsRunning and
// GlideinsIdle are the *glidein-side* numbers — how many glideins we've
// already gotten the factory to provision for this entry on behalf
// of this group, and how many of those have started running.
//
// Both glidein-side counters are best-effort: when the factory hasn't
// surfaced this state yet, the controller treats them as zero and
// requests as if from scratch. That over-requests during the first
// cycles after a restart, which the per-cycle ramp-up attenuation
// keeps bounded.
type Demand struct {
	IdleCores       int
	IdleMemoryMB    int
	GlideinsRunning int
	GlideinsIdle    int
}

// Limits are the operator-supplied guardrails. Sensible defaults
// land via DefaultLimits — a zero-value Limits with most fields at
// zero would otherwise lock the controller at zero requests, which
// is safe but useless.
type Limits struct {
	// MaxRunningGlideinsPerEntry caps the sum (running + idle +
	// newly-requested) for a single entry, after which Tick returns
	// 0 regardless of demand. Zero or negative disables the cap.
	MaxRunningGlideinsPerEntry int

	// MaxIdleGlideinsPerEntry caps how many glideins can be in the
	// "submitted but not yet running" state for a single entry.
	// We won't push above (MaxIdleGlideinsPerEntry - GlideinsIdle).
	// Zero or negative disables the cap.
	MaxIdleGlideinsPerEntry int

	// RampUpAttenuation divides the per-cycle ask. With value 3,
	// each cycle asks for one third of the remaining demand. This
	// is the glideinwms equivalent control. Values < 1 (or zero)
	// are treated as 1 (no attenuation).
	RampUpAttenuation float64

	// Reserve adds a fixed warm-spare component to every non-zero
	// ask. Useful when an entry has long glidein startup times and
	// operators want some idle slots always pre-staged.
	Reserve int
}

// DefaultLimits is a reasonable starting point: cap 200 per entry,
// 1/3 ramp-up, zero warm spare. The control loop should let
// operators override these per group; the defaults exist so a
// fresh group with no limits configured does *something* useful
// rather than producing zeros forever.
func DefaultLimits() Limits {
	return Limits{
		MaxRunningGlideinsPerEntry: 200,
		MaxIdleGlideinsPerEntry:    20,
		RampUpAttenuation:          3,
		Reserve:                    0,
	}
}

// Controller tracks per-entry state across Tick calls. The state is
// a single leftover (a fractional glidein) per entry: when this
// cycle's demand is e.g. 0.6 glideins-worth, we ask for 0 and carry
// 0.6 forward; next cycle with another 0.6 carries to 1.2, we ask
// for 1, carry 0.2.
//
// Leftovers reset to zero whenever demand for an entry hits zero,
// so a quiescent entry never accumulates a phantom request.
//
// Controllers are safe for concurrent Tick calls on different
// entryIDs; same-entry concurrent Ticks serialise on a per-entry
// mutex. In practice the control loop is single-threaded, but the
// guarantee keeps the controller honest as we evolve.
type Controller struct {
	mu      sync.Mutex
	entries map[string]*entryState
}

type entryState struct {
	mu       sync.Mutex
	leftover float64
}

// NewController returns a Controller with empty state.
func NewController() *Controller {
	return &Controller{entries: map[string]*entryState{}}
}

// Decision is what Tick returns. We separate "ask" from intermediate
// math so test failures point at the wrong stage directly.
type Decision struct {
	// Ask is the number of new glideins to request this cycle.
	Ask int

	// DemandGlideins is the float number of glideins this cycle's
	// demand corresponds to, before ramp-up attenuation. Surfaces
	// raw demand to dashboards/log lines.
	DemandGlideins float64

	// AttenuatedGlideins is DemandGlideins / RampUpAttenuation +
	// Reserve, plus carried leftover. The Ask is floor(this).
	AttenuatedGlideins float64

	// Leftover is the new persisted leftover for this entry,
	// surfaced so tests can assert continuity across cycles.
	Leftover float64

	// LimitReason names which cap (if any) clipped Ask below the
	// computed attenuated value. Empty means demand drove the
	// result.
	LimitReason string
}

// Tick asks: given this entry's shape, current demand, and limits,
// how many new glideins should we request? Updates the controller's
// per-entry leftover.
//
// entryID is a stable opaque key — the control loop uses
// "groupID/entryID" so a single entry serving multiple groups keeps
// per-group leftovers separate.
func (c *Controller) Tick(entryID string, shape EntryShape, demand Demand, lim Limits) Decision {
	state := c.getEntryState(entryID)
	state.mu.Lock()
	defer state.mu.Unlock()

	// Defensive: a zero-shape entry would divide by zero. Operators
	// might leave fields unset early on; treat zero as "no capacity"
	// and return early.
	if shape.CPUs <= 0 || shape.MemoryMB <= 0 {
		state.leftover = 0
		return Decision{LimitReason: "entry has zero capacity"}
	}

	// How much capacity (in cores / MB) is already accounted for by
	// glideins that exist or are pending? Each glidein, once running,
	// contributes shape.CPUs cores and shape.MemoryMB memory. Idle
	// glideins count toward future capacity for the same reason —
	// they'll soon start. Subtracting them avoids the controller
	// re-asking for what it asked for last cycle.
	outstanding := demand.GlideinsRunning + demand.GlideinsIdle
	cpuCapacity := outstanding * shape.CPUs
	memCapacity := outstanding * shape.MemoryMB

	cpuDeficit := demand.IdleCores - cpuCapacity
	if cpuDeficit < 0 {
		cpuDeficit = 0
	}
	memDeficit := demand.IdleMemoryMB - memCapacity
	if memDeficit < 0 {
		memDeficit = 0
	}

	// Convert deficit to glidein units in each dimension. A glidein
	// satisfies both CPU and memory demand at once; the bottleneck
	// is the dimension that takes the most glideins to cover.
	cpuGlideins := float64(cpuDeficit) / float64(shape.CPUs)
	memGlideins := float64(memDeficit) / float64(shape.MemoryMB)
	demandGlideins := math.Max(cpuGlideins, memGlideins)

	if demandGlideins == 0 {
		// No work — reset leftover so a future demand burst starts
		// clean rather than partially pre-loaded by an old quiet
		// fractional.
		state.leftover = 0
		return Decision{}
	}

	// Apply ramp-up attenuation. A ramp-up of 3 means "ask for one
	// third of the gap this cycle"; the next cycle re-evaluates,
	// having (hopefully) seen some of last cycle's glideins come up.
	rampUp := lim.RampUpAttenuation
	if rampUp < 1 {
		rampUp = 1
	}
	attenuated := demandGlideins/rampUp + float64(lim.Reserve)

	// Add any sub-glidein leftover the previous cycle didn't
	// quantize away. This is what lets two consecutive cycles of
	// 0.4-glideins-worth of demand turn into one request rather
	// than zero.
	totalFloat := attenuated + state.leftover
	asked := int(math.Floor(totalFloat))
	newLeftover := totalFloat - float64(asked)
	// floating-point sanity: clamp negative drift, never carry > 1.
	if newLeftover < 0 {
		newLeftover = 0
	}
	if newLeftover >= 1 {
		// Should never happen given Floor, but guard against drift.
		extra := int(math.Floor(newLeftover))
		asked += extra
		newLeftover -= float64(extra)
	}

	// Apply hard caps. Decline rather than truncate when caps bite,
	// surfacing the reason so the operator can see *why* we're not
	// keeping up. Order matters: idle cap before total cap; the
	// total-cap path needs to know what the idle-clipped value is.
	limitReason := ""
	if lim.MaxIdleGlideinsPerEntry > 0 {
		room := lim.MaxIdleGlideinsPerEntry - demand.GlideinsIdle
		if room < 0 {
			room = 0
		}
		if asked > room {
			asked = room
			limitReason = "MaxIdleGlideinsPerEntry"
		}
	}
	if lim.MaxRunningGlideinsPerEntry > 0 {
		room := lim.MaxRunningGlideinsPerEntry -
			(demand.GlideinsRunning + demand.GlideinsIdle)
		if room < 0 {
			room = 0
		}
		if asked > room {
			asked = room
			limitReason = "MaxRunningGlideinsPerEntry"
		}
	}
	if asked < 0 {
		asked = 0
	}

	// Persist the *unclipped* leftover so caps don't poison the
	// running fractional. If MaxIdle pushed Ask to 0 this cycle,
	// the leftover still ticks toward a future cycle where the
	// cap might have eased.
	state.leftover = newLeftover

	return Decision{
		Ask:                asked,
		DemandGlideins:     demandGlideins,
		AttenuatedGlideins: attenuated,
		Leftover:           newLeftover,
		LimitReason:        limitReason,
	}
}

// Reset clears the controller's state. Mostly for tests; useful in
// production when a group is reconfigured and old leftovers
// shouldn't carry over.
func (c *Controller) Reset() {
	c.mu.Lock()
	c.entries = map[string]*entryState{}
	c.mu.Unlock()
}

// ResetEntry clears state for a single entryID, for the same
// reasons as Reset but scoped.
func (c *Controller) ResetEntry(entryID string) {
	c.mu.Lock()
	delete(c.entries, entryID)
	c.mu.Unlock()
}

// Leftover returns the carried-over fractional for an entry; zero
// for an unknown entry. Exposed for tests and observability.
func (c *Controller) Leftover(entryID string) float64 {
	c.mu.Lock()
	state := c.entries[entryID]
	c.mu.Unlock()
	if state == nil {
		return 0
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.leftover
}

func (c *Controller) getEntryState(entryID string) *entryState {
	c.mu.Lock()
	defer c.mu.Unlock()
	state, ok := c.entries[entryID]
	if !ok {
		state = &entryState{}
		c.entries[entryID] = state
	}
	return state
}
