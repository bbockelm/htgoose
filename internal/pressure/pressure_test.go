package pressure_test

import (
	"math"
	"testing"

	"github.com/bbockelm/htgoose/internal/pressure"
)

// Shorthand for setup that the assert blocks below all share.
func newEntry(cpus, memMB int) pressure.EntryShape {
	return pressure.EntryShape{CPUs: cpus, MemoryMB: memMB}
}

// noLimits removes the warning rails so a test focused on demand
// math doesn't get capped by the defaults.
func noLimits() pressure.Limits {
	return pressure.Limits{
		MaxRunningGlideinsPerEntry: 1_000_000,
		MaxIdleGlideinsPerEntry:    1_000_000,
		RampUpAttenuation:          1, // no attenuation in math tests
	}
}

func TestTick_NoDemand_AsksZero(t *testing.T) {
	c := pressure.NewController()
	d := c.Tick("e", newEntry(4, 16384), pressure.Demand{}, noLimits())
	if d.Ask != 0 {
		t.Errorf("no demand → Ask=%d; want 0", d.Ask)
	}
	if d.Leftover != 0 {
		t.Errorf("no demand → Leftover=%v; want 0", d.Leftover)
	}
}

func TestTick_DemandFitsExactlyOneGlidein(t *testing.T) {
	c := pressure.NewController()
	// One 4-cpu / 16 GB glidein exactly matches one 4-cpu / 16 GB job.
	d := c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 4, IdleMemoryMB: 16384},
		noLimits())
	if d.Ask != 1 {
		t.Errorf("Ask=%d; want 1", d.Ask)
	}
	if math.Abs(d.Leftover-0) > 1e-9 {
		t.Errorf("Leftover=%v; want 0 (clean quantize)", d.Leftover)
	}
}

func TestTick_DemandSplitsAcrossGlideins(t *testing.T) {
	c := pressure.NewController()
	// 10 cpu-cores of demand against a 4-cpu shape → 2.5 glideins.
	// With ramp=1, no attenuation, we ask floor(2.5)=2 and carry 0.5.
	d := c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 10, IdleMemoryMB: 16384},
		noLimits())
	if d.Ask != 2 {
		t.Errorf("Ask=%d; want 2 (floor 2.5)", d.Ask)
	}
	if math.Abs(d.Leftover-0.5) > 1e-9 {
		t.Errorf("Leftover=%v; want 0.5", d.Leftover)
	}
}

func TestTick_LeftoverCarriesIntoNextCycle(t *testing.T) {
	c := pressure.NewController()
	// Cycle 1: 6-core demand against 4-cpu shape → 1.5 → ask 1, leftover 0.5
	c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 6, IdleMemoryMB: 16384},
		noLimits())
	if got := c.Leftover("e"); math.Abs(got-0.5) > 1e-9 {
		t.Fatalf("leftover after cycle 1 = %v; want 0.5", got)
	}
	// Cycle 2: same 6-core demand. The 1 glidein we asked for last
	// cycle should now be reflected as GlideinsIdle=1. New deficit
	// is 6 - 1*4 = 2 cores → 0.5 glideins. Plus leftover 0.5 → 1.
	d := c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 6, IdleMemoryMB: 16384,
			GlideinsIdle: 1},
		noLimits())
	if d.Ask != 1 {
		t.Errorf("cycle 2 Ask=%d; want 1 (carry 0.5 + new 0.5)", d.Ask)
	}
	if math.Abs(d.Leftover-0) > 1e-9 {
		t.Errorf("cycle 2 Leftover=%v; want 0", d.Leftover)
	}
}

func TestTick_DemandZero_ResetsLeftover(t *testing.T) {
	c := pressure.NewController()
	// Memory deliberately small (well under shape memory) so the
	// math is CPU-bound; this keeps the leftover assertions
	// readable: 6 cores / 4 cpus/glidein = 1.5 glideins.
	c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 6, IdleMemoryMB: 1024},
		noLimits())
	// Now demand drops to 0; old leftover (0.5) should not haunt us.
	d := c.Tick("e", newEntry(4, 16384), pressure.Demand{}, noLimits())
	if d.Ask != 0 || d.Leftover != 0 {
		t.Errorf("quiescent cycle Ask=%d Leftover=%v; want 0/0",
			d.Ask, d.Leftover)
	}
	// Resuming with a fractional demand (2 cores = 0.5 glideins,
	// memory small enough to not bind) should now ask zero, with
	// a fresh leftover of 0.5 — not the stale 0.5 from before.
	d = c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 2, IdleMemoryMB: 1024},
		noLimits())
	if d.Ask != 0 {
		t.Errorf("post-quiescent fractional demand Ask=%d; want 0", d.Ask)
	}
	if math.Abs(d.Leftover-0.5) > 1e-9 {
		t.Errorf("post-quiescent fractional Leftover=%v; want 0.5", d.Leftover)
	}
}

func TestTick_MemoryBoundIsTheBinding(t *testing.T) {
	c := pressure.NewController()
	// 4 jobs each asking 1 cpu / 16 GB. Entry has 4 cpus / 16 GB.
	// CPU-side: demand 4 / shape 4 = 1.0 glideins.
	// Mem-side: demand 64 GB / shape 16 GB = 4 glideins.
	// Bottleneck is memory → 4 glideins.
	d := c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 4, IdleMemoryMB: 64 * 1024},
		noLimits())
	if d.Ask != 4 {
		t.Errorf("Ask=%d; want 4 (memory-bound)", d.Ask)
	}
}

func TestTick_OutstandingGlideinsDiscountDemand(t *testing.T) {
	c := pressure.NewController()
	// 8 cpu-core demand, shape 4 cpu. With 1 glidein already
	// running (4 cpus already provided), deficit is 4 cores → 1 glidein.
	d := c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 8, IdleMemoryMB: 32 * 1024,
			GlideinsRunning: 1},
		noLimits())
	if d.Ask != 1 {
		t.Errorf("Ask=%d; want 1 after subtracting running glidein", d.Ask)
	}
}

func TestTick_AlreadyEnoughIdleGlideins_AsksZero(t *testing.T) {
	c := pressure.NewController()
	// 4 cpu demand, shape 4 cpu, 1 idle glidein already pending →
	// no need to add more.
	d := c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 4, IdleMemoryMB: 16384,
			GlideinsIdle: 1},
		noLimits())
	if d.Ask != 0 {
		t.Errorf("Ask=%d; want 0 (already enough idle glideins pending)", d.Ask)
	}
}

func TestTick_RampUpAttenuation(t *testing.T) {
	c := pressure.NewController()
	// 30-core demand vs 4-cpu shape → 7.5 glideins. With ramp=3,
	// attenuated = 7.5 / 3 = 2.5 → ask 2, leftover 0.5.
	d := c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 30, IdleMemoryMB: 64 * 1024},
		pressure.Limits{
			MaxRunningGlideinsPerEntry: 1000,
			MaxIdleGlideinsPerEntry:    1000,
			RampUpAttenuation:          3,
		})
	if d.Ask != 2 {
		t.Errorf("Ask=%d; want 2 (7.5 demand / ramp 3 = 2.5)", d.Ask)
	}
	if math.Abs(d.Leftover-0.5) > 1e-9 {
		t.Errorf("Leftover=%v; want 0.5", d.Leftover)
	}
}

func TestTick_ReserveAdds(t *testing.T) {
	c := pressure.NewController()
	// 6-core demand → 1.5 glideins, ramp=1 → ask 1, leftover 0.5.
	// With Reserve=2 we add 2 → ask 3, leftover 0.5.
	d := c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 6, IdleMemoryMB: 16384},
		pressure.Limits{
			MaxRunningGlideinsPerEntry: 1000,
			MaxIdleGlideinsPerEntry:    1000,
			RampUpAttenuation:          1,
			Reserve:                    2,
		})
	if d.Ask != 3 {
		t.Errorf("Ask=%d; want 3 (1.5 demand + 2 reserve)", d.Ask)
	}
}

func TestTick_MaxIdleGlideinsClips(t *testing.T) {
	c := pressure.NewController()
	// 40-core demand → 10 glideins. Cap idle at 3, with 1 already
	// idle → only 2 more allowed.
	d := c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 40, IdleMemoryMB: 64 * 1024,
			GlideinsIdle: 1},
		pressure.Limits{
			MaxRunningGlideinsPerEntry: 1000,
			MaxIdleGlideinsPerEntry:    3,
			RampUpAttenuation:          1,
		})
	if d.Ask != 2 {
		t.Errorf("Ask=%d; want 2 (cap 3 - 1 already idle)", d.Ask)
	}
	if d.LimitReason != "MaxIdleGlideinsPerEntry" {
		t.Errorf("LimitReason=%q; want MaxIdleGlideinsPerEntry", d.LimitReason)
	}
}

func TestTick_MaxRunningGlideinsClips(t *testing.T) {
	c := pressure.NewController()
	// 40-core demand → 10 glideins. Total cap 5, already 2 running,
	// 1 idle → room is 5-3 = 2.
	d := c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 40, IdleMemoryMB: 64 * 1024,
			GlideinsRunning: 2, GlideinsIdle: 1},
		pressure.Limits{
			MaxRunningGlideinsPerEntry: 5,
			MaxIdleGlideinsPerEntry:    1000,
			RampUpAttenuation:          1,
		})
	if d.Ask != 2 {
		t.Errorf("Ask=%d; want 2 (cap 5 - 3 outstanding)", d.Ask)
	}
	if d.LimitReason != "MaxRunningGlideinsPerEntry" {
		t.Errorf("LimitReason=%q; want MaxRunningGlideinsPerEntry", d.LimitReason)
	}
}

func TestTick_CapsAtZeroWhenOverProvisioned(t *testing.T) {
	c := pressure.NewController()
	// We somehow ended up with more running glideins than the cap;
	// the controller should refuse to ask for more, not go negative.
	d := c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 100, IdleMemoryMB: 100_000,
			GlideinsRunning: 10},
		pressure.Limits{
			MaxRunningGlideinsPerEntry: 5,
			MaxIdleGlideinsPerEntry:    1000,
			RampUpAttenuation:          1,
		})
	if d.Ask != 0 {
		t.Errorf("Ask=%d; want 0 (over cap)", d.Ask)
	}
}

func TestTick_ZeroShape_NoCrash(t *testing.T) {
	c := pressure.NewController()
	d := c.Tick("e", pressure.EntryShape{},
		pressure.Demand{IdleCores: 4, IdleMemoryMB: 16384},
		noLimits())
	if d.Ask != 0 {
		t.Errorf("zero-shape entry asked %d; want 0", d.Ask)
	}
	if d.LimitReason == "" {
		t.Errorf("zero-shape entry should surface a LimitReason")
	}
}

func TestTick_ResetEntry_ClearsLeftover(t *testing.T) {
	c := pressure.NewController()
	c.Tick("e", newEntry(4, 16384),
		pressure.Demand{IdleCores: 6, IdleMemoryMB: 16384},
		noLimits())
	if c.Leftover("e") == 0 {
		t.Fatalf("setup: expected non-zero leftover")
	}
	c.ResetEntry("e")
	if c.Leftover("e") != 0 {
		t.Errorf("ResetEntry didn't clear leftover; got %v", c.Leftover("e"))
	}
}

func TestTick_PerEntryStateIsIsolated(t *testing.T) {
	c := pressure.NewController()
	// e1 builds up a leftover; e2 should be unaffected.
	c.Tick("e1", newEntry(4, 16384),
		pressure.Demand{IdleCores: 6, IdleMemoryMB: 16384},
		noLimits())
	d := c.Tick("e2", newEntry(4, 16384),
		pressure.Demand{IdleCores: 0, IdleMemoryMB: 0},
		noLimits())
	if d.Ask != 0 || d.Leftover != 0 {
		t.Errorf("e2 contaminated by e1: Ask=%d Leftover=%v",
			d.Ask, d.Leftover)
	}
}

// Convergence: feeding the same demand each cycle, with the
// "outstanding glideins" counter advancing as if glideins were
// actually appearing, should eventually drive Ask to 0 and the
// total glidein count to satisfy the demand.
func TestTick_ConvergesUnderRamp(t *testing.T) {
	c := pressure.NewController()
	shape := newEntry(4, 16384)
	lim := pressure.Limits{
		MaxRunningGlideinsPerEntry: 100,
		MaxIdleGlideinsPerEntry:    100,
		RampUpAttenuation:          3,
	}
	// Steady idle demand for 40 cores ≈ 10 glideins.
	demand := pressure.Demand{IdleCores: 40, IdleMemoryMB: 160 * 1024}
	totalAsked := 0
	zeroStreak := 0
	for cycle := 0; cycle < 60; cycle++ {
		d := c.Tick("e", shape, demand, lim)
		totalAsked += d.Ask
		demand.GlideinsRunning = totalAsked
		// Break only after the controller asks for zero across a
		// streak — early-breaking on a single zero misses the case
		// where the leftover accumulator is about to roll over and
		// produce a 1 next cycle.
		if d.Ask == 0 {
			zeroStreak++
			if zeroStreak >= 5 {
				break
			}
		} else {
			zeroStreak = 0
		}
	}
	if totalAsked < 10 {
		t.Errorf("converged at %d glideins; want ≥10 to absorb the demand",
			totalAsked)
	}
	if totalAsked > 13 {
		t.Errorf("overshot to %d glideins; want ≤13 (some margin allowed)",
			totalAsked)
	}
}
