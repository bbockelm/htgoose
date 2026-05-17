package groups

import (
	"testing"
)

// entry is a one-liner so each test focuses on the expression that
// matters, not the ten attribute defaults.
func entry(name string, cpus, memMB int, extraCA string) FactoryEntry {
	return FactoryEntry{
		ID:           name,
		Name:         name,
		Site:         "TestSite",
		CPUs:         cpus,
		MemoryMB:     memMB,
		DiskMB:       100_000,
		Arch:         "X86_64",
		OpSys:        "LINUX",
		ExtraClassAd: extraCA,
		Enabled:      true,
	}
}

func TestMatch_DefaultRequirements_BothMatch(t *testing.T) {
	g := &Group{Name: "g1"}
	e := entry("e1", 4, 16384, "")
	if !MatchGroupToEntry(BuildGroupAd(g, DemandSummary{}), BuildEntryAd(e)) {
		t.Errorf("group with no MatchExpr and entry with no Requirements should match")
	}
}

func TestMatch_GroupRequiresCpus_EntryHasEnough(t *testing.T) {
	g := &Group{Name: "g1", MatchExpr: "TARGET.Cpus >= 4"}
	e4 := entry("e4", 4, 16384, "")
	e2 := entry("e2", 2, 16384, "")
	if !MatchGroupToEntry(BuildGroupAd(g, DemandSummary{}), BuildEntryAd(e4)) {
		t.Errorf("group wants ≥4 cpus; e4 has 4 → should match")
	}
	if MatchGroupToEntry(BuildGroupAd(g, DemandSummary{}), BuildEntryAd(e2)) {
		t.Errorf("group wants ≥4 cpus; e2 has 2 → should NOT match")
	}
}

func TestMatch_EntryRequiresIdleJobsAboveThreshold(t *testing.T) {
	// Entry refuses tiny groups: only serves groups with ≥10 idle jobs.
	e := entry("picky", 4, 16384, "Requirements = TARGET.IdleJobs >= 10")
	g := &Group{Name: "g"}

	smallAgg := DemandSummary{IdleJobs: 3}
	if MatchGroupToEntry(BuildGroupAd(g, smallAgg), BuildEntryAd(e)) {
		t.Errorf("3 idle jobs vs entry requiring 10; should NOT match")
	}
	bigAgg := DemandSummary{IdleJobs: 100}
	if !MatchGroupToEntry(BuildGroupAd(g, bigAgg), BuildEntryAd(e)) {
		t.Errorf("100 idle jobs vs entry requiring 10; should match")
	}
}

func TestMatch_GroupRequiresSite(t *testing.T) {
	g := &Group{Name: "us-only",
		MatchExpr: `TARGET.GLIDEIN_Site == "TestSite"`}
	good := entry("us", 4, 16384, "")
	bad := entry("eu", 4, 16384, "")
	bad.Site = "OtherSite"

	if !MatchGroupToEntry(BuildGroupAd(g, DemandSummary{}), BuildEntryAd(good)) {
		t.Errorf("good site should match")
	}
	if MatchGroupToEntry(BuildGroupAd(g, DemandSummary{}), BuildEntryAd(bad)) {
		t.Errorf("bad site should not match")
	}
}

func TestMatch_GroupAndEntryBothConstrain(t *testing.T) {
	// Group wants ≥4 cpus; entry only serves groups whose biggest
	// job fits within its memory budget.
	g := &Group{Name: "g", MatchExpr: "TARGET.Cpus >= 4"}
	e := entry("e", 4, 16384,
		"Requirements = TARGET.MaxRequestMemory <= MY.Memory")

	bigJobs := DemandSummary{MaxRequestMemMB: 32 * 1024}
	if MatchGroupToEntry(BuildGroupAd(g, bigJobs), BuildEntryAd(e)) {
		t.Errorf("group's biggest job is 32 GB; entry has 16 GB; should NOT match")
	}
	smallJobs := DemandSummary{MaxRequestMemMB: 8 * 1024}
	if !MatchGroupToEntry(BuildGroupAd(g, smallJobs), BuildEntryAd(e)) {
		t.Errorf("biggest job 8 GB ≤ entry 16 GB; should match")
	}
}

func TestMatch_BadGroupExpr_DoesNotPanic(t *testing.T) {
	g := &Group{Name: "g", MatchExpr: "this is not a valid classad expr"}
	e := entry("e", 4, 16384, "")
	// We don't care which side it falls on; we care that it
	// returns false rather than panicking.
	if MatchGroupToEntry(BuildGroupAd(g, DemandSummary{}), BuildEntryAd(e)) {
		t.Errorf("invalid MatchExpr should NOT silently match")
	}
}

func TestMatchGroupEntries_DisabledEntriesAreSkipped(t *testing.T) {
	g := &Group{Name: "g"}
	e1 := entry("e1", 4, 16384, "")
	e2 := entry("e2", 4, 16384, "")
	e2.Enabled = false

	out := MatchGroupEntries(g, DemandSummary{}, []FactoryEntry{e1, e2})
	if len(out) != 1 || out[0].ID != "e1" {
		t.Errorf("disabled entry should be filtered out; got %v", out)
	}
}

func TestSummariseJobs_OnlyCountsIdle(t *testing.T) {
	jobs := []JobSummary{
		{ClusterID: 1, JobStatus: 1, RequestCPUs: 2, RequestMem: 4096},
		{ClusterID: 2, JobStatus: 2, RequestCPUs: 8, RequestMem: 32768}, // Running
		{ClusterID: 3, JobStatus: 1, RequestCPUs: 4, RequestMem: 16384},
	}
	agg := SummariseJobs(jobs)
	if agg.IdleJobs != 2 {
		t.Errorf("IdleJobs=%d; want 2 (Running excluded)", agg.IdleJobs)
	}
	if agg.MaxRequestCPUs != 4 {
		t.Errorf("MaxRequestCPUs=%d; want 4 (running's 8 ignored)", agg.MaxRequestCPUs)
	}
	if agg.MaxRequestMemMB != 16384 {
		t.Errorf("MaxRequestMemMB=%d; want 16384", agg.MaxRequestMemMB)
	}
	if agg.SumRequestCPUs != 6 {
		t.Errorf("SumRequestCPUs=%d; want 6", agg.SumRequestCPUs)
	}
	if agg.SumRequestMemMB != 20480 {
		t.Errorf("SumRequestMemMB=%d; want 20480", agg.SumRequestMemMB)
	}
}
