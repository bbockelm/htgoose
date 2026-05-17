package groups

import (
	"strings"

	"github.com/PelicanPlatform/classad/classad"
)

// DemandSummary captures the per-group aggregate that flows into
// the group's match ad. Lets an entry's Requirements expression
// gate on things like "only accept groups with idle jobs ≥ 10" or
// "only groups whose biggest job fits my CPU budget".
type DemandSummary struct {
	IdleJobs         int
	MaxRequestCPUs   int
	MaxRequestMemMB  int
	SumRequestCPUs   int
	SumRequestMemMB  int
}

// SummariseJobs walks the JobSummary list a PressureReport
// produces and folds it down to the aggregate the group ad
// carries.
func SummariseJobs(jobs []JobSummary) DemandSummary {
	s := DemandSummary{}
	for _, j := range jobs {
		if j.JobStatus != 1 { // Idle only
			continue
		}
		s.IdleJobs++
		if j.RequestCPUs > s.MaxRequestCPUs {
			s.MaxRequestCPUs = j.RequestCPUs
		}
		if j.RequestMem > s.MaxRequestMemMB {
			s.MaxRequestMemMB = j.RequestMem
		}
		s.SumRequestCPUs += j.RequestCPUs
		s.SumRequestMemMB += j.RequestMem
	}
	return s
}

// BuildGroupAd composes the group-side classad used by HTCondor-style
// matchmaking against entry ads. The group ad surfaces:
//
//   - Group identity (Name)
//   - Aggregate demand (IdleJobs, Max/SumRequestCPUs, Max/SumRequestMemory)
//   - The operator-supplied match expression (Group.MatchExpr) as
//     Requirements
//
// Bind into a MatchClassAd with an entry ad; Match() is true iff both
// sides' Requirements evaluate to true with bidirectional TARGET.*
// resolution. An empty MatchExpr defaults to "true" — the operator
// hasn't constrained which entries the group accepts.
func BuildGroupAd(g *Group, agg DemandSummary) *classad.ClassAd {
	ad := classad.New()
	ad.InsertAttrString("Name", g.Name)
	ad.InsertAttrString("HTGooseGroupID", g.ID)

	ad.InsertAttr("IdleJobs", int64(agg.IdleJobs))
	ad.InsertAttr("MaxRequestCpus", int64(agg.MaxRequestCPUs))
	ad.InsertAttr("MaxRequestMemory", int64(agg.MaxRequestMemMB))
	ad.InsertAttr("SumRequestCpus", int64(agg.SumRequestCPUs))
	ad.InsertAttr("SumRequestMemory", int64(agg.SumRequestMemMB))

	expr := strings.TrimSpace(g.MatchExpr)
	if expr == "" {
		ad.InsertAttrBool("Requirements", true)
		return ad
	}
	if reqExpr, err := classad.ParseExpr(expr); err == nil {
		ad.InsertExpr("Requirements", reqExpr)
	} else {
		// Operator typo: don't crash the cycle, but make it visible
		// by setting an explicit false. Tests / logs can detect.
		ad.InsertAttrBool("Requirements", false)
		ad.InsertAttrString("HTGooseMatchExprError", err.Error())
	}
	return ad
}

// BuildEntryAd composes the entry-side classad. Reuses the same
// attribute set as the discovery code's synthetic machine ad
// (Cpus, Memory, Site, Arch, OpSys, plus ExtraClassAd) and adds a
// Requirements default of "true" when the operator hasn't set one
// via ExtraClassAd.
func BuildEntryAd(e FactoryEntry) *classad.ClassAd {
	ad := synthMachineAd(e)
	// synthMachineAd doesn't set Requirements. If ExtraClassAd
	// carried one in, it's already merged. Otherwise add a default
	// so the match symmetry isn't a tautological "false" because
	// of a missing attribute.
	if _, ok := ad.Lookup("Requirements"); !ok {
		ad.InsertAttrBool("Requirements", true)
	}
	return ad
}

// MatchGroupToEntry returns true iff the group and entry ads
// symmetric-match: each side's Requirements evaluates to true with
// the other side bound as TARGET. This is the same operation
// HTCondor's negotiator runs between a submitter and a machine ad.
//
// The function does not require the caller to have built the ads
// via BuildGroupAd/BuildEntryAd — any pair will do, as long as
// both carry a Requirements attribute that evaluates to a bool.
// A missing or non-bool Requirements yields false.
func MatchGroupToEntry(group, entry *classad.ClassAd) bool {
	if group == nil || entry == nil {
		return false
	}
	mc := classad.NewMatchClassAd(group, entry)
	return mc.Match()
}

// MatchGroupEntries returns the subset of entries that match the
// group ad. Convenience wrapper for the control loop.
func MatchGroupEntries(g *Group, agg DemandSummary, entries []FactoryEntry) []FactoryEntry {
	groupAd := BuildGroupAd(g, agg)
	out := make([]FactoryEntry, 0, len(entries))
	for _, e := range entries {
		if !e.Enabled {
			continue
		}
		entryAd := BuildEntryAd(e)
		if MatchGroupToEntry(groupAd, entryAd) {
			out = append(out, e)
		}
	}
	return out
}
