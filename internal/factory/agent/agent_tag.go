package agent

import "context"

// HTCondorAgentTagAttr is the custom ClassAd attribute name that
// every htgoose-submitted glidein gets stamped with at submit time.
// The GlideinTracker queries by this attribute so one Schedd.Query
// covers every glidein the agent has in flight — the constraint stays
// constant-sized regardless of glidein count, which is the difference
// between O(1) and O(N) schedd-side cost.
//
// HTCondor reserves the `+` syntax in submit files for custom
// attributes; the attribute lands in the job ad without the `+`.
// We use a CamelCased "HTGoose" prefix so it's identifiable in
// `condor_q -long` output and unlikely to collide with operator-
// configured custom attrs.
const HTCondorAgentTagAttr = "HTGooseAgentTag"

// SLURMAgentTagWCKey is the equivalent slot for SLURM submission.
// SLURM doesn't have arbitrary classad-style custom attributes;
// the closest queryable handle is the WCKey ("workload
// characterization key"), which is preserved across the lifecycle
// and filterable via `squeue --wckeys=…`. When we wire a SLURM
// submit_glidein, the agent should set `--wckey=<tag>` and the SLURM
// tracker query through it.
//
// Some sites also reflect this into the job name; `squeue -n` is
// available but only matches whole names without globbing. The
// WCKey path stays cleaner.
const SLURMAgentTagWCKey = "HTGooseAgentTag"

// agentTagKey is the unexported context-value key. Unexported so
// only this package's With/From helpers can populate or read it.
type agentTagKey struct{}

// WithAgentTag binds the agent's identity tag to ctx. The agent's
// taskLoop wraps every DispatchAction call with this so the action
// handlers (notably action_submit_glidein) can stamp the tag onto
// outgoing submits without each one having to learn the agent's
// client_id independently.
//
// An empty tag is allowed and stored as-is; AgentTagFromContext
// returns "" both when the context has no tag bound and when the
// bound tag is empty. Callers should treat "" as "no tag" — the
// GlideinTracker falls back to its OR-by-jobID query in that case.
func WithAgentTag(ctx context.Context, tag string) context.Context {
	return context.WithValue(ctx, agentTagKey{}, tag)
}

// AgentTagFromContext returns the agent tag previously bound via
// WithAgentTag. Empty string when not set.
func AgentTagFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(agentTagKey{}).(string); ok {
		return v
	}
	return ""
}
