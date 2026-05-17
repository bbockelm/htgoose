package agent

import "context"

// ProbePoster is the side channel the run_probe action uses to push
// the probe report through the agent's authenticated client to the
// factory's existing /clients/{id}/probe endpoint.
//
// We do NOT smuggle the probe report through the task-result body:
// the factory already has the storage path for probe reports wired
// up (Store.SetProbeReport, factory_targets.last_probe_report); we
// reuse it rather than building a parallel write path.
//
// The body argument is the marshalled ProbeReport JSON; ProbePoster
// owns the HTTP call (URL construction, bearer header, retries).
// Errors are surfaced to the caller — the action records them in
// its ActionResult so the operator sees them in the task UI.
type ProbePoster func(ctx context.Context, body []byte) error

type probePosterKey struct{}

// WithProbePoster binds a ProbePoster to ctx. The agent's
// taskWorker sets this on every dispatched action so any action
// can submit a probe report when it makes sense to (run_probe is
// the obvious case; future post-submit-validation actions could
// also use it).
func WithProbePoster(ctx context.Context, p ProbePoster) context.Context {
	if p == nil {
		return ctx
	}
	return context.WithValue(ctx, probePosterKey{}, p)
}

// ProbePosterFromContext returns the bound ProbePoster, or nil if
// none was set. The run_probe action treats nil as a hard error —
// without a poster it has nowhere to send results.
func ProbePosterFromContext(ctx context.Context) ProbePoster {
	if v, ok := ctx.Value(probePosterKey{}).(ProbePoster); ok {
		return v
	}
	return nil
}
