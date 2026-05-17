package agent

import "context"

// ProgressPoster is the side channel a long-running action uses to
// push intermediate ActionResults to the factory while the task is
// still in flight. The factory writes these into the task's
// `result` column without touching its status, so the UI's poll
// loop sees the state machine advance instead of staring at an
// empty "Agent is running the test" placeholder for two minutes.
//
// Errors are intentionally swallowed by the action: a transient
// progress-POST failure must not abort the surrounding action. If
// the network really is down, we'll still write the final result
// in postTaskResult when the action returns.
type ProgressPoster func(ctx context.Context, result ActionResult)

type progressPosterKey struct{}

// WithProgressPoster binds a ProgressPoster to ctx. The agent's
// taskWorker sets this on every dispatched action; actions that
// have nothing useful to stream simply never call PostProgress.
func WithProgressPoster(ctx context.Context, p ProgressPoster) context.Context {
	if p == nil {
		return ctx
	}
	return context.WithValue(ctx, progressPosterKey{}, p)
}

// ProgressPosterFromContext returns the bound poster, or nil. Used
// by PostProgress; callers can also branch directly when they want
// to skip the marshalling work entirely when nobody's listening.
func ProgressPosterFromContext(ctx context.Context) ProgressPoster {
	if v, ok := ctx.Value(progressPosterKey{}).(ProgressPoster); ok {
		return v
	}
	return nil
}

// PostProgress is the actions' one-liner. Building the ActionResult
// and routing through the poster lives here so individual actions
// don't sprinkle nil checks around their hot paths.
//
// Actions typically post `OK: true` with the same Data shape they
// would eventually return; the UI then sees a partial result that
// gradually fills in over the task's lifetime.
func PostProgress(ctx context.Context, result ActionResult) {
	if p := ProgressPosterFromContext(ctx); p != nil {
		p(ctx, result)
	}
}
