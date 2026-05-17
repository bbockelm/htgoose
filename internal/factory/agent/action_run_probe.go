package agent

import (
	"context"
	"encoding/json"
	"time"
)

// runProbePayload is the (tiny) JSON the factory sends with a
// run_probe task. Fields are optional; defaults match what the
// agent's startup probe does.
type runProbePayload struct {
	// Names, when non-empty, restricts the probe run to a subset.
	// Empty (the typical "operator clicked Re-run probe" case)
	// means "every registered probe".
	Names []string `json:"names,omitempty"`

	// PerProbeTimeoutSeconds caps how long any one probe is given.
	// Zero falls back to 5s, matching submitProbeReport.
	PerProbeTimeoutSeconds int `json:"per_probe_timeout_seconds,omitempty"`
}

// runProbeResult is the per-task summary stored on factory_tasks.
// The full report goes to factory_targets.last_probe_report via
// the ProbePoster side channel; here we just record what got run
// so the task list UI has something to render.
type runProbeResult struct {
	ProbeCount int    `json:"probe_count"`
	Posted     bool   `json:"posted"`
	Note       string `json:"note,omitempty"`
}

// actionRunProbe re-runs the probe registry on demand, then POSTs
// the report through the same /clients/{id}/probe endpoint the
// agent uses at startup. This is the "operator clicked Re-run
// probe in the UI" path: every refresh shares the existing
// storage + UI rendering, no parallel write path.
func actionRunProbe(ctx context.Context, raw ActionPayload) ActionResult {
	var p runProbePayload
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &p); err != nil {
			return ActionResult{OK: false, Error: "invalid payload: " + err.Error()}
		}
	}
	perProbe := time.Duration(p.PerProbeTimeoutSeconds) * time.Second
	if perProbe <= 0 {
		perProbe = 5 * time.Second
	}

	// Cap the whole run a little above N * perProbe to give every
	// probe a fair shot. The Names slice is forwarded as-is.
	probeCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	report := RunProbes(probeCtx, "" /* version filled in at startup, ignored here */, p.Names, perProbe)

	body, err := json.Marshal(report)
	if err != nil {
		return ActionResult{OK: false,
			Error: "marshal probe report: " + err.Error()}
	}

	poster := ProbePosterFromContext(ctx)
	if poster == nil {
		// This only happens for callers that bypass the agent's
		// taskWorker (tests that call DispatchAction directly).
		// Surface as failure rather than silently lose data.
		return ActionResult{OK: false,
			Error: "run_probe: no ProbePoster in context (taskWorker integration broken?)"}
	}
	postCtx, postCancel := context.WithTimeout(ctx, 30*time.Second)
	defer postCancel()
	if err := poster(postCtx, body); err != nil {
		return ActionResult{OK: false,
			Error: "post probe report: " + err.Error(),
			Data: runProbeResult{
				ProbeCount: len(report.Probes),
				Posted:     false,
			}}
	}
	return ActionResult{OK: true, Data: runProbeResult{
		ProbeCount: len(report.Probes),
		Posted:     true,
	}}
}
