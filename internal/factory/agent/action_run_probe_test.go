package agent

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
)

func TestActionRunProbe_CallsPosterWithReport(t *testing.T) {
	var called atomic.Int32
	var receivedBody []byte
	poster := ProbePoster(func(_ context.Context, body []byte) error {
		called.Add(1)
		receivedBody = body
		return nil
	})
	ctx := WithProbePoster(context.Background(), poster)

	// Run with no names (default = all registered probes). The
	// agent ships with at least uname / disk / etc. probes; even
	// in a stripped test env we get the "platform" entry.
	result := actionRunProbe(ctx, ActionPayload([]byte(`{"per_probe_timeout_seconds":2}`)))
	if !result.OK {
		t.Fatalf("expected OK; got error %q", result.Error)
	}
	if called.Load() != 1 {
		t.Errorf("poster called %d times; want 1", called.Load())
	}
	// Body must be JSON and contain a "probes" map (the ProbeReport
	// shape). We're not asserting specific probe names since the
	// registry varies by platform; just structural sanity.
	var decoded struct {
		Probes map[string]any `json:"probes"`
	}
	if err := json.Unmarshal(receivedBody, &decoded); err != nil {
		t.Fatalf("posted body is not valid JSON: %v", err)
	}
	if decoded.Probes == nil {
		t.Errorf("posted body missing top-level probes map")
	}
	if data, ok := result.Data.(runProbeResult); ok {
		if !data.Posted {
			t.Errorf("result.Data.Posted=false; want true")
		}
	} else {
		t.Errorf("result.Data unexpected type %T", result.Data)
	}
}

func TestActionRunProbe_NoPosterIsFatal(t *testing.T) {
	// Bare context with no WithProbePoster — should surface as a
	// concrete error so the operator sees something actionable in
	// the task UI rather than a silently-dropped report.
	result := actionRunProbe(context.Background(), ActionPayload(nil))
	if result.OK {
		t.Errorf("expected failure with no poster; got OK")
	}
	if !strings.Contains(result.Error, "no ProbePoster") {
		t.Errorf("error should mention missing ProbePoster; got %q", result.Error)
	}
}

func TestActionRunProbe_PosterErrorIsReported(t *testing.T) {
	poster := ProbePoster(func(_ context.Context, _ []byte) error {
		return errBoom
	})
	ctx := WithProbePoster(context.Background(), poster)
	result := actionRunProbe(ctx, nil)
	if result.OK {
		t.Errorf("poster error should not result in OK")
	}
	if !strings.Contains(result.Error, "boom") {
		t.Errorf("error should propagate poster failure; got %q", result.Error)
	}
	// Data should still surface the probe count for diagnostics.
	if data, ok := result.Data.(runProbeResult); ok {
		if data.Posted {
			t.Errorf("Posted should be false on poster failure")
		}
	} else {
		t.Errorf("result.Data missing on poster failure")
	}
}

func TestActionRunProbe_InvalidPayload(t *testing.T) {
	result := actionRunProbe(context.Background(),
		ActionPayload([]byte("not json")))
	if result.OK {
		t.Errorf("invalid payload should fail")
	}
}

var errBoom = boomErr("boom")

type boomErr string

func (e boomErr) Error() string { return string(e) }
