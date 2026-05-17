package archive_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/bbockelm/htgoose/internal/factory/archive"
)

// TestCleaner_FirstPassRunsImmediately exercises the contract that
// Run() does a Cleanup() *before* the first ticker fire, so a
// daemon that comes up with already-expired archives doesn't have
// to wait Interval before evicting them.
func TestCleaner_FirstPassRunsImmediately(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	// Inject a clock so we can age archives without sleeping.
	now := time.Now().UTC()
	svc.Now = func() time.Time { return now }

	a, err := svc.Store(ctx, archive.Metadata{},
		bytes.NewReader([]byte("payload")))
	if err != nil {
		t.Fatal(err)
	}
	// Advance the clock past expiry. The next Cleanup() should
	// delete a.
	now = a.ExpiresAt.Add(time.Second)

	// Interval is long; we rely on the immediate first pass.
	cleaner := archive.NewCleaner(svc, time.Hour)
	runCtx, cancel := context.WithCancel(ctx)
	go func() { _ = cleaner.Run(runCtx) }()
	// Give the first pass time to run. The cleaner is synchronous
	// inside Run(); polling Get() shouldn't take more than a few ms.
	deadline := time.After(2 * time.Second)
	for {
		_, err := svc.Get(ctx, a.ID)
		if err != nil { // deleted
			break
		}
		select {
		case <-deadline:
			cancel()
			t.Fatalf("archive %s not deleted by first-pass cleanup", a.ID)
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
}

// TestCleaner_StopsOnContextCancel ensures Run returns ctx.Err
// promptly rather than hanging on the ticker.
func TestCleaner_StopsOnContextCancel(t *testing.T) {
	svc, _ := newTestService(t)
	cleaner := archive.NewCleaner(svc, 50*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cleaner.Run(ctx) }()
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Errorf("Run returned %v; want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run did not return promptly after cancel")
	}
}

// TestNewCleaner_DefaultsInterval covers the "0 → 1 hour" shim
// so an operator who forgets to set the knob still gets sensible
// behavior.
func TestNewCleaner_DefaultsInterval(t *testing.T) {
	c := archive.NewCleaner(nil, 0)
	if c.Interval != time.Hour {
		t.Errorf("default Interval=%v; want 1h", c.Interval)
	}
}
