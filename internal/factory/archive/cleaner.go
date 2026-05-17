package archive

import (
	"context"
	"time"
)

// Cleaner is a long-running goroutine that periodically removes
// archives past their expires_at. One Cleaner per daemon; cancel
// the context to stop.
//
// The implementation is intentionally simple — no jitter, no
// distributed lock — because glidein_log_archives is a single-writer
// SQLite table inside one daemon process. If we ever scale the
// daemon out we'll need the usual leader-election dance; this
// comment is the marker for that future work.
type Cleaner struct {
	Service  *Service
	Interval time.Duration
}

// NewCleaner returns a Cleaner with sensible defaults. Interval <=
// 0 falls back to 1 hour — the spec talks about a 90-day window,
// so even hourly wakeups are profligate for the workload.
func NewCleaner(svc *Service, interval time.Duration) *Cleaner {
	if interval <= 0 {
		interval = time.Hour
	}
	return &Cleaner{Service: svc, Interval: interval}
}

// Run blocks until ctx is done. Each tick runs Cleanup once; errors
// log inside Service.Cleanup and the goroutine keeps going — one
// flake shouldn't stop retention.
//
// The first pass fires immediately on Run() rather than waiting one
// interval, so an operator restart doesn't extend retention by up
// to Interval. Useful when Interval is hours and the daemon just
// came up after a long outage with overdue rows.
func (c *Cleaner) Run(ctx context.Context) error {
	if _, err := c.Service.Cleanup(ctx); err != nil {
		c.Service.Logger.Warn().Err(err).
			Msg("archive cleaner: first-pass failed (continuing)")
	}
	t := time.NewTicker(c.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if _, err := c.Service.Cleanup(ctx); err != nil {
				c.Service.Logger.Warn().Err(err).
					Msg("archive cleaner: pass failed (continuing)")
			}
		}
	}
}
