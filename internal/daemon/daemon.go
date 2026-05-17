// Package daemon glues htgoose into HTCondor's daemon-core lifecycle:
// adopting an inherited shared_port listener, sending DC_SET_READY when
// the HTTP server is bound, and running the DC_CHILDALIVE keepalive
// loop. It also handles graceful shutdown on SIGTERM/SIGINT.
package daemon

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	htcondor "github.com/bbockelm/golang-htcondor"
	"github.com/bbockelm/golang-htcondor/sharedport"
	"github.com/rs/zerolog"
)

// UnderMaster reports whether condor_master started this process. The
// detection uses the same CONDOR_INHERIT presence check golang-htcondor
// uses internally — when it's set we trust master is upstream.
func UnderMaster() bool {
	return os.Getenv("CONDOR_INHERIT") != ""
}

// Hooks bundles the optional condor_master integration. Methods are
// safe to call when UnderMaster() is false — they're no-ops.
type Hooks struct {
	master *htcondor.Master
	stop   func()
	logger zerolog.Logger
}

// New returns Hooks. When not running under master, the returned
// Hooks's methods are no-ops and master remains nil.
func New(logger zerolog.Logger) (*Hooks, error) {
	if !UnderMaster() {
		return &Hooks{logger: logger}, nil
	}
	m, err := htcondor.MasterFromEnv()
	if err != nil {
		return nil, fmt.Errorf("daemon: master env: %w", err)
	}
	logger.Info().
		Int("parent_pid", m.ParentPID()).
		Str("master_addr", m.Address()).
		Msg("running under condor_master")
	return &Hooks{master: m, logger: logger}, nil
}

// SignalReady sends DC_SET_READY (no-op when not under master).
// Callers should call this *after* the network listener has bound.
func (h *Hooks) SignalReady(ctx context.Context, name string, version string) {
	if h == nil || h.master == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := h.master.SendReady(ctx, &htcondor.ReadyOptions{
		State: "Ready",
		Name:  name,
		Attributes: map[string]any{
			"Version": version,
		},
	}); err != nil {
		h.logger.Warn().Err(err).Msg("DC_SET_READY failed")
		return
	}
	h.logger.Info().Msg("notified condor_master ready")
}

// StartKeepAlive launches the DC_CHILDALIVE loop. Stop() halts it.
func (h *Hooks) StartKeepAlive(ctx context.Context) {
	if h == nil || h.master == nil {
		return
	}
	stop, errs, err := h.master.StartKeepAlive(ctx, &htcondor.KeepAliveOptions{
		HangTimeout: 10 * time.Minute,
	})
	if err != nil {
		h.logger.Warn().Err(err).Msg("DC_CHILDALIVE start failed")
		return
	}
	h.stop = stop
	go func() {
		for e := range errs {
			h.logger.Warn().Err(e).Msg("DC_CHILDALIVE error")
		}
	}()
	h.logger.Info().Msg("started DC_CHILDALIVE loop")
}

// Stop halts the keepalive loop (safe to call multiple times).
func (h *Hooks) Stop() {
	if h == nil || h.stop == nil {
		return
	}
	h.stop()
	h.stop = nil
}

// AdoptSharedPort parses CONDOR_INHERIT for a SharedPort:* token and
// returns the adopted listener. Returns (nil, nil) when not running
// under master or when no shared_port fd was passed.
func AdoptSharedPort(logger zerolog.Logger) (*sharedport.Listener, error) {
	inherit := os.Getenv("CONDOR_INHERIT")
	if inherit == "" {
		return nil, nil
	}
	fd, ok := parseSharedPortFD(inherit)
	if !ok {
		return nil, nil
	}
	ln, err := sharedport.AdoptFD(uintptr(fd), sharedport.Options{
		Logf: func(format string, args ...any) {
			logger.Debug().Msgf("sharedport: "+format, args...)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("daemon: adopt shared_port fd %d: %w", fd, err)
	}
	logger.Info().Int("fd", fd).Msg("adopted shared_port listener")
	return ln, nil
}

// parseSharedPortFD scans a CONDOR_INHERIT string for the SharedPort
// token. Format observed:  SharedPort:<endpoint>*<fd>*<state>*…
// The fd is the second '*'-separated field. Returns (fd, ok).
func parseSharedPortFD(inherit string) (int, bool) {
	for _, tok := range strings.Fields(inherit) {
		if !strings.HasPrefix(tok, "SharedPort:") {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(tok, "SharedPort:"), "*")
		if len(parts) < 2 {
			continue
		}
		fd, err := strconv.Atoi(parts[1])
		if err != nil || fd <= 0 {
			continue
		}
		return fd, true
	}
	return 0, false
}
