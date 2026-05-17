//go:build !embed_agent

// Dev stub. `make build` rebuilds with -tags embed_agent and ships
// cross-compiled agents; without the tag BytesFor always returns
// ErrNotEmbedded and the factory falls back to shipping the local
// htgoose binary (only works when remote matches local arch).
package agentbin

import "errors"

// ErrNotEmbedded is the sentinel returned in dev builds.
var ErrNotEmbedded = errors.New("agentbin: remote-agent binary not embedded; rebuild with `make build` (which runs `build-agent` first) or set -tags embed_agent manually")

// BytesFor in dev builds always returns ErrNotEmbedded.
func BytesFor(_, _ string) ([]byte, error) { return nil, ErrNotEmbedded }

// IsEmbedded returns false in dev builds.
func IsEmbedded() bool { return false }

// AvailableTargets returns an empty slice in dev builds.
func AvailableTargets() []string { return nil }
