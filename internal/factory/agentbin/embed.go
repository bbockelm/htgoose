//go:build embed_agent

// Package agentbin holds cross-compiled htgoose-remote-agent
// binaries that the factory ships to a target's login node at dial
// time. Build with -tags embed_agent; `make build-agent` populates
// dist/ with one htgoose-remote-agent-<goos>-<goarch> per tuple in
// AGENT_TARGETS.
package agentbin

import (
	"embed"
	"errors"
	"fmt"
)

//go:embed all:dist
var content embed.FS

// ErrNotEmbedded is the sentinel returned when the binary was built
// without -tags embed_agent or when the requested (GOOS, GOARCH) was
// not cross-compiled into dist/.
var ErrNotEmbedded = errors.New("agentbin: remote-agent binary not embedded; rebuild with `make build` (which runs `build-agent` first) or set -tags embed_agent manually")

// BytesFor returns the htgoose-remote-agent binary for the given
// (GOOS, GOARCH), or ErrNotEmbedded when this tuple was not
// cross-compiled.
func BytesFor(goos, goarch string) ([]byte, error) {
	if goos == "" || goarch == "" {
		return nil, fmt.Errorf("agentbin: BytesFor requires both GOOS and GOARCH (got %q, %q)", goos, goarch)
	}
	path := fmt.Sprintf("dist/htgoose-remote-agent-%s-%s", goos, goarch)
	b, err := content.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: missing %s (extend AGENT_TARGETS in the Makefile and rebuild)", ErrNotEmbedded, path)
	}
	return b, nil
}

// IsEmbedded reports whether the agent binaries are compiled in.
func IsEmbedded() bool { return true }

// AvailableTargets returns the (goos-goarch) pairs present in dist/.
func AvailableTargets() []string {
	entries, err := content.ReadDir("dist")
	if err != nil {
		return nil
	}
	const prefix = "htgoose-remote-agent-"
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if len(name) <= len(prefix) || name[:len(prefix)] != prefix {
			continue
		}
		out = append(out, name[len(prefix):])
	}
	return out
}
