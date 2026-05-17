package main

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestRemoteAgentAlias_AcceptsLeadingSubcommand: the bootstrap
// snippet invokes the agent as `<binary> remote-agent --factory-url=…`
// because it can't tell whether /dl/htgoose served the full htgoose
// daemon (where remote-agent is a real subcommand) or the
// standalone agent (where it isn't). The standalone agent strips
// the leading `remote-agent` arg if present so both binaries
// accept the same invocation.
//
// We exercise this end-to-end by building the binary and running
// it with the prefix + --version. --version exits before agent.Run
// reaches the network, so the test is hermetic.
func TestRemoteAgentAlias_AcceptsLeadingSubcommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("go-build smoke test runs on posix")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "htgoose-remote-agent")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, string(out))
	}

	cases := []struct {
		name string
		args []string
	}{
		{"no prefix", []string{"--version"}},
		{"with prefix", []string{"remote-agent", "--version"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out, err := exec.Command(bin, c.args...).CombinedOutput()
			if err != nil {
				t.Fatalf("run with %v: %v\n%s", c.args, err, string(out))
			}
			if !strings.Contains(string(out), "htgoose-remote-agent") {
				t.Errorf("--version output missing binary name; got %q", string(out))
			}
		})
	}
}

// TestRemoteAgentAlias_DoesNotShadowGlidein: the leading-arg
// stripping must not accidentally swallow the `glidein` subcommand.
// Bootstrap snippet uses `remote-agent`; pilot scripts use
// `glidein`. They sit in adjacent if-blocks; make sure the
// dispatch precedence is glidein first.
func TestRemoteAgentAlias_DoesNotShadowGlidein(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("go-build smoke test runs on posix")
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("go toolchain not available")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "htgoose-remote-agent")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, string(out))
	}
	// glidein with no --config: runGlidein should fail early with
	// its own usage message rather than the agent-mode error.
	out, _ := exec.Command(bin, "glidein", "--help").CombinedOutput()
	if !strings.Contains(strings.ToLower(string(out)), "glidein") &&
		!strings.Contains(strings.ToLower(string(out)), "config") {
		t.Errorf("`glidein --help` should reach the glidein subcommand; got %q",
			string(out))
	}
	// And it should NOT show the agent's --factory-url message.
	if strings.Contains(string(out), "--factory-url") {
		t.Errorf("`glidein` dispatch leaked to agent mode; got %q",
			string(out))
	}
}
