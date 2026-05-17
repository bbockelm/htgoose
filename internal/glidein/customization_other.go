//go:build !unix

package glidein

import "os/exec"

// Non-unix stubs. ValidateTimeout still fires via cmd.Process.Kill
// in runValidate; we just can't escalate to the whole process
// group. Production htgoose targets are Linux; this branch
// exists to keep `go build` clean on Windows/Plan 9 dev machines.
func setPGID(cmd *exec.Cmd) {}

func killPGID(pid int) {}
