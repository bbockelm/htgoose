//go:build unix

package glidein

import (
	"os/exec"
	"syscall"
)

// setPGID makes the spawned process the leader of its own
// process group so killPGID can SIGKILL the whole subtree when
// the validate script's deadline fires. Without this, a
// validate.sh that backgrounds a `sleep 600 &` leaves the sleep
// holding our stdout pipe open until it finishes — past the
// configured ValidateTimeout.
func setPGID(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// killPGID delivers SIGKILL to the process group whose leader is
// pid. Negative pid = group; see kill(2).
func killPGID(pid int) {
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}
