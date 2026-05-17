package glidein_test

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// miniSlurm is one ephemeral SLURM cluster spun up under a test
// directory. It runs as the test process's UID (no setuid binaries
// needed, no munged) by using AuthType=auth/none and
// ProctrackType=proctrack/linuxproc — the two SLURM knobs that let
// non-root users run a self-contained controller + compute pair.
//
// What we deliberately do NOT do:
//
//   - No slurmdbd / no MySQL. AccountingStorageType is set to
//     accounting_storage/none. `sacct` will return empty results;
//     the SLURM tracker has a fallback that treats
//     "disappeared from squeue" as terminal Completed for exactly
//     this case.
//   - No cgroups. ProctrackType=proctrack/linuxproc just tracks
//     by PPID — sufficient for the few seconds our glidein jobs run.
//
// AuthType=auth/none is deprecated in newer SLURM versions and
// might require AuthAltTypes=auth/none on 23.x+; we try
// AuthType=auth/none first and document the limitation. munge is
// the next-cheapest option but requires a daemon to be running.
type miniSlurm struct {
	Name      string
	Dir       string
	ConfPath  string
	NodeName  string

	ctldCmd *exec.Cmd
	dCmd    *exec.Cmd
	output  bytes.Buffer
}

// startMiniSlurm boots slurmctld + slurmd in test.TempDir(). Skips
// the test if any SLURM binary is missing. CPUs/MemoryMB set the
// single fake compute node's capacity.
func startMiniSlurm(t *testing.T, name string, cpus, memoryMB int) *miniSlurm {
	t.Helper()
	for _, bin := range []string{"slurmctld", "slurmd", "sbatch", "squeue", "scontrol"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not on PATH; install SLURM and re-run", bin)
		}
	}

	dir := filepath.Join(t.TempDir(), "slurm-"+name)
	for _, sub := range []string{"state", "log", "spool", "run"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatalf("[%s] mkdir %s: %v", name, sub, err)
		}
	}

	ctldPort := pickFreePort(t)
	dPort := pickFreePort(t)
	// SLURM derives Node hostname/address via getaddrinfo on
	// NodeName by default. We bind explicitly to 127.0.0.1 via
	// NodeAddr so the test doesn't depend on /etc/hosts.
	hostname := "minislurm-" + name

	// pulse on AuthType=auth/none — works on SLURM 22.x.
	// For 23.x+ a future version may need
	// `AuthAltTypes=auth/none` plus `AuthAltParameters=disable_token_creation`.
	conf := fmt.Sprintf(`# generated mini-slurm config
ClusterName=%[1]s
SlurmctldHost=%[2]s(127.0.0.1)
SlurmctldPort=%[3]d
SlurmdPort=%[4]d
AuthType=auth/none
StateSaveLocation=%[5]s/state
SlurmctldPidFile=%[5]s/run/slurmctld.pid
SlurmdPidFile=%[5]s/run/slurmd.pid
SlurmctldLogFile=%[5]s/log/slurmctld.log
SlurmdLogFile=%[5]s/log/slurmd.log
SlurmdSpoolDir=%[5]s/spool
SlurmUser=%[6]s
SlurmdUser=%[6]s
ProctrackType=proctrack/linuxproc
TaskPlugin=task/none
SchedulerType=sched/backfill
SelectType=select/cons_tres
SelectTypeParameters=CR_CPU_Memory
SwitchType=switch/none
MpiDefault=none
JobAcctGatherType=jobacct_gather/none
AccountingStorageType=accounting_storage/none
TrackWCKey=yes
MinJobAge=3600
ReturnToService=2

NodeName=%[2]s NodeAddr=127.0.0.1 Port=%[4]d CPUs=%[7]d RealMemory=%[8]d State=UNKNOWN
PartitionName=debug Nodes=%[2]s Default=YES MaxTime=INFINITE State=UP
`,
		name, hostname, ctldPort, dPort,
		dir, currentUser(), cpus, memoryMB)

	confPath := filepath.Join(dir, "slurm.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o644); err != nil {
		t.Fatalf("[%s] write conf: %v", name, err)
	}

	ms := &miniSlurm{
		Name:     name,
		Dir:      dir,
		ConfPath: confPath,
		NodeName: hostname,
	}
	t.Cleanup(ms.stop)

	// slurmctld in the foreground; -c ignores any saved state from
	// previous runs (we're ephemeral); -i runs in interactive-like
	// mode that doesn't fork.
	ms.ctldCmd = exec.Command("slurmctld", "-D", "-c", "-i", "-f", confPath)
	ms.ctldCmd.Env = slurmEnv(confPath)
	ms.ctldCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	ms.ctldCmd.Stdout = io.MultiWriter(&ms.output,
		&testWriter{t, "[" + name + " ctld]"})
	ms.ctldCmd.Stderr = ms.ctldCmd.Stdout
	if err := ms.ctldCmd.Start(); err != nil {
		t.Fatalf("[%s] start slurmctld: %v", name, err)
	}

	// slurmd uses -N to advertise as our fake node name. Important:
	// -N must match the NodeName= in the conf, not the actual host.
	ms.dCmd = exec.Command("slurmd", "-D", "-N", hostname, "-f", confPath)
	ms.dCmd.Env = slurmEnv(confPath)
	ms.dCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	ms.dCmd.Stdout = io.MultiWriter(&ms.output,
		&testWriter{t, "[" + name + " d]"})
	ms.dCmd.Stderr = ms.dCmd.Stdout
	if err := ms.dCmd.Start(); err != nil {
		t.Fatalf("[%s] start slurmd: %v", name, err)
	}

	// Wait for the node to come up. scontrol show node returns
	// State=IDLE when slurmd has checked in.
	if err := awaitSlurmIdle(ms, 30*time.Second); err != nil {
		t.Fatalf("[%s] slurmd never became IDLE: %v\n--- logs ---\n%s",
			name, err, ms.output.String())
	}
	return ms
}

func (ms *miniSlurm) stop() {
	for _, cmd := range []*exec.Cmd{ms.ctldCmd, ms.dCmd} {
		if cmd == nil || cmd.Process == nil {
			continue
		}
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	}
	for _, cmd := range []*exec.Cmd{ms.ctldCmd, ms.dCmd} {
		if cmd == nil || cmd.Process == nil {
			continue
		}
		done := make(chan struct{})
		go func(c *exec.Cmd) { _, _ = c.Process.Wait(); close(done) }(cmd)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			<-done
		}
	}
}

// Output returns the merged stdout+stderr of the SLURM daemons.
// Used in failure messages.
func (ms *miniSlurm) Output() string { return ms.output.String() }

// LogDir returns the directory where slurmctld/slurmd write logs.
func (ms *miniSlurm) LogDir() string {
	return filepath.Join(ms.Dir, "log")
}

// slurmEnv returns the env slurm{ctld,d}/sbatch/squeue need: the
// SLURM_CONF env var pins all clients to our generated conf
// without touching /etc.
func slurmEnv(confPath string) []string {
	return append(os.Environ(), "SLURM_CONF="+confPath)
}

// awaitSlurmIdle polls scontrol until the fake node reports IDLE.
// SLURM returns "Reason=Not responding" while slurmd is still
// coming up; we tolerate that for `timeout`.
func awaitSlurmIdle(ms *miniSlurm, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		cmd := exec.Command("scontrol", "show", "node", ms.NodeName)
		cmd.Env = slurmEnv(ms.ConfPath)
		out, _ := cmd.CombinedOutput()
		if strings.Contains(string(out), "State=IDLE") {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Errorf("node did not reach IDLE within %s", timeout)
}
