// Probe library.
//
// The agent ships a fixed registry of named probes — pure Go code,
// no shell-template injection from the factory. Each probe runs with
// a per-probe timeout and captures bounded stdout/stderr so a
// runaway tool can't OOM the agent. The factory sees a structured
// JSON report keyed by probe name; richer than what the operator
// stores as configuration on purpose, so a human (or LLM) can browse
// the raw findings and turn them into a TargetShape.
//
// To add a probe: write a function returning any JSON-marshalable
// value, then register it with registerProbe(name, fn) in init().
// The factory cannot ask the agent to run probes that are not in
// this registry — there is no general "exec arbitrary command" path.
package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ProbeReport is the JSON shape the agent POSTs to the factory.
type ProbeReport struct {
	GeneratedAt time.Time              `json:"generated_at"`
	Agent       PlatformReport         `json:"agent"`
	Probes      map[string]ProbeResult `json:"probes"`
}

// ProbeResult is one entry in the report.
type ProbeResult struct {
	Name       string `json:"name"`
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	// Data is structured per-probe output. Marshaled directly into
	// the JSON; each probe documents its own shape.
	Data any `json:"data,omitempty"`
	// Raw stdout, capped at maxRawBytes. Useful when the probe
	// doesn't parse output structurally and we want the operator to
	// eyeball it.
	Raw string `json:"raw,omitempty"`
}

const maxRawBytes = 64 * 1024

// probeFn is the signature for a probe.
type probeFn func(context.Context) (any, string, error)

var probes = map[string]probeFn{}

func registerProbe(name string, fn probeFn) {
	probes[name] = fn
}

// ProbeNames returns the sorted list of registered probe names.
// Surfaced so the factory can document/whitelist what's possible.
func ProbeNames() []string {
	out := make([]string, 0, len(probes))
	for k := range probes {
		out = append(out, k)
	}
	// stable order — sort
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1] > out[j]; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// RunProbes executes every probe (or the named subset, when names is
// non-empty) and returns the aggregated report. Each probe is bounded
// to perProbeTimeout.
func RunProbes(ctx context.Context, version string, names []string, perProbeTimeout time.Duration) ProbeReport {
	if perProbeTimeout == 0 {
		perProbeTimeout = 5 * time.Second
	}
	report := ProbeReport{
		GeneratedAt: time.Now().UTC(),
		Agent:       collectPlatform(version),
		Probes:      map[string]ProbeResult{},
	}
	selected := names
	if len(selected) == 0 {
		selected = ProbeNames()
	}
	for _, name := range selected {
		fn, ok := probes[name]
		if !ok {
			report.Probes[name] = ProbeResult{
				Name:  name,
				OK:    false,
				Error: "unknown probe",
			}
			continue
		}
		report.Probes[name] = runOne(ctx, name, fn, perProbeTimeout)
	}
	return report
}

func runOne(parent context.Context, name string, fn probeFn, timeout time.Duration) ProbeResult {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	start := time.Now()
	data, raw, err := fn(ctx)
	res := ProbeResult{
		Name:       name,
		OK:         err == nil,
		DurationMS: time.Since(start).Milliseconds(),
		Data:       data,
		Raw:        truncRaw(raw),
	}
	if err != nil {
		res.Error = err.Error()
	}
	return res
}

func truncRaw(s string) string {
	if len(s) <= maxRawBytes {
		return s
	}
	return s[:maxRawBytes] + "\n…[truncated]\n"
}

// runCmd executes argv with the given context. Returns (stdout, stderr,
// exit-code, error). Stdout/stderr capped at maxRawBytes.
func runCmd(ctx context.Context, argv ...string) (string, string, int, error) {
	if len(argv) == 0 {
		return "", "", -1, errors.New("runCmd: empty argv")
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &boundedWriter{W: &stdout}
	cmd.Stderr = &boundedWriter{W: &stderr}
	err := cmd.Run()
	exitCode := -1
	if cmd.ProcessState != nil {
		if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok {
			exitCode = ws.ExitStatus()
		} else {
			exitCode = cmd.ProcessState.ExitCode()
		}
	}
	return stdout.String(), stderr.String(), exitCode, err
}

// boundedWriter caps an io.Writer at maxRawBytes; later writes are
// silently dropped (we don't want a runaway tool to OOM the agent).
type boundedWriter struct {
	W *bytes.Buffer
}

func (b *boundedWriter) Write(p []byte) (int, error) {
	if b.W.Len() >= maxRawBytes {
		return len(p), nil
	}
	remaining := maxRawBytes - b.W.Len()
	if len(p) > remaining {
		p = p[:remaining]
	}
	b.W.Write(p)
	return len(p), nil
}

// ---- registered probes ------------------------------------------------

func init() {
	registerProbe("host", probeHost)
	registerProbe("cpu", probeCPU)
	registerProbe("memory", probeMemory)
	registerProbe("filesystem", probeFilesystem)
	registerProbe("env", probeEnv)
	registerProbe("gpu.nvidia", probeNvidiaGPU)
	registerProbe("batch.detect", probeBatchDetect)
	registerProbe("batch.htcondor", probeHTCondor)
	registerProbe("batch.slurm", probeSlurm)
	registerProbe("batch.slurm.accounts", probeSlurmAccounts)
	registerProbe("batch.pbs", probePBS)
}

func probeHost(ctx context.Context) (any, string, error) {
	hostname, _ := os.Hostname()
	data := map[string]any{
		"hostname": hostname,
		"goos":     runtime.GOOS,
		"goarch":   runtime.GOARCH,
		"go_ncpu":  runtime.NumCPU(),
	}
	out, _, _, err := runCmd(ctx, "uname", "-srm")
	if err == nil {
		data["uname"] = strings.TrimSpace(out)
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		data["os_release"] = parseOSRelease(string(b))
	}
	return data, "", nil
}

func parseOSRelease(s string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		v := strings.TrimSpace(line[eq+1:])
		v = strings.Trim(v, `"'`)
		out[k] = v
	}
	return out
}

func probeCPU(ctx context.Context) (any, string, error) {
	data := map[string]any{
		"runtime_numcpu": runtime.NumCPU(),
	}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		raw := string(b)
		// First "model name" entry as a representative.
		for _, line := range strings.Split(raw, "\n") {
			if strings.HasPrefix(line, "model name") {
				if i := strings.Index(line, ":"); i >= 0 {
					data["model"] = strings.TrimSpace(line[i+1:])
					break
				}
			}
		}
		return data, "", nil
	}
	out, _, _, _ := runCmd(ctx, "sysctl", "-n", "machdep.cpu.brand_string")
	if strings.TrimSpace(out) != "" {
		data["model"] = strings.TrimSpace(out)
	}
	return data, "", nil
}

func probeMemory(ctx context.Context) (any, string, error) {
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					kb, _ := strconv.ParseInt(fields[1], 10, 64)
					return map[string]any{"total_kb": kb}, "", nil
				}
			}
		}
	}
	out, _, _, err := runCmd(ctx, "sysctl", "-n", "hw.memsize")
	if err == nil {
		bytes, _ := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
		return map[string]any{"total_kb": bytes / 1024}, "", nil
	}
	return nil, "", err
}

func probeFilesystem(ctx context.Context) (any, string, error) {
	data := map[string]any{
		"home":    os.Getenv("HOME"),
		"tmpdir":  defaultTmp(),
		"scratch": firstNonEmpty(os.Getenv("SCRATCH"), os.Getenv("WORKDIR")),
	}
	// df -P on $HOME (POSIX format, stable columns).
	if home := os.Getenv("HOME"); home != "" {
		out, _, _, err := runCmd(ctx, "df", "-P", home)
		if err == nil {
			lines := strings.Split(strings.TrimSpace(out), "\n")
			if len(lines) >= 2 {
				cols := strings.Fields(lines[1])
				if len(cols) >= 6 {
					data["home_df"] = map[string]any{
						"filesystem":   cols[0],
						"total_blocks": cols[1],
						"used_blocks":  cols[2],
						"avail_blocks": cols[3],
						"mount":        cols[5],
					}
				}
			}
		}
	}
	return data, "", nil
}

func defaultTmp() string {
	if v := os.Getenv("TMPDIR"); v != "" {
		return v
	}
	return "/tmp"
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// probeEnv reports a fixed allowlist of environment variables. We
// deliberately do NOT dump the whole environment — that often
// contains tokens, secrets, etc.
func probeEnv(_ context.Context) (any, string, error) {
	keep := []string{
		"HOME", "USER", "LOGNAME", "SHELL", "PATH", "PWD",
		"TMPDIR", "SCRATCH", "WORKDIR", "PROJECT",
		"LMOD_VERSION", "LMOD_PKG", "MODULEPATH",
		"SLURM_CONF", "CONDOR_CONFIG", "_CONDOR_CONFIG",
		"OS_RELEASE", "DISTRO",
	}
	out := map[string]string{}
	for _, k := range keep {
		if v, ok := os.LookupEnv(k); ok {
			out[k] = v
		}
	}
	return out, "", nil
}

func probeNvidiaGPU(ctx context.Context) (any, string, error) {
	if _, err := exec.LookPath("nvidia-smi"); err != nil {
		return map[string]any{"available": false}, "", nil
	}
	out, _, _, err := runCmd(ctx, "nvidia-smi",
		"--query-gpu=name,memory.total,compute_cap", "--format=csv,noheader")
	if err != nil {
		return map[string]any{"available": true, "error": err.Error()}, out, nil
	}
	var devices []map[string]string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		fields := strings.Split(line, ",")
		if len(fields) < 3 {
			continue
		}
		devices = append(devices, map[string]string{
			"name":        strings.TrimSpace(fields[0]),
			"memory":      strings.TrimSpace(fields[1]),
			"compute_cap": strings.TrimSpace(fields[2]),
		})
	}
	return map[string]any{"available": true, "devices": devices}, out, nil
}

// probeBatchDetect checks which batch-system binaries are on PATH.
// One entry per known scheduler family.
func probeBatchDetect(_ context.Context) (any, string, error) {
	candidates := map[string][]string{
		"htcondor": {"condor_submit", "condor_status", "condor_q"},
		"slurm":    {"sbatch", "sinfo", "scontrol", "squeue"},
		"pbs":      {"qsub", "qstat", "qmgr"},
		"lsf":      {"bsub", "bqueues", "lsid"},
		"sge":      {"qsub", "qhost", "qconf"},
	}
	out := map[string]any{}
	for system, bins := range candidates {
		found := map[string]string{}
		for _, bin := range bins {
			if p, err := exec.LookPath(bin); err == nil {
				found[bin] = p
			}
		}
		out[system] = map[string]any{
			"present":  len(found) > 0,
			"binaries": found,
		}
	}
	return out, "", nil
}

func probeHTCondor(ctx context.Context) (any, string, error) {
	if _, err := exec.LookPath("condor_version"); err != nil {
		return map[string]any{"present": false}, "", nil
	}
	ver, _, _, _ := runCmd(ctx, "condor_version")
	data := map[string]any{
		"present": true,
		"version": firstLine(ver),
	}
	if _, err := exec.LookPath("condor_config_val"); err == nil {
		cfgKeys := []string{"COLLECTOR_HOST", "SCHEDD_NAME", "LOCAL_DIR"}
		vals := map[string]string{}
		for _, k := range cfgKeys {
			v, _, _, _ := runCmd(ctx, "condor_config_val", k)
			vals[k] = strings.TrimSpace(v)
		}
		data["config"] = vals
	}
	return data, ver, nil
}

func probeSlurm(ctx context.Context) (any, string, error) {
	if _, err := exec.LookPath("sinfo"); err != nil {
		return map[string]any{"present": false}, "", nil
	}
	out, _, _, err := runCmd(ctx, "sinfo", "-h", "-o", "%P|%D|%c|%m|%G|%l")
	if err != nil {
		return map[string]any{"present": true, "error": err.Error()}, out, nil
	}
	var parts []map[string]string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		cols := strings.Split(line, "|")
		if len(cols) < 6 {
			continue
		}
		parts = append(parts, map[string]string{
			"partition": strings.TrimRight(cols[0], "*"),
			"nodes":     cols[1],
			"cpus":      cols[2],
			"memory":    cols[3],
			"gres":      cols[4],
			"timelimit": cols[5],
			"default":   boolString(strings.HasSuffix(cols[0], "*")),
		})
	}
	return map[string]any{"present": true, "partitions": parts}, out, nil
}

// probeSlurmAccounts asks sacctmgr what accounts the current user can
// charge against. Most SLURM sites that enable accounting reject
// submissions that don't specify `-A <account>`; the operator needs
// to know which accounts are valid before filling in the shape.
//
// Two queries — `show user $USER` for the default account, and
// `show assoc user=$USER` for the full association list including
// per-partition access. Both run with `-P` (pipe-delimited) and
// `-n` (no header).
func probeSlurmAccounts(ctx context.Context) (any, string, error) {
	if _, err := exec.LookPath("sacctmgr"); err != nil {
		return map[string]any{"present": false}, "", nil
	}
	user := os.Getenv("USER")
	if user == "" {
		if out, _, _, err := runCmd(ctx, "id", "-un"); err == nil {
			user = strings.TrimSpace(out)
		}
	}
	if user == "" {
		return map[string]any{"present": true, "error": "could not determine current user"}, "", nil
	}
	data := map[string]any{"present": true, "user": user}

	// Default account.
	rawDef, _, _, _ := runCmd(ctx, "sacctmgr", "-P", "-n", "show", "user",
		user, "format=User,DefaultAccount")
	for _, line := range strings.Split(strings.TrimSpace(rawDef), "\n") {
		cols := strings.Split(line, "|")
		if len(cols) >= 2 && strings.EqualFold(strings.TrimSpace(cols[0]), user) {
			data["default_account"] = strings.TrimSpace(cols[1])
			break
		}
	}

	// Associations: every (account, cluster, partition) the user has
	// access to. Partition may be empty (means "any partition on that
	// cluster"). We dedupe accounts but keep per-partition breakdown.
	rawAssoc, _, _, _ := runCmd(ctx, "sacctmgr", "-P", "-n", "show", "assoc",
		"user="+user, "format=Account,Cluster,Partition,DefaultQOS,QOS")
	var assocs []map[string]string
	seenAcct := map[string]bool{}
	var accounts []string
	for _, line := range strings.Split(strings.TrimSpace(rawAssoc), "\n") {
		cols := strings.Split(line, "|")
		if len(cols) < 5 {
			continue
		}
		acct := strings.TrimSpace(cols[0])
		if acct == "" {
			continue
		}
		assocs = append(assocs, map[string]string{
			"account":     acct,
			"cluster":     strings.TrimSpace(cols[1]),
			"partition":   strings.TrimSpace(cols[2]),
			"default_qos": strings.TrimSpace(cols[3]),
			"qos":         strings.TrimSpace(cols[4]),
		})
		if !seenAcct[acct] {
			seenAcct[acct] = true
			accounts = append(accounts, acct)
		}
	}
	data["accounts"] = accounts
	data["associations"] = assocs
	return data, rawDef + "\n---\n" + rawAssoc, nil
}

func probePBS(ctx context.Context) (any, string, error) {
	if _, err := exec.LookPath("qstat"); err != nil {
		return map[string]any{"present": false}, "", nil
	}
	out, _, _, err := runCmd(ctx, "qstat", "-Q")
	if err != nil {
		return map[string]any{"present": true, "error": err.Error()}, out, nil
	}
	return map[string]any{"present": true}, out, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// silence "fmt imported and not used" if the file gets trimmed.
var _ = fmt.Sprintf
