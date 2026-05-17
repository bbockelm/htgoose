// Package glidein is the Go translation of osgvo-docker-glidein's glidein
// bootstrap — minus the OSPool-specific complexity (CCB suffixing,
// remote rsyslog, gwms wrappers, singularity/apptainer integration,
// host-cert minting, ldconfig hacks). What we keep:
//
//   - LOCAL_DIR carved out of a parent (env $LOCAL_DIR or /tmp).
//   - IDTOKEN dropped into LOCAL_DIR/condor/tokens.d so the startd
//     can authenticate to a CONDOR_HOST collector.
//   - A minimal condor_config that points the master at LOCAL_DIR,
//     wires up tokens, and runs DAEMON_LIST = MASTER, STARTD with a
//     partitionable slot sized from NUM_CPUS / MEMORY / NUM_GPUS.
//   - exec of `condor_master -f` so the glidein is condor_master's
//     PID 1; the daemon exits when STARTD_NOCLAIM_SHUTDOWN fires or
//     a signal arrives.
//
// Most of the env-var contract matches what pyglidein / osgvo-glidein
// already document so existing factories can hand us the same
// payload they hand the bash glidein.
package glidein

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Options is the operator-facing payload. Fields default to "" or 0;
// Run promotes the env-var-style defaults documented inline.
type Options struct {
	// CollectorHost is the address (host or host:port) of the
	// CONDOR_HOST the startd advertises to. Required.
	CollectorHost string

	// Token is the IDTOKEN string the startd uses for auth. Either
	// Token or TokenFile must be set.
	Token     string
	TokenFile string

	// IdentityFilename names the file the token is dropped into,
	// under <LOCAL_DIR>/condor/tokens.d/. Defaults to
	// "htgoose.glidein". Must not contain path separators.
	IdentityFilename string

	// Resource shape advertised by the startd.
	NumCPUs  int    // NUM_CPUS; 0 = let condor auto-detect
	MemoryMB int    // MEMORY; 0 = auto-detect
	NumGPUs  int    // OFFLINE_*; default 0
	DiskMB   int    // RESERVED_DISK; 0 = no override

	// Operator labels.
	Site         string // GLIDEIN_Site; default "htgoose"
	ResourceName string // GLIDEIN_ResourceName; default Site value

	// Lifetime knobs.
	AcceptJobsForHours int // default 24
	AcceptIdleMinutes  int // STARTD_NOCLAIM_SHUTDOWN minutes; default 20
	RetirementHours    int // grace period after retire; default 24

	// LocalDir is the parent of the glidein's working tree. If empty
	// we mktemp under $LOCAL_DIR or /tmp. The directory is created
	// fresh each run and removed at the end.
	LocalDir string

	// Extra is appended to the generated condor_config verbatim. Use
	// this for site-specific knobs (CCB, extra START expressions,
	// classad attributes, etc).
	Extra string

	// CondorTarball is the path or URL of an HTCondor release
	// tarball. When set, the glidein calls EnsureCondor to extract it
	// into a content-hashed cache and uses the resulting layout's
	// condor_master / LIBEXEC / SBIN / RELEASE_DIR instead of looking
	// up condor on PATH. This is the production path — the batch job
	// receives nothing but the tarball + a token + a few env vars.
	CondorTarball string
	// ExpectedTarballSha256 is the operator-supplied SHA-256 (hex)
	// the downloaded/staged tarball must match. The factory's
	// /dl/condor handler exposes this as its ETag, so submit-side
	// code can capture it at submission time and lock the glidein to a
	// specific tarball even if the URL is later swapped or a cache
	// is poisoned. Empty disables the check (operator opted out).
	ExpectedTarballSha256 string
	// CondorCacheDir overrides the tarball cache root
	// ($XDG_CACHE_HOME/htgoose/condor by default).
	CondorCacheDir string

	// CustomizationBundle is the URL or path of an optional
	// gzipped tarball the glidein unpacks alongside the condor
	// install. See internal/glidein/customization.go for the
	// supported layout (condor_config, validate.sh, files/).
	// Empty disables the customization step entirely.
	CustomizationBundle string
	// ExpectedCustomizationSha256 is the operator-supplied
	// SHA-256 (hex) the customization tarball must match. Same
	// rationale as ExpectedTarballSha256.
	ExpectedCustomizationSha256 string
	// CustomizationCacheDir overrides the cache root for
	// customization bundles. Empty → a `customization/` subdir of
	// the condor cache so a single user owns one tree.
	CustomizationCacheDir string
	// ValidateTimeout caps how long the bundle's validate.sh may
	// run before the glidein bootstrap signals the script's
	// process group and aborts. 0 → 5 minutes.
	ValidateTimeout time.Duration

	// MasterPath is the path to condor_master. Only consulted when
	// CondorTarball is empty; otherwise the tarball's master wins.
	// Defaults to `condor_master` on PATH.
	MasterPath string

	// Stdout/Stderr — condor_master's output. Defaults to
	// os.Stdout/Stderr.
	Stdout io.Writer
	Stderr io.Writer
}

// Result records what happened. Returned by Run for the caller's logs
// + tests; the human-readable mirror is condor_master's own stdout/err.
type Result struct {
	LocalDir   string
	ConfigPath string
	TokenPath  string
	MasterCmd  string
	ExitCode   int
}

// Run synchronously starts condor_master and waits for it to exit.
// ctx cancellation sends SIGTERM and waits up to ~30s for graceful
// shutdown before SIGKILL.
func Run(ctx context.Context, opt Options) (*Result, error) {
	if opt.CollectorHost == "" {
		return nil, errors.New("glidein: CollectorHost is required")
	}
	if opt.Token == "" && opt.TokenFile == "" {
		return nil, errors.New("glidein: Token or TokenFile is required")
	}
	if opt.IdentityFilename == "" {
		opt.IdentityFilename = "htgoose.glidein"
	}
	if strings.ContainsAny(opt.IdentityFilename, "/\\") {
		return nil, errors.New("glidein: IdentityFilename must be a bare filename")
	}
	if opt.Site == "" {
		opt.Site = "htgoose"
	}
	if opt.ResourceName == "" {
		opt.ResourceName = opt.Site
	}
	if opt.AcceptJobsForHours <= 0 {
		opt.AcceptJobsForHours = 24
	}
	if opt.AcceptIdleMinutes <= 0 {
		opt.AcceptIdleMinutes = 20
	}
	if opt.RetirementHours <= 0 {
		opt.RetirementHours = 24
	}
	// Materialize the tarball before locating condor_master so the
	// tarball-driven layout takes precedence over PATH lookups.
	var layout *CondorLayout
	if opt.CondorTarball != "" {
		l, err := EnsureCondor(ctx, EnsureCondorOpts{
			Source:                opt.CondorTarball,
			CacheDir:              opt.CondorCacheDir,
			ExpectedTarballSha256: opt.ExpectedTarballSha256,
		})
		if err != nil {
			return nil, err
		}
		layout = l
		opt.MasterPath = l.MasterPath
	}
	if opt.MasterPath == "" {
		p, err := exec.LookPath("condor_master")
		if err != nil {
			return nil, fmt.Errorf("glidein: condor_master not on PATH (and no CondorTarball set): %w", err)
		}
		opt.MasterPath = p
	}
	if opt.Stdout == nil {
		opt.Stdout = os.Stdout
	}
	if opt.Stderr == nil {
		opt.Stderr = os.Stderr
	}

	parent := opt.LocalDir
	if parent == "" {
		if v := os.Getenv("LOCAL_DIR"); v != "" {
			parent = v
		} else {
			parent = os.TempDir()
		}
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, fmt.Errorf("glidein: mkdir LOCAL_DIR parent %q: %w", parent, err)
	}
	localDir, err := os.MkdirTemp(parent, "htgoose-glidein-")
	if err != nil {
		return nil, fmt.Errorf("glidein: mktemp under %q: %w", parent, err)
	}

	// Layout mirrors what condor_config_val expects on first run.
	for _, sub := range []string{
		"log", "execute", "spool", "lock", "run",
		"condor", "condor/tokens.d", "condor/passwords.d", "creds",
	} {
		if err := os.MkdirAll(filepath.Join(localDir, sub), 0o755); err != nil {
			return nil, fmt.Errorf("glidein: mkdir %s: %w", sub, err)
		}
	}
	if err := os.Chmod(filepath.Join(localDir, "condor", "passwords.d"), 0o700); err != nil {
		return nil, fmt.Errorf("glidein: chmod passwords.d: %w", err)
	}
	if err := os.Chmod(filepath.Join(localDir, "creds"), 0o700); err != nil {
		return nil, fmt.Errorf("glidein: chmod creds: %w", err)
	}

	tokenPath := filepath.Join(localDir, "condor", "tokens.d", opt.IdentityFilename)
	tokenBody := opt.Token
	if tokenBody == "" {
		b, err := os.ReadFile(opt.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("glidein: read TokenFile: %w", err)
		}
		tokenBody = strings.TrimSpace(string(b))
	}
	if err := os.WriteFile(tokenPath, []byte(strings.TrimSpace(tokenBody)+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("glidein: write token: %w", err)
	}

	cfg := buildCondorConfig(localDir, opt, layout)
	cfgPath := filepath.Join(localDir, "condor_config")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		return nil, fmt.Errorf("glidein: write config: %w", err)
	}

	// Customization bundle (optional). Apply BEFORE exec'ing
	// condor_master so any condor_config snippet the bundle ships
	// is already in place when the master parses its config, and
	// any validate.sh failure aborts startup before the slot ever
	// reports to the user pool.
	if opt.CustomizationBundle != "" {
		custLayout, err := EnsureCustomization(ctx, EnsureCustomizationOpts{
			Source:                opt.CustomizationBundle,
			CacheDir:              opt.CustomizationCacheDir,
			ExpectedTarballSha256: opt.ExpectedCustomizationSha256,
		})
		if err != nil {
			return nil, fmt.Errorf("glidein: fetch customization bundle: %w", err)
		}
		verdict, err := ApplyCustomization(ctx, custLayout, ApplyOptions{
			CondorConfigPath: cfgPath,
			LogWriter:        opt.Stderr,
			ValidateTimeout:  opt.ValidateTimeout,
		})
		if err != nil {
			return nil, fmt.Errorf("glidein: apply customization bundle: %w", err)
		}
		if verdict.Ran {
			fmt.Fprintf(opt.Stderr, "htgoose-customization: validate.sh verdict ok=%v msg=%q last=%q\n",
				verdict.OK, verdict.Message, verdict.LastLine)
		}
		if !verdict.OK {
			return nil, fmt.Errorf("glidein: customization validate.sh failed: %s (last stdout line: %q)",
				verdict.Message, verdict.LastLine)
		}
	}

	cmd := exec.CommandContext(ctx, opt.MasterPath, "-f")
	cmd.Env = append(os.Environ(),
		"CONDOR_CONFIG="+cfgPath,
		"_CONDOR_CONDOR_CONFIG="+cfgPath,
		// Some condor builds also honor the underscore prefix.
		"LOCAL_DIR="+localDir,
	)
	cmd.Stdout = opt.Stdout
	cmd.Stderr = opt.Stderr
	// Put the master in its own process group so we can signal the
	// whole tree (startd, starters) cleanly.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	res := &Result{
		LocalDir:   localDir,
		ConfigPath: cfgPath,
		TokenPath:  tokenPath,
		MasterCmd:  cmd.String(),
	}

	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(localDir)
		return res, fmt.Errorf("glidein: start condor_master: %w", err)
	}

	// Wait + graceful-shutdown shepherd. ctx-cancel sends SIGTERM,
	// then SIGKILL after 30s. Local signals (SIGTERM/SIGINT to the
	// glidein itself) propagate the same way.
	waitErr := waitWithShepherd(ctx, cmd, 30*time.Second)
	res.ExitCode = exitCodeOf(cmd)

	if err := os.RemoveAll(localDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		// Don't bury the master's exit error behind a cleanup failure.
		fmt.Fprintf(opt.Stderr, "glidein: cleanup %s: %v\n", localDir, err)
	}
	return res, waitErr
}

func waitWithShepherd(ctx context.Context, cmd *exec.Cmd, graceful time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	for {
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			killProcessGroup(cmd, syscall.SIGTERM)
			t := time.NewTimer(graceful)
			select {
			case err := <-done:
				t.Stop()
				return err
			case <-t.C:
				killProcessGroup(cmd, syscall.SIGKILL)
				return <-done
			}
		case sig := <-sigCh:
			// Propagate; cmd.Wait returns when the master exits.
			killProcessGroup(cmd, sig.(syscall.Signal))
		}
	}
}

func killProcessGroup(cmd *exec.Cmd, sig syscall.Signal) {
	if cmd.Process == nil {
		return
	}
	// Negative pid = process group.
	_ = syscall.Kill(-cmd.Process.Pid, sig)
}

func exitCodeOf(cmd *exec.Cmd) int {
	if cmd.ProcessState == nil {
		return -1
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok {
		return ws.ExitStatus()
	}
	return cmd.ProcessState.ExitCode()
}

// buildCondorConfig is the minimum condor_config the glidein needs. We
// deliberately *don't* include the OSPool-specific bits from
// osgvo-docker-glidein's 50-main.config (START gates on
// OSG_NODE_VALIDATED, IsBlackHole, etc.); a vanilla htgoose-built
// glidein just runs jobs. Operators can append site policy via
// Options.Extra.
func buildCondorConfig(localDir string, opt Options, layout *CondorLayout) string {
	var b strings.Builder
	fmt.Fprintln(&b, "# htgoose glidein — generated; do not edit")
	if layout != nil {
		// Pin LIBEXEC/SBIN/RELEASE_DIR to the unpacked tarball so
		// condor_master finds condor_shared_port, condor_startd, etc.
		// in the right tree (the compiled-in defaults assume
		// /usr/libexec which is only right for system-installed
		// builds).
		fmt.Fprintf(&b, "RELEASE_DIR = %s\n", layout.ReleaseDir)
		fmt.Fprintf(&b, "LIBEXEC = %s\n", layout.LIBEXEC)
		fmt.Fprintf(&b, "SBIN = %s\n", layout.SBIN)
		fmt.Fprintf(&b, "BIN = %s\n", layout.BIN)
	}
	fmt.Fprintln(&b, "DAEMON_LIST = MASTER, STARTD")
	fmt.Fprintf(&b, "CONDOR_HOST = %s\n", opt.CollectorHost)
	fmt.Fprintf(&b, "COLLECTOR_HOST = %s\n", opt.CollectorHost)
	fmt.Fprintf(&b, "LOCAL_DIR = %s\n", localDir)
	fmt.Fprintf(&b, "LOG = %s/log\n", localDir)
	fmt.Fprintf(&b, "EXECUTE = %s/execute\n", localDir)
	fmt.Fprintf(&b, "SPOOL = %s/spool\n", localDir)
	fmt.Fprintf(&b, "LOCK = %s/lock\n", localDir)
	fmt.Fprintf(&b, "RUN = %s/run\n", localDir)
	fmt.Fprintf(&b, "SEC_TOKEN_DIRECTORY = %s/condor/tokens.d\n", localDir)
	fmt.Fprintf(&b, "SEC_PASSWORD_DIRECTORY = %s/condor/passwords.d\n", localDir)
	fmt.Fprintf(&b, "SEC_CREDENTIAL_DIRECTORY = %s/creds\n", localDir)

	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "# Auth: prefer IDTOKENS to the collector; FS for local-only daemons.")
	fmt.Fprintln(&b, "SEC_DEFAULT_AUTHENTICATION_METHODS = IDTOKENS,FS")
	fmt.Fprintln(&b, "SEC_CLIENT_AUTHENTICATION_METHODS  = IDTOKENS,FS")
	// Force authentication on outgoing connections (UPDATE_STARTD_AD,
	// keepalives, etc.). Without REQUIRED the startd will send the
	// first packet unauthenticated and most collectors will deny it
	// before the auth retry kicks in.
	fmt.Fprintln(&b, "SEC_CLIENT_AUTHENTICATION = REQUIRED")
	fmt.Fprintln(&b, "SEC_DEFAULT_INTEGRITY = REQUIRED")
	fmt.Fprintln(&b, "SEC_DEFAULT_ENCRYPTION = OPTIONAL")
	fmt.Fprintln(&b, "ALLOW_DAEMON = condor_pool@*/* submit-side@matchsession")
	fmt.Fprintln(&b, "ALLOW_ADMINISTRATOR = *@$(HOSTNAME)")

	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "# Let the kernel pick ports (no static SHARED_PORT_PORT).")
	fmt.Fprintln(&b, "SHARED_PORT_PORT = 0")

	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "# Resource advertisement.")
	if opt.NumCPUs > 0 {
		fmt.Fprintf(&b, "NUM_CPUS = %d\n", opt.NumCPUs)
	}
	if opt.MemoryMB > 0 {
		fmt.Fprintf(&b, "MEMORY = %d\n", opt.MemoryMB)
	}
	if opt.DiskMB > 0 {
		fmt.Fprintf(&b, "RESERVED_DISK = %d\n", opt.DiskMB)
	}
	if opt.NumGPUs > 0 {
		fmt.Fprintln(&b, "use feature : GPUs")
	}
	fmt.Fprintln(&b, "SLOT_TYPE_1 = cpus=100%,gpus=100%,disk=100%,swap=100%")
	fmt.Fprintln(&b, "SLOT_TYPE_1_PARTITIONABLE = TRUE")
	fmt.Fprintln(&b, "NUM_SLOTS = 1")
	fmt.Fprintln(&b, "NUM_SLOTS_TYPE_1 = 1")

	now := time.Now().Unix()
	toRetire := now + int64(opt.AcceptJobsForHours)*3600
	toDie := toRetire + int64(opt.RetirementHours)*3600
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "# Glidein labels + lifetime gates.")
	fmt.Fprintf(&b, "GLIDEIN_Site = %q\n", opt.Site)
	fmt.Fprintf(&b, "GLIDEIN_ResourceName = %q\n", opt.ResourceName)
	fmt.Fprintf(&b, "GLIDEIN_ToRetire = %d\n", toRetire)
	fmt.Fprintf(&b, "GLIDEIN_ToDie = %d\n", toDie)
	fmt.Fprintln(&b, "STARTD_ATTRS = $(STARTD_ATTRS) GLIDEIN_Site GLIDEIN_ResourceName GLIDEIN_ToRetire GLIDEIN_ToDie")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "# Stop taking work after the retire deadline.")
	fmt.Fprintln(&b, "START = (time() < GLIDEIN_ToRetire)")
	fmt.Fprintf(&b, "STARTD_NOCLAIM_SHUTDOWN = %d\n", opt.AcceptIdleMinutes*60)
	fmt.Fprintln(&b, "# Master exits when the startd is gone for >60s, or once retire+grace passes.")
	fmt.Fprintln(&b, "MASTER.DAEMON_SHUTDOWN_FAST = ((STARTD_StartTime == 0) && ((CurrentTime - DaemonStartTime) > 60)) || (time() > GLIDEIN_ToDie)")

	if opt.Extra != "" {
		fmt.Fprintln(&b)
		fmt.Fprintln(&b, "# Operator-supplied extra config:")
		b.WriteString(opt.Extra)
		if !strings.HasSuffix(opt.Extra, "\n") {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// FromEnv populates Options from the standard pyglidein / osgvo-glidein
// environment variables. Used by `htgoose-remote-agent glidein` when
// the binary is invoked by a batch-system job that just sets env vars.
func FromEnv(env func(string) string) Options {
	if env == nil {
		env = os.Getenv
	}
	intVal := func(k string) int {
		if v := env(k); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				return n
			}
		}
		return 0
	}
	return Options{
		CollectorHost:      env("CONDOR_HOST"),
		Token:              env("TOKEN"),
		TokenFile:          env("TOKEN_FILE"),
		IdentityFilename:   env("TOKEN_IDENTITY"),
		NumCPUs:            intVal("NUM_CPUS"),
		MemoryMB:           intVal("MEMORY"),
		NumGPUs:            intVal("NUM_GPUS"),
		DiskMB:             intVal("DISK"),
		Site:               env("GLIDEIN_Site"),
		ResourceName:       env("GLIDEIN_ResourceName"),
		AcceptJobsForHours: intVal("ACCEPT_JOBS_FOR_HOURS"),
		AcceptIdleMinutes:  intVal("ACCEPT_IDLE_MINUTES"),
		RetirementHours:    intVal("RETIREMENT_HOURS"),
		LocalDir:              env("LOCAL_DIR"),
		Extra:                 env("GLIDEIN_EXTRA_CONFIG"),
		MasterPath:            env("CONDOR_MASTER"),
		CondorTarball:         env("CONDOR_TARBALL"),
		ExpectedTarballSha256: env("CONDOR_TARBALL_SHA256"),
		CondorCacheDir:        env("CONDOR_CACHE_DIR"),
		// Customization bundle: GlideinWMS-shaped wrappers set
		// HTGOOSE_CUSTOMIZATION_URL / _SHA256 alongside the
		// CONDOR_TARBALL pair, so a thin wrapper script around the
		// GlideinWMS pilot can drive htgoose's glidein in-place.
		CustomizationBundle:         env("HTGOOSE_CUSTOMIZATION_URL"),
		ExpectedCustomizationSha256: env("HTGOOSE_CUSTOMIZATION_SHA256"),
		CustomizationCacheDir:       env("HTGOOSE_CUSTOMIZATION_CACHE_DIR"),
		ValidateTimeout: func() time.Duration {
			if n := intVal("HTGOOSE_VALIDATE_TIMEOUT_SECONDS"); n > 0 {
				return time.Duration(n) * time.Second
			}
			return 0
		}(),
	}
}

// LoadOptions reads a JSON file produced by the factory and overlays
// it onto FromEnv(os.Getenv). The merge rule is "config file wins
// for non-zero fields". Used by the `htgoose-remote-agent glidein
// --config <path>` flow when the batch system can ship a structured
// config file alongside the job (HTCondor transfer_input_files, a
// shared filesystem write, etc.).
//
// See ShapeJSON for the schema the factory writes.
func LoadOptions(path string) (Options, error) {
	base := FromEnv(os.Getenv)
	body, err := os.ReadFile(path)
	if err != nil {
		return base, fmt.Errorf("glidein: read config %q: %w", path, err)
	}
	var ov ShapeJSON
	if err := jsonUnmarshalStrict(body, &ov); err != nil {
		return base, fmt.Errorf("glidein: parse config %q: %w", path, err)
	}
	return ov.merge(base), nil
}

// ShapeJSON is the on-disk schema for the config-file shape transport.
// Fields are pointers/zero-aware: only non-empty/non-zero values
// overlay the env-derived base, so a partial config doesn't blow
// away env-set defaults.
type ShapeJSON struct {
	CollectorHost      string `json:"collector_host,omitempty"`
	Token              string `json:"token,omitempty"`
	TokenFile          string `json:"token_file,omitempty"`
	IdentityFilename   string `json:"identity_filename,omitempty"`
	NumCPUs            int    `json:"num_cpus,omitempty"`
	MemoryMB           int    `json:"memory_mb,omitempty"`
	NumGPUs            int    `json:"num_gpus,omitempty"`
	DiskMB             int    `json:"disk_mb,omitempty"`
	Site               string `json:"site,omitempty"`
	ResourceName       string `json:"resource_name,omitempty"`
	AcceptJobsForHours int    `json:"accept_jobs_for_hours,omitempty"`
	AcceptIdleMinutes  int    `json:"accept_idle_minutes,omitempty"`
	RetirementHours    int    `json:"retirement_hours,omitempty"`
	LocalDir           string `json:"local_dir,omitempty"`
	Extra              string `json:"extra,omitempty"`
	CondorTarball         string `json:"condor_tarball,omitempty"`
	CondorTarballSha256   string `json:"condor_tarball_sha256,omitempty"`
	CondorCacheDir        string `json:"condor_cache_dir,omitempty"`

	CustomizationBundle         string `json:"customization_bundle,omitempty"`
	CustomizationBundleSha256   string `json:"customization_bundle_sha256,omitempty"`
	CustomizationCacheDir       string `json:"customization_cache_dir,omitempty"`
	ValidateTimeoutSeconds      int    `json:"validate_timeout_seconds,omitempty"`
}

func (s ShapeJSON) merge(base Options) Options {
	if s.CollectorHost != "" {
		base.CollectorHost = s.CollectorHost
	}
	if s.Token != "" {
		base.Token = s.Token
	}
	if s.TokenFile != "" {
		base.TokenFile = s.TokenFile
	}
	if s.IdentityFilename != "" {
		base.IdentityFilename = s.IdentityFilename
	}
	if s.NumCPUs > 0 {
		base.NumCPUs = s.NumCPUs
	}
	if s.MemoryMB > 0 {
		base.MemoryMB = s.MemoryMB
	}
	if s.NumGPUs > 0 {
		base.NumGPUs = s.NumGPUs
	}
	if s.DiskMB > 0 {
		base.DiskMB = s.DiskMB
	}
	if s.Site != "" {
		base.Site = s.Site
	}
	if s.ResourceName != "" {
		base.ResourceName = s.ResourceName
	}
	if s.AcceptJobsForHours > 0 {
		base.AcceptJobsForHours = s.AcceptJobsForHours
	}
	if s.AcceptIdleMinutes > 0 {
		base.AcceptIdleMinutes = s.AcceptIdleMinutes
	}
	if s.RetirementHours > 0 {
		base.RetirementHours = s.RetirementHours
	}
	if s.LocalDir != "" {
		base.LocalDir = s.LocalDir
	}
	if s.Extra != "" {
		base.Extra = s.Extra
	}
	if s.CondorTarball != "" {
		base.CondorTarball = s.CondorTarball
	}
	if s.CondorTarballSha256 != "" {
		base.ExpectedTarballSha256 = s.CondorTarballSha256
	}
	if s.CondorCacheDir != "" {
		base.CondorCacheDir = s.CondorCacheDir
	}
	if s.CustomizationBundle != "" {
		base.CustomizationBundle = s.CustomizationBundle
	}
	if s.CustomizationBundleSha256 != "" {
		base.ExpectedCustomizationSha256 = s.CustomizationBundleSha256
	}
	if s.CustomizationCacheDir != "" {
		base.CustomizationCacheDir = s.CustomizationCacheDir
	}
	if s.ValidateTimeoutSeconds > 0 {
		base.ValidateTimeout = time.Duration(s.ValidateTimeoutSeconds) * time.Second
	}
	return base
}

func jsonUnmarshalStrict(body []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}
