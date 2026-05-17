package glidein

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SLURMSubmitOptions describes one SLURM submission for a glidein
// glidein. The model is deliberately narrower than SubmitOptions
// (HTCondor's): SLURM has no transfer_input_files-style staging, so
// we assume the shape, token, agent binary, and (when local) tarball
// already sit on a filesystem the compute node can read.
//
// In a typical HPC site that's $HOME on NFS/Lustre/GPFS — operator
// puts htgoose-remote-agent under their home, sbatch CDs into the
// staging directory at runtime via $SLURM_SUBMIT_DIR, and SLURM's
// default --export=ALL propagates env without us writing extra
// boilerplate.
type SLURMSubmitOptions struct {
	// Shape carried into the glidein. The builder serializes it to a
	// ShapeJSON file the glidein reads via --config.
	Shape ShapeJSON

	// AgentBinaryPath is the htgoose-remote-agent the sbatch script
	// will exec on the compute node. Must be a path the worker can
	// see (shared FS).
	AgentBinaryPath string

	// Token is the IDTOKEN payload (raw JWT string). Written to a
	// per-job file with mode 0600.
	Token string

	// CondorTarball is either an http(s):// URL the glidein will
	// fetch, or a local filesystem path on the shared FS. The
	// glidein's EnsureCondor handles both — we just record the
	// value verbatim in the shape JSON.
	CondorTarball       string
	CondorTarballSha256 string

	// WorkingDir is the directory the builder writes shape.json,
	// token, and the sbatch script into. The script CDs into this
	// directory at the top of the job so relative file refs Just
	// Work. Must be on the shared FS.
	WorkingDir string

	// SLURM scheduling knobs. Empty values are omitted from the
	// generated #SBATCH directives so SLURM applies its site
	// defaults.
	JobName         string
	Partition       string
	Account         string
	CPUsPerTask     int
	MemoryMB        int
	WalltimeSeconds int

	// WCKey is the workload-characterization key. htgoose stamps
	// the agent's identity tag here so `squeue --wckeys=<tag>` /
	// `sacct --wckeys=<tag>` return every in-flight glidein from
	// this agent in one shot — the SLURM equivalent of the
	// HTCondor HTGooseAgentTag ClassAd attribute.
	WCKey string

	// Comment is set via --comment. Free-form text, useful for
	// out-of-band identification in monitoring tools (slurm
	// scontrol show job dumps it).
	Comment string

	// ExtraSBatch are additional `#SBATCH ...` lines emitted
	// verbatim after the structured directives. Order is preserved.
	// Used for operator-specific knobs like --qos, --constraint,
	// --gres=gpu:1, etc.
	ExtraSBatch []string
}

// SLURMSubmitArtifacts is what BuildSLURMSubmit produces. Caller
// hands SBatchScript to sbatch; the other paths are kept so the
// operator can clean them up when the glidein completes.
type SLURMSubmitArtifacts struct {
	SBatchScript string // path to the .sh sbatch hands to slurmctld
	ShapeFile    string
	TokenFile    string
	GlideinCmd     string
}

// BuildSLURMSubmit writes shape.json, the token file, and an
// sbatch-friendly shell script into WorkingDir. Returns the paths.
// The script's job body is:
//
//   1. cd to the directory containing the script (so token / shape
//      paths resolve regardless of where SLURM landed us).
//   2. exec the agent binary with `glidein --config=shape.json`.
//
// We use `exec` so SLURM's signal handling passes through to the
// glidein — slurmctld's job-cancel kicks the agent's context cancel,
// not a shell wrapper that swallows SIGTERM.
func BuildSLURMSubmit(opt SLURMSubmitOptions) (*SLURMSubmitArtifacts, error) {
	if opt.WorkingDir == "" {
		return nil, errors.New("glidein: BuildSLURMSubmit: WorkingDir is required")
	}
	if opt.AgentBinaryPath == "" {
		return nil, errors.New("glidein: BuildSLURMSubmit: AgentBinaryPath is required")
	}
	if opt.Token == "" && opt.Shape.Token == "" && opt.Shape.TokenFile == "" {
		return nil, errors.New("glidein: BuildSLURMSubmit: Token (or Shape.Token / Shape.TokenFile) is required")
	}
	if opt.CondorTarball == "" {
		return nil, errors.New("glidein: BuildSLURMSubmit: CondorTarball is required")
	}
	if err := os.MkdirAll(opt.WorkingDir, 0o700); err != nil {
		return nil, fmt.Errorf("glidein: mkdir staging: %w", err)
	}

	art := &SLURMSubmitArtifacts{}

	// shape.json
	shape := opt.Shape
	if opt.Token != "" {
		shape.Token = "" // shipped via file, not embedded in JSON
		shape.TokenFile = "token"
	}
	shape.CondorTarball = opt.CondorTarball
	if opt.CondorTarballSha256 != "" {
		shape.CondorTarballSha256 = opt.CondorTarballSha256
	}
	// As in BuildHTCondorSubmit: leave CondorCacheDir empty so the
	// glidein's chooseCondorCacheDir picks a per-user-private path on
	// the worker. SLURM provides $TMPDIR (and $SLURM_TMPDIR) but
	// the glidein's own logic handles fallbacks portably.
	shapeBytes, err := json.MarshalIndent(shape, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("glidein: marshal shape: %w", err)
	}
	art.ShapeFile = filepath.Join(opt.WorkingDir, "shape.json")
	if err := os.WriteFile(art.ShapeFile, shapeBytes, 0o600); err != nil {
		return nil, fmt.Errorf("glidein: write shape.json: %w", err)
	}

	if opt.Token != "" {
		art.TokenFile = filepath.Join(opt.WorkingDir, "token")
		if err := os.WriteFile(art.TokenFile,
			[]byte(strings.TrimSpace(opt.Token)+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("glidein: write token: %w", err)
		}
	}

	art.GlideinCmd = opt.AgentBinaryPath + " glidein --config=shape.json"

	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("# htgoose glidein — generated sbatch script\n")
	if opt.JobName != "" {
		fmt.Fprintf(&b, "#SBATCH --job-name=%s\n", opt.JobName)
	}
	if opt.WCKey != "" {
		// --wckey lands the tag in slurmdbd accounting AND is
		// filterable via `squeue --wckeys=…` / `sacct --wckeys=…`.
		// Embedded spaces / quotes are unsupported by SLURM here;
		// the agent's client_id (a hex/UUID) is safe verbatim.
		fmt.Fprintf(&b, "#SBATCH --wckey=%s\n", opt.WCKey)
	}
	if opt.Partition != "" {
		fmt.Fprintf(&b, "#SBATCH --partition=%s\n", opt.Partition)
	}
	if opt.Account != "" {
		fmt.Fprintf(&b, "#SBATCH --account=%s\n", opt.Account)
	}
	if opt.CPUsPerTask > 0 {
		fmt.Fprintf(&b, "#SBATCH --cpus-per-task=%d\n", opt.CPUsPerTask)
	}
	if opt.MemoryMB > 0 {
		fmt.Fprintf(&b, "#SBATCH --mem=%dM\n", opt.MemoryMB)
	}
	if opt.WalltimeSeconds > 0 {
		fmt.Fprintf(&b, "#SBATCH --time=%s\n",
			formatSlurmHMS(opt.WalltimeSeconds))
	}
	if opt.Comment != "" {
		fmt.Fprintf(&b, "#SBATCH --comment=%s\n", opt.Comment)
	}
	// Stable output filenames in the staging dir. Operators looking
	// for glidein logs after a failure can grep here without having
	// to chase $SLURM_JOB_ID-named files.
	fmt.Fprintf(&b, "#SBATCH --output=%s/glidein-%%j.out\n", opt.WorkingDir)
	fmt.Fprintf(&b, "#SBATCH --error=%s/glidein-%%j.err\n", opt.WorkingDir)
	for _, line := range opt.ExtraSBatch {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "#SBATCH") {
			line = "#SBATCH " + line
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	// Body: CD into the staging dir, then exec the glidein.
	// `exec` (not a subshell) so signals propagate cleanly.
	b.WriteString("\n")
	fmt.Fprintf(&b, "cd %s\n", shellQuote(opt.WorkingDir))
	fmt.Fprintf(&b, "exec %s glidein --config=shape.json\n",
		shellQuote(opt.AgentBinaryPath))

	art.SBatchScript = filepath.Join(opt.WorkingDir, "glidein.sbatch")
	if err := os.WriteFile(art.SBatchScript,
		[]byte(b.String()), 0o755); err != nil {
		return nil, fmt.Errorf("glidein: write sbatch script: %w", err)
	}
	return art, nil
}

// shellQuote is the minimal single-quote escaper we need for paths
// inside the generated sbatch body. SLURM's sbatch parses #SBATCH
// pragmas without shell expansion, but the body executes under
// /bin/sh — we quote the operator-supplied paths so spaces or
// shell-metacharacters in them don't break the script.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	// Single quotes can't contain themselves; close, escape, reopen.
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// formatSlurmHMS converts a seconds count to SLURM's HH:MM:SS
// --time format. Different from the HH:MM-only form some sites
// accept; HH:MM:SS works everywhere.
func formatSlurmHMS(sec int) string {
	if sec < 60 {
		return fmt.Sprintf("00:00:%02d", sec)
	}
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	return fmt.Sprintf("%02d:%02d:%02d", h, m, s)
}
