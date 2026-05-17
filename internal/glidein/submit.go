// HTCondor submit-description builder.
//
// This is the agent-side helper that runs on a login host and turns
// a TargetShape + token into a `condor_submit`-ready description.
// The hard part is moving the four per-job inputs to a worker that
// shares NO filesystem with the schedd:
//
//   1. The glidein binary (htgoose-remote-agent itself).
//   2. The HTCondor release tarball.
//   3. The shape JSON.
//   4. The IDTOKEN.
//
// (1), (3), (4) ride transfer_input_files every job — they're small
// and operator-specific. (2) is the 200MB-ish one we care about; the
// builder supports three transports (see TarballTransport).
//
// The builder writes auxiliary files (shape JSON, token) into a
// per-job staging directory under workingDir; the caller picks the
// directory (typically operator-set, somewhere writable on the login
// host) and is responsible for cleaning it up when the job leaves
// the schedd.
package glidein

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// TarballTransport picks how a worker gets the HTCondor tarball.
type TarballTransport int

const (
	// TarballURL: the glidein dials a URL (default — works whenever
	// workers have HTTPS egress to the factory or the upstream
	// research.cs.wisc.edu mirror). Cheapest in bytes-on-the-wire.
	TarballURL TarballTransport = iota

	// TarballTransferFile: the agent adds the local tarball to
	// transfer_input_files. Every job re-ships ~200MB of bytes; the
	// worker-side cache in /tmp dedupes the unpack across jobs that
	// happen to land on the same host. Use this when workers cannot
	// egress.
	TarballTransferFile
)

// SubmitOptions describes one HTCondor submission.
type SubmitOptions struct {
	// Shape carried into the glidein. The builder serializes it to a
	// ShapeJSON file the glidein reads via --config.
	Shape ShapeJSON

	// AgentBinaryPath is the local path of the htgoose-remote-agent
	// binary that should be the glidein's executable. Required.
	AgentBinaryPath string

	// Token is the IDTOKEN payload (raw JWT string). Required if
	// Shape.TokenFile is empty. Written to a per-job file and added
	// to transfer_input_files.
	Token string

	// Tarball transport options.
	TarballTransport TarballTransport
	// TarballURL is the source the glidein fetches when transport is
	// TarballURL. Typically https://<htgoose>/dl/condor.
	TarballURL string
	// TarballLocalPath is the local tarball path when transport is
	// TarballTransferFile. The file is symlinked into the staging
	// directory and named in transfer_input_files.
	TarballLocalPath string

	// TarballSha256, when non-empty, is the expected SHA-256 of the
	// tarball — baked into the shape so the worker-side glidein
	// verifies the bytes before extracting. Highly recommended in
	// production. The factory's /dl/condor handler exposes this as
	// its ETag.
	TarballSha256 string

	// CustomizationBundleURL is the URL the glidein fetches its
	// optional customization tarball from (typically
	// https://<htgoose>/dl/customization). Empty → no bundle is
	// baked into the shape and the worker-side glidein skips the
	// customization step entirely. The bundle is always fetched
	// over HTTPS — we do not support pre-staging it via
	// transfer_input_files (it's small enough that the URL path is
	// always the right tradeoff).
	CustomizationBundleURL string
	// CustomizationBundleSha256, when non-empty, is the expected
	// SHA-256 of the customization tarball. Same TOCTOU-safe
	// verification as TarballSha256.
	CustomizationBundleSha256 string

	// WorkingDir is where the builder writes shape.json, token, and
	// the submit description. Required.
	WorkingDir string

	// Extra knobs the operator may want on the submit description:
	// memory request, queue count, etc. Free-form passthrough.
	ExtraSubmit map[string]string

	// QueueCount is how many copies of this shape to queue. 0 → 1.
	QueueCount int
}

// SubmitArtifacts is what the builder produces. The caller hands the
// SubmitFile to condor_submit; the other paths are kept so the
// operator can clean them up after the job's done.
type SubmitArtifacts struct {
	SubmitFile    string   // path to the .sub file
	ShapeFile     string   // shape JSON
	TokenFile     string   // token (chmod 0600)
	TransferFiles []string // every path in transfer_input_files
	GlideinCmd      string   // the argv condor will exec on the worker
}

// BuildHTCondorSubmit materializes the inputs and writes a submit
// description, leaving everything in WorkingDir.
func BuildHTCondorSubmit(opt SubmitOptions) (*SubmitArtifacts, error) {
	if opt.WorkingDir == "" {
		return nil, errors.New("glidein: BuildHTCondorSubmit: WorkingDir is required")
	}
	if opt.AgentBinaryPath == "" {
		return nil, errors.New("glidein: BuildHTCondorSubmit: AgentBinaryPath is required")
	}
	if opt.Token == "" && opt.Shape.Token == "" && opt.Shape.TokenFile == "" {
		return nil, errors.New("glidein: BuildHTCondorSubmit: Token (or Shape.Token / Shape.TokenFile) is required")
	}
	switch opt.TarballTransport {
	case TarballURL:
		if opt.TarballURL == "" {
			return nil, errors.New("glidein: TarballURL transport requires TarballURL")
		}
	case TarballTransferFile:
		if opt.TarballLocalPath == "" {
			return nil, errors.New("glidein: TarballTransferFile transport requires TarballLocalPath")
		}
		if _, err := os.Stat(opt.TarballLocalPath); err != nil {
			return nil, fmt.Errorf("glidein: tarball not found: %w", err)
		}
	default:
		return nil, fmt.Errorf("glidein: unknown TarballTransport %d", opt.TarballTransport)
	}
	if err := os.MkdirAll(opt.WorkingDir, 0o700); err != nil {
		return nil, fmt.Errorf("glidein: mkdir staging: %w", err)
	}

	art := &SubmitArtifacts{}

	// shape.json
	shape := opt.Shape
	// The glidein's TokenFile path is rewritten to the worker-side
	// scratch location (just the basename — HTCondor lands transfers
	// into $_CONDOR_SCRATCH_DIR with the same name).
	if opt.Token != "" {
		shape.Token = "" // shipped via file, not embedded in JSON
		shape.TokenFile = "token"
	}
	// Same for the tarball when we're pre-staging.
	if opt.TarballTransport == TarballTransferFile {
		shape.CondorTarball = filepath.Base(opt.TarballLocalPath)
	} else {
		shape.CondorTarball = opt.TarballURL
	}
	if opt.TarballSha256 != "" {
		shape.CondorTarballSha256 = opt.TarballSha256
	}
	if opt.CustomizationBundleURL != "" {
		shape.CustomizationBundle = opt.CustomizationBundleURL
	}
	if opt.CustomizationBundleSha256 != "" {
		shape.CustomizationBundleSha256 = opt.CustomizationBundleSha256
	}
	// Deliberately leave shape.CondorCacheDir alone. The glidein's
	// chooseCondorCacheDir picks a safe, per-user-private path on
	// the worker — $_CONDOR_SCRATCH_DIR (job-private),
	// $XDG_CACHE_HOME/htgoose/condor, $HOME/.cache/htgoose/condor,
	// or an unguessable mktemp dir. Hardcoding /tmp/htgoose here
	// would be a predictable-path cache-poisoning vector on any
	// shared worker; let the glidein pick.
	_ = shape.CondorCacheDir
	shapeBytes, err := json.MarshalIndent(shape, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("glidein: marshal shape: %w", err)
	}
	art.ShapeFile = filepath.Join(opt.WorkingDir, "shape.json")
	if err := os.WriteFile(art.ShapeFile, shapeBytes, 0o600); err != nil {
		return nil, fmt.Errorf("glidein: write shape.json: %w", err)
	}

	// token file (chmod 0600 — condor preserves perms on transfer).
	if opt.Token != "" {
		art.TokenFile = filepath.Join(opt.WorkingDir, "token")
		if err := os.WriteFile(art.TokenFile,
			[]byte(strings.TrimSpace(opt.Token)+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("glidein: write token: %w", err)
		}
	}

	// Decide transfer_input_files. HTCondor transfers the executable
	// automatically (it's in the submit description's `executable`
	// field), so the agent binary itself is NOT listed here —
	// listing it would land two copies on the worker.
	art.TransferFiles = append(art.TransferFiles, art.ShapeFile)
	if art.TokenFile != "" {
		art.TransferFiles = append(art.TransferFiles, art.TokenFile)
	}
	if opt.TarballTransport == TarballTransferFile {
		art.TransferFiles = append(art.TransferFiles, opt.TarballLocalPath)
	}

	// The executable HTCondor runs on the worker IS the agent binary
	// — basename, because transfer_input_files lands every file flat
	// in $_CONDOR_SCRATCH_DIR. We pass --config=shape.json so the
	// glidein reads its config from the shipped file.
	agentBase := filepath.Base(opt.AgentBinaryPath)
	art.GlideinCmd = "./" + agentBase + " glidein --config=shape.json"

	// Render the submit file.
	queue := opt.QueueCount
	if queue <= 0 {
		queue = 1
	}
	var b strings.Builder
	b.WriteString("# htgoose glidein — generated submit description\n")
	// Absolute path so condor_submit can find the file regardless of
	// the CWD it's invoked from. HTCondor transfers it as the
	// executable and renames it to its basename on the worker.
	fmt.Fprintf(&b, "executable          = %s\n", opt.AgentBinaryPath)
	// First positional arg is the `glidein` subcommand; the glidein
	// reads everything else from shape.json.
	b.WriteString(`arguments           = "glidein --config=shape.json"` + "\n")
	b.WriteString("universe            = vanilla\n")
	b.WriteString("should_transfer_files = YES\n")
	b.WriteString("when_to_transfer_output = ON_EXIT\n")
	// transfer_input_files = file1, file2, ...
	tif := make([]string, 0, len(art.TransferFiles))
	for _, p := range art.TransferFiles {
		tif = append(tif, p)
	}
	fmt.Fprintf(&b, "transfer_input_files = %s\n", strings.Join(tif, ", "))
	// Sensible defaults so the operator can `condor_submit` the file
	// without dressing it up further.
	b.WriteString("output              = $(Cluster).$(Process).out\n")
	b.WriteString("error               = $(Cluster).$(Process).err\n")
	b.WriteString("log                 = $(Cluster).$(Process).log\n")
	// Resource requests come from the shape.
	if opt.Shape.NumCPUs > 0 {
		fmt.Fprintf(&b, "request_cpus        = %d\n", opt.Shape.NumCPUs)
	}
	if opt.Shape.MemoryMB > 0 {
		fmt.Fprintf(&b, "request_memory      = %d\n", opt.Shape.MemoryMB)
	}
	if opt.Shape.DiskMB > 0 {
		fmt.Fprintf(&b, "request_disk        = %d\n", opt.Shape.DiskMB)
	}
	if opt.Shape.NumGPUs > 0 {
		fmt.Fprintf(&b, "request_gpus        = %d\n", opt.Shape.NumGPUs)
	}
	// Wall clock — condor doesn't enforce per-job timelimits the way
	// SLURM does; route Walltime into a job classad attribute so the
	// glidein's own STARTD_NOCLAIM_SHUTDOWN handles retirement.
	if opt.Shape.AcceptJobsForHours > 0 {
		fmt.Fprintf(&b, "+HtgooseAcceptForHours = %d\n", opt.Shape.AcceptJobsForHours)
	}
	for k, v := range opt.ExtraSubmit {
		fmt.Fprintf(&b, "%s = %s\n", k, v)
	}
	fmt.Fprintf(&b, "queue %d\n", queue)

	art.SubmitFile = filepath.Join(opt.WorkingDir, "submit.sub")
	if err := os.WriteFile(art.SubmitFile, []byte(b.String()), 0o644); err != nil {
		return nil, fmt.Errorf("glidein: write submit: %w", err)
	}
	return art, nil
}

// FormatTransferList is exported as a convenience for callers that
// want to inspect what'll be shipped to a worker.
func (a *SubmitArtifacts) FormatTransferList() string {
	out := make([]string, len(a.TransferFiles))
	for i, p := range a.TransferFiles {
		out[i] = strconv.Quote(p)
	}
	return strings.Join(out, ", ")
}
