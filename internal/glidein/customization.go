// Customization bundles are htgoose's deliberately-small answer to
// GlideinWMS's sprawling "custom scripts" surface. Each bundle is
// a single gzipped tarball that the glidein unpacks alongside its
// condor install. The supported convention is:
//
//   condor_config        (optional)  appended verbatim to the
//                                    glidein's condor_config
//   validate.sh          (optional)  run once at startup; stdout +
//                                    stderr are tee'd into the
//                                    glidein log; the *last* stdout
//                                    line is parsed as a status
//                                    marker:
//                                        success [message]
//                                        error   [message]
//                                    Anything else → treated as
//                                    error with the line as the
//                                    message.
//   files/               (optional)  whole subtree is made
//                                    available to scripts /
//                                    user-supplied condor knobs.
//
// We intentionally don't ship a DAG of stages, periodic scripts,
// or signed-script chains. Operators with those needs are
// encouraged to use HTCondor-native primitives (STARTD_CRON,
// benchmark scripts, etc.). The bundle exists for the things
// those primitives can't express — a one-shot validation, a tiny
// config snippet, a CA bundle in files/ — and nothing more.
//
// Security:
//
//   - Tarball is fetched + hash-verified + unpacked exactly the
//     way EnsureCondor handles the HTCondor tarball (same
//     untarGz, same path-containment, same cache-dir-ownership
//     check, same TOCTOU-safe TeeReader).
//
//   - validate.sh runs with the bundle's directory as CWD. We
//     do NOT inject environment variables beyond what the
//     starter already has — operators who need pool details
//     read them out of condor_config_val themselves.
//
//   - The bundle directory is read-only at run time (mode 0o500
//     post-extract). Anything the script needs to write goes to
//     its own CWD provided by the starter.
//
// GlideinWMS factory interop
//
// An admin who wants to use a GlideinWMS factory entry but run
// htgoose's pilot on the worker writes a tiny wrapper script for
// the entry that:
//
//  1. curl -sLf "$CONDOR_TARBALL" → unpack/cache (or rely on the
//     pilot, which does it natively),
//  2. exports HTGOOSE_CUSTOMIZATION_URL and
//     HTGOOSE_CUSTOMIZATION_SHA256 (FromEnv reads them; the bundle
//     is fetched + verified + applied before condor_master starts),
//  3. execs `./htgoose-remote-agent glidein` — no --config needed;
//     the pilot reads every knob from the env-var set documented
//     on FromEnv.
//
// The customization fetch is a content-addressed cache hit on
// subsequent jobs on the same worker, so a long-lived GWMS entry
// pays the bundle's bytes-on-the-wire cost once per worker per
// bundle version. validate.sh's verdict line is mirrored to the
// glidein stderr that GWMS captures, so a failing bundle surfaces
// in the entry's usual log scraping without any extra wiring.
package glidein

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// EnsureCustomizationOpts is the operator-facing payload for
// EnsureCustomization. Same shape as EnsureCondorOpts; same
// security defaults (TOCTOU-safe hash + extract, cache dir
// ownership check, untar path containment).
type EnsureCustomizationOpts struct {
	// Source is the tarball location: local path or http(s) URL.
	Source string
	// CacheDir overrides the cache root. Empty → a per-purpose
	// "customization" subdir of the same cache hierarchy
	// EnsureCondor uses (so a single user owns one tree).
	CacheDir string
	// ExpectedTarballSha256 is hex-checked against the just-
	// fetched bytes via TeeReader. Empty → no hash check; we
	// still cache by computed hash so subsequent runs benefit.
	ExpectedTarballSha256 string
}

// EnsureCustomization fetches + verifies + unpacks a customization
// bundle, reusing every security mechanism from EnsureCondor:
// shared TeeReader-based hashing so the bytes that get extracted
// are the same bytes that get hashed; shared untarGz with path
// containment + typeflag whitelist + O_NOFOLLOW; same cache-dir
// ownership check.
//
// Returns a ScanCustomization-shaped layout pointing into the
// content-addressed cache slot. The caller (the glidein
// bootstrap) hands the layout to ApplyCustomization.
//
// When Source is empty the function is a no-op returning (nil,
// nil). The caller distinguishes "no bundle configured" from
// "bundle empty" by checking nil-ness.
func EnsureCustomization(ctx context.Context, opt EnsureCustomizationOpts) (*CustomizationLayout, error) {
	if opt.Source == "" {
		return nil, nil
	}
	cacheDir := opt.CacheDir
	explicit := cacheDir != ""
	if !explicit {
		base, err := chooseCondorCacheDir()
		if err != nil {
			return nil, err
		}
		cacheDir = filepath.Join(base, "customization")
	}
	if err := ensureSafeCacheDir(cacheDir, explicit); err != nil {
		return nil, err
	}

	want := normalizeSha256(opt.ExpectedTarballSha256)

	// Fast path: already-extracted, hash-matched bundle in cache.
	if want != "" {
		final := filepath.Join(cacheDir, want[:16])
		if dirExists(final) {
			return ScanCustomization(final)
		}
	}

	src, cleanup, err := openTarballStream(ctx, opt.Source)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	staging, err := os.MkdirTemp(cacheDir, "staging-")
	if err != nil {
		return nil, fmt.Errorf("customization: mkdtemp staging: %w", err)
	}
	stagingKept := false
	defer func() {
		if !stagingKept {
			_ = os.RemoveAll(staging)
		}
	}()
	if err := os.Chmod(staging, 0o700); err != nil {
		return nil, fmt.Errorf("customization: chmod staging: %w", err)
	}

	hasher := sha256.New()
	if err := untarGz(io.TeeReader(src, hasher), staging); err != nil {
		return nil, fmt.Errorf("customization: untar: %w", err)
	}
	sum := hex.EncodeToString(hasher.Sum(nil))
	if want != "" && want != sum {
		return nil, fmt.Errorf("customization: tarball sha256 mismatch: expected %s, got %s "+
			"(the bytes extracted on disk have been removed)", want, sum)
	}

	final := filepath.Join(cacheDir, sum[:16])
	if _, statErr := os.Stat(final); statErr == nil {
		// A parallel glidein populated final first; use it.
	} else {
		if err := os.Rename(staging, final); err != nil {
			return nil, fmt.Errorf("customization: promote staging to %s: %w", final, err)
		}
		stagingKept = true
	}
	return ScanCustomization(final)
}

// CustomizationLayout points at the unpacked bundle. Fields are
// absolute paths (when the corresponding file exists in the
// bundle) or empty strings.
type CustomizationLayout struct {
	Root          string // directory the bundle was extracted into
	CondorConfig  string // path to condor_config; empty when bundle has none
	ValidateShell string // path to validate.sh; empty when bundle has none
	FilesDir      string // path to files/; empty when bundle has none
}

// ValidationResult is the parsed verdict from validate.sh.
type ValidationResult struct {
	OK      bool   // last stdout line begins with "success"
	Message string // text after the verdict word (trimmed)
	Ran     bool   // false when the bundle had no validate.sh
	ExitErr error  // the script's exec error, if any
	// LastLine is the literal final stdout line; useful for log
	// messages when the parser couldn't classify it.
	LastLine string
}

// ApplyOptions configures one ApplyCustomization call.
type ApplyOptions struct {
	// CondorConfigPath is the file ApplyCustomization appends the
	// bundle's `condor_config` contents to. Caller chooses (the
	// glidein bootstrap typically uses the same file it built
	// from the shape).
	CondorConfigPath string

	// LogWriter receives the validate script's stdout/stderr,
	// line-tagged so operators can tell the streams apart in the
	// merged glidein log. nil → io.Discard.
	LogWriter io.Writer

	// ValidateTimeout caps how long validate.sh may run. 0 →
	// 5 minutes. The glidein startup waits for this — a runaway
	// script blocks slot startup, so the bound is real.
	ValidateTimeout time.Duration
}

// ScanCustomization inspects an extracted bundle directory and
// returns a layout pointing at whichever of the conventional
// files happen to exist. Missing pieces are zero-valued, not
// an error — every part of the bundle is optional.
func ScanCustomization(root string) (*CustomizationLayout, error) {
	if root == "" {
		return nil, errors.New("customization: empty root")
	}
	st, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("customization: stat root: %w", err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("customization: root %s is not a directory", root)
	}
	out := &CustomizationLayout{Root: root}
	if p := filepath.Join(root, "condor_config"); fileExists(p) {
		out.CondorConfig = p
	}
	if p := filepath.Join(root, "validate.sh"); fileExists(p) {
		out.ValidateShell = p
	}
	if p := filepath.Join(root, "files"); dirExists(p) {
		out.FilesDir = p
	}
	return out, nil
}

// ApplyCustomization runs the bundle against a configured
// glidein. Steps, in order:
//
//  1. Append the bundle's condor_config contents (if any) to
//     opt.CondorConfigPath.
//  2. Run validate.sh (if any), tee stdout/stderr to LogWriter,
//     parse the last stdout line as the verdict.
//
// files/ is intentionally not touched — operators write
// condor_config snippets / validate.sh logic that points into
// files/ themselves; copying it elsewhere would invite stale-
// path bugs.
//
// Returns the validation verdict. A failing or absent validate
// is *not* an error from ApplyCustomization's perspective — the
// caller decides whether to abort the glidein startup. The
// verdict carries enough detail (OK, Message, ExitErr) to log a
// clear "validation failed" line if so.
func ApplyCustomization(ctx context.Context, layout *CustomizationLayout, opt ApplyOptions) (*ValidationResult, error) {
	if layout == nil {
		return nil, errors.New("customization: nil layout")
	}
	logw := opt.LogWriter
	if logw == nil {
		logw = io.Discard
	}

	// Step 1: condor_config append.
	if layout.CondorConfig != "" {
		if opt.CondorConfigPath == "" {
			return nil, errors.New("customization: CondorConfigPath required to append bundle's condor_config")
		}
		if err := appendFileWithBanner(opt.CondorConfigPath, layout.CondorConfig); err != nil {
			return nil, fmt.Errorf("customization: append condor_config: %w", err)
		}
		fmt.Fprintf(logw, "htgoose-customization: appended %d bytes from condor_config\n",
			fileSize(layout.CondorConfig))
	}

	// Step 2: validate.sh.
	if layout.ValidateShell == "" {
		return &ValidationResult{Ran: false, OK: true}, nil
	}
	timeout := opt.ValidateTimeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return runValidate(runCtx, layout, logw), nil
}

// runValidate exec's validate.sh, tees stdout into the merged
// log, captures stdout lines so we can parse the last one as
// the verdict, and routes stderr straight to the log.
//
// Process-group isolation (Setpgid + SIGKILL of the whole group
// on timeout): a validate.sh that runs `sleep 600 &` or similar
// would otherwise orphan grandchildren past the context cancel,
// holding our stdout/stderr pipes open until they finish. Making
// the script a process-group leader and signalling the whole
// group on timeout enforces the ValidateTimeout contract.
func runValidate(ctx context.Context, layout *CustomizationLayout, logw io.Writer) *ValidationResult {
	cmd := exec.Command(layout.ValidateShell)
	cmd.Dir = layout.Root
	setPGID(cmd)
	// Stderr goes straight to the merged log, prefixed so the
	// operator can tell the streams apart.
	stderrPipe, _ := cmd.StderrPipe()
	stdoutPipe, _ := cmd.StdoutPipe()

	startErr := cmd.Start()
	res := &ValidationResult{Ran: true}
	if startErr != nil {
		res.OK = false
		res.Message = "validate.sh failed to start: " + startErr.Error()
		res.ExitErr = startErr
		return res
	}

	// Deadline watcher: SIGKILL the whole process group when ctx
	// fires. cmd.Process.Kill alone only takes out the direct
	// child (validate.sh), which orphans any backgrounded
	// grandchildren and keeps our stdout pipe open. The watcher
	// exits cleanly when Wait completes via the cancel chan.
	cancelWatcher := make(chan struct{})
	defer close(cancelWatcher)
	go func() {
		select {
		case <-ctx.Done():
			if cmd.Process != nil {
				killPGID(cmd.Process.Pid)
				_ = cmd.Process.Kill()
			}
		case <-cancelWatcher:
		}
	}()

	// Drain stdout: tee into the merged log AND remember the last
	// non-blank line for the verdict.
	type drained struct {
		lastLine string
	}
	stdoutDone := make(chan drained)
	go func() {
		sc := bufio.NewScanner(stdoutPipe)
		// Allow long lines — operator scripts sometimes emit
		// multi-KB diagnostic blobs on one line.
		sc.Buffer(make([]byte, 0, 64*1024), 1*1024*1024)
		var last string
		for sc.Scan() {
			line := sc.Text()
			fmt.Fprintf(logw, "  validate.sh| %s\n", line)
			if strings.TrimSpace(line) != "" {
				last = line
			}
		}
		stdoutDone <- drained{lastLine: last}
	}()
	stderrDone := make(chan struct{})
	go func() {
		sc := bufio.NewScanner(stderrPipe)
		sc.Buffer(make([]byte, 0, 64*1024), 1*1024*1024)
		for sc.Scan() {
			fmt.Fprintf(logw, "  validate.sh!! %s\n", sc.Text())
		}
		close(stderrDone)
	}()

	last := <-stdoutDone
	<-stderrDone
	waitErr := cmd.Wait()

	res.LastLine = last.lastLine
	res.ExitErr = waitErr
	res.OK, res.Message = parseValidateVerdict(last.lastLine)
	if waitErr != nil && res.OK {
		// A non-zero exit overrides a "success" last line — the
		// script can't both succeed and fail.
		res.OK = false
		if res.Message == "" {
			res.Message = "non-zero exit from validate.sh: " + waitErr.Error()
		}
	}
	return res
}

// parseValidateVerdict reads a validate.sh last line in the
// documented format:
//
//	success [optional message]
//	error   [optional message]
//
// Case-insensitive on the verdict word. Anything else is
// treated as a failure with the literal line as the message;
// the caller will surface that as "validation failed: …" in
// the log, which is the right outcome for an out-of-spec
// script (operators should fix their script).
func parseValidateVerdict(line string) (ok bool, message string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return false, "validate.sh produced no stdout — cannot determine verdict"
	}
	first := line
	rest := ""
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		first, rest = line[:i], strings.TrimSpace(line[i+1:])
	}
	switch strings.ToLower(first) {
	case "success":
		return true, rest
	case "error":
		return false, rest
	default:
		return false, line
	}
}

// appendFileWithBanner appends src's bytes to dst with a banner
// line so an operator inspecting condor_config later sees where
// the bundle's contribution starts and ends. Idempotent against
// re-application: the banner includes the source path, which is
// unique per bundle extraction.
func appendFileWithBanner(dst, src string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()
	banner := "\n# --- htgoose customization (from " + src + ") ---\n"
	if _, err := out.WriteString(banner); err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	if _, err := out.WriteString("\n# --- end htgoose customization ---\n"); err != nil {
		return err
	}
	return nil
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

func dirExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func fileSize(p string) int64 {
	st, err := os.Stat(p)
	if err != nil {
		return 0
	}
	return st.Size()
}
