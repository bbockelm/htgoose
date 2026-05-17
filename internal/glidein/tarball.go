// Tarball-driven condor.
//
// In production the glidein receives nothing more than the URL or
// local path of the official HTCondor release tarball, plus
// (preferably) the SHA-256 the operator expects it to hash to. The
// glidein is responsible for materializing condor into a usable tree
// on disk before exec'ing condor_master. Strategy:
//
//   - Hash the tarball (SHA-256). When ExpectedTarballSha256 is set
//     and the computed hash doesn't match, abort — defends against
//     MITM-tampered downloads and against an on-disk cache that has
//     been replaced under us.
//   - Cache key is the hex prefix. On a shared filesystem one glidein
//     pays the unpack cost; subsequent glideins reuse the tree.
//   - The cache root is owned and chmod-0700 by us; any pre-existing
//     foreign-owned directory is refused (see ensureSafeCacheDir).
//   - Untar uses a strict path-containment check + symlink/hardlink
//     target validation + an O_NOFOLLOW open on regular-file writes,
//     so even a maliciously-crafted release tarball can't write
//     outside the extract root.
//   - Probe the extracted tree to figure out which subdir holds
//     `condor_master` (release tarballs put it under
//     <root>/sbin/condor_master or condor-<ver>/sbin/condor_master).
package glidein

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// CondorLayout describes the on-disk layout of an extracted condor
// release tarball — populated by EnsureCondor.
type CondorLayout struct {
	ReleaseDir string
	MasterPath string
	LIBEXEC    string
	SBIN       string
	BIN        string
	Source     string
	Sha256     string
	Cached     bool
}

// EnsureCondorOpts is the operator-facing payload for EnsureCondor.
type EnsureCondorOpts struct {
	// Source is the tarball location: a local filesystem path or
	// an http(s) URL.
	Source string
	// CacheDir overrides the cache root. Empty → chooseCondorCacheDir.
	CacheDir string
	// ExpectedTarballSha256, when non-empty, is compared against the
	// hex SHA-256 of the just-fetched tarball. Mismatch → error
	// before any extraction work.
	ExpectedTarballSha256 string
}

// EnsureCondor materializes the HTCondor release tarball into the
// cache and returns the resolved layout.
//
// TOCTOU defense: the hash is computed from the *same* byte stream
// that feeds the tar parser (via io.TeeReader), not from a separate
// pass over the file on disk. We extract into a staging directory
// and only rename it into the final content-hashed slot after the
// hash matches the operator's expectation; on mismatch the staged
// bytes are removed and nothing reaches the cache.
func EnsureCondor(ctx context.Context, opt EnsureCondorOpts) (*CondorLayout, error) {
	if opt.Source == "" {
		return nil, errors.New("glidein: tarball source is empty")
	}
	cacheDir := opt.CacheDir
	explicit := cacheDir != ""
	if !explicit {
		var err error
		cacheDir, err = chooseCondorCacheDir()
		if err != nil {
			return nil, err
		}
	}
	if err := ensureSafeCacheDir(cacheDir, explicit); err != nil {
		return nil, err
	}

	want := normalizeSha256(opt.ExpectedTarballSha256)

	// Fast path: when the operator gave us an expected hash and a
	// matching extracted tree is already in the cache, skip the
	// network/extract entirely. Cache-root ownership was verified
	// above, so an attacker can't have seeded these contents.
	if want != "" {
		if layout, err := scanLayout(filepath.Join(cacheDir, want[:16]), opt.Source, want); err == nil {
			layout.Cached = true
			return layout, nil
		}
	}

	// Stream the tarball: bytes go through a TeeReader so the hash
	// and the tar parser see exactly the same input. Staging dir
	// lives inside cacheDir so the eventual Rename is atomic.
	src, cleanup, err := openTarballStream(ctx, opt.Source)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	staging, err := os.MkdirTemp(cacheDir, "staging-")
	if err != nil {
		return nil, fmt.Errorf("glidein: mkdtemp staging: %w", err)
	}
	stagingKept := false
	defer func() {
		if !stagingKept {
			_ = os.RemoveAll(staging)
		}
	}()
	if err := os.Chmod(staging, 0o700); err != nil {
		return nil, fmt.Errorf("glidein: chmod staging: %w", err)
	}

	hasher := sha256.New()
	if err := untarGz(io.TeeReader(src, hasher), staging); err != nil {
		return nil, fmt.Errorf("glidein: untar: %w", err)
	}
	sum := hex.EncodeToString(hasher.Sum(nil))

	if want != "" && want != sum {
		return nil, fmt.Errorf("glidein: tarball sha256 mismatch: expected %s, got %s "+
			"(the bytes extracted on disk have been removed)", want, sum)
	}

	final := filepath.Join(cacheDir, sum[:16])
	// A parallel glidein may have populated `final` before we got
	// here. os.Rename is atomic; if final already exists we treat
	// that as a successful race-loss and use the existing tree.
	if _, statErr := os.Stat(final); statErr == nil {
		// Other glidein won the race; our staging stays unused.
	} else {
		if err := os.Rename(staging, final); err != nil {
			return nil, fmt.Errorf("glidein: promote staging to %s: %w", final, err)
		}
		stagingKept = true
	}

	layout, err := scanLayout(final, opt.Source, sum)
	if err != nil {
		return nil, err
	}
	return layout, nil
}

// normalizeSha256 trims and lowercases a hex digest, returning ""
// when the input doesn't look like 64 hex chars.
func normalizeSha256(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 64 {
		return ""
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ""
		}
	}
	return s
}

// chooseCondorCacheDir picks a default cache root in preference order
// — all entries are either inherently per-user-private or freshly
// created with mode 0700 by us. We deliberately do NOT fall back to a
// stable path under /tmp (e.g. /tmp/htgoose/condor) — that's the
// predictable-path cache-poisoning vector on shared workers.
func chooseCondorCacheDir() (string, error) {
	if v := os.Getenv("_CONDOR_SCRATCH_DIR"); v != "" {
		return filepath.Join(v, "htgoose-condor-cache"), nil
	}
	if v := os.Getenv("XDG_CACHE_HOME"); v != "" {
		return filepath.Join(v, "htgoose", "condor"), nil
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".cache", "htgoose", "condor"), nil
	}
	tmp, err := os.MkdirTemp("", "htgoose-condor-cache-*")
	if err != nil {
		return "", fmt.Errorf("glidein: mktemp cache dir: %w", err)
	}
	return tmp, nil
}

// ensureSafeCacheDir creates the cache dir if missing (mode 0700,
// owned by us) and otherwise verifies the existing directory is
// owned by the current euid. See tarball.go's package comment for
// the attack model.
func ensureSafeCacheDir(path string, operatorSupplied bool) error {
	if path == "" {
		return errors.New("glidein: empty cache dir")
	}
	st, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(path, 0o700); err != nil {
			return fmt.Errorf("glidein: cache mkdir %s: %w", path, err)
		}
		if err := os.Chmod(path, 0o700); err != nil {
			return fmt.Errorf("glidein: chmod cache dir: %w", err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("glidein: stat cache dir %s: %w", path, err)
	}
	if !st.IsDir() {
		return fmt.Errorf("glidein: cache path %s is not a directory", path)
	}
	if !ownedByCurrentUser(st) {
		if operatorSupplied {
			return fmt.Errorf("glidein: refusing cache dir %s: not owned by uid %d (potential cache poisoning)",
				path, os.Geteuid())
		}
		return fmt.Errorf("glidein: default cache dir %s not owned by uid %d "+
			"— pass an explicit --cache-dir under your HOME, or unset to let the glidein mktemp a fresh one",
			path, os.Geteuid())
	}
	return nil
}

func ownedByCurrentUser(st os.FileInfo) bool {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return sys.Uid == uint32(os.Geteuid())
}

// openTarballStream returns an io.Reader that yields the tarball
// bytes — for an http(s) source it's the HTTP response body, for a
// local path it's the opened file. We hand a single Reader (not a
// path) to the caller so there's no opportunity for the bytes to
// change between hash and extract: every byte the tar parser sees is
// the same byte the hash sees, by construction.
func openTarballStream(ctx context.Context, source string) (io.Reader, func(), error) {
	if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
		if err != nil {
			return nil, func() {}, err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, func() {}, fmt.Errorf("glidein: download %s: %w", source, err)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			return nil, func() {}, fmt.Errorf("glidein: download %s: HTTP %d", source, resp.StatusCode)
		}
		return resp.Body, func() { _ = resp.Body.Close() }, nil
	}
	f, err := os.Open(source)
	if err != nil {
		return nil, func() {}, fmt.Errorf("glidein: open tarball %s: %w", source, err)
	}
	return f, func() { _ = f.Close() }, nil
}

// containedDest returns the safe absolute destination of name inside
// extractRoot, or an error if name escapes via absolute path, ..
// traversal, or anything else that lands outside the tree.
func containedDest(extractRoot, name string) (string, error) {
	if name == "" {
		return "", errors.New("empty entry name")
	}
	if filepath.IsAbs(name) {
		return "", fmt.Errorf("absolute path: %q", name)
	}
	cleaned := filepath.Clean(name)
	// Clean turns "./" into "." and strips trailing slashes. After
	// cleaning, a path that starts with ".." or equals ".." is an
	// escape attempt.
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") ||
		strings.HasPrefix(cleaned, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escape: %q (cleaned to %q)", name, cleaned)
	}
	full := filepath.Join(extractRoot, cleaned)
	// Belt-and-suspenders: lexically verify containment.
	rel, err := filepath.Rel(extractRoot, full)
	if err != nil {
		return "", fmt.Errorf("path relativize: %q: %w", name, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escape after clean: %q (rel=%q)", name, rel)
	}
	return full, nil
}

// linkTargetSafe verifies that a symlink-or-hardlink target stays
// inside the extract root when resolved from the link's parent
// directory. We do this lexically, not by following the link — a
// link "../../etc/passwd" placed under <root>/a/b would, if followed,
// land at <root>/../../etc/passwd which is outside the tree.
func linkTargetSafe(extractRoot, linkAbs, target string) error {
	if target == "" {
		return errors.New("empty link target")
	}
	if filepath.IsAbs(target) {
		return fmt.Errorf("absolute link target %q", target)
	}
	resolved := filepath.Join(filepath.Dir(linkAbs), target)
	rel, err := filepath.Rel(extractRoot, resolved)
	if err != nil {
		return fmt.Errorf("link target relativize: %q: %w", target, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("link target escapes extract root: %q (rel=%q)", target, rel)
	}
	return nil
}

// untarGz unpacks a gzipped tar into extractRoot with strict safety
// checks. Errors out on the first violation rather than silently
// skipping; a malicious tarball is a hard fail, not a "best effort".
func untarGz(r io.Reader, extractRoot string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("gunzip: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("tar next: %w", err)
		}
		dest, err := containedDest(extractRoot, hdr.Name)
		if err != nil {
			return fmt.Errorf("entry %q: %w", hdr.Name, err)
		}
		mode := fileMode(hdr.Mode, 0o644)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dest, fileMode(hdr.Mode, 0o755)); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return err
			}
			// O_NOFOLLOW closes the symlink-then-file attack: if a
			// previous entry placed a symlink at this path pointing
			// outside the tree, this open() will fail with ELOOP.
			f, err := os.OpenFile(dest,
				os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW,
				mode)
			if err != nil {
				return fmt.Errorf("entry %q: open: %w", hdr.Name, err)
			}
			if _, err := io.Copy(f, tr); err != nil {
				_ = f.Close()
				return err
			}
			_ = f.Close()
		case tar.TypeSymlink:
			if err := linkTargetSafe(extractRoot, dest, hdr.Linkname); err != nil {
				return fmt.Errorf("entry %q: %w", hdr.Name, err)
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return err
			}
			_ = os.Remove(dest)
			if err := os.Symlink(hdr.Linkname, dest); err != nil {
				return err
			}
		case tar.TypeLink:
			// Hardlinks: Linkname is a path inside the archive. Both
			// the destination (this entry's name) and the source
			// (Linkname) must stay inside the tree.
			src, err := containedDest(extractRoot, hdr.Linkname)
			if err != nil {
				return fmt.Errorf("entry %q hardlink source: %w", hdr.Name, err)
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return err
			}
			_ = os.Remove(dest)
			if err := os.Link(src, dest); err != nil {
				return fmt.Errorf("entry %q: hardlink: %w", hdr.Name, err)
			}
		default:
			// Reject everything else loudly — pipes, devices, GNU
			// extensions, etc. A real release tarball doesn't ship
			// them; if we see one it's worth investigating.
			return fmt.Errorf("entry %q: unsupported tar typeflag %d",
				hdr.Name, hdr.Typeflag)
		}
	}
}

func fileMode(mode int64, def os.FileMode) os.FileMode {
	if mode == 0 {
		return def
	}
	return os.FileMode(mode & 0o7777)
}

// scanLayout locates condor_master under root (depth-2 max — release
// tarballs have everything in <root>/condor-<ver>-<plat>/sbin or
// <root>/sbin) and returns the inferred layout. Returns an error if
// nothing was found, which is the "extract didn't happen yet" signal.
func scanLayout(root, source, sum string) (*CondorLayout, error) {
	candidates := []string{
		filepath.Join(root, "sbin", "condor_master"),
	}
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		candidates = append(candidates,
			filepath.Join(root, e.Name(), "sbin", "condor_master"))
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			release := filepath.Dir(filepath.Dir(p))
			return &CondorLayout{
				ReleaseDir: release,
				MasterPath: p,
				LIBEXEC:    filepath.Join(release, "libexec"),
				SBIN:       filepath.Join(release, "sbin"),
				BIN:        filepath.Join(release, "bin"),
				Source:     source,
				Sha256:     sum,
			}, nil
		}
	}
	return nil, fmt.Errorf("glidein: condor_master not found under %s", root)
}

