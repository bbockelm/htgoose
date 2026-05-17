package factory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bbockelm/htgoose/internal/factory/agentbin"
)

// DownloadHandler serves htgoose binaries at /dl/htgoose. The
// bootstrap snippet curls this endpoint on the remote login node
// before the agent has any way to talk back to the factory.
//
// Two query forms:
//
//   - /dl/htgoose                 → the daemon's own running binary
//     (os.Executable()). The dev / "remote-matches-local-arch" path;
//     ETag is the binary's SHA-256.
//
//   - /dl/htgoose?os=X&arch=Y     → an embedded cross-compiled agent
//     binary (agentbin.BytesFor). Returns 404 with a clear message
//     when the requested tuple wasn't included at build time, or
//     when -tags embed_agent wasn't set (dev builds). Allows the
//     manual-mode bootstrap snippet to pull the binary that matches
//     the *remote* uname rather than the daemon's.
//
// Anonymous — no credential rides this endpoint and none rides the
// downloaded snippet's CLI either; manual-mode activation gates on
// the device code printed by the agent at startup.
func DownloadHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		goos := r.URL.Query().Get("os")
		goarch := r.URL.Query().Get("arch")
		if goos != "" || goarch != "" {
			servePlatformBinary(w, r, goos, goarch)
			return
		}
		serveLocalBinary(w, r)
	})
}

// ManifestHandler returns the set of (os, arch) tuples this
// daemon's embedded agentbin can hand out, plus the daemon's own
// native pair (always available via the no-query form). The
// bootstrap snippet only needs to know that ?os=&arch= is
// accepted; this endpoint exists so the UI can warn early when a
// target's probed platform isn't in the set.
func ManifestHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		platforms := agentbin.AvailableTargets() // ["linux-amd64", ...]
		// Always advertise the daemon's native pair; serveLocalBinary
		// handles it via os.Executable() even when embed_agent isn't on.
		native := runtime.GOOS + "-" + runtime.GOARCH
		seen := map[string]bool{}
		for _, p := range platforms {
			seen[p] = true
		}
		if !seen[native] {
			platforms = append(platforms, native)
		}
		writeManifest(w, platforms)
	})
}

func writeManifest(w http.ResponseWriter, platforms []string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"platforms": platforms,
		"native":    runtime.GOOS + "-" + runtime.GOARCH,
		"embedded":  agentbin.IsEmbedded(),
	})
}

// servePlatformBinary handles the ?os=&arch= form. The caller can
// pass raw `uname -s` / `uname -m` strings (e.g. "Linux" / "x86_64")
// — we normalise them to Go's GOOS/GOARCH vocabulary via the same
// helpers the SSH-mode probe uses, so the bootstrap snippet stays
// a clean one-liner and both code paths agree on the mapping.
func servePlatformBinary(w http.ResponseWriter, r *http.Request, goos, goarch string) {
	if goos == "" || goarch == "" {
		http.Error(w, "both ?os= and ?arch= are required for the platform-targeted form",
			http.StatusBadRequest)
		return
	}
	// Normalise first (lowercase + uname→GOOS/GOARCH map), then
	// validate. After normalisation any valid input is plain
	// [a-z0-9]+; anything else is junk and gets rejected as a
	// defence-in-depth filter ahead of agentbin's path formatting.
	goos = normalizeRemoteOS(goos)
	goarch = normalizeRemoteArch(goarch)
	if !isPlainGoIdent(goos) || !isPlainGoIdent(goarch) {
		http.Error(w, "os and arch must normalise to lowercase alphanumeric (e.g. linux, amd64)",
			http.StatusBadRequest)
		return
	}
	// If the requested tuple matches the daemon's own, serve the
	// running binary so dev builds (no embed_agent) still work for
	// "linux/amd64 daemon → linux/amd64 target" — the most common
	// case during development.
	if goos == runtime.GOOS && goarch == runtime.GOARCH {
		serveLocalBinary(w, r)
		return
	}
	body, err := agentbin.BytesFor(goos, goarch)
	if err != nil {
		if errors.Is(err, agentbin.ErrNotEmbedded) {
			http.Error(w,
				fmt.Sprintf("htgoose was not built with the %s/%s agent embedded — "+
					"add %s-%s to AGENT_TARGETS and `make build` to ship it",
					goos, goarch, goos, goarch),
				http.StatusNotFound)
			return
		}
		http.Error(w, "agentbin: "+err.Error(),
			http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256(body)
	etag := hex.EncodeToString(sum[:])
	w.Header().Set("ETag", `"`+etag+`"`)
	w.Header().Set("X-Htgoose-Checksum", etag)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	name := fmt.Sprintf("htgoose-remote-agent-%s-%s", goos, goarch)
	w.Header().Set("Content-Disposition",
		`attachment; filename="`+name+`"`)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(body))
}

// serveLocalBinary is the original behaviour: serve os.Executable().
// Kept for the no-query form and for the matching-platform shortcut
// above.
func serveLocalBinary(w http.ResponseWriter, r *http.Request) {
	exe, err := os.Executable()
	if err != nil {
		http.Error(w, "binary unavailable", http.StatusInternalServerError)
		return
	}
	f, err := os.Open(exe)
	if err != nil {
		http.Error(w, "binary open: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		http.Error(w, "binary stat: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	w.Header().Set("Content-Disposition",
		`attachment; filename="`+filepath.Base(exe)+`"`)
	http.ServeContent(w, r, filepath.Base(exe), st.ModTime(), f)
}

// isPlainGoIdent returns true if s is non-empty and consists only
// of ASCII lowercase letters or digits. Matches the shape of every
// real Go GOOS/GOARCH value (linux, darwin, freebsd; amd64, arm64,
// 386, ppc64le, s390x). Defence-in-depth filter before BytesFor.
func isPlainGoIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

// CustomizationBundleHandler serves the operator's customization
// bundle at /dl/customization, mirroring CondorTarballHandler bit
// for bit (atomic open + sha cache via tarballCache, 304 on
// If-None-Match, mode/path sanity from underlying http.ServeContent).
//
// "Customization bundle" is one tarball that the glidein unpacks
// alongside the condor install; it can contain a `condor_config`
// snippet, a `validate.sh`, and/or a `files/` subtree. See
// internal/glidein/customization.go for the on-disk convention.
//
// 404 when the operator hasn't configured one. Optional by design:
// a vanilla htgoose install with no customization works identically
// to one with an empty bundle.
func CustomizationBundleHandler(path string) http.Handler {
	if path == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w,
				"HTGOOSE_FACTORY_CUSTOMIZATION_BUNDLE is not set; configure it to enable this endpoint",
				http.StatusNotFound)
		})
	}
	cache := &tarballCache{path: path}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, st, etag, err := cache.open()
		if err != nil {
			http.Error(w, "customization unavailable: "+err.Error(),
				http.StatusInternalServerError)
			return
		}
		defer func() { _ = f.Close() }()
		w.Header().Set("ETag", `"`+etag+`"`)
		w.Header().Set("X-Htgoose-Checksum", etag)
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
		w.Header().Set("Content-Disposition",
			`attachment; filename="`+filepath.Base(path)+`"`)
		http.ServeContent(w, r, filepath.Base(path), st.ModTime(), f)
	})
}

// CondorTarballResolver is the legacy-single-tarball equivalent of
// CustomizationBundleResolver, scoped to HTGOOSE_FACTORY_CONDOR_TARBALL.
// Used by the submit-glidein handler as the LAST fall-through after
// (a) operator override and (b) per-platform tarball catalog. When
// path is empty the callback returns ("", "", nil) so the handler
// can decide whether the missing tarball is actually a problem.
func CondorTarballResolver(path, externalURL string) func(context.Context) (string, string, error) {
	if path == "" {
		return func(_ context.Context) (string, string, error) {
			return "", "", nil
		}
	}
	cache := &tarballCache{path: path}
	return func(_ context.Context) (string, string, error) {
		f, _, etag, err := cache.open()
		if err != nil {
			return "", "", err
		}
		_ = f.Close()
		return strings.TrimRight(externalURL, "/") + "/dl/condor", etag, nil
	}
}

// CustomizationBundleResolver returns the (url, sha256) pair the
// submit-glidein handler stamps into a task payload when the
// operator didn't override the bundle inline. Reuses the same
// tarballCache the info-handler does, so a single mtime-aware
// hash powers both the JSON metadata endpoint and the daemon-
// internal default resolver. When path is empty the callback
// returns ("", "", nil) — a configured-not-set signal the
// submit-glidein handler treats as "skip customization".
func CustomizationBundleResolver(path, externalURL string) func(context.Context) (string, string, error) {
	if path == "" {
		return func(_ context.Context) (string, string, error) {
			return "", "", nil
		}
	}
	cache := &tarballCache{path: path}
	return func(_ context.Context) (string, string, error) {
		f, _, etag, err := cache.open()
		if err != nil {
			return "", "", err
		}
		_ = f.Close()
		return strings.TrimRight(externalURL, "/") + "/dl/customization", etag, nil
	}
}

// CustomizationBundleInfoHandler returns metadata about the
// configured bundle (URL + sha + size) so the operator UI can
// render "configured / not configured" and so the submit-glidein
// action can pull the URL/sha into the action payload without
// double-reading the file. Mirrors CondorTarballInfoHandler.
func CustomizationBundleInfoHandler(path, externalURL string) http.Handler {
	if path == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, CondorTarballInfo{Configured: false})
		})
	}
	cache := &tarballCache{path: path}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f, st, etag, err := cache.open()
		if err != nil {
			writeError(w, http.StatusInternalServerError,
				"customization unavailable: "+err.Error())
			return
		}
		_ = f.Close()
		writeJSON(w, http.StatusOK, CondorTarballInfo{
			Configured: true,
			URL:        strings.TrimRight(externalURL, "/") + "/dl/customization",
			SHA256:     etag,
			SizeBytes:  st.Size(),
			Filename:   filepath.Base(path),
		})
	})
}

// CondorTarballInfo describes the configured HTCondor release
// tarball so the operator UI can auto-fill the submit-glidein form
// without asking the operator to paste a URL + sha256. The
// download URL is derived from externalURL (the factory's
// outward-facing base) so glideins running off-host can reach it.
type CondorTarballInfo struct {
	Configured bool   `json:"configured"`
	URL        string `json:"url,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	SizeBytes  int64  `json:"size_bytes,omitempty"`
	Filename   string `json:"filename,omitempty"`
}

// CondorTarballInfoHandler returns metadata about the configured
// tarball. Cheap: piggybacks on the same tarballCache the
// download handler uses, so a hit on either path warms the hash
// for the other.
//
// 200 with `{configured:false}` when no tarball path is set —
// the UI can render an explanatory hint pointing at
// HTGOOSE_FACTORY_CONDOR_TARBALL.
func CondorTarballInfoHandler(path, externalURL string) http.Handler {
	if path == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, CondorTarballInfo{Configured: false})
		})
	}
	cache := &tarballCache{path: path}
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f, st, etag, err := cache.open()
		if err != nil {
			writeError(w, http.StatusInternalServerError,
				"tarball unavailable: "+err.Error())
			return
		}
		_ = f.Close()
		info := CondorTarballInfo{
			Configured: true,
			URL:        strings.TrimRight(externalURL, "/") + "/dl/condor",
			SHA256:     etag,
			SizeBytes:  st.Size(),
			Filename:   filepath.Base(path),
		}
		writeJSON(w, http.StatusOK, info)
	})
}

// CondorTarballHandler serves the HTCondor release tarball at
// /dl/condor. Glideins running on execute nodes hit this URL via
// --tarball=… (the default transport — strategy A in the design).
// The handler:
//
//   - 404s when no tarball path is configured.
//   - Computes SHA-256 once on first request and caches it. Subsequent
//     requests use the cached hash to serve an ETag the glidein can
//     match against on disk: a worker that already extracted the
//     same content gets a 304 and skips the body entirely.
//   - Sets `Content-Disposition` with the base filename so curl's
//     `-O` and HTCondor's URL transfer both pick a sensible name.
//
// Re-reads + re-hashes the file when its mtime changes (operator
// dropped in a new tarball without restarting htgoose).
func CondorTarballHandler(path string) http.Handler {
	if path == "" {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w,
				"HTGOOSE_FACTORY_CONDOR_TARBALL is not set; configure it to enable this endpoint",
				http.StatusNotFound)
		})
	}
	cache := &tarballCache{path: path}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, st, etag, err := cache.open()
		if err != nil {
			http.Error(w, "tarball unavailable: "+err.Error(),
				http.StatusInternalServerError)
			return
		}
		defer func() { _ = f.Close() }()
		w.Header().Set("ETag", `"`+etag+`"`)
		w.Header().Set("X-Htgoose-Checksum", etag)
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
		w.Header().Set("Content-Disposition",
			`attachment; filename="`+filepath.Base(path)+`"`)
		// http.ServeContent handles If-None-Match / If-Modified-Since
		// for us.
		http.ServeContent(w, r, filepath.Base(path), st.ModTime(), f)
	})
}

// tarballCache memoizes the SHA-256 of the configured tarball.
// Recomputes when the file's mtime+size changes.
type tarballCache struct {
	path string

	mu      sync.Mutex
	hash    string
	hashMod int64
	hashSz  int64
}

func (c *tarballCache) open() (*os.File, os.FileInfo, string, error) {
	f, err := os.Open(c.path)
	if err != nil {
		return nil, nil, "", err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, "", err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	mod := st.ModTime().UnixNano()
	if c.hash != "" && c.hashMod == mod && c.hashSz == st.Size() {
		return f, st, c.hash, nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		_ = f.Close()
		return nil, nil, "", err
	}
	if _, err := f.Seek(0, 0); err != nil {
		_ = f.Close()
		return nil, nil, "", err
	}
	c.hash = hex.EncodeToString(h.Sum(nil))
	c.hashMod = mod
	c.hashSz = st.Size()
	return f, st, c.hash, nil
}
