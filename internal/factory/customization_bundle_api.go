package factory

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/bbockelm/htgoose/internal/auth"
)

// BundleAPI is the operator-facing HTTP surface for the
// customization-bundle library: list / upload / clone / delete +
// active singleton get/set/clear. Mounted by API.Routes() under
// /factory/customization-bundles when a *CustomizationBundleStore is
// attached.
//
// Uploads come in two shapes:
//
//   - multipart with a single "tarball" file part → ingested verbatim
//     (the operator already built a .tar.gz);
//   - multipart with one-or-many "files" parts → packed server-side
//     into a tarball, then ingested. Field names on each "files"
//     part carry the entry's intra-bundle path (browsers exposing
//     webkitdirectory uploads send the relative path through the
//     filename, which the UI repackages as the form field name).
//
// Both forms accept "name" + "description" text parts.
type BundleAPI struct {
	Store *CustomizationBundleStore
}

// Routes returns a sub-router. The caller mounts it under the path
// it wants (today: /factory/customization-bundles) and wraps it in
// the admin gate.
func (b *BundleAPI) Routes() chi.Router {
	r := chi.NewRouter()
	r.Get("/", b.list)
	r.Post("/", b.upload)
	r.Get("/active", b.getActive)
	r.Put("/active", b.setActive)
	r.Delete("/active", b.clearActive)
	r.Get("/{id}", b.get)
	r.Get("/{id}/download", b.download)
	r.Post("/{id}/clone", b.clone)
	r.Delete("/{id}", b.delete)
	return r
}

// bundleListEnvelope wraps the list response with the active id so
// the UI can render a single SWR fetch per refresh rather than two.
type bundleListEnvelope struct {
	Bundles  []*CustomizationBundle `json:"bundles"`
	ActiveID string                 `json:"active_id"`
}

func (b *BundleAPI) list(w http.ResponseWriter, r *http.Request) {
	bundles, err := b.Store.List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	active, err := b.Store.GetActive(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp := bundleListEnvelope{Bundles: bundles}
	if active != nil {
		resp.ActiveID = active.BundleID
	}
	writeJSON(w, http.StatusOK, resp)
}

func (b *BundleAPI) get(w http.ResponseWriter, r *http.Request) {
	bb, err := b.Store.Get(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "bundle not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, bb)
}

// upload accepts either a prebuilt .tar.gz ("tarball" file part) or
// a loose fileset ("files" parts) and stores the result. Caps the
// total upload at 256 MiB — same magnitude as a fat customization
// bundle (a couple Python modules + a CA bundle + a 100 MB
// pre-cached blob) but small enough that a hostile multipart upload
// can't OOM the daemon.
const bundleUploadMaxBytes = 256 << 20

func (b *BundleAPI) upload(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(bundleUploadMaxBytes); err != nil {
		writeError(w, http.StatusBadRequest,
			"parse multipart form: "+err.Error())
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	description := r.FormValue("description")

	creatorID, creatorUsername := requesterIdentity(r)

	form := r.MultipartForm
	if form == nil {
		writeError(w, http.StatusBadRequest, "multipart form missing files")
		return
	}

	// Mode A: caller sent a pre-built tarball as the "tarball" part.
	// This is the path the operator hits when uploading a .tar.gz
	// they already have; bytes go straight to ingest, no repacking.
	if hdrs := form.File["tarball"]; len(hdrs) > 0 {
		h := hdrs[0]
		f, err := h.Open()
		if err != nil {
			writeError(w, http.StatusBadRequest,
				"open tarball part: "+err.Error())
			return
		}
		defer func() { _ = f.Close() }()
		filename := h.Filename
		if strings.TrimSpace(filename) == "" {
			filename = "uploaded.tar.gz"
		}
		bb, err := b.Store.Insert(r.Context(),
			name, description, filename, f,
			creatorID, creatorUsername)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, bb)
		return
	}

	// Mode B: caller sent loose files under "files". Reassemble
	// into a tarball server-side and ingest. The form field name
	// "files" + the per-part filename carry the entry's path inside
	// the bundle — the UI sets each filename to webkitRelativePath
	// (or the plain name for single-file uploads).
	parts := form.File["files"]
	if len(parts) == 0 {
		writeError(w, http.StatusBadRequest,
			`upload must include either a "tarball" file or one or more "files" parts`)
		return
	}
	// Pipe-and-ingest: PackBundle streams gzip to the pipe writer,
	// Storage.Ingest reads from the pipe reader. No staging buffer
	// in memory; the only spill is whatever the pipe's small
	// internal buffer can hold at a time.
	entries := make([]PackEntry, 0, len(parts))
	closers := make([]io.Closer, 0, len(parts))
	defer func() {
		for _, c := range closers {
			_ = c.Close()
		}
	}()
	for _, h := range parts {
		f, err := h.Open()
		if err != nil {
			writeError(w, http.StatusBadRequest,
				"open file part: "+err.Error())
			return
		}
		closers = append(closers, f)
		entryPath := h.Filename
		if entryPath == "" {
			writeError(w, http.StatusBadRequest,
				"file part has no filename")
			return
		}
		entries = append(entries, PackEntry{
			Path:   entryPath,
			Size:   h.Size,
			Reader: f,
		})
	}

	pr, pw := io.Pipe()
	go func() {
		err := PackBundle(pw, entries)
		_ = pw.CloseWithError(err)
	}()

	filename := strings.TrimSpace(r.FormValue("filename"))
	if filename == "" {
		filename = safeFilename(name) + ".tar.gz"
	}
	bb, err := b.Store.Insert(r.Context(),
		name, description, filename, pr,
		creatorID, creatorUsername)
	_ = pr.Close()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, bb)
}

type cloneRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func (b *BundleAPI) clone(w http.ResponseWriter, r *http.Request) {
	var req cloneRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	creatorID, creatorUsername := requesterIdentity(r)
	bb, err := b.Store.Clone(r.Context(), chi.URLParam(r, "id"),
		req.Name, req.Description, creatorID, creatorUsername)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "source bundle not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, bb)
}

func (b *BundleAPI) delete(w http.ResponseWriter, r *http.Request) {
	if err := b.Store.Delete(r.Context(), chi.URLParam(r, "id")); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "bundle not found")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (b *BundleAPI) download(w http.ResponseWriter, r *http.Request) {
	bb, err := b.Store.Get(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "bundle not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	f, err := os.Open(bb.StoragePath)
	if err != nil {
		writeError(w, http.StatusInternalServerError,
			"open bundle bytes: "+err.Error())
		return
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	filename := bb.Filename
	if filename == "" {
		filename = bb.SHA256 + ".tar.gz"
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	w.Header().Set("ETag", `"`+bb.SHA256+`"`)
	w.Header().Set("X-Htgoose-Checksum", bb.SHA256)
	w.Header().Set("Content-Disposition",
		`attachment; filename="`+filepath.Base(filename)+`"`)
	http.ServeContent(w, r, filename, st.ModTime(), f)
}

func (b *BundleAPI) getActive(w http.ResponseWriter, r *http.Request) {
	a, err := b.Store.GetActive(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if a == nil {
		writeJSON(w, http.StatusOK, map[string]any{"active": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"active": a})
}

type setActiveRequest struct {
	BundleID string `json:"bundle_id"`
}

func (b *BundleAPI) setActive(w http.ResponseWriter, r *http.Request) {
	var req setActiveRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if req.BundleID == "" {
		writeError(w, http.StatusBadRequest, "bundle_id is required")
		return
	}
	creatorID, creatorUsername := requesterIdentity(r)
	if err := b.Store.SetActive(r.Context(),
		req.BundleID, creatorID, creatorUsername); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "bundle not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a, _ := b.Store.GetActive(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"active": a})
}

func (b *BundleAPI) clearActive(w http.ResponseWriter, r *http.Request) {
	if err := b.Store.ClearActive(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// requesterIdentity pulls (id, username) off the request context so
// the store rows can persist who uploaded / activated. Empty strings
// when no user is attached (shouldn't happen under requireAdmin but
// the store columns tolerate empty values, so don't fail the call).
func requesterIdentity(r *http.Request) (string, string) {
	u, _ := auth.UserFrom(r.Context())
	if u == nil {
		return "", ""
	}
	return u.ID, u.Username
}

// safeFilename turns a bundle name into something usable as a
// download filename: lowercase, [a-z0-9._-] only, dashes for
// runs of anything else.
func safeFilename(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	last := byte('-')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
			sb.WriteByte(c)
			last = c
		case c >= 'A' && c <= 'Z':
			sb.WriteByte(c + 32)
			last = c + 32
		default:
			if last != '-' {
				sb.WriteByte('-')
				last = '-'
			}
		}
	}
	out := strings.Trim(sb.String(), "-")
	if out == "" {
		return "bundle"
	}
	return out
}

// ---- store-aware download/info/resolver shims --------------------------

// CustomizationBundleHandlerStore replaces CustomizationBundleHandler
// at /dl/customization. It consults the store's active row first and
// falls back to the configured filesystem path when no row is active.
// 404 when neither is set.
func CustomizationBundleHandlerStore(store *CustomizationBundleStore, fallbackPath string) http.Handler {
	pathFallback := CustomizationBundleHandler(fallbackPath)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if store != nil {
			active, sha, err := store.OpenActiveContent(r.Context())
			if err != nil {
				http.Error(w, "customization unavailable: "+err.Error(),
					http.StatusInternalServerError)
				return
			}
			if active != "" {
				serveBundleFile(w, r, active, sha)
				return
			}
		}
		pathFallback.ServeHTTP(w, r)
	})
}

// CustomizationBundleResolverStore returns the (url, sha256) the
// submit-glidein handler stamps onto outgoing tasks. Active row
// wins; falls back to the legacy single-path resolver when no row
// is active.
func CustomizationBundleResolverStore(store *CustomizationBundleStore,
	fallbackPath, externalURL string,
) func(context.Context) (string, string, error) {
	pathFallback := CustomizationBundleResolver(fallbackPath, externalURL)
	return func(ctx context.Context) (string, string, error) {
		if store != nil {
			active, sha, err := store.OpenActiveContent(ctx)
			if err != nil {
				return "", "", err
			}
			if active != "" {
				return strings.TrimRight(externalURL, "/") + "/dl/customization", sha, nil
			}
		}
		return pathFallback(ctx)
	}
}

// CustomizationBundleInfoHandlerStore mirrors CustomizationBundleInfoHandler
// but reports the active library row when one is set. The UI's
// existing "Bundles" panel keeps working unchanged; the new library
// panel reads /factory/customization-bundles directly.
func CustomizationBundleInfoHandlerStore(store *CustomizationBundleStore,
	fallbackPath, externalURL string,
) http.Handler {
	pathFallback := CustomizationBundleInfoHandler(fallbackPath, externalURL)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if store != nil {
			a, err := store.GetActive(r.Context())
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if a != nil {
				bb, err := store.Get(r.Context(), a.BundleID)
				if err != nil {
					writeError(w, http.StatusInternalServerError, err.Error())
					return
				}
				writeJSON(w, http.StatusOK, CondorTarballInfo{
					Configured: true,
					URL:        strings.TrimRight(externalURL, "/") + "/dl/customization",
					SHA256:     bb.SHA256,
					SizeBytes:  bb.SizeBytes,
					Filename:   bb.Filename,
				})
				return
			}
		}
		pathFallback.ServeHTTP(w, r)
	})
}

// serveBundleFile streams an active library row's on-disk bytes.
// Mirrors CustomizationBundleHandler's response headers so an
// existing glidein expecting `application/gzip` + an ETag picks up
// the new path with zero changes.
func serveBundleFile(w http.ResponseWriter, r *http.Request, path, sha string) {
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, "customization unavailable: "+err.Error(),
			http.StatusInternalServerError)
		return
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		http.Error(w, fmt.Sprintf("stat: %s", err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("ETag", `"`+sha+`"`)
	w.Header().Set("X-Htgoose-Checksum", sha)
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	w.Header().Set("Content-Disposition",
		`attachment; filename="`+filepath.Base(path)+`"`)
	http.ServeContent(w, r, filepath.Base(path), st.ModTime(), f)
}
