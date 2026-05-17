package archive

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
)

// API is the HTTP face of the archive subsystem. It is mounted by
// the factory's router at /api/v1/factory/archive. Routes split
// into two sets:
//
//   - agent-facing: POST /glidein-logs accepts an upload from an
//     authenticated remote agent. The agent posts a tarball plus
//     metadata; we encrypt + persist. AuthFn is provided by the
//     caller (the factory has the bearer-token verifier).
//
//   - operator-facing: GET / DELETE the index by id, group, or
//     entry. AdminMiddleware is supplied by the caller; we don't
//     re-implement role checks in the subpackage.
type API struct {
	Service *Service

	// AuthFn is called on agent uploads to verify the bearer token.
	// Returns the client id on success (kept opaque from our side —
	// the archive subsystem doesn't care which client uploaded).
	// Errors yield a 401.
	AuthFn func(r *http.Request) (clientID string, err error)

	// AdminMiddleware gates the operator routes. Typically the
	// factory's requireAdmin.
	AdminMiddleware func(http.Handler) http.Handler

	// MaxUploadBytes caps the body size we accept on the upload
	// endpoint, to keep one rogue agent from filling disk. 0 →
	// 256 MiB default; the body is encrypted into memory by Service.
	MaxUploadBytes int64
}

// Routes returns a chi router. Mount under /archive.
func (a *API) Routes() chi.Router {
	r := chi.NewRouter()

	r.Post("/glidein-logs", a.handleUpload)

	r.Group(func(r chi.Router) {
		if a.AdminMiddleware != nil {
			r.Use(a.AdminMiddleware)
		}
		r.Get("/glidein-logs", a.handleList)
		r.Get("/glidein-logs/search", a.handleSearch)
		r.Get("/glidein-logs/bundle", a.handleBundle)
		r.Get("/glidein-logs/{id}", a.handleGet)
		r.Get("/glidein-logs/{id}/download", a.handleDownload)
		r.Delete("/glidein-logs/{id}", a.handleDelete)
	})
	return r
}

// uploadMetadataHeader is the request header carrying the JSON
// Metadata blob for the agent's upload. Using a header (not
// multipart) keeps the body a straight tarball that can be
// streamed; the metadata is bounded and fits in headers easily.
const uploadMetadataHeader = "X-Htgoose-Archive-Metadata"

func (a *API) handleUpload(w http.ResponseWriter, r *http.Request) {
	if a.AuthFn != nil {
		if _, err := a.AuthFn(r); err != nil {
			writeError(w, http.StatusUnauthorized, "invalid api key")
			return
		}
	}
	maxBytes := a.MaxUploadBytes
	if maxBytes <= 0 {
		maxBytes = 256 << 20 // 256 MiB
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)

	metaRaw := r.Header.Get(uploadMetadataHeader)
	if metaRaw == "" {
		writeError(w, http.StatusBadRequest,
			"missing "+uploadMetadataHeader+" header")
		return
	}
	var meta Metadata
	if err := json.Unmarshal([]byte(metaRaw), &meta); err != nil {
		writeError(w, http.StatusBadRequest,
			"invalid metadata header: "+err.Error())
		return
	}

	a2, err := a.Service.Store(r.Context(), meta, r.Body)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, a2)
}

func (a *API) handleList(w http.ResponseWriter, r *http.Request) {
	groupID := r.URL.Query().Get("group_id")
	entryID := r.URL.Query().Get("entry_id")
	limit := 0
	if l := r.URL.Query().Get("limit"); l != "" {
		if n, err := strconv.Atoi(l); err == nil && n > 0 {
			limit = n
		}
	}

	switch {
	case groupID == "" && entryID == "":
		writeError(w, http.StatusBadRequest,
			"one of group_id or entry_id is required")
		return
	case groupID != "" && entryID != "":
		writeError(w, http.StatusBadRequest,
			"only one of group_id or entry_id may be set")
		return
	}

	var (
		rows []*Archive
		err  error
	)
	if groupID != "" {
		rows, err = a.Service.ListByGroup(r.Context(), groupID, limit)
	} else {
		rows, err = a.Service.ListByEntry(r.Context(), entryID, limit)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (a *API) handleGet(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	row, err := a.Service.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "archive not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, row)
}

func (a *API) handleDownload(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	row, body, err := a.Service.Retrieve(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "archive not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer func() { _ = body.Close() }()
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition",
		`attachment; filename="`+row.ResourceName+`-`+row.ID+`.tar.gz"`)
	w.Header().Set("X-Htgoose-Archive-ID", row.ID)
	w.Header().Set("X-Htgoose-Archive-Group", row.GroupName)
	w.Header().Set("X-Htgoose-Archive-Entry", row.EntryName)
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, body)
}

// handleSearch greps across decrypted archives. ?group_id= or
// ?entry_id= scopes the search; ?q= is the substring; &ci=1
// makes the match case-insensitive. The response is the search
// hits plus counters so the UI can show "scanned 47 archives,
// 12 had matches".
func (a *API) handleSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	opts := SearchOptions{
		GroupID:         q.Get("group_id"),
		EntryID:         q.Get("entry_id"),
		Query:           q.Get("q"),
		CaseInsensitive: q.Get("ci") == "1",
	}
	if v := q.Get("max_archives"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			opts.MaxArchives = n
		}
	}
	if v := q.Get("max_hits_per_archive"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			opts.MaxHitsPerArchive = n
		}
	}
	res, err := a.Service.Search(r.Context(), opts)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleBundle streams a single uncompressed tar containing every
// matching archive's gzipped tarball. Scope by group_id= or
// entry_id= (mutually exclusive), or list explicit ids= as a
// comma-separated list. The browser gets a Content-Disposition
// attachment with a name derived from the scope so the download
// doesn't land as "download.tar".
func (a *API) handleBundle(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	opts := BundleOptions{
		GroupID: q.Get("group_id"),
		EntryID: q.Get("entry_id"),
	}
	if ids := q.Get("ids"); ids != "" {
		for _, id := range strings.Split(ids, ",") {
			id = strings.TrimSpace(id)
			if id != "" {
				opts.IDs = append(opts.IDs, id)
			}
		}
	}
	if v := q.Get("max_archives"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			opts.MaxArchives = n
		}
	}

	// Pre-validate the scope before we set headers — once we
	// w.WriteHeader(200) we can't take it back.
	if (opts.GroupID == "") && (opts.EntryID == "") && len(opts.IDs) == 0 {
		writeError(w, http.StatusBadRequest,
			"one of group_id, entry_id, or ids is required")
		return
	}

	name := bundleDownloadName(opts)
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition",
		`attachment; filename="`+name+`"`)
	w.WriteHeader(http.StatusOK)
	if _, err := a.Service.Bundle(r.Context(), opts, w); err != nil {
		// The headers are already on the wire; the body is
		// truncated. Logging is the best we can do.
		a.Service.Logger.Warn().Err(err).
			Msg("archive bundle stream errored mid-response")
	}
}

// bundleDownloadName picks a human-meaningful filename so the
// operator can tell two bundles apart in their Downloads folder.
func bundleDownloadName(opts BundleOptions) string {
	switch {
	case opts.GroupID != "":
		return "htgoose-archive-group-" + opts.GroupID + ".tar"
	case opts.EntryID != "":
		return "htgoose-archive-entry-" + opts.EntryID + ".tar"
	default:
		return "htgoose-archive-selection.tar"
	}
}

func (a *API) handleDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := a.Service.Delete(r.Context(), id); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "archive not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- json helpers (small enough to inline here rather than reach
// across packages) -----------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
