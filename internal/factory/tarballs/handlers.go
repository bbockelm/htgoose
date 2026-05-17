package tarballs

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
)

// API bundles the catalog HTTP handlers. Constructed by the daemon
// (which knows externalURL and supplies the Ingester + Store +
// Storage trio) and mounted by the factory router.
//
// Routes split into two trust tiers:
//
//	admin (RequireAdmin middleware applied by the caller):
//	    GET     /condor-tarballs/                  list rows
//	    POST    /condor-tarballs/                  ingest bytes from URL/path
//	    POST    /condor-tarballs/upload            ingest streamed body
//	    DELETE  /condor-tarballs/{id}              remove row + bytes
//
//	agent (Bearer API key — the caller mounts under the same
//	auth middleware the rest of the agent endpoints use):
//	    POST    /condor-tarballs/select            best match for a Platform
//
//	public (workers download by sha, no auth — same trust model
//	as the existing /dl/condor):
//	    GET     /dl/condor-tarballs/{sha}          serve the bytes
type API struct {
	Store    *Store
	Storage  *Storage
	Ingester *Ingester
	// ExternalURL is the daemon's outward-facing base, used to
	// build absolute download URLs in /select responses so the
	// agent can hand them straight to a worker.
	ExternalURL string
}

// AdminRoutes returns the admin-tier subrouter. The caller mounts
// it under whatever auth gate the rest of the admin surface uses.
func (a *API) AdminRoutes() http.Handler {
	r := chi.NewRouter()
	r.Get("/", a.list)
	r.Post("/", a.ingestByReference)
	r.Post("/upload", a.ingestByUpload)
	r.Delete("/{id}", a.delete)
	return r
}

// AgentRoutes returns the agent-tier subrouter (just /select today).
func (a *API) AgentRoutes() http.Handler {
	r := chi.NewRouter()
	r.Post("/select", a.selectBest)
	return r
}

// DownloadHandler returns the public /dl/condor-tarballs/{sha}
// handler. Mounted at the daemon's public root; same auth model as
// the legacy /dl/condor (none — workers identify themselves by
// holding a fresh IDTOKEN, not by hitting /dl).
func (a *API) DownloadHandler() http.Handler {
	r := chi.NewRouter()
	r.Get("/{sha}", a.serveBytes)
	return r
}

// ---- request/response shapes -------------------------------------------

// IngestByReferenceRequest is the admin payload for "fetch from
// URL" or "ingest a path the daemon can read."
type IngestByReferenceRequest struct {
	URL  string `json:"url,omitempty"`
	Path string `json:"path,omitempty"`

	CondorVersion  string `json:"condor_version"`
	OSID           string `json:"os_id,omitempty"`
	OSVersionID    string `json:"os_version_id,omitempty"`
	Arch           string `json:"arch"`
	Variant        string `json:"variant,omitempty"`
	FilenameHint   string `json:"filename_hint,omitempty"`
	ExpectedSha256 string `json:"expected_sha256,omitempty"`
}

// SelectRequest is what the agent POSTs to /select. Mirrors the
// Platform type, with download metadata the response returns alongside
// the match.
type SelectRequest struct {
	Platform Platform `json:"platform"`
}

// SelectResponse is the picked tarball. URL is absolute (built from
// the daemon's externalURL); the agent / glidein hands it straight
// to the worker via --tarball=. SHA256 is the expected hash the
// worker will verify before unpacking.
type SelectResponse struct {
	URL           string `json:"url"`
	SHA256        string `json:"sha256"`
	SizeBytes     int64  `json:"size_bytes"`
	Filename      string `json:"filename"`
	CondorVersion string `json:"condor_version"`
	OSID          string `json:"os_id"`
	OSVersionID   string `json:"os_version_id"`
	Arch          string `json:"arch"`
	Variant       string `json:"variant"`
	Reason        string `json:"reason"`
	Compromise    string `json:"compromise,omitempty"`
}

// ---- handlers ----------------------------------------------------------

func (a *API) list(w http.ResponseWriter, r *http.Request) {
	rows, err := a.Store.List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (a *API) ingestByReference(w http.ResponseWriter, r *http.Request) {
	var req IngestByReferenceRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	spec := IngestSpec{
		CondorVersion:  req.CondorVersion,
		OSID:           req.OSID,
		OSVersionID:    req.OSVersionID,
		Arch:           req.Arch,
		Variant:        req.Variant,
		FilenameHint:   req.FilenameHint,
		ExpectedSha256: req.ExpectedSha256,
		AddedBy:        userTagFromRequest(r),
	}
	// Filename-hint shortcut: if metadata is sparse but the
	// hint follows the HTCSS naming convention, fill in
	// everything we can derive.
	if spec.CondorVersion == "" || spec.Arch == "" {
		hint := spec.FilenameHint
		if hint == "" && req.URL != "" {
			hint = req.URL
			if i := strings.LastIndexByte(hint, '/'); i >= 0 {
				hint = hint[i+1:]
			}
		}
		if hint == "" && req.Path != "" {
			hint = req.Path
			if i := strings.LastIndexByte(hint, '/'); i >= 0 {
				hint = hint[i+1:]
			}
		}
		if guessed, ok := ParseHTCSSFilename(hint); ok {
			if spec.CondorVersion == "" {
				spec.CondorVersion = guessed.CondorVersion
			}
			if spec.Arch == "" {
				spec.Arch = guessed.Arch
			}
			if spec.OSID == "" {
				spec.OSID = guessed.OSID
			}
			if spec.OSVersionID == "" {
				spec.OSVersionID = guessed.OSVersionID
			}
			if spec.Variant == "" {
				spec.Variant = guessed.Variant
			}
			if spec.FilenameHint == "" {
				spec.FilenameHint = hint
			}
		}
	}

	var row *Tarball
	var err error
	switch {
	case req.URL != "":
		row, err = a.Ingester.IngestFromURL(r.Context(), req.URL, spec)
	case req.Path != "":
		row, err = a.Ingester.IngestFromPath(r.Context(), req.Path, spec)
	default:
		writeError(w, http.StatusBadRequest,
			errors.New("specify either url or path"))
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusCreated, row)
}

func (a *API) ingestByUpload(w http.ResponseWriter, r *http.Request) {
	// Metadata travels as query params so the admin doesn't have to
	// multipart-encode a body that's already a tarball. Lets curl
	// scripts do `curl -T file ...?condor_version=23.0.10&arch=x86_64`.
	q := r.URL.Query()
	spec := IngestSpec{
		CondorVersion:  q.Get("condor_version"),
		OSID:           q.Get("os_id"),
		OSVersionID:    q.Get("os_version_id"),
		Arch:           q.Get("arch"),
		Variant:        q.Get("variant"),
		FilenameHint:   q.Get("filename"),
		ExpectedSha256: q.Get("expected_sha256"),
		AddedBy:        userTagFromRequest(r),
	}
	if spec.FilenameHint == "" {
		// Fall back to Content-Disposition or a generic name; the
		// catalog row uses this for human-friendly display only.
		if cd := r.Header.Get("Content-Disposition"); cd != "" {
			if i := strings.Index(cd, `filename="`); i >= 0 {
				if j := strings.IndexByte(cd[i+10:], '"'); j > 0 {
					spec.FilenameHint = cd[i+10 : i+10+j]
				}
			}
		}
	}
	// Filename-hint inference, identical to ingestByReference.
	if (spec.CondorVersion == "" || spec.Arch == "") && spec.FilenameHint != "" {
		if guessed, ok := ParseHTCSSFilename(spec.FilenameHint); ok {
			if spec.CondorVersion == "" {
				spec.CondorVersion = guessed.CondorVersion
			}
			if spec.Arch == "" {
				spec.Arch = guessed.Arch
			}
			if spec.OSID == "" {
				spec.OSID = guessed.OSID
			}
			if spec.OSVersionID == "" {
				spec.OSVersionID = guessed.OSVersionID
			}
			if spec.Variant == "" {
				spec.Variant = guessed.Variant
			}
		}
	}
	// Reasonable upper bound — production tarballs are ~250-400 MB.
	body := io.LimitReader(r.Body, 2<<30)
	row, err := a.Ingester.IngestFromReader(r.Context(), body, spec)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusCreated, row)
}

func (a *API) delete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	row, err := a.Store.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrTarballNotFound) {
			writeError(w, http.StatusNotFound, err)
			return
		}
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	if err := a.Store.Delete(r.Context(), id); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	// Only delete bytes when nothing else references this sha.
	refs, err := a.Store.CountReferencesToSHA(r.Context(), row.SHA256)
	if err == nil && refs == 0 {
		_ = a.Storage.Remove(row.SHA256)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) selectBest(w http.ResponseWriter, r *http.Request) {
	var req SelectRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if err := req.Platform.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	rows, err := a.Store.List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	m, err := SelectBest(req.Platform, rows)
	if err != nil {
		writeError(w, http.StatusNotFound, err)
		return
	}
	writeJSON(w, http.StatusOK, a.matchToResponse(m))
}

func (a *API) matchToResponse(m *Match) SelectResponse {
	t := m.Tarball
	return SelectResponse{
		URL: strings.TrimRight(a.ExternalURL, "/") +
			"/dl/condor-tarballs/" + t.SHA256,
		SHA256:        t.SHA256,
		SizeBytes:     t.SizeBytes,
		Filename:      t.Filename,
		CondorVersion: t.CondorVersion,
		OSID:          t.OSID,
		OSVersionID:   t.OSVersionID,
		Arch:          t.Arch,
		Variant:       t.Variant,
		Reason:        string(m.Reason),
		Compromise:    m.Compromise,
	}
}

func (a *API) serveBytes(w http.ResponseWriter, r *http.Request) {
	sha := chi.URLParam(r, "sha")
	// Strip a trailing extension if the worker requested
	// "<sha>.tar.gz"; we content-address by raw hash.
	if i := strings.IndexByte(sha, '.'); i > 0 {
		sha = sha[:i]
	}
	row, err := a.Store.GetBySHA256(r.Context(), sha)
	if err != nil {
		if errors.Is(err, ErrTarballNotFound) {
			http.Error(w, "tarball not in catalog", http.StatusNotFound)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !a.Storage.Has(row.SHA256) {
		http.Error(w, "tarball bytes missing from storage", http.StatusInternalServerError)
		return
	}
	// Same headers the legacy /dl/condor sets — ETag is the sha
	// itself so an If-None-Match short-circuits the body.
	w.Header().Set("ETag", `"`+row.SHA256+`"`)
	w.Header().Set("X-Htgoose-Checksum", row.SHA256)
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Length", strconv.FormatInt(row.SizeBytes, 10))
	w.Header().Set("Content-Disposition",
		`attachment; filename="`+row.Filename+`"`)
	http.ServeFile(w, r, a.Storage.Path(row.SHA256))
}

// ---- helpers -----------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// userTagFromRequest returns a short string identifying who initiated
// the ingest. The handlers run behind admin auth, so the request
// context has a User; the field is set by middleware. Falls back to
// an "anonymous" tag if for some reason the user is missing (e.g.
// tests that hit the handler directly).
//
// We do NOT import internal/auth here to avoid pulling that
// package into a low-level subpackage — instead, the daemon's HTTP
// wiring layer (factory/api.go) wraps these handlers in a
// middleware that stamps a header the handler reads.
func userTagFromRequest(r *http.Request) string {
	if tag := r.Header.Get("X-Htgoose-Acting-User"); tag != "" {
		return tag
	}
	return ""
}

// SelectFor is the in-process equivalent of POST /select. The
// submit-glidein action calls this directly instead of looping
// through an HTTP round-trip when it needs to fill in a tarball
// URL for a per-platform glidein. Returns ErrNoMatch when the
// catalog has no compatible row.
func (a *API) SelectFor(ctx context.Context, p Platform) (*Match, *SelectResponse, error) {
	if err := p.Validate(); err != nil {
		return nil, nil, err
	}
	rows, err := a.Store.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	m, err := SelectBest(p, rows)
	if err != nil {
		return nil, nil, err
	}
	resp := a.matchToResponse(m)
	return m, &resp, nil
}

// IngestByReferenceRequestContext returns a context-typed variant
// of the ingestion call, mainly so tests can build the spec without
// going through HTTP. Lets the integration tests for the wider
// daemon (where the request context carries the user identity)
// drive the ingester programmatically.
func (a *API) IngestByReferenceRequestContext(ctx context.Context, req IngestByReferenceRequest, actingUser string) (*Tarball, error) {
	spec := IngestSpec{
		CondorVersion:  req.CondorVersion,
		OSID:           req.OSID,
		OSVersionID:    req.OSVersionID,
		Arch:           req.Arch,
		Variant:        req.Variant,
		FilenameHint:   req.FilenameHint,
		ExpectedSha256: req.ExpectedSha256,
		AddedBy:        actingUser,
	}
	switch {
	case req.URL != "":
		return a.Ingester.IngestFromURL(ctx, req.URL, spec)
	case req.Path != "":
		return a.Ingester.IngestFromPath(ctx, req.Path, spec)
	default:
		return nil, errors.New("specify either url or path")
	}
}
