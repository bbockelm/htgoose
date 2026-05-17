package factory

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/bbockelm/htgoose/internal/auth"
	"github.com/bbockelm/htgoose/internal/factory/tarballs"
)

// API hosts the factory HTTP endpoints. It is mounted by the daemon
// at /api/v1/factory. Operator endpoints (targets, listing clients,
// approving device codes) require an authenticated admin user — the
// daemon's middleware already attaches one to ctx; we just check the
// role. Agent endpoints (register, activate, heartbeat) are gated by
// Bearer API keys instead and use a separate sub-router.
type API struct {
	Factory *Factory

	// Archive is the optional glidein-log archive subsystem. When
	// non-nil its routes are mounted under /archive. Built and
	// supplied by the daemon; the factory itself is unaware of the
	// archive subpackage's internals.
	Archive http.Handler

	// CondorTarballInfo is the read-only "what tarball is the
	// daemon serving?" endpoint, mounted at /condor-tarball.
	// Supplied by the daemon (it knows externalURL and the
	// configured path); the factory only routes.
	CondorTarballInfo http.Handler

	// CustomizationBundleInfo is the parallel endpoint for the
	// optional customization tarball, mounted at
	// /customization-bundle. Same shape as CondorTarballInfo.
	CustomizationBundleInfo http.Handler

	// CustomizationBundles is the operator-facing CRUD surface for
	// the customization-bundle library (list, upload, clone, delete
	// + active singleton). Mounted at /customization-bundles when
	// non-nil. Built and supplied by the daemon, which owns the
	// store + storage roots.
	CustomizationBundles *BundleAPI

	// UserPoolMinter is the daemon-supplied callback the
	// submit-glidein handler invokes when the request body lacks
	// user-pool credentials. Returns (token, collector,
	// trust_domain) for a freshly-minted, per-glidein IDTOKEN.
	// Nil → callers must supply the credentials inline.
	UserPoolMinter func(ctx context.Context, entryName string) (token, collector, trustDomain string, err error)

	// CustomizationBundleDefaults resolves the frontend-wide
	// customization bundle URL + sha256 from the daemon's
	// configuration. The submit-glidein handler invokes this
	// only when the request body doesn't override the pair.
	// Returns ("", "", nil) when no bundle is configured, in
	// which case the glidein skips the customization step.
	CustomizationBundleDefaults func(ctx context.Context) (url, sha256 string, err error)

	// TarballCatalog is the optional per-platform tarball selector
	// + admin CRUD surface (internal/factory/tarballs). When set,
	// the factory mounts admin CRUD under /condor-tarballs/* and
	// the agent's /select endpoint under /condor-tarballs/select.
	// Nil disables the catalog endpoints; the legacy single-tarball
	// path (HTGOOSE_FACTORY_CONDOR_TARBALL) keeps working.
	TarballCatalog *tarballs.API

	// LegacyCondorTarballDefaults returns the (url, sha256) pair
	// the submit-glidein handler stamps into a task payload when
	// neither the request body nor the per-platform catalog
	// answered. Mirrors the customization-bundle resolver but
	// scoped to the legacy HTGOOSE_FACTORY_CONDOR_TARBALL knob.
	// Returns ("", "", nil) when the legacy knob isn't set; the
	// submit handler then returns 400 with a "no tarball available
	// for this platform" message.
	LegacyCondorTarballDefaults func(ctx context.Context) (url, sha256 string, err error)
}

// Routes returns the chi router mounted at /factory.
func (a *API) Routes() chi.Router {
	r := chi.NewRouter()

	// --- agent-facing (no session auth; bearer API key on heartbeat/probe) ---
	r.Post("/clients/register", a.handleRegister)
	r.Post("/clients/activate", a.handleActivate)
	r.Post("/clients/{id}/heartbeat", a.handleHeartbeat)
	r.Post("/clients/{id}/probe", a.handleProbeReport)
	r.Post("/clients/{id}/tasks/next", a.handleTaskNext)
	r.Post("/tasks/{id}/result", a.handleTaskResult)
	r.Post("/tasks/{id}/progress", a.handleTaskProgress)

	// --- operator-facing (require admin role) ---
	r.Route("/targets", func(r chi.Router) {
		r.Use(requireAdmin)
		r.Get("/", a.listTargets)
		r.Post("/", a.createTarget)
		r.Get("/{id}", a.getTarget)
		r.Put("/{id}", a.updateTarget)
		r.Delete("/{id}", a.deleteTarget)
		r.Post("/{id}/credentials", a.putCredential)
		r.Get("/{id}/credentials", a.listCredentials)
		r.Delete("/{id}/credentials/{kind}", a.deleteCredential)
		r.Post("/{id}/bootstrap-snippet", a.bootstrapSnippet)
		r.Post("/{id}/dial", a.dialTarget)
		r.Get("/{id}/dial/events", a.dialEvents)
		r.Post("/{id}/dial/answer", a.dialAnswer)
		r.Get("/{id}/probe-report", a.getProbeReport)
		r.Post("/{id}/run-probe", a.runProbe)
		r.Get("/{id}/shapes", a.listShapes)
		r.Post("/{id}/shapes", a.createShape)
		r.Put("/{id}/shapes/{shapeID}", a.updateShape)
		r.Delete("/{id}/shapes/{shapeID}", a.deleteShape)
		r.Post("/{id}/shapes/{shapeID}/test", a.startShapeTest)
	})
	r.With(requireAdmin).Get("/tasks/{id}", a.getTask)
	r.Route("/glideins", func(r chi.Router) {
		r.Use(requireAdmin)
		r.Get("/", a.listGlideins)
		r.Post("/submit", a.handleSubmitGlidein)
		r.Get("/{id}", a.getGlidein)
	})
	r.Route("/clients", func(r chi.Router) {
		r.With(requireAdmin).Get("/", a.listClients)
		r.With(requireAdmin).Get("/{id}", a.getClient)
		r.With(requireAdmin).Delete("/{id}", a.deleteClient)
	})
	r.Route("/device-codes", func(r chi.Router) {
		r.Use(requireAdmin)
		r.Get("/{code}", a.getDeviceCode)
		r.Post("/{code}/approve", a.approveDeviceCode)
	})

	// Ambient credentials available to the factory daemon.
	r.With(requireAdmin).Get("/ssh-agent/keys", a.listSSHAgentKeys)

	if a.Archive != nil {
		r.Mount("/archive", a.Archive)
	}
	if a.CondorTarballInfo != nil {
		r.With(requireAdmin).Method(http.MethodGet, "/condor-tarball",
			a.CondorTarballInfo)
	}
	if a.CustomizationBundleInfo != nil {
		r.With(requireAdmin).Method(http.MethodGet, "/customization-bundle",
			a.CustomizationBundleInfo)
	}
	if a.CustomizationBundles != nil {
		r.With(requireAdmin).Mount("/customization-bundles",
			a.CustomizationBundles.Routes())
	}

	if a.TarballCatalog != nil {
		// Admin CRUD: list / ingest by URL or path / upload bytes /
		// delete. Same admin gate the rest of /targets uses.
		r.With(requireAdmin).Mount("/condor-tarballs",
			a.TarballCatalog.AdminRoutes())
		// Agent selection endpoint. The agent authenticates with
		// its bearer API key; we wrap the route in the same key
		// check the per-client task endpoints use rather than the
		// session-based admin gate.
		r.With(a.requireAgentAPIKey).Mount("/condor-tarballs/agent",
			a.TarballCatalog.AgentRoutes())
	}

	return r
}

// requireAgentAPIKey gates a route on a valid factory API key in
// the Authorization: Bearer header. Used for endpoints the remote
// agent reaches (tarball /select today; could be reused by future
// agent-only endpoints). Different code path from requireAdmin's
// session check because the agent has no browser session — it
// holds an API key it received at register time.
func (a *API) requireAgentAPIKey(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := BearerFromRequest(r)
		if _, err := a.Factory.VerifyAPIKey(r.Context(), key); err != nil {
			writeError(w, http.StatusUnauthorized, "invalid api key")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- helpers ----------------------------------------------------------

// RequireAdmin is the factory's "operator role required" middleware,
// exported so sibling subpackages (archive, …) can mount their own
// routes with the same gate without re-implementing the role check.
func RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, roles := auth.UserFrom(r.Context())
		if u == nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		for _, role := range roles {
			if role == auth.RoleAdmin {
				next.ServeHTTP(w, r)
				return
			}
		}
		writeError(w, http.StatusForbidden, "admin role required")
	})
}

// requireAdmin remains as the in-package alias for existing callers;
// keeping the lowercase name avoids touching every Route() Use() call
// to read RequireAdmin instead.
func requireAdmin(next http.Handler) http.Handler { return RequireAdmin(next) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// ---- agent endpoints --------------------------------------------------

type registerRequest struct {
	BootstrapToken string         `json:"bootstrap_token,omitempty"`
	TargetID       string         `json:"target_id,omitempty"`
	Platform       PlatformReport `json:"platform"`
}

// PlatformReport mirrors agent.PlatformReport. Duplicated to avoid a
// circular import (the agent package imports nothing from factory).
type PlatformReport struct {
	User     string `json:"user"`
	Host     string `json:"host"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	Version  string `json:"version"`
	Checksum string `json:"checksum"`

	// Tarball-selector inputs — see agent.PlatformReport for
	// semantics. Optional on the wire (older agents won't send
	// them); the selector falls back to OS-agnostic builds when
	// the fields are absent.
	KernelArch       string `json:"kernel_arch,omitempty"`
	DistroID         string `json:"distro_id,omitempty"`
	DistroVersionID  string `json:"distro_version_id,omitempty"`
	DistroPrettyName string `json:"distro_pretty_name,omitempty"`
}

type registerResponse struct {
	ClientID        string `json:"client_id"`
	APIKey          string `json:"api_key,omitempty"`
	DeviceCode      string `json:"device_code,omitempty"`
	UserCode        string `json:"user_code,omitempty"`
	VerificationURI string `json:"verification_uri,omitempty"`
}

func (a *API) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	ctx := r.Context()

	// Path A: bootstrap token (SSH-mode, factory dialed us).
	if req.BootstrapToken != "" {
		entry, err := a.Factory.bootstrap.Consume(req.BootstrapToken)
		if err != nil {
			writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		client, err := a.Factory.Store.GetClient(ctx, entry.ClientID)
		if err != nil {
			writeError(w, http.StatusBadRequest, "unknown client: "+err.Error())
			return
		}
		_ = a.Factory.Store.MarkClientPlatform(ctx, client.ID, ClientPlatform{
			User: req.Platform.User, Host: req.Platform.Host,
			OS: req.Platform.OS, Arch: req.Platform.Arch,
			Version: req.Platform.Version, Checksum: req.Platform.Checksum,
		})
		apiKey := MintAPIKey()
		if err := a.Factory.Store.SetClientAPIKey(ctx, client.ID, apiKey); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, registerResponse{
			ClientID: client.ID,
			APIKey:   apiKey,
		})
		return
	}

	// Path B: manual / device-code (agent was hand-launched).
	// Create a fresh client and issue a device code.
	c := &RemoteClient{
		Mode:          TargetModeManual,
		Status:        ClientStatusPending,
		Name:          req.Platform.Host,
		RemoteUser:    req.Platform.User,
		RemoteHost:    req.Platform.Host,
		RemoteOS:      req.Platform.OS,
		RemoteArch:    req.Platform.Arch,
		AgentVersion:  req.Platform.Version,
		AgentChecksum: req.Platform.Checksum,
	}
	if req.TargetID != "" {
		v := req.TargetID
		c.TargetID = &v
	}
	if err := a.Factory.Store.CreateClient(ctx, c); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	dc, err := a.Factory.Store.IssueDeviceCode(ctx, c.ID, 15*time.Minute)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	verify := strings.TrimRight(a.Factory.ExternalURL, "/") + "/clients/activate?user_code=" +
		url.QueryEscape(dc.UserCode)
	writeJSON(w, http.StatusOK, registerResponse{
		ClientID:        c.ID,
		DeviceCode:      dc.DeviceCode,
		UserCode:        dc.UserCode,
		VerificationURI: verify,
	})
}

type activateRequest struct {
	DeviceCode string `json:"device_code"`
}
type activateResponse struct {
	Status string `json:"status"`
	APIKey string `json:"api_key,omitempty"`
}

func (a *API) handleActivate(w http.ResponseWriter, r *http.Request) {
	var req activateRequest
	if err := readJSON(r, &req); err != nil || req.DeviceCode == "" {
		writeError(w, http.StatusBadRequest, "device_code required")
		return
	}
	ctx := r.Context()
	dc, err := a.Factory.Store.GetDeviceCode(ctx, req.DeviceCode)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "unknown device code")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if time.Now().After(dc.ExpiresAt) {
		writeJSON(w, http.StatusOK, activateResponse{Status: "denied"})
		return
	}
	switch dc.Status {
	case DeviceStatusPending:
		writeJSON(w, http.StatusOK, activateResponse{Status: "pending"})
		return
	case DeviceStatusDenied:
		writeJSON(w, http.StatusOK, activateResponse{Status: "denied"})
		return
	case DeviceStatusConsumed:
		writeJSON(w, http.StatusOK, activateResponse{Status: "denied"}) // already used
		return
	case DeviceStatusApproved:
		// fall through to consume.
	}

	consumed, err := a.Factory.Store.ConsumeDeviceCode(ctx, req.DeviceCode)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// If the operator assigned a target during approval, bind it.
	if consumed.TargetID != nil {
		_ = a.Factory.Store.SetClientTarget(ctx, consumed.ClientID, *consumed.TargetID)
	}
	apiKey := MintAPIKey()
	if err := a.Factory.Store.SetClientAPIKey(ctx, consumed.ClientID, apiKey); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, activateResponse{Status: "consumed", APIKey: apiKey})
}

type heartbeatRequest struct {
	Status       string `json:"status,omitempty"`
	StatusDetail string `json:"status_detail,omitempty"`
}

func (a *API) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	key := BearerFromRequest(r)
	client, err := a.Factory.VerifyAPIKey(r.Context(), key)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid api key")
		return
	}
	id := chi.URLParam(r, "id")
	if id != client.ID {
		writeError(w, http.StatusForbidden, "api key does not match client id")
		return
	}
	var hb heartbeatRequest
	if err := readJSON(r, &hb); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if err := a.Factory.Store.HeartbeatClient(r.Context(), id, hb.Status, hb.StatusDetail); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ---- operator endpoints -----------------------------------------------

func (a *API) listTargets(w http.ResponseWriter, r *http.Request) {
	out, err := a.Factory.Store.ListTargets(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": out})
}

func (a *API) createTarget(w http.ResponseWriter, r *http.Request) {
	var t Target
	if err := readJSON(r, &t); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if t.Name == "" {
		writeError(w, http.StatusBadRequest, "name required")
		return
	}
	if t.Mode == "" {
		t.Mode = TargetModeManual
	}
	u, _ := auth.UserFrom(r.Context())
	if u != nil {
		uid := u.ID
		t.CreatorID = &uid
	}
	if err := a.Factory.Store.CreateTarget(r.Context(), &t); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

func (a *API) getTarget(w http.ResponseWriter, r *http.Request) {
	t, err := a.Factory.Store.GetTarget(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "target not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	kinds, _ := a.Factory.Store.ListCredentialKinds(r.Context(), t.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"target":           t,
		"credential_kinds": kinds,
	})
}

func (a *API) updateTarget(w http.ResponseWriter, r *http.Request) {
	var t Target
	if err := readJSON(r, &t); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	t.ID = chi.URLParam(r, "id")
	if err := a.Factory.Store.UpdateTarget(r.Context(), &t); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "target not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (a *API) deleteTarget(w http.ResponseWriter, r *http.Request) {
	if err := a.Factory.Store.DeleteTarget(r.Context(), chi.URLParam(r, "id")); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "target not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type credBody struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

func (a *API) putCredential(w http.ResponseWriter, r *http.Request) {
	var body credBody
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	switch body.Kind {
	case CredKindPrivateKey, CredKindKeyPassphrase, CredKindPassword:
	default:
		writeError(w, http.StatusBadRequest, "invalid kind")
		return
	}
	if body.Value == "" {
		writeError(w, http.StatusBadRequest, "value required")
		return
	}
	if err := a.Factory.Store.PutCredential(r.Context(),
		chi.URLParam(r, "id"), body.Kind, []byte(body.Value)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) listCredentials(w http.ResponseWriter, r *http.Request) {
	kinds, err := a.Factory.Store.ListCredentialKinds(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"kinds": kinds})
}

func (a *API) deleteCredential(w http.ResponseWriter, r *http.Request) {
	if err := a.Factory.Store.DeleteCredential(r.Context(),
		chi.URLParam(r, "id"), chi.URLParam(r, "kind")); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// dialTarget kicks off an SSH dial for an ssh-mode target. The work
// runs in the background; the response carries the placeholder
// client_id so the UI can poll its status.
func (a *API) dialTarget(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	// Find the placeholder client up-front so we can return its id
	// even before the dial succeeds.
	client, err := a.Factory.Store.ClientForSSHTarget(r.Context(), id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "no ssh-mode client for that target")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Reset stale state so a re-dial doesn't show last run's error.
	_ = a.Factory.Store.HeartbeatClient(r.Context(), client.ID, ClientStatusPending, "{}")

	// Factory.Dial registers the session synchronously and kicks off
	// the actual work in its own goroutine. By the time we return 202
	// the SSE endpoint will find the session — no race with the UI.
	a.Factory.Dial(id)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"client_id": client.ID,
		"status":    "dialing",
	})
}

// handleProbeReport accepts the agent's startup probe report and
// stores it on the target's row. Bearer-key gated, matched against
// the client_id in the URL.
func (a *API) handleProbeReport(w http.ResponseWriter, r *http.Request) {
	key := BearerFromRequest(r)
	client, err := a.Factory.VerifyAPIKey(r.Context(), key)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid api key")
		return
	}
	if chi.URLParam(r, "id") != client.ID {
		writeError(w, http.StatusForbidden, "api key does not match client id")
		return
	}
	if client.TargetID == nil || *client.TargetID == "" {
		writeError(w, http.StatusBadRequest, "client is not bound to a target")
		return
	}
	// Read the body verbatim — the JSON shape is opaque to the store
	// (the agent owns the schema; UI/operators read it back as-is).
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	if !json.Valid(body) {
		writeError(w, http.StatusBadRequest, "report is not valid JSON")
		return
	}
	if err := a.Factory.Store.SetProbeReport(r.Context(), *client.TargetID, string(body)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// getProbeReport returns the latest probe report for a target.
func (a *API) getProbeReport(w http.ResponseWriter, r *http.Request) {
	t, err := a.Factory.Store.GetTarget(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "target not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Decode and re-emit so the caller gets the structured report
	// rather than a stringly-quoted JSON blob.
	var report any
	if t.LastProbeReport != "" {
		_ = json.Unmarshal([]byte(t.LastProbeReport), &report)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"report":  report,
		"updated": t.LastProbeAt,
	})
}

// runProbe enqueues a run_probe task for the active client bound
// to the target. The agent's per-kind worker pool claims it within
// one poll interval, runs the probe registry, and POSTs the
// refreshed report through the same /clients/{id}/probe path used
// at startup. The UI's existing probe-report viewer picks up the
// new report on its next SWR refresh.
//
// We deliberately don't block until the report lands: operators
// who want progress can watch GET /tasks/{id}, and the probe
// report panel polls. Returns 202 + task id.
func (a *API) runProbe(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	if _, err := a.Factory.Store.GetTarget(r.Context(), targetID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "target not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	client, err := a.Factory.Store.ClientForTarget(r.Context(), targetID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusBadRequest,
				"no remote-agent client is bound to this target; "+
					"dial (SSH-mode) or run the bootstrap snippet "+
					"(manual-mode) and try again")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Allow enqueuing even when the client is offline: when the
	// agent reconnects it'll claim the pending task. We only block
	// when the client row says it failed to set up auth — in that
	// case the task would never be claimed.
	if client.Status == ClientStatusError {
		writeError(w, http.StatusConflict,
			"client is in error state; reset it before requesting probes")
		return
	}
	task := &Task{
		ClientID: client.ID,
		Kind:     TaskKindRunProbe,
		Payload:  "{}",
	}
	if err := a.Factory.Store.CreateTask(r.Context(), task); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, task)
}

// ---- target shapes -----------------------------------------------------

func (a *API) listShapes(w http.ResponseWriter, r *http.Request) {
	shapes, err := a.Factory.Store.ListShapes(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"shapes": shapes})
}

func (a *API) createShape(w http.ResponseWriter, r *http.Request) {
	var sh TargetShape
	if err := readJSON(r, &sh); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	sh.TargetID = chi.URLParam(r, "id")
	if sh.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if err := a.Factory.Store.CreateShape(r.Context(), &sh); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, sh)
}

func (a *API) updateShape(w http.ResponseWriter, r *http.Request) {
	var sh TargetShape
	if err := readJSON(r, &sh); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	sh.ID = chi.URLParam(r, "shapeID")
	sh.TargetID = chi.URLParam(r, "id")
	if err := a.Factory.Store.UpdateShape(r.Context(), &sh); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "shape not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sh)
}

func (a *API) deleteShape(w http.ResponseWriter, r *http.Request) {
	if err := a.Factory.Store.DeleteShape(r.Context(), chi.URLParam(r, "shapeID")); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "shape not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- tasks ------------------------------------------------------------

// startShapeTest enqueues a submit_test task for the ssh-mode client
// bound to the target. The agent's task-poll loop will claim it
// within one poll interval. Returns the task id; the UI polls
// GET /tasks/{id} for the live result.
func (a *API) startShapeTest(w http.ResponseWriter, r *http.Request) {
	targetID := chi.URLParam(r, "id")
	shapeID := chi.URLParam(r, "shapeID")
	sh, err := a.Factory.Store.GetShape(r.Context(), shapeID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "shape not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sh.TargetID != targetID {
		writeError(w, http.StatusBadRequest, "shape does not belong to that target")
		return
	}
	client, err := a.Factory.Store.ClientForSSHTarget(r.Context(), targetID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "no ssh-mode client for that target: "+err.Error())
		return
	}
	if client.Status != ClientStatusOnline {
		writeError(w, http.StatusConflict,
			"client is "+client.Status+"; dial the target first")
		return
	}

	// Parse submit_args (JSON array) — invalid JSON degrades to []
	// rather than failing the API call; the operator can fix the
	// shape and re-test.
	var submitArgs []string
	_ = json.Unmarshal([]byte(sh.SubmitArgs), &submitArgs)

	payload := map[string]any{
		"shape_id":              sh.ID,
		"shape_name":            sh.Name,
		"batch_system":          sh.BatchSystem,
		"submit_command":        sh.SubmitCommand,
		"queue":                 sh.Queue,
		"account":               sh.Account,
		"cpus":                  sh.CPUs,
		"memory_mb":             sh.MemoryMB,
		"walltime_seconds":      sh.WalltimeSeconds,
		"working_dir":           sh.WorkingDir,
		"submit_args":           submitArgs,
		"poll_interval_seconds": 3,
		"timeout_seconds":       300,
	}
	body, _ := json.Marshal(payload)
	task := &Task{
		ClientID: client.ID,
		Kind:     TaskKindSubmitTest,
		Payload:  string(body),
	}
	if err := a.Factory.Store.CreateTask(r.Context(), task); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, task)
}

func (a *API) getTask(w http.ResponseWriter, r *http.Request) {
	t, err := a.Factory.Store.GetTask(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "task not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, t)
}

// listGlideins surfaces the glidein_lifecycles table. Operator UI uses
// it to follow glideins through "submitted → running → completed →
// archived" without having to dig into factory_tasks. Filters:
//   * ?state=running|completed|held|removed|archived|failed|abandoned
//   * ?group_id=
//   * ?entry_id=
//   * ?limit= (default 100; capped server-side by the per-listing
//             helpers to keep a sloppy URL from sweeping the table).
//
// At most one of state / group_id / entry_id may be set. When none
// is supplied we return the most recent rows globally.
func (a *API) listGlideins(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 0
	if v := q.Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	state := q.Get("state")
	groupID := q.Get("group_id")
	entryID := q.Get("entry_id")

	scopes := 0
	if state != "" {
		scopes++
	}
	if groupID != "" {
		scopes++
	}
	if entryID != "" {
		scopes++
	}
	if scopes > 1 {
		writeError(w, http.StatusBadRequest,
			"at most one of state, group_id, or entry_id may be set")
		return
	}

	ctx := r.Context()
	var (
		rows []*GlideinLifecycle
		err  error
	)
	switch {
	case state != "":
		rows, err = a.Factory.Store.ListGlideinLifecyclesByState(ctx, state, limit)
	case groupID != "":
		rows, err = a.Factory.Store.ListGlideinLifecyclesByGroup(ctx, groupID, limit)
	case entryID != "":
		rows, err = a.Factory.Store.ListGlideinLifecyclesByEntry(ctx, entryID, limit)
	default:
		rows, err = a.Factory.Store.ListGlideinLifecycles(ctx, limit)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rows == nil {
		rows = []*GlideinLifecycle{}
	}
	writeJSON(w, http.StatusOK, rows)
}

// getGlidein returns a single glidein_lifecycles row by id. Useful for
// the UI's detail panel; 404 when the id is unknown.
func (a *API) getGlidein(w http.ResponseWriter, r *http.Request) {
	p, err := a.Factory.Store.GetGlideinLifecycle(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "glidein not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// submitGlideinRequest is the operator-side schema for an ad-hoc
// "submit one glidein now" button. The factory turns this into a
// submit_glidein task, the same kind the (future) control loop
// produces.
//
// User-pool credentials and the site-pool IDTOKEN are carried in
// the request body because today neither set is persisted: groups
// don't store user-pool config, and targets don't have a
// per-target IDTOKEN credential kind. The follow-up that fixes
// either turns this form into a 2-dropdown affair; until then the
// operator pastes the bits and the UI's localStorage prefills
// them.
type submitGlideinRequest struct {
	TargetID string `json:"target_id"`
	ShapeID  string `json:"shape_id"`

	// Attribution — purely for the lifecycle / archive tagging.
	GroupID   string `json:"group_id,omitempty"`
	GroupName string `json:"group_name,omitempty"`

	// Site (where the glidein runs as a batch job).
	SitePoolTrustDomain string `json:"site_pool_trust_domain,omitempty"`
	SitePoolToken       string `json:"site_pool_token"`

	// User pool (where the glidein advertises back).
	UserPoolCollector   string `json:"user_pool_collector"`
	UserPoolTrustDomain string `json:"user_pool_trust_domain,omitempty"`
	UserPoolToken       string `json:"user_pool_token"`

	// Tarball the pilot grabs at runtime. When empty, the daemon
	// resolves a tarball using the per-platform catalog (via
	// Platform below) and falls back to the legacy single-tarball
	// default. Operators can still hand-pin a URL+sha here for
	// debugging or one-off cross-arch experiments.
	CondorTarball       string `json:"condor_tarball,omitempty"`
	CondorTarballSha256 string `json:"condor_tarball_sha256,omitempty"`

	// Platform describes the worker the glidein will run on. Used
	// by the daemon-side catalog selector when CondorTarball is
	// empty. The UI typically pre-fills this from the target's
	// remote-client row (RemoteOS, RemoteArch) so the operator
	// doesn't have to type. Empty Platform → daemon uses the
	// legacy single-tarball default.
	Platform tarballs.Platform `json:"platform"`

	// Optional customization bundle the pilot fetches alongside
	// the condor tarball. Both fields are optional; when blank,
	// the daemon falls back to the configured
	// HTGOOSE_FACTORY_CUSTOMIZATION_BUNDLE (and looks up the
	// matching sha via the same /dl/customization metadata
	// endpoint the UI uses). Operators can override per-submission
	// when they want to test a new bundle without flipping the
	// daemon-wide default.
	CustomizationBundle       string `json:"customization_bundle,omitempty"`
	CustomizationBundleSha256 string `json:"customization_bundle_sha256,omitempty"`

	// Optional overrides for what the lifecycle row + scrollback
	// will show.
	ResourceName string `json:"resource_name,omitempty"`
	GlideinSite  string `json:"glidein_site,omitempty"`
}

// handleSubmitGlidein turns one operator-supplied
// (target, shape, group, creds, tarball) bundle into a submit_glidein
// task. Mirrors startShapeTest's "find ssh-client, build payload,
// enqueue, 202" shape — but the payload schema is the one
// action_submit_glidein.go consumes (site_pool_*, user_pool_*,
// resource_name, condor_tarball, …) rather than submit_test's
// SLURM-shaped one.
//
// Once enqueued, the agent will claim and run it; the existing
// PilotResultHook mints a glidein_lifecycles row from the agent's
// reply, and the operator UI's Glideins table picks it up on the
// next auto-refresh.
func (a *API) handleSubmitGlidein(w http.ResponseWriter, r *http.Request) {
	var req submitGlideinRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if req.TargetID == "" {
		writeError(w, http.StatusBadRequest, "target_id is required")
		return
	}
	if req.ShapeID == "" {
		writeError(w, http.StatusBadRequest, "shape_id is required")
		return
	}
	// site_pool_token is optional: the agent falls back to FS auth
	// against the local schedd when blank, which is the right answer
	// for ssh-mode targets that run on the schedd host.
	//
	// user-pool credentials: if the request didn't supply them, ask
	// the configured minter (the daemon's UserPoolStore-backed
	// callback) for a freshly-signed IDTOKEN scoped to this shape.
	// That's the production path; only legacy / external callers
	// pass user_pool_* inline.
	if (req.UserPoolToken == "" || req.UserPoolCollector == "") && a.UserPoolMinter == nil {
		writeError(w, http.StatusBadRequest,
			"user_pool_collector and user_pool_token are required (no user-pool minter configured on this daemon)")
		return
	}
	ctx := r.Context()
	// Resolve the condor tarball: explicit override > per-platform
	// catalog match > legacy single-tarball default. Each step is
	// optional; we surface a clear error only after all three miss.
	condorTarballURL := req.CondorTarball
	condorTarballSha := req.CondorTarballSha256
	if condorTarballURL == "" && req.Platform.Arch != "" && a.TarballCatalog != nil {
		_, sel, selErr := a.TarballCatalog.SelectFor(ctx, req.Platform)
		if selErr != nil && !errors.Is(selErr, tarballs.ErrNoMatch) {
			writeError(w, http.StatusInternalServerError,
				"select tarball from catalog: "+selErr.Error())
			return
		}
		if sel != nil {
			condorTarballURL = sel.URL
			condorTarballSha = sel.SHA256
		}
	}
	if condorTarballURL == "" && a.LegacyCondorTarballDefaults != nil {
		u, s, derr := a.LegacyCondorTarballDefaults(ctx)
		if derr != nil {
			writeError(w, http.StatusInternalServerError,
				"resolve legacy tarball default: "+derr.Error())
			return
		}
		condorTarballURL = u
		condorTarballSha = s
	}
	if condorTarballURL == "" {
		writeError(w, http.StatusBadRequest,
			"no condor tarball available: supply condor_tarball, populate the catalog, or set HTGOOSE_FACTORY_CONDOR_TARBALL")
		return
	}
	sh, err := a.Factory.Store.GetShape(ctx, req.ShapeID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "shape not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if sh.TargetID != req.TargetID {
		writeError(w, http.StatusBadRequest,
			"shape does not belong to that target")
		return
	}
	// The agent action implements htcondor (Schedd.Submit via
	// QMGMT) and slurm (sbatch + squeue / sacct tracking). Other
	// batch systems are still gated here so the operator gets a
	// clear error rather than a "not implemented" round-trip
	// through the agent.
	switch sh.BatchSystem {
	case "htcondor", "slurm":
		// supported
	default:
		writeError(w, http.StatusBadRequest,
			"submit_glidein supports htcondor and slurm shapes; got "+
				strconv.Quote(sh.BatchSystem))
		return
	}
	client, err := a.Factory.Store.ClientForSSHTarget(ctx, req.TargetID)
	if err != nil {
		writeError(w, http.StatusBadRequest,
			"no ssh-mode client for that target: "+err.Error())
		return
	}
	if client.Status != ClientStatusOnline {
		writeError(w, http.StatusConflict,
			"client is "+client.Status+"; dial the target first")
		return
	}

	// Generate a resource name if the operator left it blank. Short,
	// shape-aware, and uniqueified by 8 hex chars — long enough to
	// avoid collisions between two simultaneous submits, short
	// enough to fit on the operator's screen in the Glideins table.
	resourceName := req.ResourceName
	if resourceName == "" {
		resourceName = "htgoose-glidein-" + sh.Name + "-" + auth.NewUUID()[:8]
	}
	site := req.GlideinSite
	if site == "" {
		site = sh.Name
	}

	// Mint a fresh per-glidein IDTOKEN when the request didn't
	// carry one. The minter loads the frontend-wide signing key,
	// stamps subject = "<entry>@<trust_domain>" with a unique JTI,
	// and returns the token + collector + trust_domain to stuff
	// into the action payload. The plaintext token never leaves
	// the request scope: after the agent claims the task it lives
	// on the agent's stack until cedar drops it post-handshake.
	userCollector := req.UserPoolCollector
	userToken := req.UserPoolToken
	userTrustDomain := req.UserPoolTrustDomain
	if (userCollector == "" || userToken == "") && a.UserPoolMinter != nil {
		tok, coll, td, mintErr := a.UserPoolMinter(ctx, sh.Name)
		if mintErr != nil {
			writeError(w, http.StatusInternalServerError,
				"mint user-pool token: "+mintErr.Error())
			return
		}
		userToken = tok
		if userCollector == "" {
			userCollector = coll
		}
		if userTrustDomain == "" {
			userTrustDomain = td
		}
	}

	// Resolve customization defaults when the request didn't carry
	// an override. Operators who configure
	// HTGOOSE_FACTORY_CUSTOMIZATION_BUNDLE get every glidein
	// customized without explicit form fields; per-submission
	// overrides remain possible (e.g. testing a candidate bundle).
	customizationURL := req.CustomizationBundle
	customizationSha := req.CustomizationBundleSha256
	if customizationURL == "" && a.CustomizationBundleDefaults != nil {
		u, s, derr := a.CustomizationBundleDefaults(ctx)
		if derr != nil {
			writeError(w, http.StatusInternalServerError,
				"resolve customization bundle defaults: "+derr.Error())
			return
		}
		customizationURL = u
		customizationSha = s
	}

	payload := map[string]any{
		"batch_system":           sh.BatchSystem,
		"site_pool_token":        req.SitePoolToken,
		"site_pool_trust_domain": req.SitePoolTrustDomain,

		"user_pool_collector":    userCollector,
		"user_pool_trust_domain": userTrustDomain,
		"user_pool_token":        userToken,

		"glidein_site":          site,
		"glidein_resource_name": resourceName,
		"group_id":              req.GroupID,
		"group_name":            req.GroupName,
		"entry_id":              sh.ID,
		"entry_name":            sh.Name,

		"condor_tarball":        condorTarballURL,
		"condor_tarball_sha256": condorTarballSha,

		"customization_bundle":        customizationURL,
		"customization_bundle_sha256": customizationSha,

		"cpus":             sh.CPUs,
		"memory_mb":        sh.MemoryMB,
		"disk_mb":          sh.DiskMB,
		"walltime_seconds": sh.WalltimeSeconds,

		"poll_interval_seconds": 3,
		"timeout_seconds":       300,
	}
	// SLURM-specific knobs from the shape. The agent ignores
	// these on the htcondor path; we stamp them unconditionally
	// for the slurm path so the payload schema doesn't need a
	// per-batch-system switch here.
	if sh.BatchSystem == "slurm" {
		payload["slurm_partition"] = sh.Queue
		payload["slurm_account"] = sh.Account
		// shape.submit_args is a JSON array — reuse it as
		// per-shape `#SBATCH` lines (`--qos=long`,
		// `--constraint=haswell`, …). Invalid JSON degrades to
		// empty, same as the submit_test path; the operator
		// fixes the shape and re-submits.
		var extra []string
		_ = json.Unmarshal([]byte(sh.SubmitArgs), &extra)
		if len(extra) > 0 {
			payload["slurm_extra_sbatch"] = extra
		}
		// slurm_controller_id stays empty; the agent falls back
		// to "slurmctld" which is the right answer for the
		// single-cluster site we expect operators to start with.
	}
	body, _ := json.Marshal(payload)
	task := &Task{
		ClientID: client.ID,
		Kind:     TaskKindSubmitGlidein,
		Payload:  string(body),
	}
	if err := a.Factory.Store.CreateTask(ctx, task); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, task)
}

// handleTaskNext is the agent's pull endpoint: atomically claim the
// oldest pending task for this client and return it. 204 when there
// are no pending tasks.
func (a *API) handleTaskNext(w http.ResponseWriter, r *http.Request) {
	key := BearerFromRequest(r)
	client, err := a.Factory.VerifyAPIKey(r.Context(), key)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid api key")
		return
	}
	if chi.URLParam(r, "id") != client.ID {
		writeError(w, http.StatusForbidden, "api key does not match client id")
		return
	}
	// Optional ?kind= filter so the agent's per-kind worker pool can
	// claim only the kinds its workers know how to handle without
	// blocking a slow submit_glidein worker on an unrelated probe task.
	kind := r.URL.Query().Get("kind")
	t, err := a.Factory.Store.ClaimNextTaskOfKind(r.Context(), client.ID, kind)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, t)
}

// handleTaskResult records the agent-posted result on a claimed task.
// We don't bind the task to its client_id at this endpoint because
// the bearer is the per-client API key already — looking up the task
// and verifying its client_id matches the bearer's client is enough.
func (a *API) handleTaskResult(w http.ResponseWriter, r *http.Request) {
	key := BearerFromRequest(r)
	client, err := a.Factory.VerifyAPIKey(r.Context(), key)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid api key")
		return
	}
	t, err := a.Factory.Store.GetTask(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "task not found")
		return
	}
	if t.ClientID != client.ID {
		writeError(w, http.StatusForbidden, "task belongs to another client")
		return
	}
	var body struct {
		OK    bool   `json:"ok"`
		Error string `json:"error,omitempty"`
		Data  any    `json:"data,omitempty"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	resultJSON, _ := json.Marshal(map[string]any{
		"ok":    body.OK,
		"error": body.Error,
		"data":  body.Data,
	})
	status := TaskStatusDone
	if !body.OK {
		status = TaskStatusFailed
	}
	if err := a.Factory.Store.FinishTask(r.Context(), t.ID, status, string(resultJSON), body.Error); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Per-kind post-processing. We deliberately *don't* fail the
	// result POST when the hook errors: the task itself is done from
	// the agent's perspective; the hook does async bookkeeping
	// (creating glidein lifecycle rows, etc.). Failures log and move
	// on so a botched hook doesn't strand the agent waiting for a
	// success ack.
	if hook := a.Factory.PostTaskHook; hook != nil {
		hook(r.Context(), t, body.OK, resultJSON)
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleTaskProgress is the agent's "I'm not done yet, but here's
// where I am" endpoint. The body has the same {ok, error, data}
// shape as the final result; we overwrite the task's result column
// without touching its status, so the UI's poll loop reads the
// running task and renders a state log that grows over the
// lifetime of the run instead of staying empty until completion.
//
// We accept progress on pending tasks too (defensive — a task can
// in theory be claimed and report before the claim record races to
// disk). Terminal tasks are protected from late writes by the
// IN (pending, claimed) guard in UpdateTaskProgress.
func (a *API) handleTaskProgress(w http.ResponseWriter, r *http.Request) {
	key := BearerFromRequest(r)
	client, err := a.Factory.VerifyAPIKey(r.Context(), key)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid api key")
		return
	}
	t, err := a.Factory.Store.GetTask(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "task not found")
		return
	}
	if t.ClientID != client.ID {
		writeError(w, http.StatusForbidden, "task belongs to another client")
		return
	}
	var body struct {
		OK    bool   `json:"ok"`
		Error string `json:"error,omitempty"`
		Data  any    `json:"data,omitempty"`
	}
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	resultJSON, _ := json.Marshal(map[string]any{
		"ok":    body.OK,
		"error": body.Error,
		"data":  body.Data,
	})
	// Late progress on a terminal task is a no-op — UpdateTaskProgress
	// returns ErrNotFound and we ack with 204 so the agent doesn't
	// loop retrying.
	if err := a.Factory.Store.UpdateTaskProgress(r.Context(), t.ID, string(resultJSON)); err != nil && !errors.Is(err, ErrNotFound) {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// dialEvents is the SSE endpoint that streams DialEvent records for
// an in-flight (or recently-finished) dial. The history is replayed
// first; live events follow until the dial completes or the client
// disconnects.
//
// Frame format: standard `text/event-stream` with each event as a
// JSON object on a single `data:` line.
func (a *API) dialEvents(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	// Defensive: if the SSE subscription arrives just before POST
	// /dial registers the session (e.g. browser-side reordering),
	// poll briefly. EventSource does not retry on 4xx so a hard 404
	// would orphan the subscription permanently.
	var sess *DialSession
	deadline := time.Now().Add(2 * time.Second)
	for {
		sess = a.Factory.DialSessionFor(id)
		if sess != nil || time.Now().After(deadline) {
			break
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
	if sess == nil {
		writeError(w, http.StatusNotFound, "no dial in progress (or recently completed) for that target")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // for nginx proxies
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ch, closer := sess.Subscribe(r.Context())
	defer closer()

	// Heartbeat comments so proxies don't kill an idle stream.
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flusher.Flush()
		case ev, alive := <-ch:
			if !alive {
				_, _ = w.Write([]byte("event: end\ndata: {}\n\n"))
				flusher.Flush()
				return
			}
			payload, _ := json.Marshal(ev)
			if _, err := w.Write([]byte("data: ")); err != nil {
				return
			}
			if _, err := w.Write(payload); err != nil {
				return
			}
			if _, err := w.Write([]byte("\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// dialAnswer routes an operator's keyboard-interactive answer back to
// the dial goroutine. The request body is an AuthResponse — the same
// shape we surface in EventAuthPrompt's Prompt field, with answers
// filled in.
func (a *API) dialAnswer(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	sess := a.Factory.DialSessionFor(id)
	if sess == nil {
		writeError(w, http.StatusNotFound, "no dial in progress for that target")
		return
	}
	var ans AuthResponse
	if err := readJSON(r, &ans); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if !sess.SubmitAnswer(r.Context(), ans) {
		writeError(w, http.StatusConflict, "no prompt is currently awaiting an answer")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// bootstrapSnippet returns a one-line shell snippet the operator
// can paste on a login node to launch the agent. The snippet:
//
//   - detects the remote platform via `uname -s` / `uname -m`
//     (mapped to Go's GOOS/GOARCH so it matches what agentbin
//     ships and what /dl/htgoose?os=&arch= expects),
//   - downloads the matching agent binary from the factory,
//   - runs `htgoose remote-agent --factory-url=… --target-id=…`.
//
// Security note encoded in the snippet's comment line: the snippet
// itself carries no credential. target-id is a routing identifier,
// not a secret. The actual authentication is the device code the
// agent prints to stdout — the operator types it into the htgoose
// UI to approve activation, at which point the factory issues an
// API key that the agent persists locally (never on a CLI).
func (a *API) bootstrapSnippet(w http.ResponseWriter, r *http.Request) {
	t, err := a.Factory.Store.GetTarget(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "target not found")
		return
	}
	base := strings.TrimRight(a.Factory.ExternalURL, "/")

	// Wrap in a subshell so `set -e` and the temp-dir variable
	// don't leak into the operator's interactive shell. Without
	// the parens, pasting this snippet and hitting the agent's
	// usage error would set -e the operator's terminal out from
	// under them.
	//
	// uname -s / -m are passed raw; /dl/htgoose normalises them
	// (Linux → linux, x86_64 → amd64, etc.) server-side before
	// looking up the embedded binary, so the operator's snippet
	// stays a clean one-liner.
	snippet := "" +
		"( set -e; t=$(mktemp -d); " +
		`curl -fsSL "` + base + `/dl/htgoose?os=$(uname -s)&arch=$(uname -m)" -o "$t/htgoose" && ` +
		`chmod +x "$t/htgoose" && ` +
		`"$t/htgoose" remote-agent --factory-url=` + base +
		" --target-id=" + t.ID + " )"

	writeJSON(w, http.StatusOK, map[string]any{
		"snippet": snippet,
		"target":  t,
	})
}

func (a *API) listClients(w http.ResponseWriter, r *http.Request) {
	cs, err := a.Factory.Store.ListClients(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"clients": cs})
}

func (a *API) getClient(w http.ResponseWriter, r *http.Request) {
	c, err := a.Factory.Store.GetClient(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (a *API) deleteClient(w http.ResponseWriter, r *http.Request) {
	if err := a.Factory.Store.DeleteClient(r.Context(), chi.URLParam(r, "id")); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "client not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) getDeviceCode(w http.ResponseWriter, r *http.Request) {
	dc, err := a.Factory.Store.GetDeviceCodeByUser(r.Context(), chi.URLParam(r, "code"))
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device code not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, dc)
}

type approveBody struct {
	TargetID string `json:"target_id,omitempty"`
}

// listSSHAgentKeys returns the keys the configured SSH agent currently
// exposes. The body shape is:
//
//	{ "configured": <bool>, "socket": "...", "keys": [{type,comment,fingerprint},...] }
//
// "configured" reflects whether *any* agent socket was discoverable —
// either via the HTGOOSE_FACTORY_SSH_AGENT_SOCK knob or the daemon's
// SSH_AUTH_SOCK env. When false, the UI hides the "use my SSH agent"
// affordance.
func (a *API) listSSHAgentKeys(w http.ResponseWriter, r *http.Request) {
	sock := a.Factory.AgentSocket()
	resp := map[string]any{
		"configured": sock != "",
		"socket":     sock,
		"keys":       []AgentKey{},
	}
	if sock == "" {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	keys, err := a.Factory.ListAgentKeys(r.Context())
	if err != nil {
		// Don't 500 — the UI wants to render "agent unreachable" inline
		// rather than break the whole target-create form.
		resp["error"] = err.Error()
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp["keys"] = keys
	writeJSON(w, http.StatusOK, resp)
}

func (a *API) approveDeviceCode(w http.ResponseWriter, r *http.Request) {
	var body approveBody
	_ = readJSON(r, &body) // optional
	u, _ := auth.UserFrom(r.Context())
	if u == nil {
		writeError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	if err := a.Factory.Store.ApproveDeviceCode(r.Context(),
		chi.URLParam(r, "code"), u.ID, body.TargetID); err != nil {
		if errors.Is(err, ErrNotFound) {
			writeError(w, http.StatusNotFound, "device code not found or already used")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
