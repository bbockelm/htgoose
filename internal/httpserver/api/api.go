// Package api implements htgoose's JSON HTTP endpoints. Routes are
// mounted under /api/v1/ by the parent server. Handlers all consume
// *http.Request.Context() so the daemon can bound them on shutdown.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/auth"
	"github.com/bbockelm/htgoose/internal/groups"
	"github.com/bbockelm/htgoose/internal/llm"
	"github.com/bbockelm/htgoose/internal/settings"
)

// API holds the dependencies shared by every handler.
type API struct {
	Groups      *groups.Store
	Matcher     *groups.Matcher
	Auth        *auth.Store
	Settings    *settings.Store
	Credentials *groups.CredentialStore   // optional; nil = credential APIs return 503
	UserPool    *groups.UserPoolStore     // optional; nil = user-pool APIs return 503
	Bindings    *groups.EntryBindingStore // optional; nil = entry-binding APIs return 503
	LLM         *llm.Engine               // optional; nil = chat disabled
	Logger      zerolog.Logger
	Version     string
}

// Routes returns a chi.Router with every JSON endpoint wired.
// The parent server's session middleware has already attached
// (user, roles) to ctx for valid cookies; here we layer
// authorization on top:
//
//   - Public (no session needed): /health, /whoami, /me,
//     /features, /invites/peek, /invites/accept. These either
//     reveal nothing sensitive or use the invite token as their
//     own auth.
//
//   - Authenticated reads (any logged-in user): the GET surface
//     of /groups, /settings, /user-pool, /schedds, /factories,
//     /pool/schedds, /chat/info, /chat. Gating reads behind a
//     session means an operator can hand out viewer credentials
//     without exposing pool addresses + signing-key metadata.
//
//   - Admin writes (RoleAdmin only): every POST/PUT/DELETE that
//     mutates server state. RoleUserAdmin does NOT pass — it's
//     a delegation token for the user/group surface, not for
//     site-wide configuration.
//
//   - User-admin surface (RoleAdmin or RoleUserAdmin): /admin/*
//     stays on requireUserAdmin to preserve that delegation.
func (a *API) Routes() chi.Router {
	r := chi.NewRouter()

	// --- public ---------------------------------------------------
	r.Get("/health", a.handleHealth)
	r.Get("/whoami", a.handleWhoami)
	r.Get("/me", a.handleMe)
	r.Get("/features", a.handleFeatures)
	// Invite peek/accept: the raw token in the URL/body is the
	// auth, not the session. Public by design.
	r.Get("/invites/peek", a.handlePeekInvite)
	r.Post("/invites/accept", a.handleAcceptInvite)

	// --- /admin/* — user-administrator surface --------------------
	r.Route("/admin", func(r chi.Router) {
		r.Use(a.requireUserAdmin)
		r.Get("/roles", a.handleAdminListRoles)
		r.Get("/users", a.handleAdminListUsers)
		r.Post("/users/{id}/rename", a.handleAdminRenameUser)
		r.Delete("/users/{id}", a.handleAdminDeleteUser)
		r.Post("/users/{id}/roles", a.handleAdminGrantRole)
		r.Delete("/users/{id}/roles/{role}", a.handleAdminRevokeRole)

		r.Get("/user-groups", a.handleAdminListGroups)
		r.Post("/user-groups", a.handleAdminCreateGroup)
		r.Get("/user-groups/{id}", a.handleAdminGetGroup)
		r.Delete("/user-groups/{id}", a.handleAdminDeleteGroup)
		r.Post("/user-groups/{id}/members", a.handleAdminAddMember)
		r.Delete("/user-groups/{id}/members/{userID}", a.handleAdminRemoveMember)
		r.Post("/user-groups/{id}/roles", a.handleAdminAttachGroupRole)
		r.Delete("/user-groups/{id}/roles/{role}", a.handleAdminDetachGroupRole)
		r.Post("/user-groups/{id}/invites", a.handleAdminMintInvite)
	})

	// --- authenticated reads --------------------------------------
	r.Group(func(r chi.Router) {
		r.Use(a.requireAuthenticated)
		r.Get("/groups", a.handleListGroups)
		r.Get("/groups/{id}", a.handleGetGroup)
		r.Get("/groups/{id}/pressure", a.handleGroupPressure)
		// /groups/preview computes pressure for an unsaved draft —
		// no DB mutation, just a query against the schedds the
		// draft names. Read-equivalent.
		r.Post("/groups/preview", a.handleGroupPreview)

		r.Get("/settings", a.handleGetSettings)
		r.Get("/user-pool", a.handleGetUserPool)

		r.Get("/schedds", a.handleListSchedds)
		// Pool discovery — queries the configured target_pool
		// collector for live Schedd ads. Powers the GroupEditor's
		// "select schedds" section.
		r.Get("/pool/schedds", a.handlePoolSchedds)

		r.Get("/factories", a.handleListFactories)
		r.Get("/factories/{id}", a.handleGetFactory)
		// Live factory queries: hit external GlideinWMS collectors
		// for glidefactory ads / SciToken credential metadata. No
		// htgoose state changes.
		r.Get("/factories/{id}/entries/live", a.handleFactoryEntriesLive)
		r.Get("/factories/{id}/credentials", a.handleListFactoryCredentials)
		r.Get("/factories/{id}/credentials/{credID}", a.handleGetFactoryCredential)

		// Entry bindings — read surface for any logged-in user;
		// the SitePoolToken bytes are NEVER returned (has_token
		// bool only).
		r.Get("/entries/{id}/binding", a.handleGetEntryBinding)
		r.Get("/entry-bindings", a.handleListEntryBindings)
		// Health: walks every entry, flags binding rows whose
		// required fields (per parent factory's Kind) are
		// missing. Operator UI uses this to surface "configure
		// these bindings before turning the control loop on".
		r.Get("/entry-bindings/health", a.handleEntryBindingsHealth)

		// LLM chat — read-class for our purposes (no server-side
		// state stored). The handler itself reports 503 when the
		// engine isn't configured.
		r.Get("/chat/info", a.handleChatInfo)
		r.Post("/chat", a.handleChatPost)
	})

	// --- admin writes ---------------------------------------------
	r.Group(func(r chi.Router) {
		r.Use(a.requireAdmin)

		// Groups
		r.Post("/groups", a.handleCreateGroup)
		r.Put("/groups/{id}", a.handleUpdateGroup)
		r.Delete("/groups/{id}", a.handleDeleteGroup)
		r.Post("/groups/{id}/schedds", a.handleLinkSchedd)
		r.Delete("/groups/{id}/schedds/{scheddID}", a.handleUnlinkSchedd)
		r.Post("/groups/{id}/factories", a.handleLinkFactory)
		r.Delete("/groups/{id}/factories/{factoryID}", a.handleUnlinkFactory)

		// Settings + user-pool
		r.Put("/settings", a.handlePutSettings)
		r.Put("/user-pool", a.handlePutUserPool)
		// /user-pool/test is admin-only: it dials the collector
		// (network cost) and exercises the stored signing key.
		r.Post("/user-pool/test", a.handleTestUserPool)
		r.Delete("/user-pool", a.handleDeleteUserPool)
		r.Delete("/user-pool/signing-key", a.handleDeleteUserPoolSigningKey)
		r.Delete("/user-pool/static-token", a.handleDeleteUserPoolStaticToken)

		// Schedds
		r.Post("/schedds", a.handleUpsertSchedd)

		// Factories + entries + credentials (writes only — reads
		// are in the authenticated-reads group above).
		r.Post("/factories", a.handleCreateFactory)
		r.Post("/factories/{id}/entries", a.handleUpsertEntry)
		// /probe + /credentials/{credID}/test both dial external
		// services on operator request; treat them as state-
		// changing for gating purposes (they consume credentials
		// + external rate budget).
		r.Post("/factories/{id}/probe", a.handleFactoryProbe)
		r.Post("/factories/{id}/credentials", a.handleCreateFactoryCredential)
		r.Delete("/factories/{id}/credentials/{credID}", a.handleDeleteFactoryCredential)
		r.Post("/factories/{id}/credentials/{credID}/test", a.handleTestFactoryCredential)

		// Entry binding write surface. PUT is upsert (one binding
		// per entry, primary-key conflict resolved by overwrite);
		// DELETE removes the row. The body's site_pool_token is
		// write-only (sealed at rest, never returned).
		r.Put("/entries/{id}/binding", a.handlePutEntryBinding)
		r.Delete("/entries/{id}/binding", a.handleDeleteEntryBinding)
	})

	return r
}

// ---- handler helpers ----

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
	dec := json.NewDecoder(io.LimitReader(r.Body, 256*1024))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// ---- endpoints ----

func (a *API) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": a.Version,
	})
}

func (a *API) handleWhoami(w http.ResponseWriter, r *http.Request) {
	u, roles := auth.UserFrom(r.Context())
	if u == nil {
		writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"id":            u.ID,
		"display_name":  u.DisplayName,
		"email":         u.Email,
		"roles":         roles,
	})
}

// ---- groups ----

func (a *API) handleListGroups(w http.ResponseWriter, r *http.Request) {
	gs, err := a.Groups.ListGroups(r.Context())
	if err != nil {
		a.Logger.Error().Err(err).Msg("list groups")
		writeError(w, http.StatusInternalServerError, "list groups failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": gs})
}

func (a *API) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	var g groups.Group
	if err := readJSON(r, &g); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if g.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if err := a.Groups.CreateGroup(r.Context(), &g); err != nil {
		a.Logger.Error().Err(err).Msg("create group")
		writeError(w, http.StatusInternalServerError, "create failed")
		return
	}
	writeJSON(w, http.StatusCreated, g)
}

func (a *API) handleGetGroup(w http.ResponseWriter, r *http.Request) {
	g, err := a.Groups.GetGroup(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		if errors.Is(err, groups.ErrNotFound) {
			writeError(w, http.StatusNotFound, "group not found")
			return
		}
		a.Logger.Error().Err(err).Msg("get group")
		writeError(w, http.StatusInternalServerError, "get failed")
		return
	}
	writeJSON(w, http.StatusOK, g)
}

func (a *API) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	var g groups.Group
	if err := readJSON(r, &g); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	g.ID = chi.URLParam(r, "id")
	if err := a.Groups.UpdateGroup(r.Context(), &g); err != nil {
		if errors.Is(err, groups.ErrNotFound) {
			writeError(w, http.StatusNotFound, "group not found")
			return
		}
		a.Logger.Error().Err(err).Msg("update group")
		writeError(w, http.StatusInternalServerError, "update failed")
		return
	}
	writeJSON(w, http.StatusOK, g)
}

func (a *API) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	if err := a.Groups.DeleteGroup(r.Context(), chi.URLParam(r, "id")); err != nil {
		if errors.Is(err, groups.ErrNotFound) {
			writeError(w, http.StatusNotFound, "group not found")
			return
		}
		a.Logger.Error().Err(err).Msg("delete group")
		writeError(w, http.StatusInternalServerError, "delete failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleGetSettings returns every persisted setting as a flat map.
// Absent keys mean "use the compiled-in default" — callers should not
// assume a missing key implies anything else.
func (a *API) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	if a.Settings == nil {
		writeJSON(w, http.StatusOK, map[string]string{})
		return
	}
	all, err := a.Settings.All(r.Context())
	if err != nil {
		a.Logger.Error().Err(err).Msg("settings: all")
		writeError(w, http.StatusInternalServerError, "load settings failed")
		return
	}
	writeJSON(w, http.StatusOK, all)
}

// handlePutSettings upserts every key in the request body. Empty
// string values are stored as-is (used to "clear" a key); to actually
// remove a row, drop into the DB directly. The PUT is intentionally
// flat to keep the wire format symmetric with GET.
func (a *API) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	if a.Settings == nil {
		writeError(w, http.StatusServiceUnavailable, "settings store unavailable")
		return
	}
	var in map[string]string
	if err := readJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	for k, v := range in {
		if err := a.Settings.Set(r.Context(), k, v); err != nil {
			a.Logger.Error().Err(err).Str("key", k).Msg("settings: set")
			writeError(w, http.StatusInternalServerError, "save failed: "+err.Error())
			return
		}
	}
	a.handleGetSettings(w, r)
}

// handlePoolSchedds asks the configured target_pool collector for
// Schedd ads. Returns {target_pool, schedds:[{name,address}]} on
// success, or {error, target_pool} with 412 / 502 distinguishing
// "no pool set" from "collector unreachable" so the UI can render
// the right warning without parsing free-form error strings.
func (a *API) handlePoolSchedds(w http.ResponseWriter, r *http.Request) {
	schedds, err := a.Matcher.ResolveSchedds(r.Context(), &groups.Group{ScheddMode: groups.ScheddModeAll})
	if err != nil {
		if errors.Is(err, groups.ErrNoTargetPool) {
			writeJSON(w, http.StatusPreconditionFailed, map[string]any{
				"error":       err.Error(),
				"target_pool": "",
			})
			return
		}
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": err.Error(),
		})
		return
	}
	pool := ""
	if a.Settings != nil {
		pool, _, _ = a.Settings.Get(r.Context(), "target_pool")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"target_pool": pool,
		"schedds":     schedds,
	})
}

// handleFeatures reports which optional subsystems are wired up so
// the SPA can hide UI it can't drive (LLM chat panel, Prom queries).
func (a *API) handleFeatures(w http.ResponseWriter, _ *http.Request) {
	llmEnabled := false
	if a.LLM != nil {
		llmEnabled, _ = a.LLM.Enabled()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"llm":     llmEnabled,
		"version": a.Version,
	})
}

// handleGroupPreview runs the matcher against a draft group that
// hasn't been persisted yet. Powers the live "X jobs match" /
// "Y entries would absorb" readouts on the create/edit page.
func (a *API) handleGroupPreview(w http.ResponseWriter, r *http.Request) {
	var draft groups.Group
	if err := readJSON(r, &draft); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if draft.JobConstraint == "" {
		draft.JobConstraint = "JobStatus == 1"
	}
	report, err := a.Matcher.Preview(r.Context(), &draft)
	if err != nil {
		a.Logger.Error().Err(err).Msg("preview")
		writeError(w, http.StatusBadGateway, "preview failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

// handleChatInfo delegates to the LLM engine's info endpoint when
// configured; returns a stable 503 shape otherwise so the UI doesn't
// need to special-case nil vs. disabled.
func (a *API) handleChatInfo(w http.ResponseWriter, r *http.Request) {
	if a.LLM == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"enabled":false,"reason":"LLM not configured"}`))
		return
	}
	a.LLM.HandleInfo(w, r)
}

// handleChatPost streams a chat completion through the LLM proxy.
func (a *API) handleChatPost(w http.ResponseWriter, r *http.Request) {
	if a.LLM == nil {
		http.Error(w, "chat disabled: LLM not configured", http.StatusServiceUnavailable)
		return
	}
	a.LLM.HandlePost(w, r)
}

func (a *API) handleGroupPressure(w http.ResponseWriter, r *http.Request) {
	g, err := a.Groups.GetGroup(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		if errors.Is(err, groups.ErrNotFound) {
			writeError(w, http.StatusNotFound, "group not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "get group failed")
		return
	}
	report, err := a.Matcher.Discover(r.Context(), g)
	if err != nil {
		a.Logger.Error().Err(err).Msg("discover")
		writeError(w, http.StatusBadGateway, "discovery failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

type linkBody struct {
	ID string `json:"id"`
}

func (a *API) handleLinkSchedd(w http.ResponseWriter, r *http.Request) {
	var body linkBody
	if err := readJSON(r, &body); err != nil || body.ID == "" {
		writeError(w, http.StatusBadRequest, "id required")
		return
	}
	if err := a.Groups.LinkScheddToGroup(r.Context(), chi.URLParam(r, "id"), body.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleUnlinkSchedd(w http.ResponseWriter, r *http.Request) {
	if err := a.Groups.UnlinkScheddFromGroup(r.Context(), chi.URLParam(r, "id"), chi.URLParam(r, "scheddID")); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleLinkFactory(w http.ResponseWriter, r *http.Request) {
	var body linkBody
	if err := readJSON(r, &body); err != nil || body.ID == "" {
		writeError(w, http.StatusBadRequest, "id required")
		return
	}
	if err := a.Groups.LinkFactoryToGroup(r.Context(), chi.URLParam(r, "id"), body.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleUnlinkFactory(w http.ResponseWriter, r *http.Request) {
	if err := a.Groups.UnlinkFactoryFromGroup(r.Context(), chi.URLParam(r, "id"), chi.URLParam(r, "factoryID")); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- schedds ----

func (a *API) handleListSchedds(w http.ResponseWriter, r *http.Request) {
	ss, err := a.Groups.ListSchedds(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedds": ss})
}

func (a *API) handleUpsertSchedd(w http.ResponseWriter, r *http.Request) {
	var sc groups.Schedd
	if err := readJSON(r, &sc); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if sc.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if err := a.Groups.UpsertSchedd(r.Context(), &sc); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sc)
}

// ---- factories ----

func (a *API) handleListFactories(w http.ResponseWriter, r *http.Request) {
	fs, err := a.Groups.ListFactories(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"factories": fs})
}

func (a *API) handleCreateFactory(w http.ResponseWriter, r *http.Request) {
	var f groups.Factory
	if err := readJSON(r, &f); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	if f.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	// Validate Kind at the API edge so operators get a clear
	// error instead of a SQLite CHECK violation. Empty falls
	// through to the schema-default `agent` (see
	// migrations/0017_factory_kind.sql).
	switch f.Kind {
	case "", groups.FactoryKindAgent, groups.FactoryKindGlideinWMS:
		// ok
	default:
		writeError(w, http.StatusBadRequest,
			"kind must be one of: agent, glideinwms (got "+string(f.Kind)+")")
		return
	}
	if err := a.Groups.CreateFactory(r.Context(), &f); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, f)
}

// handleGetFactory returns one factory by ID. Mirrors handleListFactories
// for the detail-page flow.
func (a *API) handleGetFactory(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	// No GetFactory yet on Store — ListFactories returns them all
	// and we filter here. Cheap enough; if factory counts ever grow
	// big enough to matter, add a real getter.
	fs, err := a.Groups.ListFactories(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, f := range fs {
		if f.ID == id {
			writeJSON(w, http.StatusOK, f)
			return
		}
	}
	writeError(w, http.StatusNotFound, "factory not found")
}

// handleFactoryEntriesLive queries the factory's collector for
// `MyType == "glidefactory"` ads and returns them as LiveEntry rows.
// 502 with a descriptive error on collector failure so the UI can
// render an actionable banner.
func (a *API) handleFactoryEntriesLive(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	fs, err := a.Groups.ListFactories(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var fac *groups.Factory
	for i := range fs {
		if fs[i].ID == id {
			fac = &fs[i]
			break
		}
	}
	if fac == nil {
		writeError(w, http.StatusNotFound, "factory not found")
		return
	}
	if fac.Endpoint == "" {
		writeJSON(w, http.StatusPreconditionFailed, map[string]any{
			"error":          "factory has no collector hostname configured",
			"collector_host": "",
			"entries":        []any{},
		})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	out, err := groups.DiscoverEntries(ctx, fac.Endpoint)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":          err.Error(),
			"collector_host": fac.Endpoint,
			"entries":        []any{},
		})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleFactoryProbe runs a quick connectivity + summary check
// against the factory's collector. It powers the "Test connection"
// button on the factory detail page — operator gets fast feedback
// before paging through entries.
func (a *API) handleFactoryProbe(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	fs, err := a.Groups.ListFactories(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var fac *groups.Factory
	for i := range fs {
		if fs[i].ID == id {
			fac = &fs[i]
			break
		}
	}
	if fac == nil {
		writeError(w, http.StatusNotFound, "factory not found")
		return
	}
	if fac.Endpoint == "" {
		writeJSON(w, http.StatusPreconditionFailed, map[string]any{
			"ok":             false,
			"reason":         "factory has no collector hostname configured",
			"collector_host": "",
		})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	out, err := groups.DiscoverEntries(ctx, fac.Endpoint)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok":             false,
			"reason":         err.Error(),
			"collector_host": fac.Endpoint,
		})
		return
	}
	// Bucket entries by auth method so the UI's auth-setup panel
	// can render a "you need a token for: scitoken, x509proxy" hint.
	authBuckets := map[string]int{}
	downtime := 0
	for _, e := range out.Entries {
		if e.InDowntime {
			downtime++
		}
		if e.AuthMethod == "" {
			authBuckets["(unspecified)"]++
			continue
		}
		authBuckets[e.AuthMethod]++
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"collector_host":    out.CollectorHost,
		"latency":           out.Latency,
		"entry_count":       len(out.Entries),
		"downtime_count":    downtime,
		"auth_methods":      out.AuthMethods,
		"auth_distribution": authBuckets,
	})
}

func (a *API) handleUpsertEntry(w http.ResponseWriter, r *http.Request) {
	var e groups.FactoryEntry
	if err := readJSON(r, &e); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	e.FactoryID = chi.URLParam(r, "id")
	if e.Name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	if err := a.Groups.UpsertFactoryEntry(r.Context(), &e); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, e)
}
