package api

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/bbockelm/htgoose/internal/groups"
)

// entryBindingPutBody mirrors EntryBindingRecord on the way IN
// from the operator, plus a write-only `site_pool_token` field
// the store seals before persisting. EntryID comes from the URL,
// not the body, so a stale body can't retarget a different entry.
//
// Each PUT is a full replace of the binding fields. The exception
// is `site_pool_token`: omitting it (empty string) leaves the
// previously-sealed value alone, so an operator who PUTs a
// collector update doesn't have to re-paste the IDTOKEN. Set
// `clear_token: true` to explicitly blank the token.
type entryBindingPutBody struct {
	TargetID            string `json:"target_id,omitempty"`
	ClientID            string `json:"client_id,omitempty"`
	SitePoolCollector   string `json:"site_pool_collector,omitempty"`
	SitePoolTrustDomain string `json:"site_pool_trust_domain,omitempty"`
	SitePoolToken       string `json:"site_pool_token,omitempty"`
	ClearToken          bool   `json:"clear_token,omitempty"`
	CondorTarball       string `json:"condor_tarball,omitempty"`
	CondorTarballSha256 string `json:"condor_tarball_sha256,omitempty"`
}

func (a *API) handleGetEntryBinding(w http.ResponseWriter, r *http.Request) {
	if a.Bindings == nil {
		writeError(w, http.StatusServiceUnavailable, "entry-binding storage disabled (configure credential KEK)")
		return
	}
	id := chi.URLParam(r, "id")
	rec, err := a.Bindings.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, groups.ErrNoEntryBinding) {
			writeError(w, http.StatusNotFound, "no binding for entry "+id)
			return
		}
		a.Logger.Error().Err(err).Str("entry_id", id).Msg("get entry binding")
		writeError(w, http.StatusInternalServerError, "get binding failed")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (a *API) handleListEntryBindings(w http.ResponseWriter, r *http.Request) {
	if a.Bindings == nil {
		writeError(w, http.StatusServiceUnavailable, "entry-binding storage disabled")
		return
	}
	recs, err := a.Bindings.List(r.Context())
	if err != nil {
		a.Logger.Error().Err(err).Msg("list entry bindings")
		writeError(w, http.StatusInternalServerError, "list bindings failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"bindings": recs})
}

func (a *API) handlePutEntryBinding(w http.ResponseWriter, r *http.Request) {
	if a.Bindings == nil {
		writeError(w, http.StatusServiceUnavailable, "entry-binding storage disabled (configure credential KEK)")
		return
	}
	id := chi.URLParam(r, "id")
	var body entryBindingPutBody
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	in := groups.UpsertEntryBindingInput{
		EntryID:             id,
		TargetID:            body.TargetID,
		ClientID:            body.ClientID,
		SitePoolCollector:   body.SitePoolCollector,
		SitePoolTrustDomain: body.SitePoolTrustDomain,
		SitePoolToken:       body.SitePoolToken,
		// Default = preserve when token field omitted; clear
		// only when the operator explicitly asked.
		PreserveExistingToken: body.SitePoolToken == "" && !body.ClearToken,
		CondorTarball:         body.CondorTarball,
		CondorTarballSha256:   body.CondorTarballSha256,
	}
	if err := a.Bindings.Upsert(r.Context(), in); err != nil {
		a.Logger.Error().Err(err).Str("entry_id", id).Msg("upsert entry binding")
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Echo the stored shape back (without the token bytes).
	rec, err := a.Bindings.Get(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "binding upserted but readback failed: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (a *API) handleDeleteEntryBinding(w http.ResponseWriter, r *http.Request) {
	if a.Bindings == nil {
		writeError(w, http.StatusServiceUnavailable, "entry-binding storage disabled")
		return
	}
	id := chi.URLParam(r, "id")
	if err := a.Bindings.Delete(r.Context(), id); err != nil {
		a.Logger.Error().Err(err).Str("entry_id", id).Msg("delete entry binding")
		writeError(w, http.StatusInternalServerError, "delete binding failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// entryBindingHealth is the per-entry projection the health
// endpoint returns. `Issues` is empty when the binding meets the
// requirements for its parent Factory's Kind.
type entryBindingHealth struct {
	EntryID     string   `json:"entry_id"`
	EntryName   string   `json:"entry_name"`
	FactoryID   string   `json:"factory_id"`
	FactoryName string   `json:"factory_name"`
	FactoryKind string   `json:"factory_kind"`
	HasBinding  bool     `json:"has_binding"`
	Issues      []string `json:"issues,omitempty"`
}

// handleEntryBindingsHealth walks every factory + entry and runs
// BindingHealthIssues against each entry's binding row (if any),
// returning a summary the operator UI can use to surface
// "configure these bindings before turning the control loop on".
//
// Implementation notes:
//   - One ListFactories + one binding-row Get per entry. SQLite
//     trivially handles this; for the eventual UI-driven polling
//     we'd cache, but the volumes here are tiny (dozens of
//     entries).
//   - Operators with no binding configured will see issues
//     listed even though that's "expected" pre-deployment;
//     that's the intent — the endpoint exists to nag.
func (a *API) handleEntryBindingsHealth(w http.ResponseWriter, r *http.Request) {
	if a.Bindings == nil {
		writeError(w, http.StatusServiceUnavailable, "entry-binding storage disabled")
		return
	}
	factories, err := a.Groups.ListFactories(r.Context())
	if err != nil {
		a.Logger.Error().Err(err).Msg("health: list factories")
		writeError(w, http.StatusInternalServerError, "list factories failed")
		return
	}

	var out []entryBindingHealth
	okCount := 0
	issueCount := 0
	for _, f := range factories {
		for _, e := range f.Entries {
			rec, err := a.Bindings.Get(r.Context(), e.ID)
			if err != nil && !errors.Is(err, groups.ErrNoEntryBinding) {
				a.Logger.Warn().Err(err).Str("entry_id", e.ID).
					Msg("health: get binding")
				continue
			}
			issues := groups.BindingHealthIssues(rec, f.Kind)
			out = append(out, entryBindingHealth{
				EntryID:     e.ID,
				EntryName:   e.Name,
				FactoryID:   f.ID,
				FactoryName: f.Name,
				FactoryKind: string(f.Kind),
				HasBinding:  rec != nil,
				Issues:      issues,
			})
			if len(issues) == 0 {
				okCount++
			} else {
				issueCount++
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries":      out,
		"ok_count":     okCount,
		"issues_count": issueCount,
	})
}
