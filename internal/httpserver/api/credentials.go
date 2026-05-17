// HTTP handlers for the glidein_credentials surface — paste / signing
// key / OAuth2 SciToken material attached to a factory. Lives in its
// own file so the credentials code (input shaping, secret handling)
// stays separate from the bulk of api.go.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/bbockelm/htgoose/internal/groups"
)

// credentialBody is the wire shape for POST/PUT — we accept the
// secret as a typed field so the JSON form is identical across
// kinds, then split it out of the payload before calling Store.Create.
type credentialBody struct {
	EntryName   string         `json:"entry_name"`
	Kind        string         `json:"kind"`
	Description string         `json:"description"`
	Config      map[string]any `json:"config"`

	// Kind-specific secret payloads. Exactly one is expected based
	// on Kind:
	//   - paste:       Secret is the raw JWT string.
	//   - signing_key: Secret is the PEM-encoded private key.
	//   - oauth2:      ClientSecret + RefreshToken populate an
	//                  OAuth2Secret JSON which is what gets sealed.
	Secret       string `json:"secret"`         // paste / signing_key
	ClientSecret string `json:"client_secret"`  // oauth2
	RefreshToken string `json:"refresh_token"`  // oauth2
}

func (a *API) handleListFactoryCredentials(w http.ResponseWriter, r *http.Request) {
	if a.Credentials == nil {
		writeError(w, http.StatusServiceUnavailable, "credential storage disabled")
		return
	}
	factoryID := chi.URLParam(r, "id")
	list, err := a.Credentials.List(r.Context(), factoryID)
	if err != nil {
		a.Logger.Error().Err(err).Msg("list credentials")
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"credentials": list,
		"has_seal":    a.Credentials.HasSeal(),
	})
}

func (a *API) handleCreateFactoryCredential(w http.ResponseWriter, r *http.Request) {
	if a.Credentials == nil || !a.Credentials.HasSeal() {
		writeError(w, http.StatusServiceUnavailable,
			"credential storage disabled: configure HTGOOSE_CRED_KEK_FILE")
		return
	}
	factoryID := chi.URLParam(r, "id")
	var body credentialBody
	if err := readJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	cred := &groups.GlideinCredential{
		FactoryID:   factoryID,
		EntryName:   body.EntryName,
		Kind:        body.Kind,
		Description: body.Description,
		Config:      body.Config,
	}
	secret, err := encodeSecret(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.Credentials.Create(r.Context(), cred, secret); err != nil {
		a.Logger.Error().Err(err).Msg("create credential")
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, cred)
}

func (a *API) handleGetFactoryCredential(w http.ResponseWriter, r *http.Request) {
	if a.Credentials == nil {
		writeError(w, http.StatusServiceUnavailable, "credential storage disabled")
		return
	}
	factoryID := chi.URLParam(r, "id")
	credID := chi.URLParam(r, "credID")
	c, err := a.Credentials.Get(r.Context(), factoryID, credID)
	if err != nil {
		if errors.Is(err, groups.ErrCredentialNotFound) {
			writeError(w, http.StatusNotFound, "credential not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (a *API) handleDeleteFactoryCredential(w http.ResponseWriter, r *http.Request) {
	if a.Credentials == nil {
		writeError(w, http.StatusServiceUnavailable, "credential storage disabled")
		return
	}
	factoryID := chi.URLParam(r, "id")
	credID := chi.URLParam(r, "credID")
	if err := a.Credentials.Delete(r.Context(), factoryID, credID); err != nil {
		if errors.Is(err, groups.ErrCredentialNotFound) {
			writeError(w, http.StatusNotFound, "credential not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// testRequestBody lets the signing-mode test specify an entry name
// even when the credential isn't entry-scoped (so the operator can
// preview different audiences before saving).
type testRequestBody struct {
	EntryName string `json:"entry_name,omitempty"`
}

func (a *API) handleTestFactoryCredential(w http.ResponseWriter, r *http.Request) {
	if a.Credentials == nil {
		writeError(w, http.StatusServiceUnavailable, "credential storage disabled")
		return
	}
	factoryID := chi.URLParam(r, "id")
	credID := chi.URLParam(r, "credID")

	var body testRequestBody
	if r.ContentLength > 0 {
		if err := readJSON(r, &body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
			return
		}
	}

	cred, err := a.Credentials.Get(r.Context(), factoryID, credID)
	if err != nil {
		if errors.Is(err, groups.ErrCredentialNotFound) {
			writeError(w, http.StatusNotFound, "credential not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	switch cred.Kind {
	case groups.CredKindPaste, groups.CredKindIDToken:
		// IDTOKEN reuses the paste decode path — both are
		// "operator pasted JWT bytes, decode and present the
		// claims" semantically. The wire-format difference is
		// only how the bytes get used downstream (paste = drop
		// into a glideclient ad as SciToken; idtoken = present
		// as the cedar bearer token).
		mt, err := groups.TestPastedToken(ctx, a.Credentials, factoryID, credID)
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, mt)
	case groups.CredKindSigningKey:
		collectorHost, err := a.factoryCollectorHost(ctx, factoryID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		mt, err := groups.SignNewToken(ctx, a.Credentials, factoryID, credID, body.EntryName, collectorHost)
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, mt)
	case groups.CredKindOAuth2:
		mt, err := groups.RefreshOAuth2Token(ctx, a.Credentials, factoryID, credID)
		if err != nil {
			writeError(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, mt)
	default:
		writeError(w, http.StatusBadRequest, "unknown credential kind: "+cred.Kind)
	}
}

// factoryCollectorHost looks up the factory's endpoint so the signing
// helper can resolve {gatekeeper} audiences. Returns "" with no error
// when the factory has no endpoint set (signing still works, just
// without per-entry audience substitution).
func (a *API) factoryCollectorHost(ctx context.Context, factoryID string) (string, error) {
	fs, err := a.Groups.ListFactories(ctx)
	if err != nil {
		return "", err
	}
	for _, f := range fs {
		if f.ID == factoryID {
			return f.Endpoint, nil
		}
	}
	return "", nil
}

// encodeSecret packs the body's kind-specific secret fields into the
// bytes the credential store seals.
func encodeSecret(body credentialBody) ([]byte, error) {
	switch body.Kind {
	case groups.CredKindPaste:
		return []byte(body.Secret), nil
	case groups.CredKindSigningKey:
		return []byte(body.Secret), nil
	case groups.CredKindIDToken:
		// Same wire shape as paste — operator drops the IDTOKEN
		// the factory admin gave them into `secret`. The store
		// validates it parses as a JWT with a non-empty `sub`
		// claim before persisting (credentials.go:Create).
		return []byte(body.Secret), nil
	case groups.CredKindOAuth2:
		s := groups.OAuth2Secret{
			ClientSecret: body.ClientSecret,
			RefreshToken: body.RefreshToken,
		}
		return json.Marshal(s)
	default:
		return nil, errors.New("unknown credential kind: " + body.Kind)
	}
}
