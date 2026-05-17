package api

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"github.com/bbockelm/htgoose/internal/groups"
)

// userPoolPutRequest is the operator-supplied payload for PUT
// /api/v1/user-pool. Note: collector + trust_domain are NOT here —
// those live in the existing `settings` table (target_pool /
// trust_domain) and are edited through /api/v1/settings. This
// endpoint owns *only* the encrypted credential material.
//
// Two credential paths, both write-only and either-or-both:
//
//   - SigningKeyB64: base64 of the raw bytes of the HTCondor
//     password file at /etc/condor/passwords.d/<KeyID> —
//     XOR-scrambled with 0xdeadbeef, exactly as condor writes
//     them. When present the daemon mints a fresh per-glidein
//     JWT off this key.
//
//   - StaticToken: a pre-minted IDTOKEN string (the JWT itself,
//     not base64'd). The daemon hands the bytes back verbatim
//     to every glidein. Easier for testing / early bring-up.
//
// Empty fields each preserve their existing stored value, so the
// UI can edit one credential without disturbing the other. When
// both end up configured the signing key wins at mint time.
type userPoolPutRequest struct {
	KeyID         string `json:"key_id"`
	SigningKeyB64 string `json:"signing_key_b64,omitempty"`
	StaticToken   string `json:"static_token,omitempty"`
}

// handleGetUserPool returns the current config without the
// credential bytes. 404 when nothing's configured yet; 503 when
// the store isn't wired (KEK missing at boot).
func (a *API) handleGetUserPool(w http.ResponseWriter, r *http.Request) {
	if a.UserPool == nil {
		writeError(w, http.StatusServiceUnavailable,
			"user-pool storage unavailable; credential KEK not loaded")
		return
	}
	cfg, err := a.UserPool.Get(r.Context())
	if err != nil {
		if errors.Is(err, groups.ErrUserPoolNotConfigured) {
			writeError(w, http.StatusNotFound,
				"user pool not configured")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

// handlePutUserPool upserts the singleton row. Either credential
// (signing_key_b64 or static_token) may be supplied; empty fields
// preserve the stored value. Returns the updated config.
//
// SigningKeyB64 tolerates both standard and URL-safe base64.
// StaticToken is the raw JWT string — no base64 wrapping, since
// JWTs are already base64-encoded and double-encoding adds
// nothing but operator confusion.
func (a *API) handlePutUserPool(w http.ResponseWriter, r *http.Request) {
	if a.UserPool == nil {
		writeError(w, http.StatusServiceUnavailable,
			"user-pool storage unavailable; credential KEK not loaded")
		return
	}
	var req userPoolPutRequest
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
		return
	}
	var keyBytes []byte
	if req.SigningKeyB64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(req.SigningKeyB64)
		if err != nil {
			if decoded, err = base64.RawStdEncoding.DecodeString(req.SigningKeyB64); err != nil {
				writeError(w, http.StatusBadRequest,
					"signing_key_b64 is not valid base64: "+err.Error())
				return
			}
		}
		keyBytes = decoded
	}
	var tokBytes []byte
	if tok := strings.TrimSpace(req.StaticToken); tok != "" {
		// Cheap shape check: a JWT is header.payload.signature.
		// Better to reject obvious junk now than have a glidein
		// fail authentication later with a confusing log line.
		if strings.Count(tok, ".") != 2 {
			writeError(w, http.StatusBadRequest,
				"static_token doesn't look like a JWT (expected header.payload.signature)")
			return
		}
		tokBytes = []byte(tok)
	}
	if err := a.UserPool.Put(r.Context(), groups.PutOptions{
		KeyID:       req.KeyID,
		SigningKey:  keyBytes,
		StaticToken: tokBytes,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cfg, _ := a.UserPool.Get(r.Context())
	writeJSON(w, http.StatusOK, cfg)
}

// handleDeleteUserPool wipes the singleton row entirely (both
// credentials). Operators who want surgical removal of just one
// credential use the per-credential clear endpoints below.
func (a *API) handleDeleteUserPool(w http.ResponseWriter, r *http.Request) {
	if a.UserPool == nil {
		writeError(w, http.StatusServiceUnavailable,
			"user-pool storage unavailable; credential KEK not loaded")
		return
	}
	if err := a.UserPool.Delete(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleDeleteUserPoolSigningKey clears just the signing key.
// The static token (if any) is left intact so the operator can
// demote from "production minting" back to "testing with a
// hand-pasted token" without re-uploading.
func (a *API) handleDeleteUserPoolSigningKey(w http.ResponseWriter, r *http.Request) {
	if a.UserPool == nil {
		writeError(w, http.StatusServiceUnavailable,
			"user-pool storage unavailable; credential KEK not loaded")
		return
	}
	if err := a.UserPool.ClearSigningKey(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// userPoolTestRequest mirrors UserPoolStore.TestOptions on the
// wire. All fields optional; an empty body asks Test() to use
// whatever's already stored. Operator-supplied drafts (the
// signing-key bytes the user just pasted, or a static token
// they're about to save) flow through here without ever
// touching the DB.
type userPoolTestRequest struct {
	KeyID         string `json:"key_id,omitempty"`
	SigningKeyB64 string `json:"signing_key_b64,omitempty"`
	StaticToken   string `json:"static_token,omitempty"`
	// Strategy forces a path even when both creds are available.
	// "" → follow precedence (signing key wins). "signing_key"
	// or "static_token" let the UI test each independently.
	Strategy string `json:"strategy,omitempty"`
}

// handleTestUserPool exercises the configured credentials against
// the configured collector and reports back. Always returns 200
// even when the test fails — the operator wants the structured
// answer, not an HTTP-coded ambiguity.
func (a *API) handleTestUserPool(w http.ResponseWriter, r *http.Request) {
	if a.UserPool == nil {
		writeError(w, http.StatusServiceUnavailable,
			"user-pool storage unavailable; credential KEK not loaded")
		return
	}
	var req userPoolTestRequest
	if err := readJSON(r, &req); err != nil {
		// Allow empty body — typed as "use stored".
		if err.Error() != "EOF" {
			writeError(w, http.StatusBadRequest,
				"invalid body: "+err.Error())
			return
		}
	}
	opts := groups.TestOptions{
		KeyID:    req.KeyID,
		Strategy: req.Strategy,
	}
	if req.SigningKeyB64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(req.SigningKeyB64)
		if err != nil {
			if decoded, err = base64.RawStdEncoding.DecodeString(req.SigningKeyB64); err != nil {
				writeError(w, http.StatusBadRequest,
					"signing_key_b64 is not valid base64: "+err.Error())
				return
			}
		}
		opts.SigningKey = decoded
	}
	if tok := strings.TrimSpace(req.StaticToken); tok != "" {
		if strings.Count(tok, ".") != 2 {
			writeError(w, http.StatusBadRequest,
				"static_token doesn't look like a JWT (expected header.payload.signature)")
			return
		}
		opts.StaticToken = []byte(tok)
	}
	res, err := a.UserPool.Test(r.Context(), opts)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleDeleteUserPoolStaticToken clears just the static token.
// The signing key (if any) is left intact.
func (a *API) handleDeleteUserPoolStaticToken(w http.ResponseWriter, r *http.Request) {
	if a.UserPool == nil {
		writeError(w, http.StatusServiceUnavailable,
			"user-pool storage unavailable; credential KEK not loaded")
		return
	}
	if err := a.UserPool.ClearStaticToken(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
