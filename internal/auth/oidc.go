package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/rs/zerolog"
	"golang.org/x/oauth2"
)

// OIDCConfig is what the daemon hands to NewOIDC at startup. Issuer
// defaults to https://cilogon.org when blank; other fields must come
// from operator-supplied HTCondor config knobs.
type OIDCConfig struct {
	Issuer        string
	ClientID      string
	ClientSecret  string
	RedirectURL   string
	Scopes        []string
	SessionSecret []byte
}

// OIDC implements the login/callback handlers for an external OIDC IdP.
type OIDC struct {
	cfg      OIDCConfig
	provider *oidc.Provider
	oauth    *oauth2.Config
	verifier *oidc.IDTokenVerifier
	store    *Store
	logger   zerolog.Logger
}

// NewOIDC constructs the handler. When ClientID is empty (i.e. SSO
// not configured) returns (nil, nil): the daemon can still run, but
// the login routes will respond with 503.
func NewOIDC(ctx context.Context, cfg OIDCConfig, store *Store, logger zerolog.Logger) (*OIDC, error) {
	if cfg.ClientID == "" {
		return nil, nil
	}
	if cfg.Issuer == "" {
		cfg.Issuer = "https://cilogon.org"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	} else {
		// Always include openid even if the operator forgot.
		hasOIDC := false
		for _, s := range cfg.Scopes {
			if s == oidc.ScopeOpenID {
				hasOIDC = true
				break
			}
		}
		if !hasOIDC {
			cfg.Scopes = append([]string{oidc.ScopeOpenID}, cfg.Scopes...)
		}
	}
	if len(cfg.SessionSecret) == 0 {
		return nil, errors.New("auth: OIDC requires a non-empty session secret")
	}

	prov, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("auth: OIDC discovery %s: %w", cfg.Issuer, err)
	}
	return &OIDC{
		cfg:      cfg,
		provider: prov,
		oauth: &oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint:     prov.Endpoint(),
			Scopes:       cfg.Scopes,
		},
		verifier: prov.Verifier(&oidc.Config{ClientID: cfg.ClientID}),
		store:    store,
		logger:   logger,
	}, nil
}

// IsConfigured reports whether SSO is usable.
func (o *OIDC) IsConfigured() bool { return o != nil }

// LoginHandler initiates the login: builds a signed state, sets the
// return-to cookie, redirects to the IdP.
func (o *OIDC) LoginHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if o == nil {
			http.Error(w, "OIDC not configured", http.StatusServiceUnavailable)
			return
		}
		ret := r.URL.Query().Get("return_to")
		if ret != "" {
			http.SetCookie(w, &http.Cookie{
				Name: "htgoose_return_to", Value: ret, Path: "/",
				HttpOnly: true, SameSite: http.SameSiteLaxMode,
				Secure: r.TLS != nil, MaxAge: 600,
			})
		}
		state := o.newState()
		http.SetCookie(w, &http.Cookie{
			Name: "htgoose_oidc_state", Value: state, Path: "/",
			HttpOnly: true, SameSite: http.SameSiteLaxMode,
			Secure: r.TLS != nil, MaxAge: 600,
		})
		http.Redirect(w, r, o.oauth.AuthCodeURL(state), http.StatusFound)
	}
}

// CallbackHandler completes the login.
func (o *OIDC) CallbackHandler(sessTTL time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if o == nil {
			http.Error(w, "OIDC not configured", http.StatusServiceUnavailable)
			return
		}
		ctx := r.Context()

		gotState := r.URL.Query().Get("state")
		stateCookie, err := r.Cookie("htgoose_oidc_state")
		if err != nil || gotState == "" || !o.verifyState(gotState) || gotState != stateCookie.Value {
			http.Error(w, "invalid state", http.StatusBadRequest)
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "missing code", http.StatusBadRequest)
			return
		}

		oauthTok, err := o.oauth.Exchange(ctx, code)
		if err != nil {
			o.logger.Warn().Err(err).Msg("OIDC token exchange failed")
			http.Error(w, "code exchange failed", http.StatusBadGateway)
			return
		}
		rawID, ok := oauthTok.Extra("id_token").(string)
		if !ok || rawID == "" {
			http.Error(w, "id_token missing from token response", http.StatusBadGateway)
			return
		}
		idTok, err := o.verifier.Verify(ctx, rawID)
		if err != nil {
			o.logger.Warn().Err(err).Msg("OIDC id_token verify failed")
			http.Error(w, "id_token verification failed", http.StatusUnauthorized)
			return
		}

		var claims struct {
			Sub               string `json:"sub"`
			Email             string `json:"email"`
			Name              string `json:"name"`
			IDPName           string `json:"idp_name"`
			PreferredUsername string `json:"preferred_username"`
			// CILogon-specific. Both are signed; both are
			// human-readable (unlike `sub`, which is opaque on
			// CILogon). Prefer subject_id (the newer canonical
			// form) over eppn when both are present.
			// See https://www.cilogon.org/oidc.
			SubjectID string `json:"subject_id"`
			EPPN      string `json:"eppn"`
		}
		if err := idTok.Claims(&claims); err != nil {
			http.Error(w, "id_token claims parse failed", http.StatusBadGateway)
			return
		}
		if claims.Sub == "" {
			http.Error(w, "id_token missing sub claim", http.StatusBadGateway)
			return
		}

		userID, err := o.upsertIdentity(ctx, upsertClaims{
			Sub:               claims.Sub,
			Email:             claims.Email,
			Name:              claims.Name,
			IDPName:           claims.IDPName,
			PreferredUsername: claims.PreferredUsername,
			SubjectID:         claims.SubjectID,
			EPPN:              claims.EPPN,
		})
		if err != nil {
			o.logger.Error().Err(err).Msg("upsert identity failed")
			http.Error(w, "user provisioning failed", http.StatusInternalServerError)
			return
		}

		tok, err := o.store.CreateSession(ctx, userID, sessTTL)
		if err != nil {
			o.logger.Error().Err(err).Msg("create session failed")
			http.Error(w, "session create failed", http.StatusInternalServerError)
			return
		}
		_ = o.store.TouchLogin(ctx, userID)
		SetSessionCookie(w, tok, sessTTL, r.TLS != nil)

		ret := "/"
		if c, err := r.Cookie("htgoose_return_to"); err == nil && c.Value != "" && strings.HasPrefix(c.Value, "/") {
			ret = c.Value
		}
		http.SetCookie(w, &http.Cookie{Name: "htgoose_return_to", Value: "", MaxAge: -1, Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "htgoose_oidc_state", Value: "", MaxAge: -1, Path: "/"})
		http.Redirect(w, r, ret, http.StatusFound)
	}
}

// upsertClaims is the bundle the OIDC callback hands to
// upsertIdentity. Separate type so the call site doesn't grow
// six positional string arguments as we plumb more IdP-specific
// claims through.
type upsertClaims struct {
	Sub               string
	Email             string
	Name              string
	IDPName           string
	PreferredUsername string
	SubjectID         string // CILogon
	EPPN              string // CILogon
}

// upsertIdentity finds (issuer, sub) or creates a new user+identity
// with the RoleUser role. Returns the resolved userID.
//
// On first-time creation the user's immutable username is derived
// from (preferred_username → subject_id → eppn → email local-part →
// sub-derived fallback). Existing users keep whatever username
// they already had — admins use AdminSetUsername to rename later.
func (o *OIDC) upsertIdentity(ctx context.Context, c upsertClaims) (string, error) {
	id, err := o.store.FindIdentity(ctx, o.cfg.Issuer, c.Sub)
	if err == nil {
		return id.UserID, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return "", err
	}
	// Fallback is a short slice of the (opaque) sub so we always
	// have a deterministic seed per IdP user, even when both
	// preferred_username and email are absent — common on
	// stripped-down OIDC setups.
	fallback := c.Sub
	if len(fallback) > 8 {
		fallback = fallback[:8]
	}
	username, derr := o.store.DeriveUsername(ctx, DeriveUsernameInputs{
		PreferredUsername: c.PreferredUsername,
		SubjectID:         c.SubjectID,
		EPPN:              c.EPPN,
		Email:             c.Email,
		Fallback:          fallback,
	})
	if derr != nil {
		return "", fmt.Errorf("derive username: %w", derr)
	}
	u := &User{
		Username:    username,
		DisplayName: c.Name,
		Email:       c.Email,
		Status:      "active",
	}
	if err := o.store.CreateUser(ctx, u); err != nil {
		return "", err
	}
	if err := o.store.CreateIdentity(ctx, &Identity{
		UserID: u.ID, Issuer: o.cfg.Issuer, Subject: c.Sub,
		Email: c.Email, DisplayName: c.Name, IDPName: c.IDPName,
	}); err != nil {
		return "", err
	}
	if err := o.store.AddRole(ctx, u.ID, RoleUser); err != nil {
		return "", err
	}
	return u.ID, nil
}

// State format:  <nonce>.<hmac256(nonce, secret)>  (both base64url no-pad).
func (o *OIDC) newState() string {
	var b [16]byte
	for i := range b {
		b[i] = byte(time.Now().UnixNano() >> uint(i))
	}
	nonce := hex.EncodeToString(b[:])
	mac := hmac.New(sha256.New, o.cfg.SessionSecret)
	mac.Write([]byte(nonce))
	return nonce + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (o *OIDC) verifyState(state string) bool {
	parts := strings.SplitN(state, ".", 2)
	if len(parts) != 2 {
		return false
	}
	want := hmac.New(sha256.New, o.cfg.SessionSecret)
	want.Write([]byte(parts[0]))
	got, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	return hmac.Equal(want.Sum(nil), got)
}

// LogoutHandler clears the session and the cookie.
func LogoutHandler(store *Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
			_ = store.DeleteSession(r.Context(), c.Value)
		}
		ClearSessionCookie(w, r.TLS != nil)
		http.Redirect(w, r, "/", http.StatusFound)
	}
}
