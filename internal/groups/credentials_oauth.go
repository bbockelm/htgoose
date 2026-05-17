package groups

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OAuth2Config is the JSON shape stored in glidein_credentials.config_json
// for CredKindOAuth2. The client_secret and refresh_token live in the
// encrypted secret payload, not here.
type OAuth2Config struct {
	TokenURL         string `json:"token_url"`
	AuthorizationURL string `json:"authorization_url"`
	ClientID         string `json:"client_id"`
	Scopes           string `json:"scopes"`
	Audience         string `json:"audience,omitempty"` // optional; included as `aud` form-param on refresh for SciToken servers
}

// OAuth2Secret is the JSON shape stored encrypted in
// glidein_credentials.secret_enc when kind=oauth2. Fields populated
// depend on how the operator set it up — at minimum a refresh_token
// + client_secret is needed for the refresh-grant test path.
type OAuth2Secret struct {
	ClientSecret string `json:"client_secret"`
	RefreshToken string `json:"refresh_token"`
}

// jtiFromRand returns a 16-byte hex string used as a jti claim and as
// OAuth2 state values. Tiny inline helper that avoids importing the
// auth package (would create an import cycle with the API layer).
func jtiFromRand() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func parseOAuth2Config(m map[string]any) OAuth2Config {
	b, _ := json.Marshal(m)
	var c OAuth2Config
	_ = json.Unmarshal(b, &c)
	return c
}

func parseOAuth2Secret(raw []byte) (*OAuth2Secret, error) {
	if len(raw) == 0 {
		return nil, errors.New("oauth2 secret empty — paste a refresh_token first")
	}
	var s OAuth2Secret
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("oauth2 secret json: %w", err)
	}
	return &s, nil
}

// RefreshOAuth2Token implements the test/refresh flow for CredKindOAuth2.
// Exchanges the stored refresh_token against the configured token_url
// and returns the resulting access token decoded for display.
func RefreshOAuth2Token(
	ctx context.Context,
	store *CredentialStore,
	factoryID, credID string,
) (*MintedToken, error) {
	cred, err := store.Get(ctx, factoryID, credID)
	if err != nil {
		return nil, err
	}
	if cred.Kind != CredKindOAuth2 {
		return nil, fmt.Errorf("credential kind is %q, not %q", cred.Kind, CredKindOAuth2)
	}
	cfg := parseOAuth2Config(cred.Config)
	if cfg.TokenURL == "" {
		return nil, errors.New("oauth2 config missing token_url")
	}
	if cfg.ClientID == "" {
		return nil, errors.New("oauth2 config missing client_id")
	}

	rawSecret, err := store.readSecret(ctx, factoryID, credID)
	if err != nil {
		return nil, err
	}
	secret, err := parseOAuth2Secret(rawSecret)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(secret.RefreshToken) == "" {
		return nil, errors.New("no refresh_token stored — paste one before refreshing")
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", secret.RefreshToken)
	form.Set("client_id", cfg.ClientID)
	if secret.ClientSecret != "" {
		form.Set("client_secret", secret.ClientSecret)
	}
	if strings.TrimSpace(cfg.Scopes) != "" {
		form.Set("scope", cfg.Scopes)
	}
	if strings.TrimSpace(cfg.Audience) != "" {
		form.Set("audience", cfg.Audience)
	}

	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, cfg.TokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token endpoint: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("token endpoint %s: %d %s", cfg.TokenURL, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	// Token endpoints reply with JSON {access_token, token_type, expires_in, scope, refresh_token (sometimes)}.
	var reply struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		Scope        string `json:"scope"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return nil, fmt.Errorf("token endpoint json: %w (body=%s)", err, string(body))
	}
	if reply.AccessToken == "" {
		return nil, fmt.Errorf("token endpoint returned no access_token (body=%s)", string(body))
	}

	out := &MintedToken{
		Token:     reply.AccessToken,
		TokenType: reply.TokenType,
		ExpiresIn: reply.ExpiresIn,
		Source:    "oauth2",
	}
	// Decode opportunistically — access tokens are often JWTs but
	// not always. Failure is silent.
	if h, c, err := decodeUnverifiedJWT(reply.AccessToken); err == nil {
		out.Header = h
		out.Claims = c
	} else {
		out.Claims = map[string]any{}
		out.Warnings = append(out.Warnings, "access_token is not a JWT — claims decode skipped")
	}

	// Rotated refresh tokens get persisted so the next test/refresh
	// uses the new value.
	if reply.RefreshToken != "" && reply.RefreshToken != secret.RefreshToken {
		newSecret := OAuth2Secret{
			ClientSecret: secret.ClientSecret,
			RefreshToken: reply.RefreshToken,
		}
		nb, _ := json.Marshal(newSecret)
		if err := store.updateSecret(ctx, factoryID, credID, nb); err != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf("token rotated but persist failed: %v", err))
		}
	}
	return out, nil
}
