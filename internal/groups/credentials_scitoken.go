package groups

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// MintedToken is what the API's credentials/{id}/test endpoint
// returns — the raw token string plus the decoded payload so the UI
// can show the operator exactly what got signed/refreshed.
type MintedToken struct {
	Token       string         `json:"token"`
	TokenType   string         `json:"token_type,omitempty"`
	Header      map[string]any `json:"header,omitempty"`
	Claims      map[string]any `json:"claims"`
	ExpiresIn   int64          `json:"expires_in_seconds,omitempty"`
	Source      string         `json:"source"` // "paste" | "signing_key" | "oauth2"
	Warnings    []string       `json:"warnings,omitempty"`
}

// decodeUnverifiedJWT splits a JWT and returns header+claims without
// verifying the signature. Used for the paste-mode "test" flow where
// htgoose has no signing key for the issuer — we can still show the
// operator what's in the token they pasted.
func decodeUnverifiedJWT(raw string) (header, claims map[string]any, err error) {
	raw = strings.TrimSpace(raw)
	// Tokens sometimes arrive with surrounding "Bearer " prefix.
	raw = strings.TrimPrefix(raw, "Bearer ")
	raw = strings.TrimPrefix(raw, "bearer ")
	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	tok, _, err := parser.ParseUnverified(raw, jwt.MapClaims{})
	if err != nil {
		return nil, nil, fmt.Errorf("parse jwt: %w", err)
	}
	h := map[string]any{}
	for k, v := range tok.Header {
		h[k] = v
	}
	c := map[string]any{}
	if mc, ok := tok.Claims.(jwt.MapClaims); ok {
		for k, v := range mc {
			c[k] = v
		}
	}
	return h, c, nil
}

// TestPastedToken implements the test flow for CredKindPaste. It
// decrypts the stored token and decodes (without verifying) so the
// UI can present iss/sub/aud/scope/exp. Signature verification would
// require the issuer's public keys, which we don't fetch yet.
func TestPastedToken(ctx context.Context, store *CredentialStore, factoryID, credID string) (*MintedToken, error) {
	raw, err := store.readSecret(ctx, factoryID, credID)
	if err != nil {
		return nil, err
	}
	tokenStr := strings.TrimSpace(string(raw))
	header, claims, err := decodeUnverifiedJWT(tokenStr)
	if err != nil {
		return nil, err
	}
	out := &MintedToken{
		Token:    tokenStr,
		Header:   header,
		Claims:   claims,
		Source:   "paste",
		Warnings: []string{"signature not verified — paste mode trusts the operator's token verbatim"},
	}
	if exp, ok := claimAsFloat(claims, "exp"); ok {
		out.ExpiresIn = int64(exp) - time.Now().Unix()
	}
	return out, nil
}

// SigningConfig is the JSON shape stored in glidein_credentials.config_json
// for CredKindSigningKey. Field defaults are applied at sign time, not
// at write time, so an operator can leave anything blank and have
// htgoose pick something sensible.
type SigningConfig struct {
	Algorithm        string `json:"algorithm"`         // "RS256" (default) | "ES256"
	KeyID            string `json:"key_id"`            // JWT `kid` header; default ""
	Issuer           string `json:"issuer"`            // `iss` claim
	Subject          string `json:"subject"`           // `sub` claim
	Scopes           string `json:"scopes"`            // space-separated `scope` claim
	LifetimeSeconds  int    `json:"lifetime_seconds"`  // default 3600
	AudienceTemplate string `json:"audience_template"` // "{gatekeeper}" | "" → use AudienceStatic
	AudienceStatic   string `json:"audience_static"`   // overrides template when non-empty
	TokenType        string `json:"token_type"`        // header `typ`; default "JWT"
}

func parseSigningConfig(m map[string]any) SigningConfig {
	b, _ := json.Marshal(m)
	var c SigningConfig
	_ = json.Unmarshal(b, &c)
	if c.Algorithm == "" {
		c.Algorithm = "RS256"
	}
	if c.LifetimeSeconds <= 0 {
		c.LifetimeSeconds = 3600
	}
	if c.TokenType == "" {
		c.TokenType = "JWT"
	}
	return c
}

// SignNewToken signs a fresh SciToken using the credential's stored
// private key. When entryName is non-empty and the config's audience
// template is "{gatekeeper}", we look up the entry's GLIDEIN_Gatekeeper
// via the matcher's collector query — this is the strategic narrow-aud
// case the operator wanted.
//
// Returns the signed JWT + the decoded claims for the UI to display.
func SignNewToken(
	ctx context.Context,
	store *CredentialStore,
	factoryID, credID, entryName string,
	collectorHost string,
) (*MintedToken, error) {
	cred, err := store.Get(ctx, factoryID, credID)
	if err != nil {
		return nil, err
	}
	if cred.Kind != CredKindSigningKey {
		return nil, fmt.Errorf("credential kind is %q, not %q", cred.Kind, CredKindSigningKey)
	}
	cfg := parseSigningConfig(cred.Config)

	keyPEM, err := store.readSecret(ctx, factoryID, credID)
	if err != nil {
		return nil, err
	}
	signMethod, key, err := parseSigningKey(cfg.Algorithm, keyPEM)
	if err != nil {
		return nil, err
	}

	target := entryName
	if target == "" {
		target = cred.EntryName
	}

	audience, audWarn, err := resolveAudience(ctx, cfg, target, collectorHost)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	exp := now.Add(time.Duration(cfg.LifetimeSeconds) * time.Second)
	claims := jwt.MapClaims{
		"iss":   cfg.Issuer,
		"sub":   cfg.Subject,
		"iat":   now.Unix(),
		"nbf":   now.Unix(),
		"exp":   exp.Unix(),
		"scope": strings.TrimSpace(cfg.Scopes),
		"jti":   randomJTI(),
	}
	if audience != "" {
		claims["aud"] = audience
	}
	if target != "" {
		claims["wlcg.entry"] = target
	}

	tok := jwt.NewWithClaims(signMethod, claims)
	tok.Header["typ"] = cfg.TokenType
	if cfg.KeyID != "" {
		tok.Header["kid"] = cfg.KeyID
	}
	signed, err := tok.SignedString(key)
	if err != nil {
		return nil, fmt.Errorf("sign jwt: %w", err)
	}

	header := map[string]any{}
	for k, v := range tok.Header {
		header[k] = v
	}
	out := &MintedToken{
		Token:     signed,
		Header:    header,
		Claims:    map[string]any(claims),
		ExpiresIn: int64(cfg.LifetimeSeconds),
		Source:    "signing_key",
	}
	if audWarn != "" {
		out.Warnings = append(out.Warnings, audWarn)
	}
	return out, nil
}

func parseSigningKey(algorithm string, keyPEM []byte) (jwt.SigningMethod, any, error) {
	switch strings.ToUpper(algorithm) {
	case "RS256":
		key, err := jwt.ParseRSAPrivateKeyFromPEM(keyPEM)
		if err != nil {
			return nil, nil, fmt.Errorf("parse RSA private key: %w", err)
		}
		return jwt.SigningMethodRS256, key, nil
	case "ES256":
		key, err := jwt.ParseECPrivateKeyFromPEM(keyPEM)
		if err != nil {
			return nil, nil, fmt.Errorf("parse EC private key: %w", err)
		}
		// jwt.ParseECPrivateKeyFromPEM already enforces *ecdsa.PrivateKey.
		_ = (*ecdsa.PrivateKey)(key)
		return jwt.SigningMethodES256, key, nil
	default:
		// Treat unknown alg as RS256 if the key parses; otherwise fail.
		if k, err := jwt.ParseRSAPrivateKeyFromPEM(keyPEM); err == nil {
			_ = (*rsa.PrivateKey)(k)
			return jwt.SigningMethodRS256, k, nil
		}
		return nil, nil, fmt.Errorf("unsupported algorithm %q", algorithm)
	}
}

// resolveAudience evaluates the configured audience template against
// the entry's collector ad. Returns (audience, warning, error). A
// warning is non-fatal — e.g. "no gatekeeper found, used template
// verbatim".
func resolveAudience(
	ctx context.Context,
	cfg SigningConfig,
	entryName, collectorHost string,
) (string, string, error) {
	if strings.TrimSpace(cfg.AudienceStatic) != "" {
		return cfg.AudienceStatic, "", nil
	}
	tmpl := cfg.AudienceTemplate
	if tmpl == "" {
		return "", "", nil
	}
	if !strings.Contains(tmpl, "{gatekeeper}") {
		return tmpl, "", nil
	}
	if entryName == "" || collectorHost == "" {
		return strings.ReplaceAll(tmpl, "{gatekeeper}", ""),
			"audience template references {gatekeeper} but no entry/collector available — left blank",
			nil
	}
	out, err := DiscoverEntries(ctx, collectorHost)
	if err != nil {
		return "", "", fmt.Errorf("resolve audience: %w", err)
	}
	for _, e := range out.Entries {
		if e.EntryName == entryName {
			gk := strings.TrimSpace(e.Gatekeeper)
			if gk == "" {
				return strings.ReplaceAll(tmpl, "{gatekeeper}", ""),
					"entry has no GLIDEIN_Gatekeeper attribute — substituted blank",
					nil
			}
			return strings.ReplaceAll(tmpl, "{gatekeeper}", gk), "", nil
		}
	}
	return "", "", fmt.Errorf("entry %q not advertised on collector %s", entryName, collectorHost)
}

func randomJTI() string {
	return auth_NewUUID()
}

// auth_NewUUID exists to dodge an import cycle (the auth package
// already calls into us via the API layer). Inline a tiny 16-byte
// random hex string — same shape jti claims usually use.
func auth_NewUUID() string {
	return jtiFromRand()
}

func claimAsFloat(m map[string]any, key string) (float64, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch x := v.(type) {
	case float64:
		return x, true
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	}
	return 0, false
}
