// Package scitoken mints WLCG-profile SciTokens (RS256-signed JWTs)
// and serves the JWKS endpoint a verifying HTCondor-CE will OIDC-
// discover. This is the third of three credential paths htgoose
// manages:
//
//   - IDTOKEN to the factory      → internal/condortoken (HS256, POOL key)
//   - IDTOKEN glidein → user pool → internal/condortoken (HS256, POOL key)
//   - SciToken → HTCondor-CE      → THIS PACKAGE (RS256, RSA keypair)
//
// SciTokens differ from condor's IDTOKENs in two important ways:
//
//  1. **Asymmetric signing**: SciTokens use RS256 (RSA-SHA256) so the
//     verifier never needs the private key. The verifier fetches the
//     public key from the issuer's JWKS endpoint over HTTP.
//
//  2. **OIDC discovery**: condor's scitokens-cpp library does
//     ${iss}/.well-known/openid-configuration → reads jwks_uri → GETs
//     that → caches the keys. Verifier configuration only needs the
//     issuer URL; no pinned key on disk.
//
// The Issuer + Server pair below mints tokens AND serves the JWKS
// HTTP endpoints (.well-known/openid-configuration + jwks) the
// verifier expects. Use in tests by:
//
//	iss := scitoken.NewIssuer("http://127.0.0.1:<port>")
//	srv := httptest.NewServer(iss.Handler())
//	iss.URL = srv.URL  // rebind to actual port if dynamic
//	tok, _ := iss.Mint(scitoken.Claims{Subject: "vscode", Audience: ["my-ce"], Scope: "compute.create"})
//	// hand tok to whatever wants a SciToken; verifier will OIDC-
//	// discover by GETting iss.URL/.well-known/openid-configuration.
//
// References:
//   - WLCG Common JWT Profile: https://github.com/WLCG-AuthZ-WG/common-jwt-profile
//   - condor verifier: src/condor_io/condor_auth_scitokens.cpp:265-449
//   - scitokens-cpp (verifier lib): https://github.com/scitokens/scitokens-cpp
package scitoken

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
)

// Issuer is a SciToken issuer: one RSA keypair, one well-known URL.
// Mint() produces a fresh JWT signed by the private key; Handler()
// returns the http.Handler that serves the discovery + JWKS endpoints
// a verifier needs to validate those JWTs.
//
// URL must be the publicly-reachable base URL of the issuer (no
// trailing slash). It MUST match the JWT's iss claim exactly — the
// verifier uses the iss claim to derive the discovery URL, so a
// mismatch makes every token fail at JWKS lookup time.
type Issuer struct {
	URL string

	priv *rsa.PrivateKey
	kid  string
}

// NewIssuer generates a fresh 2048-bit RSA keypair and returns an
// Issuer rooted at the given URL. The keypair lives only in memory;
// for a long-lived production issuer the caller would load a
// persisted key instead (TODO: add LoadIssuerFromPEM when htgoose
// needs that).
func NewIssuer(url string) (*Issuer, error) {
	url = strings.TrimRight(url, "/")
	if url == "" {
		return nil, errors.New("scitoken: issuer URL is required")
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("scitoken: rsa keygen: %w", err)
	}
	kid := keyID(&priv.PublicKey)
	return &Issuer{URL: url, priv: priv, kid: kid}, nil
}

// Claims is the WLCG-shaped payload htgoose stamps into every
// SciToken. Subject + Audience + Scope are required; the rest get
// safe defaults.
type Claims struct {
	Subject  string
	Audience []string // populated as the JWT `aud` claim
	Scope    string   // space-separated WLCG scopes, e.g. "compute.create compute.read"
	Duration time.Duration

	// JWTID, when non-empty, sets jti. Empty → random 16-byte hex.
	JWTID string
}

// Mint signs and returns a fresh JWT. Token includes the standard
// WLCG claims (iss, sub, aud, exp, iat, nbf, jti, scope, ver) and an
// RS256 signature over header+payload.
func (i *Issuer) Mint(c Claims) (string, error) {
	if c.Subject == "" {
		return "", errors.New("scitoken: Claims.Subject required")
	}
	if c.Scope == "" {
		return "", errors.New("scitoken: Claims.Scope required (WLCG profile mandates non-empty scope)")
	}
	if c.Duration <= 0 {
		c.Duration = time.Hour
	}
	if c.JWTID == "" {
		buf := make([]byte, 16)
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return "", fmt.Errorf("scitoken: jti rand: %w", err)
		}
		c.JWTID = hex.EncodeToString(buf)
	}

	header := map[string]string{
		"alg": "RS256",
		"kid": i.kid,
		"typ": "JWT",
	}
	now := time.Now().Unix()
	payload := map[string]interface{}{
		"iss":   i.URL,
		"sub":   c.Subject,
		"iat":   now,
		"nbf":   now,
		"exp":   now + int64(c.Duration/time.Second),
		"jti":   c.JWTID,
		"scope": c.Scope,
		"ver":   "scitoken:2.0",
	}
	switch len(c.Audience) {
	case 0:
		// scitoken:2.0 requires aud, but condor's verifier will accept
		// "ANY" for any-audience tokens. Default to that.
		payload["aud"] = "ANY"
	case 1:
		payload["aud"] = c.Audience[0]
	default:
		payload["aud"] = c.Audience
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("scitoken: header json: %w", err)
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("scitoken: payload json: %w", err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	signingInput := enc(headerJSON) + "." + enc(payloadJSON)

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, i.priv, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("scitoken: rsa sign: %w", err)
	}
	return signingInput + "." + enc(sig), nil
}

// PublicKeyPEM returns the PEM-encoded public-key bytes — handy for
// tests that need to verify our tokens with a JWT library that
// doesn't speak JWKS.
func (i *Issuer) PublicKeyPEM() ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(&i.priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("scitoken: marshal pubkey: %w", err)
	}
	b64 := base64.StdEncoding.EncodeToString(der)
	const lineLen = 64
	var body strings.Builder
	for j := 0; j < len(b64); j += lineLen {
		end := j + lineLen
		if end > len(b64) {
			end = len(b64)
		}
		body.WriteString(b64[j:end])
		body.WriteByte('\n')
	}
	return []byte("-----BEGIN PUBLIC KEY-----\n" + body.String() + "-----END PUBLIC KEY-----\n"), nil
}

// Handler returns the http.Handler that implements OIDC discovery
// plus the JWKS endpoint. Mount it at the issuer URL's base path:
//
//	http.Handle("/", iss.Handler())
//
// or for a test server:
//
//	srv := httptest.NewServer(iss.Handler())
//	iss.URL = srv.URL
//
// Routes:
//
//	GET /.well-known/openid-configuration → { "issuer": ..., "jwks_uri": ".../jwks" }
//	GET /jwks                             → { "keys": [<RSA public key as JWK>] }
//
// Both are JSON, both Cache-Control: no-store. condor's scitokens-cpp
// will hit these on first verification; nothing else is required.
func (i *Issuer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":   i.URL,
			"jwks_uri": i.URL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		jwk := map[string]string{
			"kty": "RSA",
			"use": "sig",
			"alg": "RS256",
			"kid": i.kid,
			"n":   base64.RawURLEncoding.EncodeToString(i.priv.PublicKey.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(i.priv.PublicKey.E)).Bytes()),
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"keys": []map[string]string{jwk},
		})
	})
	return mux
}

// keyID derives a stable kid from the public key's modulus. SHA-256
// truncated to 16 chars (hex) — short enough to fit in a JWT header
// but unique enough across keypairs we'd generate in one test run.
func keyID(pub *rsa.PublicKey) string {
	sum := sha256.Sum256(pub.N.Bytes())
	return hex.EncodeToString(sum[:8])
}
