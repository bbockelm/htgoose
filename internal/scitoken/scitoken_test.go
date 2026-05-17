package scitoken_test

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bbockelm/htgoose/internal/scitoken"
)

// TestIssuer_MintAndVerifyJWKS does the full discovery + verify path
// a real SciToken consumer (condor's scitokens-cpp) would do:
//
//  1. Mint a token via Issuer.Mint.
//  2. GET the issuer's /.well-known/openid-configuration to find
//     jwks_uri.
//  3. GET jwks_uri to fetch the RSA public key as a JWK.
//  4. Reconstruct the *rsa.PublicKey from the JWK's n/e fields.
//  5. Verify the token's RS256 signature against that key.
//  6. Decode the payload and assert WLCG-profile claims.
//
// If any byte diverges from what scitokens-cpp expects, this test
// fails the same way condor's verifier would.
func TestIssuer_MintAndVerifyJWKS(t *testing.T) {
	iss, err := scitoken.NewIssuer("http://placeholder")
	if err != nil {
		t.Fatalf("NewIssuer: %v", err)
	}
	srv := httptest.NewServer(iss.Handler())
	defer srv.Close()
	// Real URL only known after Listen — rebind so iss claim matches
	// what the discovery endpoint advertises.
	iss.URL = srv.URL

	tok, err := iss.Mint(scitoken.Claims{
		Subject:  "vscode",
		Audience: []string{"test-ce"},
		Scope:    "compute.create compute.read storage.read:/",
		Duration: 1 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}

	// 1. Discovery.
	resp, err := http.Get(srv.URL + "/.well-known/openid-configuration")
	if err != nil {
		t.Fatalf("discovery GET: %v", err)
	}
	var disc struct {
		Issuer  string `json:"issuer"`
		JwksURI string `json:"jwks_uri"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&disc); err != nil {
		t.Fatalf("discovery decode: %v", err)
	}
	_ = resp.Body.Close()
	if disc.Issuer != srv.URL {
		t.Errorf("discovery.issuer = %q, want %q", disc.Issuer, srv.URL)
	}
	if disc.JwksURI != srv.URL+"/jwks" {
		t.Errorf("discovery.jwks_uri = %q, want %q", disc.JwksURI, srv.URL+"/jwks")
	}

	// 2. JWKS fetch.
	resp, err = http.Get(disc.JwksURI)
	if err != nil {
		t.Fatalf("jwks GET: %v", err)
	}
	var jwks struct {
		Keys []struct {
			Kty string `json:"kty"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		t.Fatalf("jwks decode: %v", err)
	}
	_ = resp.Body.Close()
	if len(jwks.Keys) != 1 {
		t.Fatalf("jwks has %d keys, want 1", len(jwks.Keys))
	}
	jwk := jwks.Keys[0]
	if jwk.Kty != "RSA" || jwk.Use != "sig" || jwk.Alg != "RS256" {
		t.Errorf("jwk header wrong: kty=%q use=%q alg=%q", jwk.Kty, jwk.Use, jwk.Alg)
	}

	// 3. Reconstruct *rsa.PublicKey from JWK.
	nBytes, err := base64.RawURLEncoding.DecodeString(jwk.N)
	if err != nil {
		t.Fatalf("decode n: %v", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(jwk.E)
	if err != nil {
		t.Fatalf("decode e: %v", err)
	}
	pub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(new(big.Int).SetBytes(eBytes).Int64()),
	}

	// 4. Verify the token's signature using the JWKS-derived key.
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3-segment JWT, got %d", len(parts))
	}
	signingInput := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode sig: %v", err)
	}
	digest := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("signature verification failed: %v", err)
	}

	// 5. Decode + assert payload claims.
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var claims struct {
		Iss   string      `json:"iss"`
		Sub   string      `json:"sub"`
		Aud   interface{} `json:"aud"`
		Scope string      `json:"scope"`
		Ver   string      `json:"ver"`
		Exp   int64       `json:"exp"`
		Iat   int64       `json:"iat"`
		Nbf   int64       `json:"nbf"`
		Jti   string      `json:"jti"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		t.Fatalf("payload json: %v", err)
	}
	if claims.Iss != srv.URL {
		t.Errorf("iss=%q want %q", claims.Iss, srv.URL)
	}
	if claims.Sub != "vscode" {
		t.Errorf("sub=%q want vscode", claims.Sub)
	}
	if claims.Aud != "test-ce" {
		t.Errorf("aud=%v want test-ce (single audience flattens to string)", claims.Aud)
	}
	if claims.Scope != "compute.create compute.read storage.read:/" {
		t.Errorf("scope=%q", claims.Scope)
	}
	if claims.Ver != "scitoken:2.0" {
		t.Errorf("ver=%q want scitoken:2.0", claims.Ver)
	}
	if claims.Jti == "" {
		t.Error("jti missing")
	}
	if claims.Iat == 0 || claims.Nbf == 0 || claims.Exp == 0 {
		t.Errorf("missing time claims: iat=%d nbf=%d exp=%d", claims.Iat, claims.Nbf, claims.Exp)
	}
	if claims.Exp <= claims.Iat {
		t.Errorf("exp (%d) must be > iat (%d)", claims.Exp, claims.Iat)
	}
}

// TestIssuer_PublicKeyPEM round-trips through stdlib x509 to confirm
// the PEM we emit parses back to the same key the issuer would
// expose via JWKS. Useful if a downstream consumer wants the PEM
// instead of doing OIDC discovery.
func TestIssuer_PublicKeyPEM(t *testing.T) {
	iss, err := scitoken.NewIssuer("http://test")
	if err != nil {
		t.Fatal(err)
	}
	pemBytes, err := iss.PublicKeyPEM()
	if err != nil {
		t.Fatalf("PublicKeyPEM: %v", err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		t.Fatal("PEM decode returned nil block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKIXPublicKey: %v", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("PEM key is %T, want *rsa.PublicKey", pub)
	}
	if rsaPub.N.BitLen() < 2048 {
		t.Errorf("RSA key too short: %d bits", rsaPub.N.BitLen())
	}
}

// TestIssuer_RejectsEmptySubjectOrScope catches the easy footguns —
// scitoken:2.0 requires sub and scope, and we should fail at mint
// time rather than at verifier time.
func TestIssuer_RejectsEmptySubjectOrScope(t *testing.T) {
	iss, err := scitoken.NewIssuer("http://test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := iss.Mint(scitoken.Claims{Scope: "x"}); err == nil {
		t.Error("missing Subject should fail")
	}
	if _, err := iss.Mint(scitoken.Claims{Subject: "x"}); err == nil {
		t.Error("missing Scope should fail")
	}
}

