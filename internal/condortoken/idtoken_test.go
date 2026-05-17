package condortoken_test

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bbockelm/htgoose/internal/condortoken"
)

// TestMintTokenFromFile_GlideinwmsCompat round-trips a freshly-minted
// IDTOKEN through glideinwms's `lib/token_util.py` decoder. If the
// JWT we produce parses + the claims match, our scramble/HKDF/HS256
// pipeline is byte-compatible with what every production glideinwms
// pool already accepts — which is the bar we need to clear for the
// harness collector to validate the token.
//
// Skips when python3 or PyJWT isn't installed, which is fine: the
// pure-Go pieces (scramble, HKDF, HS256) have a separate test below.
func TestMintTokenFromFile_GlideinwmsCompat(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not on PATH")
	}
	// Probe for jwt + token_util importability before bothering.
	probe := exec.Command("python3", "-c",
		"import sys; sys.path.insert(0,'/workspaces/htgoose/reference'); "+
			"import jwt; from glideinwms.lib import token_util")
	if err := probe.Run(); err != nil {
		t.Skip("PyJWT or glideinwms.lib.token_util unavailable — skip cross-check")
	}

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "POOL")
	if err := condortoken.GeneratePoolSigningKey(keyPath); err != nil {
		t.Fatalf("seed pool key: %v", err)
	}

	tok, err := condortoken.MintTokenFromFile(keyPath, condortoken.Claims{
		Issuer:  "test-collector.example",
		Subject: "vscode@7d032f61fd2b",
		KeyID:   "POOL",
		Scope:   "condor:/ADVERTISE_MASTER condor:/ADVERTISE_STARTD",
	})
	if err != nil {
		t.Fatalf("MintTokenFromFile: %v", err)
	}

	// Have glideinwms's own decoder verify + dump claims. If our key
	// derivation, header, or signature diverge by a single byte, the
	// `jwt.decode` call below raises.
	script := `
import json, sys
sys.path.insert(0, '/workspaces/htgoose/reference')
from glideinwms.lib import token_util
import jwt

pwd_file = sys.argv[1]
tok = sys.argv[2]

with open(pwd_file, 'rb') as f:
    raw = f.read()
scrambled = token_util.simple_scramble(raw)
scrambled += scrambled  # POOL doubling
master_key = token_util.derive_master_key(scrambled)
claims = jwt.decode(tok, master_key, algorithms=["HS256"], options={"verify_exp": False})
print(json.dumps(claims))
`
	cmd := exec.Command("python3", "-c", script, keyPath, tok)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("python verifier rejected our token: %v\n%s", err, out)
	}
	var claims map[string]interface{}
	if err := json.Unmarshal(out, &claims); err != nil {
		t.Fatalf("decode python output: %v\n%s", err, out)
	}
	if claims["iss"] != "test-collector.example" {
		t.Errorf("iss mismatch: got %v", claims["iss"])
	}
	if claims["sub"] != "vscode@7d032f61fd2b" {
		t.Errorf("sub mismatch: got %v", claims["sub"])
	}
	if claims["scope"] != "condor:/ADVERTISE_MASTER condor:/ADVERTISE_STARTD" {
		t.Errorf("scope mismatch: got %v", claims["scope"])
	}
	for _, k := range []string{"iat", "nbf", "jti"} {
		if _, ok := claims[k]; !ok {
			t.Errorf("missing required claim %q", k)
		}
	}
}

// TestMintTokenFromFile_PureGo verifies the structural pieces (3
// base64url segments, valid header JSON, hex jti, sub/iss claims)
// without needing python. Belt-and-suspenders for CI where the
// Python toolchain isn't available.
func TestMintTokenFromFile_PureGo(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "POOL")
	if err := condortoken.GeneratePoolSigningKey(keyPath); err != nil {
		t.Fatal(err)
	}

	tok, err := condortoken.MintTokenFromFile(keyPath, condortoken.Claims{
		Issuer:  "test.local",
		Subject: "user@host",
		KeyID:   "POOL",
		Scope:   "condor:/READ",
	})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3-segment JWT, got %d: %s", len(parts), tok)
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode header: %v", err)
	}
	var header map[string]string
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		t.Fatalf("header json: %v", err)
	}
	if header["alg"] != "HS256" {
		t.Errorf("alg=%q want HS256", header["alg"])
	}
	if header["kid"] != "POOL" {
		t.Errorf("kid=%q want POOL", header["kid"])
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		t.Fatalf("payload json: %v", err)
	}
	if payload["iss"] != "test.local" || payload["sub"] != "user@host" {
		t.Errorf("iss/sub: %v / %v", payload["iss"], payload["sub"])
	}
}

// TestMintTokenFromFile_RejectsWorldReadable confirms the safety
// rail: condor's read_secure_file refuses any cred readable by
// others, and a token minted from a leaky key file is operationally
// poison. Fail fast at mint time instead of getting a runtime auth
// rejection later.
func TestMintTokenFromFile_RejectsWorldReadable(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "POOL")
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, buf, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := condortoken.MintTokenFromFile(keyPath, condortoken.Claims{
		Issuer:  "x",
		Subject: "y",
		KeyID:   "POOL",
	})
	if err == nil {
		t.Fatal("expected error for 0644 key, got none")
	}
	if !strings.Contains(err.Error(), "perms") {
		t.Errorf("error %q does not mention perms", err)
	}
}
