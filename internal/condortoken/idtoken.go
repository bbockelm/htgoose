// Package condortoken mints HTCondor IDTOKENs (JWTs) so htgoose can
// hand a glidein a credential its condor_master can use to authenticate
// against the user pool's collector.
//
// The on-the-wire format is a standard JWT (HS256) but the key
// derivation matches glideinwms's `lib/token_util.py` exactly so the
// tokens we mint round-trip through any condor pool that already
// accepts glideinwms-minted ones:
//
//  1. Read raw bytes from the password file at SEC_PASSWORD_DIRECTORY/<kid>
//     (or SEC_TOKEN_POOL_SIGNING_KEY_FILE for kid="POOL").
//  2. XOR-scramble with the 4-byte pattern 0xDE,0xAD,0xBE,0xEF
//     (cycled across the buffer).
//  3. For kid="POOL" only: double the scrambled buffer
//     (`password += password`). This is a glideinwms compat quirk
//     copied straight from condor's own token bootstrap.
//  4. HKDF-SHA256(salt="htcondor", info="master jwt", length=32) over
//     the scrambled (and possibly-doubled) buffer.
//  5. HS256-sign a JWT whose payload carries iss/sub/iat/nbf/jti
//     (always) and exp/scope (when supplied).
//
// References:
//   - glideinwms `lib/token_util.py:140-237` (sign_token,
//     create_and_sign_token).
//   - condor `src/condor_io/condor_auth_passwd.cpp:226-238` (issuer
//     check on the receiving side).
//   - condor `src/condor_utils/store_cred.cpp:2624-2649` (key file
//     path: SEC_PASSWORD_DIRECTORY/<kid> vs POOL).
package condortoken

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/hkdf"
)

// simpleScramble XOR-cycles the buffer with 0xDE,0xAD,0xBE,0xEF.
// Mirrors `simple_scramble` in glideinwms's token_util.py. Same input
// → same output; calling twice cancels out.
func simpleScramble(buf []byte) []byte {
	pat := [4]byte{0xDE, 0xAD, 0xBE, 0xEF}
	out := make([]byte, len(buf))
	for i, b := range buf {
		out[i] = b ^ pat[i%4]
	}
	return out
}

// deriveMasterKey runs HKDF-SHA256 with the fixed condor salt/info
// over the scrambled password. The 32-byte output is the JWT HMAC
// signing key. Matches `derive_master_key` in token_util.py.
func deriveMasterKey(password []byte) ([]byte, error) {
	reader := hkdf.New(sha256.New, password, []byte("htcondor"), []byte("master jwt"))
	out := make([]byte, 32)
	if _, err := io.ReadFull(reader, out); err != nil {
		return nil, fmt.Errorf("hkdf: %w", err)
	}
	return out, nil
}

// Claims is the JWT payload htgoose stamps into every IDTOKEN it
// mints. Issuer/Subject/KID are required; Scope and Duration are
// optional (empty Scope ⇒ no scope claim; zero Duration ⇒ no exp).
type Claims struct {
	Issuer   string
	Subject  string
	KeyID    string
	Scope    string
	Duration time.Duration
}

// MintTokenFromFile reads the signing-key file at pwdFile, derives
// the HMAC key the same way glideinwms / condor do (scramble → HKDF,
// with the POOL-only doubling), and returns the HS256-signed JWT.
//
// pwdFile mode is checked: condor's read_secure_file rejects
// world-readable secrets, and any IDTOKEN we hand to a glidein that
// got minted from a world-readable key would be revoked the moment
// the operator noticed. We fail fast instead.
func MintTokenFromFile(pwdFile string, c Claims) (string, error) {
	info, err := os.Stat(pwdFile)
	if err != nil {
		return "", fmt.Errorf("stat %s: %w", pwdFile, err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("condortoken: %s perms %v not 0600-clean — condor will reject", pwdFile, info.Mode().Perm())
	}
	raw, err := os.ReadFile(pwdFile)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", pwdFile, err)
	}
	return MintTokenFromBytes(raw, c)
}

// MintTokenFromBytes is the in-memory variant: signs an IDTOKEN
// from the raw (pre-unscramble) bytes of an HTCondor password
// file. Used by callers that hold the key bytes in memory rather
// than on disk — e.g. the factory's per-glidein on-demand minter,
// which unseals an envelope-encrypted key from the DB, signs one
// token, and immediately drops the cleartext.
//
// Same derivation as MintTokenFromFile after the file read:
// simple_scramble → POOL-only doubling → HKDF → HS256.
func MintTokenFromBytes(raw []byte, c Claims) (string, error) {
	if c.Issuer == "" || c.Subject == "" || c.KeyID == "" {
		return "", fmt.Errorf("condortoken: Issuer, Subject, KeyID all required")
	}
	if len(raw) == 0 {
		return "", fmt.Errorf("condortoken: signing key is empty")
	}
	scrambled := simpleScramble(raw)
	// POOL-only doubling. glideinwms's token_util.py:233-234 does
	// `if kid == "POOL": password += password` — a quirk inherited
	// from condor itself, where the pool-wide key gets folded so
	// 16-byte raw files still hit the HKDF minimum.
	if c.KeyID == "POOL" {
		scrambled = append(scrambled, scrambled...)
	}
	master, err := deriveMasterKey(scrambled)
	if err != nil {
		return "", err
	}
	return signToken(master, c)
}

// signToken builds the JWT body + signature once we have the derived
// HMAC key. Separated from MintTokenFromFile so tests can drive the
// signer with a known key without round-tripping through the file.
func signToken(masterKey []byte, c Claims) (string, error) {
	header := map[string]string{
		"alg": "HS256",
		"kid": c.KeyID,
		"typ": "JWT",
	}
	now := time.Now().Unix()
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", fmt.Errorf("jti rand: %w", err)
	}
	payload := map[string]interface{}{
		"sub": c.Subject,
		"iat": now,
		"nbf": now,
		"jti": hex.EncodeToString(jti),
		"iss": c.Issuer,
	}
	if c.Duration > 0 {
		payload["exp"] = now + int64(c.Duration/time.Second)
	}
	if c.Scope != "" {
		payload["scope"] = c.Scope
	}

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", fmt.Errorf("header json: %w", err)
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("payload json: %w", err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	signingInput := enc(headerJSON) + "." + enc(payloadJSON)
	mac := hmac.New(sha256.New, masterKey)
	_, _ = mac.Write([]byte(signingInput))
	sig := enc(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

// GeneratePoolSigningKey writes a fresh 32-byte random key at dst
// with mode 0600 — the on-disk shape condor's
// SEC_TOKEN_POOL_SIGNING_KEY_FILE expects. Parent dir is created if
// missing.
//
// Use this in tests to seed the harness's signing key so the
// collector has something to verify against; in production htgoose
// would derive this from the operator-managed pool password instead.
func GeneratePoolSigningKey(dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return err
	}
	return os.WriteFile(dst, buf, 0o600)
}
