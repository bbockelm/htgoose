package groups

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/bbockelm/cedar/commands"
	htcondor "github.com/bbockelm/golang-htcondor"

	"github.com/bbockelm/htgoose/internal/condortoken"
	"github.com/bbockelm/htgoose/internal/settings"
)

// UserPoolConfig is the combined view the UI sees: collector +
// trust_domain pulled from the existing `settings` table
// (target_pool / trust_domain — the same source of truth the
// matcher uses), plus credential availability flags from
// frontend_user_pool. Cleartext credential material never
// appears in the response; HasSigningKey / HasStaticToken are
// the only signals.
//
// ActiveStrategy reports which path Mint() will take given the
// current configuration: "signing_key" (preferred whenever the
// key is present), "static_token", or "" when neither is set.
type UserPoolConfig struct {
	Collector      string    `json:"collector"`
	TrustDomain    string    `json:"trust_domain"`
	KeyID          string    `json:"key_id"`
	HasSigningKey  bool      `json:"has_signing_key"`
	HasStaticToken bool      `json:"has_static_token"`
	ActiveStrategy string    `json:"active_strategy"`
	UpdatedAt      time.Time `json:"updated_at"`

	// StaticTokenClaims is the publicly-readable JWT payload of
	// the stored static token, when one is present. Zero value
	// otherwise. Surfacing the claims (sub / iss / iat / exp /
	// scope) saves the operator a `condor_token_create -p` round-
	// trip when they're trying to remember what they uploaded;
	// no sensitive material exposed (the signature stays sealed).
	StaticTokenClaims JWTClaims `json:"static_token_claims,omitempty"`
}

// UserPoolStore is the singleton-row CRUD + the on-demand minter.
// Lives in the groups package because the minter is the one piece
// of state the matcher / control-loop side needs alongside the
// group definitions.
//
// Composition with settings: this store *reads* collector and
// trust_domain from the supplied *settings.Store and *writes* only
// the signing-key envelope to its own row. Operators edit those
// two values via the existing /api/v1/settings flow (already in
// the UI); they edit the signing key via /api/v1/user-pool.
type UserPoolStore struct {
	db       *sql.DB
	seal     *AESGCMSeal
	settings *settings.Store
}

// NewUserPoolStore wraps the DB + the same seal NewCredentialStore
// uses + the settings store so we can pull collector/trust_domain
// from the same place the matcher does.
func NewUserPoolStore(db *sql.DB, seal *AESGCMSeal, s *settings.Store) *UserPoolStore {
	return &UserPoolStore{db: db, seal: seal, settings: s}
}

// ErrUserPoolNotConfigured is returned by Get when *neither* the
// signing-key row nor the settings rows have been written yet.
// We don't differentiate "key set, settings empty" from the
// opposite — the UI hint covers both: configure the missing
// half.
var ErrUserPoolNotConfigured = errors.New("groups: user pool not configured")

// ErrNoUserPoolCredential is returned by MintGlideinToken when
// neither a signing key nor a static IDTOKEN is configured. The
// operator may have set the collector + trust_domain in settings
// but not yet uploaded either credential.
var ErrNoUserPoolCredential = errors.New("groups: no user-pool credential (signing key or static token) configured")

// ErrNoSigningKey is the legacy alias of ErrNoUserPoolCredential.
// Kept so existing call sites that errors.Is against the old name
// still work; new code should use ErrNoUserPoolCredential.
var ErrNoSigningKey = ErrNoUserPoolCredential

// Get assembles a view of the current user-pool config. Returns
// ErrUserPoolNotConfigured only when *nothing* is set on either
// side (a fresh install before the operator touched anything).
func (s *UserPoolStore) Get(ctx context.Context) (*UserPoolConfig, error) {
	collector, trustDomain, _ := s.readSettings(ctx)
	keyID, hasKey, hasToken, updated, rowErr := s.readCredRow(ctx)
	// "Nothing configured" only when both halves are unset.
	if rowErr != nil && collector == "" && trustDomain == "" {
		if errors.Is(rowErr, sql.ErrNoRows) {
			return nil, ErrUserPoolNotConfigured
		}
		return nil, rowErr
	}
	cfg := &UserPoolConfig{
		Collector:      collector,
		TrustDomain:    trustDomain,
		KeyID:          keyID,
		HasSigningKey:  hasKey,
		HasStaticToken: hasToken,
		UpdatedAt:      updated,
	}
	if cfg.KeyID == "" {
		cfg.KeyID = "POOL"
	}
	switch {
	case hasKey:
		cfg.ActiveStrategy = StrategySigningKey
	case hasToken:
		cfg.ActiveStrategy = StrategyStaticToken
	}
	// Surface the stored static token's public claims so the UI
	// can show "uploaded a token with subject=X, expires Y" without
	// asking the operator to remember what they pasted. Cheap (one
	// unseal + base64-decode); failures here are silent — the
	// status grid will just show no claims, which is better than
	// failing the whole Get.
	if hasToken {
		if claims, err := s.StaticTokenClaims(ctx); err == nil {
			cfg.StaticTokenClaims = claims
		}
	}
	return cfg, nil
}

// Strategy constants reported in UserPoolConfig.ActiveStrategy
// and used by callers to branch on Mint behavior. The values are
// stable wire strings — the UI keys filter pills off them.
const (
	StrategySigningKey  = "signing_key"
	StrategyStaticToken = "static_token"
)

// PutOptions controls Put. KeyID empty → "POOL".
//
// Both credential fields are optional and each defaults to
// "leave whatever's stored" when empty:
//
//   - SigningKey: raw scrambled bytes of the password file
//     (e.g. /etc/condor/passwords.d/POOL). Production path.
//   - StaticToken: a pre-minted IDTOKEN string (the JWT itself,
//     not base64'd). Operator-supplied; we seal it. Useful
//     during bring-up when the operator already has
//     condor_token_create output and doesn't want to wire the
//     pool password into htgoose yet.
//
// When both are supplied the signing key wins at mint time;
// the static token stays in the row as a fallback for the
// (rare) case where the operator demotes back later. Operators
// who want a clean swap should call Delete first.
//
// Note: collector + trust_domain are NOT settable through this
// endpoint; they go through /api/v1/settings (and live in the
// settings table).
type PutOptions struct {
	KeyID       string
	SigningKey  []byte
	StaticToken []byte
}

// Put writes/replaces the credential envelopes (and key_id).
// Empty SigningKey / StaticToken each preserve their existing
// stored value, so the UI can edit the key_id alone, or replace
// one credential without disturbing the other.
//
// All sealing happens before any DB write so a seal failure
// leaves the row untouched.
func (s *UserPoolStore) Put(ctx context.Context, opts PutOptions) error {
	keyID := opts.KeyID
	if keyID == "" {
		keyID = "POOL"
	}
	var sealedKey, sealedTok string
	if len(opts.SigningKey) > 0 {
		if s.seal == nil {
			return errors.New("groups: cannot store signing key without a configured KEK")
		}
		var err error
		sealedKey, err = s.seal.Seal(opts.SigningKey)
		if err != nil {
			return fmt.Errorf("groups: seal user-pool signing key: %w", err)
		}
	}
	if len(opts.StaticToken) > 0 {
		if s.seal == nil {
			return errors.New("groups: cannot store static token without a configured KEK")
		}
		var err error
		sealedTok, err = s.seal.Seal(opts.StaticToken)
		if err != nil {
			return fmt.Errorf("groups: seal user-pool static token: %w", err)
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	const q = `
		INSERT INTO frontend_user_pool(id, key_id, signing_key_envelope, static_token_envelope, updated_at)
		VALUES (1, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			key_id                = excluded.key_id,
			signing_key_envelope  = CASE WHEN excluded.signing_key_envelope = ''
			                              THEN frontend_user_pool.signing_key_envelope
			                              ELSE excluded.signing_key_envelope END,
			static_token_envelope = CASE WHEN excluded.static_token_envelope = ''
			                              THEN frontend_user_pool.static_token_envelope
			                              ELSE excluded.static_token_envelope END,
			updated_at            = excluded.updated_at`
	if _, err := s.db.ExecContext(ctx, q,
		keyID, sealedKey, sealedTok, now); err != nil {
		return fmt.Errorf("groups: upsert user pool: %w", err)
	}
	return nil
}

// ClearSigningKey wipes only the signing-key envelope (the
// static token, if any, is kept). Symmetric to ClearStaticToken;
// both are exposed because the UI needs to drop one without
// rotating the other.
func (s *UserPoolStore) ClearSigningKey(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE frontend_user_pool
		    SET signing_key_envelope = '', updated_at = ?
		  WHERE id = 1`, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("groups: clear signing key: %w", err)
	}
	return nil
}

// ClearStaticToken wipes only the static-token envelope.
func (s *UserPoolStore) ClearStaticToken(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE frontend_user_pool
		    SET static_token_envelope = '', updated_at = ?
		  WHERE id = 1`, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return fmt.Errorf("groups: clear static token: %w", err)
	}
	return nil
}

// Delete drops the singleton key row. Collector / trust_domain in
// the settings table are unaffected; an operator who wants to
// fully clear pool config has to also clear those via /settings.
func (s *UserPoolStore) Delete(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx,
		`DELETE FROM frontend_user_pool WHERE id = 1`)
	if err != nil {
		return fmt.Errorf("groups: delete user pool: %w", err)
	}
	return nil
}

// MintGlideinToken returns the IDTOKEN the factory should hand to
// one glidein. Two paths:
//
//   - Signing-key path (preferred): unseal the operator's pool
//     signing key, sign a fresh JWT with a unique JTI and
//     subject "<entry>@<trust_domain>", drop the cleartext key.
//     This is the production path. Used whenever the signing
//     key is configured, even if a static token is also stored.
//
//   - Static-token path (fallback): the operator pre-pasted a
//     pre-minted token; we unseal and return it. No per-glidein
//     uniqueness; if the token leaks, every glidein has the same
//     credential. Fine for testing / early bring-up where the
//     operator hasn't wired the pool password into htgoose yet.
//
// Returns (token, collector, trust_domain) so the caller can
// stuff all three into one downstream payload without a re-fetch.
// `entryName` is consulted only on the signing-key path (it
// becomes the subject); the static token's own claims are
// whatever the operator put in it.
func (s *UserPoolStore) MintGlideinToken(ctx context.Context,
	entryName string, validity time.Duration, scopes []string,
) (token, collector, trustDomain string, err error) {
	collector, trustDomain, _ = s.readSettings(ctx)
	if collector == "" {
		return "", "", "", errors.New(
			"groups: user pool collector not set (configure target_pool in /settings)")
	}
	keyID, hasKey, hasToken, _, rowErr := s.readCredRow(ctx)
	if rowErr != nil && !errors.Is(rowErr, sql.ErrNoRows) {
		return "", "", "", fmt.Errorf("groups: read user pool: %w", rowErr)
	}
	if !hasKey && !hasToken {
		return "", "", "", ErrNoUserPoolCredential
	}
	if s.seal == nil {
		return "", "", "", errors.New("groups: KEK not loaded; cannot unseal credential")
	}

	// Signing-key path takes precedence.
	if hasKey {
		if keyID == "" {
			keyID = "POOL"
		}
		row := s.db.QueryRowContext(ctx,
			`SELECT signing_key_envelope FROM frontend_user_pool WHERE id = 1`)
		var envelope string
		if err := row.Scan(&envelope); err != nil {
			return "", "", "", fmt.Errorf("groups: load signing key: %w", err)
		}
		scrambled, err := s.seal.Open(envelope)
		if err != nil {
			return "", "", "", fmt.Errorf("groups: unseal signing key: %w", err)
		}
		defer zero(scrambled)

		scope := ""
		if len(scopes) > 0 {
			scope = "condor:/" + strings.Join(scopes, " condor:/")
		}
		tok, err := condortoken.MintTokenFromBytes(scrambled, condortoken.Claims{
			Issuer:   trustDomain,
			Subject:  GlideinSubject(entryName, trustDomain),
			KeyID:    keyID,
			Scope:    scope,
			Duration: validity,
		})
		if err != nil {
			return "", "", "", err
		}
		return tok, collector, trustDomain, nil
	}

	// Static-token fallback.
	row := s.db.QueryRowContext(ctx,
		`SELECT static_token_envelope FROM frontend_user_pool WHERE id = 1`)
	var envelope string
	if err := row.Scan(&envelope); err != nil {
		return "", "", "", fmt.Errorf("groups: load static token: %w", err)
	}
	tokBytes, err := s.seal.Open(envelope)
	if err != nil {
		return "", "", "", fmt.Errorf("groups: unseal static token: %w", err)
	}
	return strings.TrimSpace(string(tokBytes)), collector, trustDomain, nil
}

// TestOptions configures one Test() call. All fields optional;
// each empty field falls back to whatever's stored. Lets the
// operator preview a credential before clicking Save — paste
// the bytes, click Test, get a real "this would authenticate"
// answer without committing anything to the DB.
type TestOptions struct {
	KeyID       string
	SigningKey  []byte
	StaticToken []byte
	// Strategy forces a specific path even when both credentials
	// are available. "" follows the normal precedence (signing
	// key wins). "signing_key" or "static_token" let the UI test
	// each path independently.
	Strategy string
}

// TestResult is the structured outcome from one Test() call.
// Either Error is non-empty (the test failed; the field tells
// the operator why) or it's blank and the other fields describe
// what succeeded. Either way the UI gets enough to render a
// useful answer instead of a vague "test passed".
type TestResult struct {
	OK           bool   `json:"ok"`
	Strategy     string `json:"strategy"`
	Stage        string `json:"stage"` // "mint" | "ping"; where success or failure landed
	Error        string `json:"error,omitempty"`
	Subject      string `json:"subject,omitempty"`
	Collector    string `json:"collector,omitempty"`
	TrustDomain  string `json:"trust_domain,omitempty"`
	// PingResult fields (when Stage == "ping").
	NegotiatedAuthMethod string `json:"negotiated_auth_method,omitempty"`
	AuthenticatedUser    string `json:"authenticated_user,omitempty"`
	Encryption           bool   `json:"encryption,omitempty"`
}

// Test exercises a credential end-to-end without persisting
// anything new. The flow:
//
//  1. Resolve a token: use the operator-supplied draft if
//     present (so an unsaved paste can be tested), else fall
//     back to whatever's stored. Signing-key path mints a fresh
//     short-lived JWT; static-token path returns the stored
//     bytes.
//  2. Open a cedar handshake against the configured collector
//     using that token. Cedar's `Collector.Ping` authenticates
//     then drops the connection — same code path a glidein
//     would run on startup.
//
// The minted token (if any) is short-lived (60s) and never
// persisted; the test mint reuses the production Claims shape
// so the negotiated identity matches what real glideins would
// present.
func (s *UserPoolStore) Test(ctx context.Context, opts TestOptions) (*TestResult, error) {
	collector, trustDomain, _ := s.readSettings(ctx)
	res := &TestResult{
		Collector:   collector,
		TrustDomain: trustDomain,
	}
	if collector == "" {
		res.Stage = "config"
		res.Error = "collector not set (configure target_pool in /settings)"
		return res, nil
	}
	if s.seal == nil && (len(opts.SigningKey) == 0 && len(opts.StaticToken) == 0) {
		// We'd have to unseal stored bytes; can't without a KEK.
		res.Stage = "config"
		res.Error = "credential KEK not loaded; cannot test stored credentials"
		return res, nil
	}

	tok, strategy, mintErr := s.resolveTestToken(ctx, opts, trustDomain)
	res.Strategy = strategy
	if mintErr != nil {
		res.Stage = "mint"
		res.Error = mintErr.Error()
		return res, nil
	}
	// Surface the token's actual subject for transparency.
	// Signing-key path: we know it because we just stamped it.
	// Static-token path: parse it out of the JWT payload — JWTs
	// are public-readable JSON, no opaqueness involved.
	if strategy == StrategySigningKey {
		res.Subject = GlideinSubject("test", trustDomain)
	} else if sub := jwtSubject(tok); sub != "" {
		res.Subject = sub
	}

	// Ping the collector with the token. 15s timeout — generous
	// enough for trans-Atlantic ping but tight enough that a UI
	// click doesn't appear to hang.
	pingCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	peerName := trustDomain
	if peerName == "" {
		peerName = collector
	}
	secCfg, err := htcondor.NewClientSecurityConfig(pingCtx, tok, peerName,
		commands.DC_NOP, "CLIENT", nil)
	if err != nil {
		res.Stage = "ping"
		res.Error = "build security config: " + err.Error()
		return res, nil
	}
	authCtx := htcondor.WithSecurityConfig(pingCtx, secCfg)
	coll := htcondor.NewCollector(collector)
	ping, err := coll.Ping(authCtx)
	if err != nil {
		res.Stage = "ping"
		res.Error = err.Error()
		return res, nil
	}
	res.OK = true
	res.Stage = "ping"
	res.NegotiatedAuthMethod = ping.AuthMethod
	res.AuthenticatedUser = ping.User
	res.Encryption = ping.Encryption
	return res, nil
}

// resolveTestToken picks the token to ping with: draft bytes
// from the operator's in-flight paste, falling back to stored.
// Signing key takes precedence unless opts.Strategy forces a
// path. Returns (token, strategyUsed, err).
func (s *UserPoolStore) resolveTestToken(ctx context.Context,
	opts TestOptions, trustDomain string,
) (string, string, error) {
	// Decide which path to take. Honour opts.Strategy when set;
	// otherwise prefer signing key whenever it's available
	// (draft or stored).
	wantKey := opts.Strategy == "" || opts.Strategy == StrategySigningKey
	wantTok := opts.Strategy == "" || opts.Strategy == StrategyStaticToken

	// Signing-key path.
	if wantKey {
		key, keyID, err := s.resolveSigningKey(ctx, opts)
		if err == nil && len(key) > 0 {
			defer zero(key)
			tok, mintErr := condortoken.MintTokenFromBytes(key,
				condortoken.Claims{
					Issuer:   trustDomain,
					Subject:  GlideinSubject("test", trustDomain),
					KeyID:    keyID,
					Scope:    "condor:/READ",
					Duration: 60 * time.Second,
				})
			if mintErr != nil {
				return "", StrategySigningKey, mintErr
			}
			return tok, StrategySigningKey, nil
		}
		if opts.Strategy == StrategySigningKey {
			// Caller asked specifically for the signing-key path
			// and we couldn't satisfy it; bubble that up rather
			// than silently fall through to the token path.
			return "", StrategySigningKey,
				errors.New("no signing key (draft or stored) to test")
		}
	}

	// Static-token path.
	if wantTok {
		tok, err := s.resolveStaticToken(ctx, opts)
		if err == nil && tok != "" {
			return tok, StrategyStaticToken, nil
		}
		if opts.Strategy == StrategyStaticToken {
			return "", StrategyStaticToken,
				errors.New("no static token (draft or stored) to test")
		}
	}
	return "", "", ErrNoUserPoolCredential
}

func (s *UserPoolStore) resolveSigningKey(ctx context.Context, opts TestOptions,
) (key []byte, keyID string, err error) {
	keyID = opts.KeyID
	if len(opts.SigningKey) > 0 {
		if keyID == "" {
			keyID = "POOL"
		}
		return append([]byte(nil), opts.SigningKey...), keyID, nil
	}
	// Stored path.
	storedKeyID, hasKey, _, _, rowErr := s.readCredRow(ctx)
	if rowErr != nil {
		return nil, "", rowErr
	}
	if !hasKey {
		return nil, "", nil
	}
	if keyID == "" {
		keyID = storedKeyID
	}
	if keyID == "" {
		keyID = "POOL"
	}
	row := s.db.QueryRowContext(ctx,
		`SELECT signing_key_envelope FROM frontend_user_pool WHERE id = 1`)
	var envelope string
	if err := row.Scan(&envelope); err != nil {
		return nil, "", err
	}
	key, err = s.seal.Open(envelope)
	if err != nil {
		return nil, "", fmt.Errorf("unseal signing key: %w", err)
	}
	return key, keyID, nil
}

func (s *UserPoolStore) resolveStaticToken(ctx context.Context, opts TestOptions,
) (string, error) {
	if len(opts.StaticToken) > 0 {
		return strings.TrimSpace(string(opts.StaticToken)), nil
	}
	_, _, hasTok, _, rowErr := s.readCredRow(ctx)
	if rowErr != nil {
		return "", rowErr
	}
	if !hasTok {
		return "", nil
	}
	row := s.db.QueryRowContext(ctx,
		`SELECT static_token_envelope FROM frontend_user_pool WHERE id = 1`)
	var envelope string
	if err := row.Scan(&envelope); err != nil {
		return "", err
	}
	b, err := s.seal.Open(envelope)
	if err != nil {
		return "", fmt.Errorf("unseal static token: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// GlideinSubject is the conventional "<entry>@<trust_domain>"
// subject string. Exported so the factory submit handler can
// reuse it for naming.
func GlideinSubject(entryName, trustDomain string) string {
	entryName = strings.TrimSpace(entryName)
	if entryName == "" {
		entryName = "glidein"
	}
	trustDomain = strings.TrimSpace(trustDomain)
	if trustDomain == "" {
		return entryName
	}
	return entryName + "@" + trustDomain
}

// --- internal helpers -----------------------------------------------

func (s *UserPoolStore) readSettings(ctx context.Context) (collector, trustDomain string, err error) {
	if s.settings == nil {
		return "", "", nil
	}
	if v, ok, e := s.settings.Get(ctx, settings.KeyTargetPool); e == nil && ok {
		collector = v
	}
	if v, ok, e := s.settings.Get(ctx, settings.KeyTrustDomain); e == nil && ok {
		trustDomain = v
	}
	return collector, trustDomain, nil
}

// readCredRow returns the credential availability for the
// singleton row. Bytes are not unsealed here — callers that need
// to mint do their own targeted SELECT for the envelope they want.
func (s *UserPoolStore) readCredRow(ctx context.Context,
) (keyID string, hasKey, hasToken bool, updated time.Time, err error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT key_id, signing_key_envelope, static_token_envelope, updated_at
		   FROM frontend_user_pool WHERE id = 1`)
	var keyEnv, tokEnv, ts string
	if err = row.Scan(&keyID, &keyEnv, &tokEnv, &ts); err != nil {
		return "", false, false, time.Time{}, err
	}
	return keyID, keyEnv != "", tokEnv != "", parseT(ts), nil
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// JWTClaims is the publicly-readable subset of a JWT payload we
// surface to operators. None of these fields are sensitive — the
// JWT spec puts them in plaintext base64 — but we strip them out
// here so the UI doesn't have to know how to parse JWTs.
//
// IssuedAt / ExpiresAt are Unix seconds, copied verbatim from the
// token's `iat` / `exp` claims. Empty/zero when the token didn't
// include them; the UI hides absent fields.
type JWTClaims struct {
	Subject   string `json:"subject,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	IssuedAt  int64  `json:"issued_at,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
	Scope     string `json:"scope,omitempty"`
}

// parseJWTClaims decodes the payload (middle segment) of a JWT
// and pulls out the standard claims we care about. Returns a
// zero JWTClaims on any failure — we never propagate a parse
// error: the operator's "JWT looks valid" signal comes from the
// Test button's ping result, not from this presentation-side
// peek.
func parseJWTClaims(tok string) JWTClaims {
	tok = strings.TrimSpace(tok)
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return JWTClaims{}
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		// Some operators paste tokens with padding; tolerate.
		b, err = base64.StdEncoding.DecodeString(parts[1])
		if err != nil {
			return JWTClaims{}
		}
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return JWTClaims{}
	}
	c := JWTClaims{}
	if v, ok := raw["sub"].(string); ok {
		c.Subject = v
	}
	if v, ok := raw["iss"].(string); ok {
		c.Issuer = v
	}
	if v, ok := raw["scope"].(string); ok {
		c.Scope = v
	}
	// iat / exp arrive as JSON numbers, which Go unmarshals to
	// float64 by default.
	if v, ok := raw["iat"].(float64); ok {
		c.IssuedAt = int64(v)
	}
	if v, ok := raw["exp"].(float64); ok {
		c.ExpiresAt = int64(v)
	}
	return c
}

// jwtSubject is the one-line shortcut callers used to need before
// JWTClaims existed. Kept thin so existing references compile.
func jwtSubject(tok string) string { return parseJWTClaims(tok).Subject }

// StaticTokenClaims returns the publicly-readable JWT claims of
// the currently-stored static token. Returns the zero JWTClaims
// when no static token is stored OR the KEK isn't loaded —
// callers can branch on Subject=="" to render "not configured".
//
// The full token is never returned. Only the claims (which are
// public JSON anyway).
func (s *UserPoolStore) StaticTokenClaims(ctx context.Context) (JWTClaims, error) {
	if s.seal == nil {
		return JWTClaims{}, nil
	}
	_, _, hasTok, _, rowErr := s.readCredRow(ctx)
	if rowErr != nil {
		if errors.Is(rowErr, sql.ErrNoRows) {
			return JWTClaims{}, nil
		}
		return JWTClaims{}, rowErr
	}
	if !hasTok {
		return JWTClaims{}, nil
	}
	row := s.db.QueryRowContext(ctx,
		`SELECT static_token_envelope FROM frontend_user_pool WHERE id = 1`)
	var envelope string
	if err := row.Scan(&envelope); err != nil {
		return JWTClaims{}, fmt.Errorf("groups: load static token: %w", err)
	}
	b, err := s.seal.Open(envelope)
	if err != nil {
		return JWTClaims{}, fmt.Errorf("groups: unseal static token: %w", err)
	}
	return parseJWTClaims(string(b)), nil
}
