package groups_test

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bbockelm/htgoose/internal/condortoken"
	"github.com/bbockelm/htgoose/internal/db"
	"github.com/bbockelm/htgoose/internal/groups"
	"github.com/bbockelm/htgoose/internal/settings"
)

// newTestUserPoolStore opens a fresh on-disk SQLite, applies
// migrations, builds a credential seal, and seeds the
// settings.Store with target_pool / trust_domain so MintGlideinToken
// has a collector + issuer to stamp into tokens.
func newTestUserPoolStore(t *testing.T) (*groups.UserPoolStore, *settings.Store) {
	t.Helper()
	root := t.TempDir()
	kekPath := filepath.Join(root, "cred.kek")
	seal, err := groups.LoadAESGCMSeal(kekPath, true)
	if err != nil {
		t.Fatalf("LoadAESGCMSeal: %v", err)
	}
	sqlDB, err := db.Open(filepath.Join(root, "htgoose.sqlite"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.Migrate(context.Background(), sqlDB); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	ss := settings.NewStore(sqlDB)
	return groups.NewUserPoolStore(sqlDB, seal, ss), ss
}

// setPool seeds target_pool + trust_domain via the same settings
// store production reads from. Keeps each test self-contained.
func setPool(t *testing.T, s *settings.Store, collector, td string) {
	t.Helper()
	ctx := context.Background()
	if collector != "" {
		if err := s.Set(ctx, settings.KeyTargetPool, collector); err != nil {
			t.Fatalf("Set target_pool: %v", err)
		}
	}
	if td != "" {
		if err := s.Set(ctx, settings.KeyTrustDomain, td); err != nil {
			t.Fatalf("Set trust_domain: %v", err)
		}
	}
}

func TestUserPool_GetEmpty_ReturnsErrNotConfigured(t *testing.T) {
	s, _ := newTestUserPoolStore(t)
	_, err := s.Get(context.Background())
	if !errors.Is(err, groups.ErrUserPoolNotConfigured) {
		t.Errorf("Get on empty store = %v; want ErrUserPoolNotConfigured", err)
	}
}

func TestUserPool_GetWithSettingsOnly_ReturnsConfigWithoutCreds(t *testing.T) {
	// Operator set target_pool / trust_domain via /settings but
	// hasn't uploaded anything yet. Get should succeed and report
	// both credential flags as false + ActiveStrategy empty so the
	// UI can render "credentials not configured".
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "cm.example.org:9618", "cm.example.org")
	cfg, err := s.Get(context.Background())
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if cfg.Collector != "cm.example.org:9618" || cfg.TrustDomain != "cm.example.org" {
		t.Errorf("settings not surfaced: %+v", cfg)
	}
	if cfg.HasSigningKey || cfg.HasStaticToken || cfg.ActiveStrategy != "" {
		t.Errorf("credentials flagged present on empty store: %+v", cfg)
	}
}

func TestUserPool_Put_PreservesKeyOnEmptyUpdate(t *testing.T) {
	// Operator pastes a key once, then later renames the key_id
	// without re-pasting. The stored key must survive.
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "cm.example.org:9618", "cm.example.org")
	ctx := context.Background()
	key := []byte("scrambled-key-bytes-32-bytes-ok!")
	if err := s.Put(ctx, groups.PutOptions{
		KeyID:      "POOL",
		SigningKey: key,
	}); err != nil {
		t.Fatalf("Put initial: %v", err)
	}
	first, _ := s.Get(ctx)
	if !first.HasSigningKey {
		t.Fatalf("HasKey=false after initial Put with key")
	}

	// Rename key_id only; SigningKey empty.
	if err := s.Put(ctx, groups.PutOptions{
		KeyID: "MYKEY",
	}); err != nil {
		t.Fatalf("Put no-key update: %v", err)
	}
	got, _ := s.Get(ctx)
	if !got.HasSigningKey {
		t.Errorf("HasKey lost after no-key update")
	}
	if got.KeyID != "MYKEY" {
		t.Errorf("KeyID=%q; want MYKEY", got.KeyID)
	}
}

func TestUserPool_MintGlideinToken_Roundtrip(t *testing.T) {
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "cm.example.org:9618", "flock.opensciencegrid.org")
	ctx := context.Background()
	// Use a real condor-shaped pool key so the bytes survive the
	// envelope + simple_scramble + HKDF path without falling
	// short of any HMAC minimum.
	keyPath := filepath.Join(t.TempDir(), "POOL")
	if err := condortoken.GeneratePoolSigningKey(keyPath); err != nil {
		t.Fatalf("GeneratePoolSigningKey: %v", err)
	}
	scrambled, _ := os.ReadFile(keyPath)

	if err := s.Put(ctx, groups.PutOptions{
		KeyID:      "POOL",
		SigningKey: scrambled,
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}

	tok, coll, td, err := s.MintGlideinToken(ctx,
		"CHTC-OSG", 2*time.Hour, []string{"READ", "ADVERTISE_STARTD"})
	if err != nil {
		t.Fatalf("MintGlideinToken: %v", err)
	}
	if coll != "cm.example.org:9618" {
		t.Errorf("collector=%q", coll)
	}
	if td != "flock.opensciencegrid.org" {
		t.Errorf("trust_domain=%q", td)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts; want 3", len(parts))
	}

	// Decode the payload + assert subject convention, issuer, and
	// scope formatting.
	payB, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if !strings.Contains(string(payB), `"sub":"CHTC-OSG@flock.opensciencegrid.org"`) {
		t.Errorf("subject convention broken: %s", payB)
	}
	if !strings.Contains(string(payB), `"iss":"flock.opensciencegrid.org"`) {
		t.Errorf("issuer not stamped: %s", payB)
	}
	if !strings.Contains(string(payB), `"scope":"condor:/READ condor:/ADVERTISE_STARTD"`) {
		t.Errorf("scope formatting wrong: %s", payB)
	}
}

func TestUserPool_MintGlideinToken_RejectsMissingCollector(t *testing.T) {
	// trust_domain + key set, but target_pool not configured.
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "", "flock.opensciencegrid.org")
	ctx := context.Background()
	keyPath := filepath.Join(t.TempDir(), "POOL")
	_ = condortoken.GeneratePoolSigningKey(keyPath)
	scrambled, _ := os.ReadFile(keyPath)
	_ = s.Put(ctx, groups.PutOptions{KeyID: "POOL", SigningKey: scrambled})

	_, _, _, err := s.MintGlideinToken(ctx, "x", time.Hour, nil)
	if err == nil || !strings.Contains(err.Error(), "collector not set") {
		t.Errorf("Mint without collector = %v; want collector-not-set error", err)
	}
}

func TestUserPool_MintGlideinToken_RejectsMissingKey(t *testing.T) {
	// Settings configured but no key + no static token → mint
	// fails with the no-credential error (signing-key alias works
	// too — preserved for back-compat callers).
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "cm.example.org:9618", "cm.example.org")
	ctx := context.Background()
	if _, _, _, err := s.MintGlideinToken(ctx, "x", time.Hour, nil); !errors.Is(err, groups.ErrNoUserPoolCredential) {
		t.Errorf("Mint without creds = %v; want ErrNoUserPoolCredential", err)
	}
}

func TestUserPool_FreshJTI_PerMint(t *testing.T) {
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "c", "t")
	ctx := context.Background()
	keyPath := filepath.Join(t.TempDir(), "POOL")
	_ = condortoken.GeneratePoolSigningKey(keyPath)
	scrambled, _ := os.ReadFile(keyPath)
	_ = s.Put(ctx, groups.PutOptions{KeyID: "POOL", SigningKey: scrambled})

	tok1, _, _, _ := s.MintGlideinToken(ctx, "e", time.Hour, nil)
	tok2, _, _, _ := s.MintGlideinToken(ctx, "e", time.Hour, nil)
	if tok1 == tok2 {
		t.Errorf("two mints produced the same token — JTI not unique")
	}
}

// staticTokenLooksLikeJWT covers the simplest validation a
// downstream cedar will run: header.payload.signature shape.
// Doesn't verify the signature (the test doesn't own a key);
// just confirms the round-trip path didn't truncate or rewrap.
func staticTokenLooksLikeJWT(t *testing.T, tok string) {
	t.Helper()
	if strings.Count(tok, ".") != 2 {
		t.Errorf("static token round-trip mangled: %q", tok)
	}
}

func TestUserPool_StaticTokenClaims_SurfacesPublicPayload(t *testing.T) {
	// After storing a static token, Get should populate
	// StaticTokenClaims with the JWT's public claims so the UI
	// can render "uploaded a token with sub=X, exp=Y" without an
	// extra round-trip.
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "cm.example.org:9618", "flock.opensciencegrid.org")
	ctx := context.Background()
	// Hand-craft a JWT with known claims. Signature is junk —
	// parseJWTClaims doesn't verify it (the Test endpoint does
	// that via cedar.Ping). Header + body are valid base64-url.
	header := base64.RawURLEncoding.EncodeToString([]byte(
		`{"alg":"HS256","typ":"JWT","kid":"POOL"}`))
	body := base64.RawURLEncoding.EncodeToString([]byte(
		`{"sub":"bbockelm@flock.opensciencegrid.org",` +
			`"iss":"flock.opensciencegrid.org",` +
			`"iat":1730000000,"exp":1750000000,` +
			`"scope":"condor:/READ condor:/WRITE"}`))
	tok := header + "." + body + ".sigjunk"
	if err := s.Put(ctx, groups.PutOptions{StaticToken: []byte(tok)}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	cfg, err := s.Get(ctx)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	c := cfg.StaticTokenClaims
	if c.Subject != "bbockelm@flock.opensciencegrid.org" {
		t.Errorf("Subject=%q; want bbockelm@flock.opensciencegrid.org", c.Subject)
	}
	if c.Issuer != "flock.opensciencegrid.org" {
		t.Errorf("Issuer=%q", c.Issuer)
	}
	if c.IssuedAt != 1730000000 || c.ExpiresAt != 1750000000 {
		t.Errorf("iat/exp wrong: %d / %d", c.IssuedAt, c.ExpiresAt)
	}
	if c.Scope != "condor:/READ condor:/WRITE" {
		t.Errorf("Scope=%q", c.Scope)
	}
}

func TestUserPool_StaticTokenClaims_EmptyWhenNoToken(t *testing.T) {
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "cm.example.org:9618", "flock.opensciencegrid.org")
	cfg, err := s.Get(context.Background())
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if cfg.StaticTokenClaims.Subject != "" {
		t.Errorf("claims surfaced for no-token store: %+v", cfg.StaticTokenClaims)
	}
}

func TestUserPool_StaticToken_RoundTripsVerbatim(t *testing.T) {
	// Operator pastes a pre-minted IDTOKEN; Mint returns it
	// verbatim. The token's own claims (sub/iss/jti) are
	// whatever the operator stamped — we don't second-guess them.
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "cm.example.org:9618", "cm.example.org")
	ctx := context.Background()
	const fakeToken = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.deadbeef"
	if err := s.Put(ctx, groups.PutOptions{
		StaticToken: []byte(fakeToken),
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}
	cfg, _ := s.Get(ctx)
	if !cfg.HasStaticToken || cfg.HasSigningKey {
		t.Errorf("flags=%+v; want HasStaticToken only", cfg)
	}
	if cfg.ActiveStrategy != groups.StrategyStaticToken {
		t.Errorf("ActiveStrategy=%q; want static_token", cfg.ActiveStrategy)
	}
	tok, _, _, err := s.MintGlideinToken(ctx, "anything",
		time.Hour, []string{"READ"})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if tok != fakeToken {
		t.Errorf("static token altered on mint:\n got %q\nwant %q", tok, fakeToken)
	}
	staticTokenLooksLikeJWT(t, tok)
}

func TestUserPool_SigningKey_BeatsStaticToken(t *testing.T) {
	// Both credentials configured → signing key wins. The static
	// token stays in the row as a fallback (operator could later
	// drop the signing key).
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "cm.example.org:9618", "flock.opensciencegrid.org")
	ctx := context.Background()
	keyPath := filepath.Join(t.TempDir(), "POOL")
	_ = condortoken.GeneratePoolSigningKey(keyPath)
	scrambled, _ := os.ReadFile(keyPath)
	const staticTok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzdGF0aWMifQ.deadbeef"
	_ = s.Put(ctx, groups.PutOptions{
		KeyID:       "POOL",
		SigningKey:  scrambled,
		StaticToken: []byte(staticTok),
	})
	cfg, _ := s.Get(ctx)
	if !cfg.HasSigningKey || !cfg.HasStaticToken {
		t.Errorf("both should be set; got %+v", cfg)
	}
	if cfg.ActiveStrategy != groups.StrategySigningKey {
		t.Errorf("ActiveStrategy=%q; want signing_key (key beats token)", cfg.ActiveStrategy)
	}
	tok, _, _, err := s.MintGlideinToken(ctx, "CHTC-OSG",
		time.Hour, []string{"READ"})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if tok == staticTok {
		t.Errorf("Mint returned the static token; signing key should have won")
	}
	// Sanity: the minted token's subject is the entry-scoped one
	// only the signing-key path stamps.
	payB, _ := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
	if !strings.Contains(string(payB), `"sub":"CHTC-OSG@flock.opensciencegrid.org"`) {
		t.Errorf("minted token doesn't have scoped subject: %s", payB)
	}
}

func TestUserPool_ClearSigningKey_FallsBackToStaticToken(t *testing.T) {
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "cm.example.org:9618", "cm.example.org")
	ctx := context.Background()
	keyPath := filepath.Join(t.TempDir(), "POOL")
	_ = condortoken.GeneratePoolSigningKey(keyPath)
	scrambled, _ := os.ReadFile(keyPath)
	const staticTok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzdGF0aWMifQ.deadbeef"
	_ = s.Put(ctx, groups.PutOptions{
		KeyID: "POOL", SigningKey: scrambled, StaticToken: []byte(staticTok),
	})
	if err := s.ClearSigningKey(ctx); err != nil {
		t.Fatalf("ClearSigningKey: %v", err)
	}
	cfg, _ := s.Get(ctx)
	if cfg.HasSigningKey || !cfg.HasStaticToken {
		t.Errorf("after ClearSigningKey, expected only static token; got %+v", cfg)
	}
	if cfg.ActiveStrategy != groups.StrategyStaticToken {
		t.Errorf("ActiveStrategy=%q; want static_token", cfg.ActiveStrategy)
	}
	tok, _, _, _ := s.MintGlideinToken(ctx, "x", time.Hour, nil)
	if tok != staticTok {
		t.Errorf("Mint after key-clear didn't return the static token; got %q", tok)
	}
}

func TestUserPool_MintWithNeitherCredential_ReturnsErr(t *testing.T) {
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "cm.example.org:9618", "cm.example.org")
	ctx := context.Background()
	_, _, _, err := s.MintGlideinToken(ctx, "x", time.Hour, nil)
	if !errors.Is(err, groups.ErrNoUserPoolCredential) {
		t.Errorf("Mint with no creds = %v; want ErrNoUserPoolCredential", err)
	}
	// And the legacy alias still resolves.
	if !errors.Is(err, groups.ErrNoSigningKey) {
		t.Errorf("legacy alias ErrNoSigningKey should errors.Is-match too; got %v", err)
	}
}

func TestUserPool_Test_DraftSigningKey_MintsWithoutPersistence(t *testing.T) {
	// Operator pastes a key but hasn't clicked Save yet; Test
	// with a draft key should validate the mint path AND leave
	// the stored config untouched.
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "127.0.0.1:1", "test.example")
	ctx := context.Background()

	keyPath := filepath.Join(t.TempDir(), "POOL")
	_ = condortoken.GeneratePoolSigningKey(keyPath)
	scrambled, _ := os.ReadFile(keyPath)

	// We deliberately point at a non-listening address so the
	// ping fails fast — this test exercises the mint side of
	// Test(); the ping fallout proves we got past mint. A live
	// collector is exercised by the integration suite.
	res, err := s.Test(ctx, groups.TestOptions{
		KeyID:      "POOL",
		SigningKey: scrambled,
	})
	if err != nil {
		t.Fatalf("Test: %v", err)
	}
	if res.Strategy != groups.StrategySigningKey {
		t.Errorf("strategy=%q; want signing_key", res.Strategy)
	}
	if res.Stage != "ping" {
		t.Errorf("Stage=%q; want ping (mint should have succeeded)", res.Stage)
	}
	if res.Subject == "" || !strings.HasSuffix(res.Subject, "@test.example") {
		t.Errorf("Subject=%q; want test@test.example", res.Subject)
	}
	// And the store was not mutated.
	cfg, _ := s.Get(ctx)
	if cfg.HasSigningKey || cfg.HasStaticToken {
		t.Errorf("Test() persisted credentials: %+v", cfg)
	}
}

func TestUserPool_Test_NoCollector_ReturnsConfigError(t *testing.T) {
	s, _ := newTestUserPoolStore(t)
	res, err := s.Test(context.Background(), groups.TestOptions{})
	if err != nil {
		t.Fatalf("Test: %v", err)
	}
	if res.Stage != "config" || !strings.Contains(res.Error, "collector") {
		t.Errorf("missing collector should surface a config error; got %+v", res)
	}
}

func TestUserPool_Test_NoCredentials_ReturnsMintError(t *testing.T) {
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "127.0.0.1:1", "test.example")
	res, err := s.Test(context.Background(), groups.TestOptions{})
	if err != nil {
		t.Fatalf("Test: %v", err)
	}
	// With nothing pasted AND nothing stored, resolveTestToken
	// returns ErrNoUserPoolCredential at the mint stage.
	if res.Stage != "mint" || res.Error == "" {
		t.Errorf("no creds should surface mint-stage error; got %+v", res)
	}
}

func TestUserPool_Test_ForcedStrategy_FailsCleanlyWhenAbsent(t *testing.T) {
	// Operator asks specifically for the signing-key path but no
	// key is stored or drafted. We want a clear "no signing key
	// to test" mint-stage error rather than a fallback to a
	// stored static token.
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "127.0.0.1:1", "test.example")
	ctx := context.Background()
	// Store ONLY a static token.
	_ = s.Put(ctx, groups.PutOptions{
		StaticToken: []byte("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.deadbeef"),
	})
	res, _ := s.Test(ctx, groups.TestOptions{Strategy: groups.StrategySigningKey})
	if res.OK || res.Stage != "mint" {
		t.Errorf("forced signing_key path with no key should mint-fail; got %+v", res)
	}
}

func TestGlideinSubject(t *testing.T) {
	cases := []struct {
		entry, td, want string
	}{
		{"CHTC", "flock.osg-htc.org", "CHTC@flock.osg-htc.org"},
		{"", "flock.osg-htc.org", "glidein@flock.osg-htc.org"},
		{"CHTC", "", "CHTC"},
		{" pad ", "td", "pad@td"},
	}
	for _, c := range cases {
		if got := groups.GlideinSubject(c.entry, c.td); got != c.want {
			t.Errorf("GlideinSubject(%q,%q)=%q; want %q",
				c.entry, c.td, got, c.want)
		}
	}
}
