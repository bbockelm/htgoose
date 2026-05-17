package groups

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
)

// makeHS256JWT produces a syntactically valid JWT for testing
// ExtractJWTSubject. Signature is HMAC over a constant key — the
// extractor doesn't verify, so any non-empty sig works, but a
// real JWS-shaped value makes the test resemble real wire input.
func makeHS256JWT(t *testing.T, sub string) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"` + sub + `","iss":"test","scope":"condor:/READ"}`))
	signingInput := header + "." + payload
	mac := hmac.New(sha256.New, []byte("test-key"))
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig
}

func TestExtractJWTSubject(t *testing.T) {
	tok := makeHS256JWT(t, "vscode@example.org")
	sub, err := ExtractJWTSubject(tok)
	if err != nil {
		t.Fatalf("ExtractJWTSubject: %v", err)
	}
	if sub != "vscode@example.org" {
		t.Errorf("sub = %q, want vscode@example.org", sub)
	}

	// Malformed JWTs — guard the obvious wrong-shape cases that
	// could otherwise produce a confusing nil/empty AuthenticatedID
	// on the wire.
	for _, bad := range []string{
		"",                  // empty
		"only.one",          // 2 segments
		"a.b.c.d",           // 4 segments
		"a.not_base64." + "c", // bad payload
	} {
		if _, err := ExtractJWTSubject(bad); err == nil {
			t.Errorf("ExtractJWTSubject(%q): want error, got nil", bad)
		}
	}

	// Token whose payload has no sub claim.
	noSubPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"test"}`))
	noSubTok := "header." + noSubPayload + ".sig"
	if _, err := ExtractJWTSubject(noSubTok); err == nil {
		t.Error("ExtractJWTSubject(no-sub-claim): want error, got nil")
	}
}

// TestGlideClientResolvers_PicksFirstCredentialOfKind seeds a
// CredentialStore with one signing-key cred + one idtoken cred
// per factory and verifies the resolvers find the right one for
// each closure.
func TestGlideClientResolvers_PicksFirstCredentialOfKind(t *testing.T) {
	db := openTestDB(t)
	seal, err := LoadAESGCMSeal(filepath.Join(t.TempDir(), "kek"), true)
	if err != nil {
		t.Fatal(err)
	}
	st := NewCredentialStore(db, seal)
	gs := NewStore(db)

	fac := &Factory{Name: "f", Kind: FactoryKindGlideinWMS, Endpoint: "collector.example:9618"}
	if err := gs.CreateFactory(context.Background(), fac); err != nil {
		t.Fatalf("create factory: %v", err)
	}

	// Two creds: one idtoken, one signing_key.
	idtokenBytes := []byte(makeHS256JWT(t, "frontend@example.org"))
	idtokenCred := &GlideinCredential{
		FactoryID: fac.ID,
		Kind:      CredKindIDToken,
	}
	if err := st.Create(context.Background(), idtokenCred, idtokenBytes); err != nil {
		t.Fatalf("create idtoken cred: %v", err)
	}

	// signing_key cred — the secret can be any PEM-shaped bytes;
	// SignNewToken would fail on real signing, but we don't call
	// it in this test (we only verify the credential picker).
	signingCred := &GlideinCredential{
		FactoryID: fac.ID,
		Kind:      CredKindSigningKey,
		Config:    map[string]any{"algorithm": "RS256", "issuer": "https://frontend.example"},
	}
	if err := st.Create(context.Background(), signingCred, []byte("dummy-pem")); err != nil {
		t.Fatalf("create signing cred: %v", err)
	}

	r := &GlideClientResolvers{
		Credentials:  st,
		Metadata:     NewFactoryMetadataCache(zerolog.New(zerolog.NewTestWriter(t))),
		FrontendName: "htgoose-test-fe",
		Logger:       zerolog.New(zerolog.NewTestWriter(t)),
	}

	// FrontendIdentity: should pick the idtoken cred, decode sub.
	id, idtok, err := r.FrontendIdentity(context.Background(), GlideinRequest{
		Entry: FactoryEntry{FactoryID: fac.ID, Name: "E"},
	})
	if err != nil {
		t.Fatalf("FrontendIdentity: %v", err)
	}
	if id != "frontend@example.org" {
		t.Errorf("AuthenticatedID = %q, want frontend@example.org", id)
	}
	if idtok != string(idtokenBytes) {
		t.Errorf("idtoken bytes mismatch")
	}

	// pickCredential for signing_key returns the right one.
	picked, err := r.pickCredential(context.Background(), fac.ID, CredKindSigningKey)
	if err != nil {
		t.Fatalf("pickCredential signing_key: %v", err)
	}
	if picked.ID != signingCred.ID {
		t.Errorf("picked %q, want signing cred %q", picked.ID, signingCred.ID)
	}

	// Missing kind → wrapped errNoCredentialOfKind.
	_, err = r.pickCredential(context.Background(), fac.ID, CredKindOAuth2)
	if !errors.Is(err, errNoCredentialOfKind) {
		t.Errorf("missing kind: want errNoCredentialOfKind, got %v", err)
	}
}

// TestGlideClientResolvers_AdNames composes the metadata cache
// (factory-side names) with htgoose-side identity (FrontendName +
// req.GroupName) and confirms all four name fields are populated.
func TestGlideClientResolvers_AdNames(t *testing.T) {
	cache := NewFactoryMetadataCache(zerolog.New(zerolog.NewTestWriter(t)))
	cache.Discover = func(_ context.Context, _ string) (*DiscoveryResult, error) {
		return &DiscoveryResult{Entries: []LiveEntry{
			{EntryName: "ENTRY_X", FactoryName: "F_NAME", GlideinName: "G_NAME"},
		}}, nil
	}
	cache.Refresh(context.Background(), []Factory{
		{ID: "fA", Kind: FactoryKindGlideinWMS, Endpoint: "x:9618"},
	})

	r := &GlideClientResolvers{
		Metadata:     cache,
		FrontendName: "FE_NAME",
		Logger:       zerolog.New(zerolog.NewTestWriter(t)),
	}

	names, err := r.AdNames(GlideinRequest{
		GroupName: "GROUP_A",
		Entry:     FactoryEntry{FactoryID: "fA", Name: "ENTRY_X"},
	})
	if err != nil {
		t.Fatalf("AdNames: %v", err)
	}
	want := GlideClientAdNames{
		FactoryName:  "F_NAME",
		GlideinName:  "G_NAME",
		FrontendName: "FE_NAME",
		GroupName:    "GROUP_A",
	}
	if names != want {
		t.Errorf("AdNames = %+v, want %+v", names, want)
	}

	// Missing GroupName → clear error (the factory's
	// findGroupWork needs all four name fields).
	if _, err := r.AdNames(GlideinRequest{
		Entry: FactoryEntry{FactoryID: "fA", Name: "ENTRY_X"},
	}); err == nil || !strings.Contains(err.Error(), "GroupName") {
		t.Errorf("missing GroupName: want clear error, got %v", err)
	}

	// Missing FrontendName on the resolver → clear error.
	r2 := &GlideClientResolvers{Metadata: cache, Logger: r.Logger}
	if _, err := r2.AdNames(GlideinRequest{
		GroupName: "G",
		Entry:     FactoryEntry{FactoryID: "fA", Name: "ENTRY_X"},
	}); err == nil || !strings.Contains(err.Error(), "FrontendName") {
		t.Errorf("missing FrontendName: want clear error, got %v", err)
	}
}

// TestGlideClientResolvers_Apply wires the resolver into a
// dispatcher and confirms each function field is set non-nil.
// This is the contract the production wiring will rely on.
func TestGlideClientResolvers_Apply(t *testing.T) {
	r := &GlideClientResolvers{}
	d := &GlideClientDispatcher{}
	r.Apply(d)
	if d.MintSciToken == nil || d.FactoryPubKey == nil ||
		d.FrontendIdentity == nil || d.AdNames == nil {
		t.Errorf("Apply did not bind all four closures: %+v", d)
	}
}

// TestCredentialStore_IDTokenValidation pins the create-time
// guard rail: pasting non-JWT bytes as a CredKindIDToken is
// rejected with a clear error, so operators don't discover the
// problem at first advertise time hours later.
func TestCredentialStore_IDTokenValidation(t *testing.T) {
	db := openTestDB(t)
	seal, err := LoadAESGCMSeal(filepath.Join(t.TempDir(), "kek"), true)
	if err != nil {
		t.Fatal(err)
	}
	st := NewCredentialStore(db, seal)
	gs := NewStore(db)

	fac := &Factory{Name: "f", Kind: FactoryKindGlideinWMS, Endpoint: "x:9618"}
	if err := gs.CreateFactory(context.Background(), fac); err != nil {
		t.Fatalf("create factory: %v", err)
	}

	// Garbage bytes → rejected.
	bad := &GlideinCredential{FactoryID: fac.ID, Kind: CredKindIDToken}
	if err := st.Create(context.Background(), bad, []byte("not-a-jwt")); err == nil {
		t.Error("Create with garbage idtoken bytes: want error, got nil")
	}

	// Empty bytes → rejected.
	empty := &GlideinCredential{FactoryID: fac.ID, Kind: CredKindIDToken}
	if err := st.Create(context.Background(), empty, nil); err == nil {
		t.Error("Create with nil idtoken bytes: want error, got nil")
	}

	// JWT with no `sub` claim → rejected.
	noSub := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"x"}`))
	noSubTok := []byte("header." + noSub + ".sig")
	noSubCred := &GlideinCredential{FactoryID: fac.ID, Kind: CredKindIDToken}
	if err := st.Create(context.Background(), noSubCred, noSubTok); err == nil {
		t.Error("Create with no-sub idtoken: want error, got nil")
	}

	// Well-formed JWT with sub claim → accepted.
	good := &GlideinCredential{FactoryID: fac.ID, Kind: CredKindIDToken}
	tok := []byte(makeHS256JWT(t, "frontend@example.org"))
	if err := st.Create(context.Background(), good, tok); err != nil {
		t.Errorf("Create with valid idtoken: %v", err)
	}

	// CredKindPaste (no validation): garbage accepted, because
	// "paste" is intentionally permissive — operators paste raw
	// secrets of arbitrary shape.
	paste := &GlideinCredential{FactoryID: fac.ID, Kind: CredKindPaste}
	if err := st.Create(context.Background(), paste, []byte("anything")); err != nil {
		t.Errorf("Create paste cred: %v (validation should not gate paste)", err)
	}
}
