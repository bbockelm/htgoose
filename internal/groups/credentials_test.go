package groups

import (
	"context"
	"path/filepath"
	"testing"
)

func TestAESGCMSeal_RoundTrip(t *testing.T) {
	kekPath := filepath.Join(t.TempDir(), "kek")
	seal, err := LoadAESGCMSeal(kekPath, true)
	if err != nil {
		t.Fatalf("LoadAESGCMSeal: %v", err)
	}
	if seal == nil {
		t.Fatal("expected non-nil seal")
	}
	plain := []byte("supersecret-scitoken-or-whatever")
	env, err := seal.Seal(plain)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if env == "" {
		t.Fatal("empty envelope")
	}
	got, err := seal.Open(env)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if string(got) != string(plain) {
		t.Fatalf("roundtrip mismatch: got %q want %q", got, plain)
	}

	// Second open of the same envelope still works.
	if _, err := seal.Open(env); err != nil {
		t.Fatalf("second Open: %v", err)
	}

	// Tampered envelope fails authentication.
	bad := env[:len(env)-2] + "AA"
	if _, err := seal.Open(bad); err == nil {
		t.Fatal("expected Open to fail on tampered envelope")
	}
}

func TestAESGCMSeal_PersistsKey(t *testing.T) {
	dir := t.TempDir()
	kekPath := filepath.Join(dir, "kek")
	first, err := LoadAESGCMSeal(kekPath, true)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	env, err := first.Seal([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}

	// Reload the same file — must produce a seal that can decrypt
	// envelopes from the first instance.
	second, err := LoadAESGCMSeal(kekPath, false)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	got, err := second.Open(env)
	if err != nil {
		t.Fatalf("Open after reload: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("got %q want %q", got, "hello")
	}
}

func TestCredentialStore_PasteRoundTrip(t *testing.T) {
	db := openTestDB(t)
	seal, err := LoadAESGCMSeal(filepath.Join(t.TempDir(), "kek"), true)
	if err != nil {
		t.Fatal(err)
	}
	st := NewCredentialStore(db, seal)
	gs := NewStore(db)

	// Need a factory row to FK against.
	fac := &Factory{Name: "test-factory", Endpoint: "factory.example.org"}
	if err := gs.CreateFactory(context.Background(), fac); err != nil {
		t.Fatalf("create factory: %v", err)
	}

	cred := &GlideinCredential{
		FactoryID:   fac.ID,
		Kind:        CredKindPaste,
		Description: "pasted",
		Config:      map[string]any{"format": "scitoken"},
	}
	secret := []byte("eyJ.payload.signature.scitoken")
	if err := st.Create(context.Background(), cred, secret); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if cred.ID == "" {
		t.Fatal("expected ID populated")
	}
	if !cred.HasSecret {
		t.Fatal("expected HasSecret=true")
	}

	got, err := st.Get(context.Background(), fac.ID, cred.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Description != "pasted" || !got.HasSecret {
		t.Fatalf("unexpected Get result: %+v", got)
	}
	if got.Config["format"] != "scitoken" {
		t.Fatalf("config not round-tripped: %v", got.Config)
	}

	out, err := st.readSecret(context.Background(), fac.ID, cred.ID)
	if err != nil {
		t.Fatalf("readSecret: %v", err)
	}
	if string(out) != string(secret) {
		t.Fatalf("readSecret returned %q, want %q", out, secret)
	}
}
