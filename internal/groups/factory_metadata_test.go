package groups

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/PelicanPlatform/classad/classad"
	"github.com/rs/zerolog"
)

// fakeAd builds a classad.ClassAd with the given string attrs.
// Values are inserted as string literals (the wire form the
// projection function expects for the attrs we care about —
// PubKeyValue/etc. are always strings in real glidefactory ads).
func fakeAd(t *testing.T, attrs map[string]string) *classad.ClassAd {
	t.Helper()
	ad := classad.New()
	for k, v := range attrs {
		// Trim surrounding quotes if the caller pre-quoted (the
		// test originally fed expression-style values; we treat
		// them as plain strings here).
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		ad.InsertAttrString(k, v)
	}
	return ad
}

// genRSAPEM returns a fresh 2048-bit RSA public key in PKIX PEM
// form (the same shape glideinwms factory daemons publish as
// PubKeyValue, modulo the newline escaping the wire applies).
func genRSAPEM(t *testing.T) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("marshal pubkey: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// TestFactoryMetadataCache_RefreshAndLookup proves the happy
// path: a Refresh sees a glideinwms factory's pubkey + entries
// and stores them; later Lookup* returns the cached values.
func TestFactoryMetadataCache_RefreshAndLookup(t *testing.T) {
	pemRaw := genRSAPEM(t)
	// Apply the wire-format newline escape the factory daemon
	// does (cgWConsts: PubKeyValue replaces "\n" with "\\n").
	// The cache reverses this before parsing.
	pemWire := strings.ReplaceAll(pemRaw, "\n", `\n`)

	fakeDiscover := func(_ context.Context, _ string) (*DiscoveryResult, error) {
		return &DiscoveryResult{
			Entries: []LiveEntry{
				{
					EntryName:   "ENTRY_A",
					FactoryName: "gfactory_service",
					GlideinName: "gfactory_instance",
					PubKeyID:    "key123",
					PubKeyType:  "RSA",
					PubKeyValue: pemWire,
				},
				{
					EntryName:   "ENTRY_B",
					FactoryName: "gfactory_service",
					GlideinName: "gfactory_instance",
					// no pubkey on this entry — that's fine,
					// we picked one up from ENTRY_A already.
				},
			},
		}, nil
	}

	cache := NewFactoryMetadataCache(zerolog.New(zerolog.NewTestWriter(t)))
	cache.Discover = fakeDiscover

	factories := []Factory{
		{ID: "fA", Name: "fA", Kind: FactoryKindGlideinWMS, Endpoint: "collector.example:9618"},
		// kind=agent factories must NOT be queried — the cache
		// is exclusively for glideinwms-bound destinations.
		{ID: "fAgent", Name: "fAgent", Kind: FactoryKindAgent, Endpoint: "agent.example:9618"},
	}
	cache.Refresh(context.Background(), factories)

	// PubKey for the glideinwms factory should be populated.
	pk, err := cache.LookupPubKey("fA")
	if err != nil {
		t.Fatalf("LookupPubKey: %v", err)
	}
	if pk.ID != "key123" {
		t.Errorf("pub key id = %q, want %q", pk.ID, "key123")
	}
	if pk.Key == nil {
		t.Error("pub key parsed but Key field is nil")
	}

	// Ad-names lookup for both advertised entries.
	if names, err := cache.LookupAdNames("fA", "ENTRY_A"); err != nil {
		t.Errorf("ENTRY_A: %v", err)
	} else if names.FactoryName != "gfactory_service" || names.GlideinName != "gfactory_instance" {
		t.Errorf("ENTRY_A names = %+v", names)
	}
	if names, err := cache.LookupAdNames("fA", "ENTRY_B"); err != nil {
		t.Errorf("ENTRY_B: %v", err)
	} else if names.FactoryName != "gfactory_service" {
		t.Errorf("ENTRY_B factory_name = %q", names.FactoryName)
	}

	// Missing entry on a known factory → ErrEntryNotCached.
	if _, err := cache.LookupAdNames("fA", "MISSING"); !errors.Is(err, ErrEntryNotCached) {
		t.Errorf("missing entry: want ErrEntryNotCached, got %v", err)
	}

	// The kind=agent factory was deliberately not queried — its
	// cache entry should not exist, so LookupPubKey returns
	// ErrFactoryNotCached.
	if _, err := cache.LookupPubKey("fAgent"); !errors.Is(err, ErrFactoryNotCached) {
		t.Errorf("agent factory: want ErrFactoryNotCached, got %v", err)
	}
}

// TestFactoryMetadataCache_PartialFailure_KeepsStale proves the
// soft-failure semantics: one factory unreachable does not blow
// away previously cached values for any factory, and the next
// refresh succeeds where the previous one didn't.
func TestFactoryMetadataCache_PartialFailure_KeepsStale(t *testing.T) {
	pemRaw := genRSAPEM(t)
	pemWire := strings.ReplaceAll(pemRaw, "\n", `\n`)

	// First refresh: succeeds.
	calls := 0
	discover := func(_ context.Context, _ string) (*DiscoveryResult, error) {
		calls++
		if calls == 2 {
			return nil, errors.New("collector timeout")
		}
		return &DiscoveryResult{
			Entries: []LiveEntry{
				{EntryName: "E", FactoryName: "F", GlideinName: "G",
					PubKeyID: "k", PubKeyType: "RSA", PubKeyValue: pemWire},
			},
		}, nil
	}
	cache := NewFactoryMetadataCache(zerolog.New(zerolog.NewTestWriter(t)))
	cache.Discover = discover

	f := []Factory{{ID: "fA", Kind: FactoryKindGlideinWMS, Endpoint: "x:9618"}}
	cache.Refresh(context.Background(), f)
	if _, err := cache.LookupPubKey("fA"); err != nil {
		t.Fatalf("after first refresh: %v", err)
	}

	// Second refresh fails. Cache should keep serving the stale
	// pubkey and not return an error.
	cache.Refresh(context.Background(), f)
	pk, err := cache.LookupPubKey("fA")
	if err != nil {
		t.Errorf("after failed refresh: want stale pubkey, got error %v", err)
	}
	if pk == nil || pk.ID != "k" {
		t.Errorf("after failed refresh: pubkey not preserved (got %+v)", pk)
	}
}

// TestFactoryMetadataCache_UnsupportedPubKeyType: a non-RSA
// PubKeyType is logged-and-skipped, not treated as a parse error.
// The factory keeps having entries, but no pubkey is cached
// (subsequent dispatch attempts hit the "no pub key in cached
// glidefactory ads" branch — a soft failure mode operators can
// recognize).
func TestFactoryMetadataCache_UnsupportedPubKeyType(t *testing.T) {
	discover := func(_ context.Context, _ string) (*DiscoveryResult, error) {
		return &DiscoveryResult{
			Entries: []LiveEntry{
				{EntryName: "E", FactoryName: "F", GlideinName: "G",
					PubKeyID: "k", PubKeyType: "ECDSA", PubKeyValue: "garbage"},
			},
		}, nil
	}
	cache := NewFactoryMetadataCache(zerolog.New(zerolog.NewTestWriter(t)))
	cache.Discover = discover
	cache.Refresh(context.Background(), []Factory{
		{ID: "fA", Kind: FactoryKindGlideinWMS, Endpoint: "x:9618"},
	})

	// Entry is cached (so AdNames lookup works), but pubkey is
	// not — so LookupPubKey returns a clear error.
	if _, err := cache.LookupAdNames("fA", "E"); err != nil {
		t.Errorf("AdNames after unsupported pubkey: %v", err)
	}
	if _, err := cache.LookupPubKey("fA"); err == nil {
		t.Errorf("LookupPubKey: want error for unsupported PubKeyType, got nil")
	}
}

// TestProjectGlideFactoryAd_PubKeyFields proves the projection
// step picks up the three pubkey attributes off a real-shaped
// classad. Guard against silent regressions where someone refactors
// projectGlideFactoryAd and forgets to add a new field to the
// extracted set.
func TestProjectGlideFactoryAd_PubKeyFields(t *testing.T) {
	ad := fakeAd(t, map[string]string{
		"Name":        `"e@g@f"`,
		"EntryName":   `"e"`,
		"FactoryName": `"f"`,
		"GlideinName": `"g"`,
		"PubKeyID":    `"abc123"`,
		"PubKeyType":  `"RSA"`,
		"PubKeyValue": `"-----BEGIN PUBLIC KEY-----\nXXX\n-----END PUBLIC KEY-----\n"`,
	})
	e := projectGlideFactoryAd(ad)
	if e.PubKeyID != "abc123" {
		t.Errorf("PubKeyID = %q, want abc123", e.PubKeyID)
	}
	if e.PubKeyType != "RSA" {
		t.Errorf("PubKeyType = %q, want RSA", e.PubKeyType)
	}
	if !strings.Contains(e.PubKeyValue, "BEGIN PUBLIC KEY") {
		t.Errorf("PubKeyValue not captured: %q", e.PubKeyValue)
	}
	// And the projection MUST NOT echo these into RawAttrs (the
	// UI shouldn't expose the wire-encoded PEM).
	for _, k := range []string{"PubKeyID", "PubKeyType", "PubKeyValue"} {
		if _, present := e.RawAttrs[k]; present {
			t.Errorf("RawAttrs leaked pubkey field %q", k)
		}
	}
}
