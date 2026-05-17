package groups_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/condortoken"
	"github.com/bbockelm/htgoose/internal/groups"
)

// TestStoreBackedUserPools_ResolveUserPool exercises the
// config-only resolver: returns (collector, trust_domain) for the
// group with an EMPTY Token (per-glidein mint is deferred to
// FactoryTaskDispatcher.Minter; see Phase 8 design decision).
func TestStoreBackedUserPools_ResolveUserPool(t *testing.T) {
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "cm.example.org:9618", "flock.opensciencegrid.org")

	keyPath := filepath.Join(t.TempDir(), "POOL")
	if err := condortoken.GeneratePoolSigningKey(keyPath); err != nil {
		t.Fatalf("GeneratePoolSigningKey: %v", err)
	}
	scrambled, _ := os.ReadFile(keyPath)
	if err := s.Put(context.Background(), groups.PutOptions{
		KeyID:      "POOL",
		SigningKey: scrambled,
	}); err != nil {
		t.Fatalf("Put: %v", err)
	}

	r := &groups.StoreBackedUserPools{
		UserPool: s,
		Logger:   zerolog.New(zerolog.NewTestWriter(t)),
	}

	pool, err := r.ResolveUserPool("group-alpha")
	if err != nil {
		t.Fatalf("ResolveUserPool: %v", err)
	}
	if pool.Collector != "cm.example.org:9618" {
		t.Errorf("collector=%q", pool.Collector)
	}
	if pool.TrustDomain != "flock.opensciencegrid.org" {
		t.Errorf("trust_domain=%q", pool.TrustDomain)
	}
	if pool.Token != "" {
		t.Errorf("Token should be empty (per-glidein mint is deferred to FactoryTaskDispatcher); got %d bytes", len(pool.Token))
	}
	if pool.GroupID != "group-alpha" {
		t.Errorf("GroupID = %q, want group-alpha", pool.GroupID)
	}
}

// TestStoreBackedUserPools_NoCredential proves the resolver maps
// "no credential configured" to the interface-level ErrNoUserPool
// so the loop's "skipping group: no user-pool credentials" path
// fires cleanly.
func TestStoreBackedUserPools_NoCredential(t *testing.T) {
	s, ss := newTestUserPoolStore(t)
	setPool(t, ss, "cm.example.org:9618", "flock.opensciencegrid.org")
	// no signing key, no static token configured.

	r := &groups.StoreBackedUserPools{
		UserPool: s,
		Logger:   zerolog.New(zerolog.NewTestWriter(t)),
	}

	_, err := r.ResolveUserPool("group-beta")
	if !errors.Is(err, groups.ErrNoUserPool) {
		t.Errorf("ResolveUserPool with no credential: want ErrNoUserPool, got %v", err)
	}
}

// TestStoreBackedUserPools_NoCollector: a missing collector
// surfaces as a non-ErrNoUserPool error (hard config gap, not a
// "this group lacks creds" case).
func TestStoreBackedUserPools_NoCollector(t *testing.T) {
	s, _ := newTestUserPoolStore(t)
	// no setPool — collector empty
	keyPath := filepath.Join(t.TempDir(), "POOL")
	_ = condortoken.GeneratePoolSigningKey(keyPath)
	scrambled, _ := os.ReadFile(keyPath)
	_ = s.Put(context.Background(), groups.PutOptions{KeyID: "POOL", SigningKey: scrambled})

	r := &groups.StoreBackedUserPools{
		UserPool: s,
		Logger:   zerolog.New(zerolog.NewTestWriter(t)),
	}

	_, err := r.ResolveUserPool("group-x")
	if err == nil {
		t.Fatal("ResolveUserPool with no collector: want error, got nil")
	}
	if errors.Is(err, groups.ErrNoUserPool) {
		t.Errorf("collector-missing should NOT collapse to ErrNoUserPool: %v", err)
	}
}

// TestStoreBackedUserPools_NotConfigured: when the row doesn't
// exist at all (no collector, no creds, no settings), the
// resolver maps the store's ErrUserPoolNotConfigured to
// ErrNoUserPool. Same operator-facing semantics as
// no-credential — "skip the group, log it".
func TestStoreBackedUserPools_NotConfigured(t *testing.T) {
	s, _ := newTestUserPoolStore(t)
	// no setPool, no Put — everything empty.
	r := &groups.StoreBackedUserPools{
		UserPool: s,
		Logger:   zerolog.New(zerolog.NewTestWriter(t)),
	}
	_, err := r.ResolveUserPool("group-y")
	if !errors.Is(err, groups.ErrNoUserPool) {
		t.Errorf("fully-unconfigured pool: want ErrNoUserPool, got %v", err)
	}
}
