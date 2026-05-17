package groups

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// newTestBindingStore is a tiny helper: opens a fresh DB, seals
// the credential KEK, returns the store plus the factory ID we
// need to FK-pin entries against. Lives next to the test cases
// since they all share the same setup.
func newTestBindingStore(t *testing.T) (*EntryBindingStore, *Store, string, string) {
	t.Helper()
	db := openTestDB(t)
	seal, err := LoadAESGCMSeal(filepath.Join(t.TempDir(), "kek"), true)
	if err != nil {
		t.Fatalf("LoadAESGCMSeal: %v", err)
	}
	gs := NewStore(db)
	bs := NewEntryBindingStore(db, seal)

	fac := &Factory{Name: "f", Endpoint: "x:9618"}
	if err := gs.CreateFactory(context.Background(), fac); err != nil {
		t.Fatalf("create factory: %v", err)
	}
	entry := &FactoryEntry{FactoryID: fac.ID, Name: "E", CPUs: 1, MemoryMB: 1024}
	if err := gs.UpsertFactoryEntry(context.Background(), entry); err != nil {
		t.Fatalf("upsert entry: %v", err)
	}
	return bs, gs, fac.ID, entry.ID
}

// TestEntryBindingStore_RoundTrip pins the happy path: Upsert →
// Get → ResolveBinding return what we wrote, and ResolveBinding
// unseals the token.
func TestEntryBindingStore_RoundTrip(t *testing.T) {
	bs, _, _, entryID := newTestBindingStore(t)
	ctx := context.Background()

	in := UpsertEntryBindingInput{
		EntryID:             entryID,
		ClientID:            "remote-client-1",
		SitePoolCollector:   "site.example:9618",
		SitePoolTrustDomain: "site.example",
		SitePoolToken:       "raw-idtoken-bytes",
		CondorTarball:       "https://example/condor.tar.gz",
		CondorTarballSha256: "abc123",
	}
	if err := bs.Upsert(ctx, in); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	rec, err := bs.Get(ctx, entryID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !rec.HasToken {
		t.Error("HasToken should be true after Upsert with token")
	}
	if rec.SitePoolCollector != in.SitePoolCollector {
		t.Errorf("collector mismatch: %q vs %q", rec.SitePoolCollector, in.SitePoolCollector)
	}

	// ResolveBinding returns the cleartext token bytes for the
	// control loop's dispatch payload.
	resolved, err := bs.ResolveBinding(entryID)
	if err != nil {
		t.Fatalf("ResolveBinding: %v", err)
	}
	if resolved.SitePoolToken != "raw-idtoken-bytes" {
		t.Errorf("token unseal: got %q, want raw-idtoken-bytes", resolved.SitePoolToken)
	}
	if resolved.ClientID != "remote-client-1" {
		t.Errorf("ClientID mismatch: %q", resolved.ClientID)
	}
	if resolved.CondorTarball != "https://example/condor.tar.gz" {
		t.Errorf("tarball mismatch: %q", resolved.CondorTarball)
	}
}

// TestEntryBindingStore_PreserveExistingToken proves the
// PreserveExistingToken flag does what its name says: a follow-up
// Upsert that omits SitePoolToken keeps the previously-sealed
// value instead of clearing it.
func TestEntryBindingStore_PreserveExistingToken(t *testing.T) {
	bs, _, _, entryID := newTestBindingStore(t)
	ctx := context.Background()

	// Initial upsert: write a token.
	if err := bs.Upsert(ctx, UpsertEntryBindingInput{
		EntryID:           entryID,
		SitePoolCollector: "v1.example:9618",
		SitePoolToken:     "v1-token",
	}); err != nil {
		t.Fatalf("initial Upsert: %v", err)
	}

	// Follow-up: change the collector, preserve the token.
	if err := bs.Upsert(ctx, UpsertEntryBindingInput{
		EntryID:               entryID,
		SitePoolCollector:     "v2.example:9618",
		PreserveExistingToken: true,
	}); err != nil {
		t.Fatalf("preserve Upsert: %v", err)
	}
	resolved, err := bs.ResolveBinding(entryID)
	if err != nil {
		t.Fatalf("ResolveBinding: %v", err)
	}
	if resolved.SitePoolToken != "v1-token" {
		t.Errorf("token not preserved: got %q, want v1-token", resolved.SitePoolToken)
	}
	if resolved.SitePoolCollector != "v2.example:9618" {
		t.Errorf("collector not updated: %q", resolved.SitePoolCollector)
	}

	// And without PreserveExistingToken, an empty token clears.
	if err := bs.Upsert(ctx, UpsertEntryBindingInput{
		EntryID:           entryID,
		SitePoolCollector: "v3.example:9618",
		// PreserveExistingToken: false, SitePoolToken: "" → clear
	}); err != nil {
		t.Fatalf("clear Upsert: %v", err)
	}
	rec, err := bs.Get(ctx, entryID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rec.HasToken {
		t.Error("token should have been cleared")
	}
}

// TestEntryBindingStore_ResolveBindingErrNoBinding proves the
// happy "no row" path returns the interface-level sentinel the
// control loop checks for.
func TestEntryBindingStore_ResolveBindingErrNoBinding(t *testing.T) {
	bs, _, _, _ := newTestBindingStore(t)
	_, err := bs.ResolveBinding("nonexistent")
	if !errors.Is(err, ErrNoBinding) {
		t.Errorf("ResolveBinding(missing): want ErrNoBinding, got %v", err)
	}
}

// TestEntryBindingStore_Delete proves the row goes away and a
// subsequent Get / ResolveBinding return the right errors.
func TestEntryBindingStore_Delete(t *testing.T) {
	bs, _, _, entryID := newTestBindingStore(t)
	ctx := context.Background()

	if err := bs.Upsert(ctx, UpsertEntryBindingInput{
		EntryID:       entryID,
		SitePoolToken: "tok",
	}); err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	if err := bs.Delete(ctx, entryID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := bs.Get(ctx, entryID); !errors.Is(err, ErrNoEntryBinding) {
		t.Errorf("Get after Delete: want ErrNoEntryBinding, got %v", err)
	}
	if _, err := bs.ResolveBinding(entryID); !errors.Is(err, ErrNoBinding) {
		t.Errorf("ResolveBinding after Delete: want ErrNoBinding, got %v", err)
	}

	// Delete is idempotent (no error on missing row).
	if err := bs.Delete(ctx, entryID); err != nil {
		t.Errorf("second Delete: want nil, got %v", err)
	}
}

// TestBindingHealthIssues is the table-driven companion to the
// /entry-bindings/health endpoint. It pins which fields are
// required-by-kind and which aren't, so a regression in the
// requirement set surfaces here instead of as a confused
// operator filing a bug about "binding looks fine but loop
// won't dispatch".
func TestBindingHealthIssues(t *testing.T) {
	complete := &EntryBindingRecord{
		EntryID:           "e",
		TargetID:          "t",
		ClientID:          "c",
		SitePoolCollector: "site:9618",
		HasToken:          true,
		CondorTarball:     "https://example/c.tar.gz",
	}
	cases := []struct {
		name    string
		rec     *EntryBindingRecord
		kind    FactoryKind
		wantLen int
		mustHas []string // substring match against any returned issue
	}{
		{
			name:    "agent / complete / no issues",
			rec:     complete,
			kind:    FactoryKindAgent,
			wantLen: 0,
		},
		{
			name:    "agent / nil row / one umbrella issue",
			rec:     nil,
			kind:    FactoryKindAgent,
			wantLen: 1,
			mustHas: []string{"no binding row"},
		},
		{
			name: "agent / missing token / one issue",
			rec: &EntryBindingRecord{
				EntryID: "e", TargetID: "t", ClientID: "c",
				SitePoolCollector: "site:9618",
				HasToken:          false,
				CondorTarball:     "https://example/c.tar.gz",
			},
			kind:    FactoryKindAgent,
			wantLen: 1,
			mustHas: []string{"site_pool_token"},
		},
		{
			name:    "glideinwms / nil row / no issues (factory handles its own creds)",
			rec:     nil,
			kind:    FactoryKindGlideinWMS,
			wantLen: 0,
		},
		{
			name:    "empty kind / nil row / no issues (legacy default = no binding required)",
			rec:     nil,
			kind:    "",
			wantLen: 0,
		},
		{
			name:    "unknown kind / one issue",
			rec:     nil,
			kind:    FactoryKind("alien"),
			wantLen: 1,
			mustHas: []string{"unknown factory kind"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BindingHealthIssues(tc.rec, tc.kind)
			if len(got) != tc.wantLen {
				t.Errorf("got %d issues, want %d: %v", len(got), tc.wantLen, got)
			}
			for _, sub := range tc.mustHas {
				found := false
				for _, issue := range got {
					if strings.Contains(issue, sub) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("expected an issue containing %q; got %v", sub, got)
				}
			}
		})
	}
}

// TestEntryBindingStore_List returns rows ordered by entry_id
// (deterministic for the UI list view).
func TestEntryBindingStore_List(t *testing.T) {
	bs, gs, factoryID, _ := newTestBindingStore(t)
	ctx := context.Background()

	// Seed two entries + bindings.
	e2 := &FactoryEntry{FactoryID: factoryID, Name: "E2", CPUs: 1, MemoryMB: 512}
	if err := gs.UpsertFactoryEntry(ctx, e2); err != nil {
		t.Fatalf("upsert e2: %v", err)
	}
	// Use the first entry already created in newTestBindingStore.
	entries, _ := gs.ListFactories(ctx)
	if len(entries) != 1 || len(entries[0].Entries) != 2 {
		t.Fatalf("seed: want 1 factory with 2 entries, got %+v", entries)
	}
	for _, e := range entries[0].Entries {
		if err := bs.Upsert(ctx, UpsertEntryBindingInput{
			EntryID:           e.ID,
			SitePoolCollector: "site:" + e.Name,
		}); err != nil {
			t.Fatalf("seed binding for %s: %v", e.Name, err)
		}
	}

	out, err := bs.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(out) != 2 {
		t.Errorf("List returned %d rows, want 2", len(out))
	}
	for _, r := range out {
		if r.HasToken {
			t.Errorf("entry %s: HasToken should be false (no token in seed)", r.EntryID)
		}
	}
}
