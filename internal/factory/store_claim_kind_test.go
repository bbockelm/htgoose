package factory_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/bbockelm/htgoose/internal/db"
	"github.com/bbockelm/htgoose/internal/factory"
)

func newTestStore(t *testing.T) *factory.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.sqlite")
	sqlDB, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("db open: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.Migrate(context.Background(), sqlDB); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	kek, err := factory.NewKEK()
	if err != nil {
		t.Fatalf("new KEK: %v", err)
	}
	return factory.NewStore(sqlDB, kek)
}

// makeClient inserts a minimum-viable client row so factory_tasks
// FK constraints are satisfied. Returns the assigned ID.
func makeClient(t *testing.T, store *factory.Store, id string) string {
	t.Helper()
	c := &factory.RemoteClient{ID: id, Name: id, Mode: "manual"}
	if err := store.CreateClient(context.Background(), c); err != nil {
		t.Fatalf("create client: %v", err)
	}
	return c.ID
}

// TestClaimNextTaskOfKind_FiltersByKind: with two tasks of different
// kinds queued for the same client, ClaimNextTaskOfKind(kind=X) must
// return the X task even when a Y task is older.
func TestClaimNextTaskOfKind_FiltersByKind(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	clientID := makeClient(t, store, "c1")
	older := &factory.Task{ClientID: clientID, Kind: factory.TaskKindSubmitTest}
	if err := store.CreateTask(ctx, older); err != nil {
		t.Fatalf("create older: %v", err)
	}
	newer := &factory.Task{ClientID: clientID, Kind: factory.TaskKindSubmitGlidein}
	if err := store.CreateTask(ctx, newer); err != nil {
		t.Fatalf("create newer: %v", err)
	}

	got, err := store.ClaimNextTaskOfKind(ctx, clientID, factory.TaskKindSubmitGlidein)
	if err != nil {
		t.Fatalf("claim submit_glidein: %v", err)
	}
	if got.Kind != factory.TaskKindSubmitGlidein {
		t.Errorf("kind filter ignored: got %s", got.Kind)
	}
	if got.ID != newer.ID {
		t.Errorf("wrong task returned; got %s want %s", got.ID, newer.ID)
	}

	// The other kind should still be claimable.
	got2, err := store.ClaimNextTaskOfKind(ctx, clientID, factory.TaskKindSubmitTest)
	if err != nil {
		t.Fatalf("claim submit_test: %v", err)
	}
	if got2.ID != older.ID {
		t.Errorf("expected the submit_test task after glidein claim; got %s", got2.ID)
	}
}

// TestClaimNextTaskOfKind_EmptyKindMeansAny preserves the legacy
// "any kind, oldest first" behaviour for callers that don't know
// or care about kinds (the API endpoint without ?kind=).
func TestClaimNextTaskOfKind_EmptyKindMeansAny(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	clientID := makeClient(t, store, "c2")
	a := &factory.Task{ClientID: clientID, Kind: factory.TaskKindSubmitTest}
	if err := store.CreateTask(ctx, a); err != nil {
		t.Fatal(err)
	}
	b := &factory.Task{ClientID: clientID, Kind: factory.TaskKindSubmitGlidein}
	if err := store.CreateTask(ctx, b); err != nil {
		t.Fatal(err)
	}
	// Oldest first.
	got, err := store.ClaimNextTaskOfKind(ctx, clientID, "")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != a.ID {
		t.Errorf("empty-kind claim should return oldest (id=%s); got %s",
			a.ID, got.ID)
	}
}

// TestClaimNextTaskOfKind_NoMatchingKind returns ErrNotFound so the
// agent's worker treats it as "no work" rather than a transport error.
func TestClaimNextTaskOfKind_NoMatchingKind(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	clientID := makeClient(t, store, "c3")
	if err := store.CreateTask(ctx, &factory.Task{
		ClientID: clientID, Kind: factory.TaskKindSubmitTest,
	}); err != nil {
		t.Fatal(err)
	}
	_, err := store.ClaimNextTaskOfKind(ctx, clientID,
		factory.TaskKindSubmitGlidein)
	if !errors.Is(err, factory.ErrNotFound) {
		t.Errorf("expected ErrNotFound for no-matching-kind; got %v", err)
	}
}
