package archive_test

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/db"
	"github.com/bbockelm/htgoose/internal/factory"
	"github.com/bbockelm/htgoose/internal/factory/archive"
)

// newTestService builds a Service backed by a real (file-backed)
// SQLite DB with migrations applied, the FS storage backend rooted
// in a temp dir, and a freshly derived logs KEK.
func newTestService(t *testing.T) (*archive.Service, *sql.DB) {
	t.Helper()
	root := t.TempDir()
	dbPath := filepath.Join(root, "htgoose.sqlite")
	d, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := db.Migrate(context.Background(), d); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}

	master, err := factory.NewKEK()
	if err != nil {
		t.Fatalf("NewKEK: %v", err)
	}
	logsKEK, err := master.Derive(archive.LogsKEKLabel)
	if err != nil {
		t.Fatalf("Derive: %v", err)
	}

	storageDir := filepath.Join(root, "blobs")
	if err := os.MkdirAll(storageDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	storage, err := archive.NewFilesystemStorage(storageDir)
	if err != nil {
		t.Fatalf("NewFilesystemStorage: %v", err)
	}

	svc, err := archive.NewService(logsKEK, archive.NewStore(d), storage,
		7 /*retentionDays for tests*/, zerolog.New(zerolog.NewTestWriter(t)))
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc, d
}

func TestService_RoundTrip(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	body := []byte("the encrypted-at-rest glidein logs")
	a, err := svc.Store(ctx, archive.Metadata{
		GroupID: "g1", GroupName: "g1-name",
		EntryID: "e1", EntryName: "e1-name",
		ResourceName: "htgoose-glidein-xyz",
		ClusterID:    42, ProcID: 0,
		FinalState: "Completed",
	}, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("Store: %v", err)
	}
	if a.ID == "" {
		t.Fatalf("Store returned empty ID")
	}
	if len(a.WrappedDEK) == 0 {
		t.Fatalf("WrappedDEK not populated")
	}
	if a.SHA256Hex == "" {
		t.Fatalf("SHA256Hex not populated")
	}
	if a.ExpiresAt.Before(a.CreatedAt) {
		t.Fatalf("ExpiresAt %v <= CreatedAt %v", a.ExpiresAt, a.CreatedAt)
	}

	got, rc, err := svc.Retrieve(ctx, a.ID)
	if err != nil {
		t.Fatalf("Retrieve: %v", err)
	}
	defer func() { _ = rc.Close() }()
	plain, _ := io.ReadAll(rc)
	if !bytes.Equal(plain, body) {
		t.Errorf("round-trip mismatch: got %q want %q", plain, body)
	}
	if got.GroupID != "g1" || got.EntryName != "e1-name" {
		t.Errorf("metadata mismatch: %+v", got)
	}
}

func TestService_ListByGroup_OrdersNewestFirst(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		_, err := svc.Store(ctx,
			archive.Metadata{GroupID: "g", EntryID: "e",
				ResourceName: "r"},
			bytes.NewReader([]byte{byte(i)}))
		if err != nil {
			t.Fatalf("Store: %v", err)
		}
		// Stagger CreatedAt by sleeping; SQLite TEXT timestamps are
		// strftime-compatible and sortable.
		time.Sleep(2 * time.Millisecond)
	}
	rows, err := svc.ListByGroup(ctx, "g", 0)
	if err != nil {
		t.Fatalf("ListByGroup: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("len=%d; want 3", len(rows))
	}
	if !rows[0].CreatedAt.After(rows[1].CreatedAt) ||
		!rows[1].CreatedAt.After(rows[2].CreatedAt) {
		t.Errorf("not ordered newest-first: %v", rows)
	}
}

func TestService_ListByEntry_PartitionsAcrossEntries(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	for _, eid := range []string{"e1", "e1", "e2"} {
		_, err := svc.Store(ctx, archive.Metadata{
			GroupID: "g", EntryID: eid, ResourceName: eid + "-r",
		}, bytes.NewReader([]byte("x")))
		if err != nil {
			t.Fatalf("Store: %v", err)
		}
	}
	r1, _ := svc.ListByEntry(ctx, "e1", 0)
	r2, _ := svc.ListByEntry(ctx, "e2", 0)
	if len(r1) != 2 || len(r2) != 1 {
		t.Errorf("partition by entry: e1=%d (want 2), e2=%d (want 1)",
			len(r1), len(r2))
	}
}

func TestService_Delete_RemovesBlobAndRow(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	a, _ := svc.Store(ctx, archive.Metadata{},
		bytes.NewReader([]byte("payload")))
	if err := svc.Delete(ctx, a.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	// Subsequent retrieve is 404-ish.
	if _, _, err := svc.Retrieve(ctx, a.ID); !errors.Is(err, archive.ErrNotFound) {
		t.Errorf("after Delete, Retrieve = %v; want ErrNotFound", err)
	}
}

func TestService_Cleanup_DeletesExpiredOnly(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	// Inject an artificial clock so we can age archives forward.
	fakeNow := time.Now().UTC()
	svc.Now = func() time.Time { return fakeNow }

	// Create two archives. First one will expire; second won't.
	old, _ := svc.Store(ctx, archive.Metadata{GroupID: "g"},
		bytes.NewReader([]byte("old")))
	fakeNow = fakeNow.Add(svc.Retention - time.Hour) // still within window
	young, _ := svc.Store(ctx, archive.Metadata{GroupID: "g"},
		bytes.NewReader([]byte("young")))

	// Advance the clock past the old archive's expires_at.
	fakeNow = old.ExpiresAt.Add(time.Hour)
	n, err := svc.Cleanup(ctx)
	if err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if n != 1 {
		t.Errorf("cleanup deleted %d; want 1", n)
	}
	if _, err := svc.Get(ctx, old.ID); !errors.Is(err, archive.ErrNotFound) {
		t.Errorf("expired archive still present: %v", err)
	}
	if _, err := svc.Get(ctx, young.ID); err != nil {
		t.Errorf("young archive incorrectly deleted: %v", err)
	}
}

func TestService_Retention_DefaultsTo90Days(t *testing.T) {
	root := t.TempDir()
	dbPath := filepath.Join(root, "htgoose.sqlite")
	d, _ := db.Open(dbPath)
	defer func() { _ = d.Close() }()
	_ = db.Migrate(context.Background(), d)
	master, _ := factory.NewKEK()
	logsKEK, _ := master.Derive(archive.LogsKEKLabel)
	storageDir := filepath.Join(root, "blobs")
	_ = os.MkdirAll(storageDir, 0o700)
	storage, _ := archive.NewFilesystemStorage(storageDir)

	svc, err := archive.NewService(logsKEK, archive.NewStore(d), storage,
		0 /*retentionDays — should default*/, zerolog.Nop())
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	wantRet := 90 * 24 * time.Hour
	if svc.Retention != wantRet {
		t.Errorf("Retention=%v; want %v", svc.Retention, wantRet)
	}
}

func TestService_Retrieve_TamperedBlobFails(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()
	a, err := svc.Store(ctx, archive.Metadata{},
		bytes.NewReader([]byte("secret data")))
	if err != nil {
		t.Fatal(err)
	}
	// Overwrite the blob through the storage interface — simulates
	// disk corruption or hostile tampering. The GCM seal should
	// refuse to decrypt.
	if err := svc.Storage.Put(ctx, a.StorageKey,
		bytes.NewReader([]byte("garbage that is not a valid ciphertext"))); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if _, _, err := svc.Retrieve(ctx, a.ID); err == nil {
		t.Errorf("Retrieve on tampered blob succeeded; should refuse to decrypt")
	}
}
