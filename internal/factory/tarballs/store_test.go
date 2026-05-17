package tarballs

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/bbockelm/htgoose/internal/db"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	sqlDB, err := db.Open(filepath.Join(t.TempDir(), "test.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.Migrate(context.Background(), sqlDB); err != nil {
		t.Fatal(err)
	}
	return NewStore(sqlDB)
}

func TestStoreInsertGetList(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	row := &Tarball{
		CondorVersion: "23.0.10",
		OSID:          "almalinux",
		OSVersionID:   "9",
		Arch:          "x86_64",
		Variant:       "stripped",
		SHA256:        "deadbeef0000000000000000000000000000000000000000000000000000beef",
		SizeBytes:     1234,
		Filename:      "condor-23.0.10-x86_64_AlmaLinux9-stripped.tar.gz",
		StoragePath:   "/tmp/x/de/deadbeef.tar.gz",
		SourceKind:    "upload",
		AddedBy:       "admin@example",
	}
	if err := st.Insert(ctx, row); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if row.ID == "" {
		t.Fatal("Insert didn't assign ID")
	}

	got, err := st.Get(ctx, row.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.SHA256 != row.SHA256 || got.OSID != "almalinux" || got.Variant != "stripped" {
		t.Fatalf("round-trip mismatch: %+v", got)
	}

	got2, err := st.GetBySHA256(ctx, row.SHA256)
	if err != nil {
		t.Fatalf("GetBySHA256: %v", err)
	}
	if got2.ID != row.ID {
		t.Fatalf("GetBySHA256 returned wrong row: %s", got2.ID)
	}

	list, err := st.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("List len = %d; want 1", len(list))
	}
}

func TestStoreDuplicateSHARejected(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	mk := func(id string) *Tarball {
		return &Tarball{
			ID:            id,
			CondorVersion: "23.0.10",
			Arch:          "x86_64",
			SHA256:        "feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface",
			Filename:      id + ".tar.gz",
			StoragePath:   "/tmp/" + id,
		}
	}
	if err := st.Insert(ctx, mk("a")); err != nil {
		t.Fatalf("first insert: %v", err)
	}
	if err := st.Insert(ctx, mk("b")); err == nil {
		t.Fatal("expected UNIQUE violation on duplicate sha")
	}
}

func TestStoreDeleteAndRefCount(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	row := &Tarball{
		CondorVersion: "23.0.10",
		Arch:          "x86_64",
		SHA256:        "abcdef0000000000000000000000000000000000000000000000000000000abc",
		Filename:      "x.tar.gz",
		StoragePath:   "/tmp/x",
	}
	if err := st.Insert(ctx, row); err != nil {
		t.Fatal(err)
	}
	n, err := st.CountReferencesToSHA(ctx, row.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("ref count = %d; want 1", n)
	}
	if err := st.Delete(ctx, row.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := st.Get(ctx, row.ID); !errors.Is(err, ErrTarballNotFound) {
		t.Fatalf("Get after Delete = %v; want ErrTarballNotFound", err)
	}
	n, _ = st.CountReferencesToSHA(ctx, row.SHA256)
	if n != 0 {
		t.Fatalf("ref count after delete = %d; want 0", n)
	}
}

func TestStoreDeleteMissing(t *testing.T) {
	st := newTestStore(t)
	if err := st.Delete(context.Background(), "nope"); !errors.Is(err, ErrTarballNotFound) {
		t.Fatalf("Delete(missing) = %v; want ErrTarballNotFound", err)
	}
}
