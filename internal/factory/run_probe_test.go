package factory_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/auth"
	"github.com/bbockelm/htgoose/internal/db"
	"github.com/bbockelm/htgoose/internal/factory"
)

// newFactoryHarness boots a SQLite-backed factory mounted under
// the test's httptest server with an admin-role middleware bolted
// in. Returns the server, the factory store, and the persisted
// admin user (FK target for any approved-by writes).
func newFactoryHarness(t *testing.T) (*httptest.Server, *factory.Store, *factory.Factory, *auth.User) {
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
	store := factory.NewStore(sqlDB, kek)

	authStore := auth.NewStore(sqlDB)
	admin := &auth.User{ID: "test-admin", DisplayName: "Test admin"}
	if err := authStore.CreateUser(context.Background(), admin); err != nil {
		t.Fatalf("seed admin user: %v", err)
	}

	fac := factory.New(store, "http://placeholder",
		zerolog.New(zerolog.NewTestWriter(t)))
	api := &factory.API{Factory: fac}

	root := chi.NewRouter()
	root.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := auth.WithUser(r.Context(), admin, []string{auth.RoleAdmin})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	})
	root.Mount("/api/v1/factory", api.Routes())
	srv := httptest.NewServer(root)
	t.Cleanup(srv.Close)
	fac.ExternalURL = srv.URL
	return srv, store, fac, admin
}

func TestRunProbe_EnqueuesTaskForActiveClient(t *testing.T) {
	srv, store, _, _ := newFactoryHarness(t)
	ctx := context.Background()

	target := &factory.Target{Name: "t1", Mode: factory.TargetModeSSH, Enabled: true}
	if err := store.CreateTarget(ctx, target); err != nil {
		t.Fatalf("create target: %v", err)
	}
	tid := target.ID
	client := &factory.RemoteClient{
		Name: "c1", Mode: factory.TargetModeSSH,
		Status: factory.ClientStatusOnline, TargetID: &tid,
	}
	if err := store.CreateClient(ctx, client); err != nil {
		t.Fatalf("create client: %v", err)
	}

	resp, err := http.Post(
		srv.URL+"/api/v1/factory/targets/"+target.ID+"/run-probe",
		"application/json", bytes.NewReader(nil))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status=%d; want 202", resp.StatusCode)
	}
	var task factory.Task
	if err := json.NewDecoder(resp.Body).Decode(&task); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if task.Kind != factory.TaskKindRunProbe {
		t.Errorf("task.Kind=%q; want %q", task.Kind, factory.TaskKindRunProbe)
	}
	if task.ClientID != client.ID {
		t.Errorf("task.ClientID=%q; want %q", task.ClientID, client.ID)
	}
	if task.Status != factory.TaskStatusPending {
		t.Errorf("task.Status=%q; want pending", task.Status)
	}
}

func TestRunProbe_NoBoundClient_Returns400(t *testing.T) {
	srv, store, _, _ := newFactoryHarness(t)
	// Manual-mode targets don't get a placeholder client auto-
	// created (SSH-mode does — see store.CreateTarget). We need
	// genuinely zero clients to exercise the not-found path.
	target := &factory.Target{Name: "t-orphan",
		Mode: factory.TargetModeManual, Enabled: true}
	if err := store.CreateTarget(context.Background(), target); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(
		srv.URL+"/api/v1/factory/targets/"+target.ID+"/run-probe",
		"application/json", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status=%d; want 400 (no bound client)", resp.StatusCode)
	}
}

func TestRunProbe_TargetNotFound_Returns404(t *testing.T) {
	srv, _, _, _ := newFactoryHarness(t)
	resp, err := http.Post(
		srv.URL+"/api/v1/factory/targets/does-not-exist/run-probe",
		"application/json", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status=%d; want 404", resp.StatusCode)
	}
}

func TestRunProbe_ErroredClient_Returns409(t *testing.T) {
	srv, store, _, _ := newFactoryHarness(t)
	ctx := context.Background()
	// Manual-mode so the only client we'll see is the one we
	// create below (no SSH-mode placeholder competing for the
	// most-recent-last_seen tie-break).
	target := &factory.Target{Name: "t-err",
		Mode: factory.TargetModeManual, Enabled: true}
	_ = store.CreateTarget(ctx, target)
	tid := target.ID
	if err := store.CreateClient(ctx, &factory.RemoteClient{
		Name: "broken", Mode: factory.TargetModeManual,
		Status:   factory.ClientStatusError,
		TargetID: &tid,
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(
		srv.URL+"/api/v1/factory/targets/"+target.ID+"/run-probe",
		"application/json", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("status=%d; want 409 (errored client)", resp.StatusCode)
	}
}

func TestClientForTarget_PrefersOnline(t *testing.T) {
	_, store, _, _ := newFactoryHarness(t)
	ctx := context.Background()
	target := &factory.Target{Name: "tpref",
		Mode: factory.TargetModeSSH, Enabled: true}
	if err := store.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	tid := target.ID
	// One offline client, then an online one. ClientForTarget must
	// pick the online one even though offline was created first.
	if err := store.CreateClient(ctx, &factory.RemoteClient{
		Name: "stale", Mode: factory.TargetModeSSH,
		Status: factory.ClientStatusOffline, TargetID: &tid,
	}); err != nil {
		t.Fatal(err)
	}
	live := &factory.RemoteClient{
		Name: "live", Mode: factory.TargetModeSSH,
		Status: factory.ClientStatusOnline, TargetID: &tid,
	}
	if err := store.CreateClient(ctx, live); err != nil {
		t.Fatal(err)
	}
	got, err := store.ClientForTarget(ctx, target.ID)
	if err != nil {
		t.Fatalf("ClientForTarget: %v", err)
	}
	if got.ID != live.ID {
		t.Errorf("got %s; want online client %s", got.ID, live.ID)
	}
}

func TestClientForTarget_FallsBackWhenAllOffline(t *testing.T) {
	_, store, _, _ := newFactoryHarness(t)
	ctx := context.Background()
	target := &factory.Target{Name: "tfb",
		Mode: factory.TargetModeManual, Enabled: true}
	if err := store.CreateTarget(ctx, target); err != nil {
		t.Fatal(err)
	}
	tid := target.ID
	offline := &factory.RemoteClient{
		Name: "manual-offline", Mode: factory.TargetModeManual,
		Status: factory.ClientStatusOffline, TargetID: &tid,
	}
	if err := store.CreateClient(ctx, offline); err != nil {
		t.Fatal(err)
	}
	got, err := store.ClientForTarget(ctx, target.ID)
	if err != nil {
		t.Fatalf("ClientForTarget: %v", err)
	}
	if got.ID != offline.ID {
		t.Errorf("got %s; want offline-but-only client %s", got.ID, offline.ID)
	}
}
