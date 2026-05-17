package factory

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/bbockelm/htgoose/internal/db"
)

// newTestStore opens a fresh on-disk SQLite DB with migrations
// applied and returns the *Store wrapping it. The DB lives in
// t.TempDir() so a parallel test isn't going to collide. The
// returned Store has a freshly-minted KEK so envelope-encrypted
// columns round-trip in the same test.
func newTestStore(t *testing.T) *Store {
	t.Helper()
	root := t.TempDir()
	d, err := db.Open(filepath.Join(root, "htgoose.sqlite"))
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := db.Migrate(context.Background(), d); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	kek, err := NewKEK()
	if err != nil {
		t.Fatalf("NewKEK: %v", err)
	}
	return NewStore(d, kek)
}

// seedClient creates one factory_remote_clients row + a
// factory_tasks row owned by that client. The lifecycle FK demands
// both exist. Returns (clientID, taskID).
func seedClient(t *testing.T, s *Store) (string, string) {
	t.Helper()
	ctx := context.Background()
	c := &RemoteClient{
		ID:   "client-" + t.Name(),
		Name: "client",
	}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	task := &Task{ClientID: c.ID, Kind: TaskKindSubmitGlidein,
		Payload: "{}"}
	if err := s.CreateTask(ctx, task); err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	return c.ID, task.ID
}

func TestGlideinLifecycle_CreateAndGet(t *testing.T) {
	s := newTestStore(t)
	clientID, taskID := seedClient(t, s)
	ctx := context.Background()
	p := &GlideinLifecycle{
		SubmitTaskID:  taskID,
		ClientID:      clientID,
		ResourceName:  "htgoose-glidein-x",
		ClusterID:     17,
		ProcID:        0,
		ScheddAddress: "<127.0.0.1:9999>",
		WorkingDir:    "/tmp/wd",
		EntryID:       "e1",
		GroupID:       "g1",
	}
	if err := s.CreateGlideinLifecycle(ctx, p); err != nil {
		t.Fatalf("CreateGlideinLifecycle: %v", err)
	}
	if p.ID == "" {
		t.Fatalf("ID not populated")
	}
	if p.State != GlideinStateRunning {
		t.Errorf("default State=%q; want %q", p.State, GlideinStateRunning)
	}

	got, err := s.GetGlideinLifecycle(ctx, p.ID)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.ClusterID != 17 || got.ResourceName != "htgoose-glidein-x" {
		t.Errorf("round-trip mismatch: %+v", got)
	}
}

func TestGlideinLifecycle_Update_StatePersists(t *testing.T) {
	s := newTestStore(t)
	clientID, taskID := seedClient(t, s)
	ctx := context.Background()
	p := &GlideinLifecycle{
		SubmitTaskID: taskID, ClientID: clientID,
		ResourceName: "r", ClusterID: 1,
	}
	if err := s.CreateGlideinLifecycle(ctx, p); err != nil {
		t.Fatal(err)
	}
	p.State = GlideinStateCompleted
	p.FinalState = "Completed"
	nowT := time.Now().UTC()
	p.FinishedAt = &nowT
	if err := s.UpdateGlideinLifecycle(ctx, p); err != nil {
		t.Fatalf("Update: %v", err)
	}
	got, _ := s.GetGlideinLifecycle(ctx, p.ID)
	if got.State != GlideinStateCompleted || got.FinalState != "Completed" {
		t.Errorf("state not persisted: %+v", got)
	}
	if got.FinishedAt == nil {
		t.Errorf("FinishedAt not persisted")
	}
}

func TestGlideinLifecycle_ListByState(t *testing.T) {
	s := newTestStore(t)
	clientID, taskID := seedClient(t, s)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		_ = s.CreateGlideinLifecycle(ctx, &GlideinLifecycle{
			SubmitTaskID: taskID, ClientID: clientID,
			ResourceName: "r", ClusterID: i,
		})
	}
	// Move one to completed.
	rows, _ := s.ListGlideinLifecyclesByState(ctx, GlideinStateRunning, 0)
	rows[0].State = GlideinStateCompleted
	_ = s.UpdateGlideinLifecycle(ctx, rows[0])

	running, _ := s.ListGlideinLifecyclesByState(ctx, GlideinStateRunning, 0)
	completed, _ := s.ListGlideinLifecyclesByState(ctx, GlideinStateCompleted, 0)
	if len(running) != 2 || len(completed) != 1 {
		t.Errorf("running=%d completed=%d; want 2 / 1",
			len(running), len(completed))
	}
}

func TestGlideinLifecycle_ListByGroupAndEntry(t *testing.T) {
	s := newTestStore(t)
	clientID, taskID := seedClient(t, s)
	ctx := context.Background()
	for _, x := range []struct{ g, e string }{
		{"g1", "e1"}, {"g1", "e2"}, {"g2", "e1"},
	} {
		_ = s.CreateGlideinLifecycle(ctx, &GlideinLifecycle{
			SubmitTaskID: taskID, ClientID: clientID,
			ResourceName: "r",
			GroupID:      x.g, EntryID: x.e,
		})
	}
	g1, _ := s.ListGlideinLifecyclesByGroup(ctx, "g1", 0)
	e1, _ := s.ListGlideinLifecyclesByEntry(ctx, "e1", 0)
	if len(g1) != 2 {
		t.Errorf("g1 rows=%d; want 2", len(g1))
	}
	if len(e1) != 2 {
		t.Errorf("e1 rows=%d; want 2", len(e1))
	}
}

// --- PostTaskHook tests ---------------------------------------------

func TestGlideinHook_SubmitGlideinResult_CreatesLifecycle(t *testing.T) {
	s := newTestStore(t)
	_, taskID := seedClient(t, s)
	ctx := context.Background()

	// Persist a realistic submit_glidein payload on the task row.
	payload := map[string]any{
		"group_id":               "g",
		"group_name":             "g-name",
		"entry_id":               "e",
		"entry_name":             "e-name",
		"glidein_resource_name":  "htgoose-glidein-abc",
		"site_pool_token":        "tok-secret",
		"site_pool_trust_domain": "site.example",
		"working_dir":            "/tmp/wd-x",
	}
	pBytes, _ := json.Marshal(payload)
	_, err := s.db.Exec(`UPDATE factory_tasks SET payload = ? WHERE id = ?`,
		string(pBytes), taskID)
	if err != nil {
		t.Fatalf("update task payload: %v", err)
	}

	hook := &GlideinResultHook{Store: s, Logger: zerolog.Nop()}
	t2, _ := s.GetTask(ctx, taskID)
	resultJSON, _ := json.Marshal(map[string]any{
		"ok": true,
		"data": map[string]any{
			"cluster":        77,
			"proc":           0,
			"schedd_address": "<127.0.0.1:42>",
			"submit_file":    "/tmp/wd-x/submit.sub",
			"final_state":    "Running",
		},
	})
	hook.Handle(ctx, t2, true, resultJSON)

	// One lifecycle row should now exist; attribution carried.
	rows, _ := s.ListGlideinLifecyclesByState(ctx, GlideinStateRunning, 0)
	if len(rows) != 1 {
		t.Fatalf("expected 1 lifecycle row; got %d", len(rows))
	}
	got := rows[0]
	if got.ClusterID != 77 || got.GroupID != "g" || got.EntryID != "e" ||
		got.ResourceName != "htgoose-glidein-abc" {
		t.Errorf("attribution mangled: %+v", got)
	}
	if got.WorkingDir != "/tmp/wd-x" {
		t.Errorf("WorkingDir=%q; want /tmp/wd-x", got.WorkingDir)
	}
	// Token round-trips via the master KEK.
	if len(got.SitePoolTokenDEK) == 0 {
		t.Errorf("expected wrapped DEK to be persisted")
	}
	plain, err := s.KEK().DecryptWrapped(got.SitePoolTokenDEK, got.SitePoolTokenPayload)
	if err != nil {
		t.Fatalf("unwrap token: %v", err)
	}
	if string(plain) != "tok-secret" {
		t.Errorf("unwrapped token = %q; want tok-secret", plain)
	}
}

func TestGlideinHook_SubmitGlideinFailure_NoLifecycle(t *testing.T) {
	s := newTestStore(t)
	_, taskID := seedClient(t, s)
	ctx := context.Background()
	hook := &GlideinResultHook{Store: s, Logger: zerolog.Nop()}

	t2, _ := s.GetTask(ctx, taskID)
	hook.Handle(ctx, t2, false, []byte(`{"ok":false,"error":"nope"}`))

	rows, _ := s.ListGlideinLifecyclesByState(ctx, GlideinStateRunning, 0)
	if len(rows) != 0 {
		t.Errorf("failed submit should not produce a lifecycle row; got %d", len(rows))
	}
}

func TestGlideinHook_ArchiveResult_AdvancesLifecycle(t *testing.T) {
	s := newTestStore(t)
	clientID, _ := seedClient(t, s)
	ctx := context.Background()

	// Seed a completed lifecycle waiting for archive.
	subT := &Task{ClientID: clientID, Kind: TaskKindSubmitGlidein, Payload: "{}"}
	_ = s.CreateTask(ctx, subT)
	row := &GlideinLifecycle{
		SubmitTaskID: subT.ID, ClientID: clientID,
		ResourceName: "r", State: GlideinStateCompleted,
		FinalState: "Completed",
	}
	_ = s.CreateGlideinLifecycle(ctx, row)

	// Make an archive task carrying the lifecycle id in its payload.
	archivePayload := map[string]any{"glidein_lifecycle_id": row.ID}
	apBytes, _ := json.Marshal(archivePayload)
	arc := &Task{ClientID: clientID, Kind: TaskKindArchiveGlideinLogs,
		Payload: string(apBytes)}
	_ = s.CreateTask(ctx, arc)
	arc2, _ := s.GetTask(ctx, arc.ID)

	hook := &GlideinResultHook{Store: s, Logger: zerolog.Nop()}
	hook.Handle(ctx, arc2, true,
		[]byte(`{"ok":true,"data":{"archive_id":"a-123"}}`))

	got, _ := s.GetGlideinLifecycle(ctx, row.ID)
	if got.State != GlideinStateArchived {
		t.Errorf("state=%q; want archived", got.State)
	}
	if got.ArchiveTaskID != arc.ID {
		t.Errorf("ArchiveTaskID=%q; want %q", got.ArchiveTaskID, arc.ID)
	}
	if got.ArchivedAt == nil {
		t.Errorf("ArchivedAt nil after successful archive")
	}
}

func TestGlideinHook_ArchiveFailure_MarksFailed(t *testing.T) {
	s := newTestStore(t)
	clientID, _ := seedClient(t, s)
	ctx := context.Background()
	subT := &Task{ClientID: clientID, Kind: TaskKindSubmitGlidein, Payload: "{}"}
	_ = s.CreateTask(ctx, subT)
	row := &GlideinLifecycle{
		SubmitTaskID: subT.ID, ClientID: clientID,
		ResourceName: "r", State: GlideinStateCompleted,
	}
	_ = s.CreateGlideinLifecycle(ctx, row)
	arc := &Task{ClientID: clientID, Kind: TaskKindArchiveGlideinLogs,
		Payload: `{"glidein_lifecycle_id":"` + row.ID + `"}`}
	_ = s.CreateTask(ctx, arc)
	arc2, _ := s.GetTask(ctx, arc.ID)

	hook := &GlideinResultHook{Store: s, Logger: zerolog.Nop()}
	hook.Handle(ctx, arc2, false,
		[]byte(`{"ok":false,"error":"disk full"}`))

	got, _ := s.GetGlideinLifecycle(ctx, row.ID)
	if got.State != GlideinStateFailed {
		t.Errorf("state=%q; want failed", got.State)
	}
	if got.Error != "disk full" {
		t.Errorf("Error=%q; want \"disk full\"", got.Error)
	}
}

// --- Watcher tests --------------------------------------------------
//
// The watcher's queryScheddState path requires a live HTCondor
// schedd, so we can't unit-test it cheaply. We do test the easier
// branches: abandonment, and the bookkeeping when a row leaves
// state=running.

func TestGlideinWatcher_AbandonsOldRunningRows(t *testing.T) {
	s := newTestStore(t)
	clientID, taskID := seedClient(t, s)
	ctx := context.Background()

	row := &GlideinLifecycle{
		SubmitTaskID: taskID, ClientID: clientID,
		ResourceName: "r", ClusterID: 1,
	}
	_ = s.CreateGlideinLifecycle(ctx, row)

	now := row.CreatedAt.Add(48 * time.Hour) // long past 24h
	w := &GlideinWatcher{
		Store:        s,
		Logger:       zerolog.Nop(),
		Interval:     time.Second,
		AbandonAfter: 24 * time.Hour,
		Now:          func() time.Time { return now },
	}
	if err := w.Tick(ctx); err != nil {
		t.Fatalf("Tick: %v", err)
	}
	got, _ := s.GetGlideinLifecycle(ctx, row.ID)
	if got.State != GlideinStateAbandoned {
		t.Errorf("state=%q; want abandoned", got.State)
	}
}

func TestGlideinWatcher_Run_StopsOnCancel(t *testing.T) {
	s := newTestStore(t)
	w := &GlideinWatcher{
		Store: s, Logger: zerolog.Nop(),
		Interval: 5 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	cancel()
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Errorf("Run returned %v; want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run did not stop on cancel")
	}
}

func TestGlideinWatcher_Run_RequiresInterval(t *testing.T) {
	w := &GlideinWatcher{Store: &Store{}, Logger: zerolog.Nop()}
	if err := w.Run(context.Background()); err == nil {
		t.Errorf("Run with zero interval should error")
	}
}
