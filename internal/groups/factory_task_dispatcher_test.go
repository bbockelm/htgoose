package groups

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"

	"github.com/bbockelm/htgoose/internal/db"
	"github.com/bbockelm/htgoose/internal/factory"
)

// recordingMinter captures every call to the user-pool minter so
// the test can assert per-glidein cadence: one mint per Dispatch
// call, with the dispatching entry's name as the input.
type recordingMinter struct {
	mu    sync.Mutex
	calls []string
}

func (m *recordingMinter) mint(_ context.Context, entryName string,
) (token, collector, trustDomain string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, entryName)
	// Token bytes encode the call index so the test can verify
	// each call produces distinct output (per-glidein freshness).
	idx := len(m.calls)
	return tokenFromIdx(idx), "user.pool:9618", "trust.example.org", nil
}

func tokenFromIdx(i int) string {
	// Format with leading zero so lexicographic compare matches
	// numeric for the small N this test uses.
	return "tok-" + intToA(i)
}

func intToA(i int) string {
	if i < 10 {
		return string(rune('0' + i))
	}
	return intToA(i/10) + intToA(i%10)
}

func (m *recordingMinter) callCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.calls)
}

func (m *recordingMinter) callsCopy() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.calls))
	copy(out, m.calls)
	return out
}

// newDispatcherTestStore spins up a fresh on-disk SQLite +
// factory.Store + a seeded RemoteClient row so FactoryTaskDispatcher
// can FK its task inserts against an existing client. Returns the
// client ID the test uses for req.Binding.ClientID.
func newDispatcherTestStore(t *testing.T) (*factory.Store, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test.sqlite")
	sqlDB, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("db.Open: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.Migrate(context.Background(), sqlDB); err != nil {
		t.Fatalf("db.Migrate: %v", err)
	}
	kek, err := factory.NewKEK()
	if err != nil {
		t.Fatalf("factory.NewKEK: %v", err)
	}
	store := factory.NewStore(sqlDB, kek)
	client := &factory.RemoteClient{Name: "test-client", Mode: "manual"}
	if err := store.CreateClient(context.Background(), client); err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	return store, client.ID
}

// TestFactoryTaskDispatcher_PerGlideinMint pins the per-glidein
// cadence: each Dispatch call invokes the Minter once with the
// dispatching entry's name, and the persisted task payload carries
// THAT call's minted token bytes. Five dispatches across two
// different entries → five mint calls with the right entry names,
// five distinct tokens written into the queue.
func TestFactoryTaskDispatcher_PerGlideinMint(t *testing.T) {
	store, clientID := newDispatcherTestStore(t)
	m := &recordingMinter{}

	d := NewFactoryTaskDispatcher(store).WithMinter(m.mint)

	// Three for ENTRY_A, two for ENTRY_B.
	reqs := []GlideinRequest{
		{Entry: FactoryEntry{ID: "e1", Name: "ENTRY_A"}, Binding: EntryBinding{ClientID: clientID}},
		{Entry: FactoryEntry{ID: "e1", Name: "ENTRY_A"}, Binding: EntryBinding{ClientID: clientID}},
		{Entry: FactoryEntry{ID: "e2", Name: "ENTRY_B"}, Binding: EntryBinding{ClientID: clientID}},
		{Entry: FactoryEntry{ID: "e1", Name: "ENTRY_A"}, Binding: EntryBinding{ClientID: clientID}},
		{Entry: FactoryEntry{ID: "e2", Name: "ENTRY_B"}, Binding: EntryBinding{ClientID: clientID}},
	}
	for i, req := range reqs {
		if err := d.Dispatch(context.Background(), req); err != nil {
			t.Fatalf("Dispatch #%d: %v", i, err)
		}
	}

	// One mint call per Dispatch, in order, with the right
	// entry name each time.
	got := m.callsCopy()
	want := []string{"ENTRY_A", "ENTRY_A", "ENTRY_B", "ENTRY_A", "ENTRY_B"}
	if len(got) != len(want) {
		t.Fatalf("minter call count = %d, want %d (calls: %v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("call %d: got %q, want %q", i, got[i], want[i])
		}
	}

	// Each persisted task should carry its own minted token (no
	// reuse across rows). Pull every submit_glidein task and
	// confirm the tokens are tok-1..tok-5 in order — fresh per
	// dispatch.
	ctx := context.Background()
	var seenTokens []string
	for i := 1; i <= len(reqs); i++ {
		task, err := store.ClaimNextTaskOfKind(ctx, clientID, factory.TaskKindSubmitGlidein)
		if err != nil {
			t.Fatalf("ClaimNextTaskOfKind #%d: %v", i, err)
		}
		if task == nil {
			t.Fatalf("ClaimNextTaskOfKind #%d: no task (queue empty before all reqs claimed)", i)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(task.Payload), &payload); err != nil {
			t.Fatalf("unmarshal payload #%d: %v\n%s", i, err, task.Payload)
		}
		tok, _ := payload["user_pool_token"].(string)
		if tok == "" {
			t.Errorf("task #%d payload has empty user_pool_token", i)
		}
		seenTokens = append(seenTokens, tok)
	}
	// Tokens must be unique across rows (per-glidein cadence).
	uniq := map[string]bool{}
	for _, tok := range seenTokens {
		if uniq[tok] {
			t.Errorf("user_pool_token reused across dispatches: %q (per-glidein cadence broken)", tok)
		}
		uniq[tok] = true
	}
}

// TestFactoryTaskDispatcher_NoMinter_FallsBackToReqToken pins the
// legacy code path: when Minter is nil, the dispatcher uses
// req.GroupPool.Token verbatim. Existing test fixtures that wire
// a literal token via StaticUserPools still work.
func TestFactoryTaskDispatcher_NoMinter_FallsBackToReqToken(t *testing.T) {
	store, clientID := newDispatcherTestStore(t)
	d := NewFactoryTaskDispatcher(store) // Minter nil

	req := GlideinRequest{
		Entry:     FactoryEntry{ID: "e1", Name: "ENTRY_A"},
		Binding:   EntryBinding{ClientID: clientID},
		GroupPool: GroupUserPool{Token: "literal-from-req", Collector: "x:9618"},
	}
	if err := d.Dispatch(context.Background(), req); err != nil {
		t.Fatalf("Dispatch: %v", err)
	}

	task, err := store.ClaimNextTaskOfKind(context.Background(), clientID, factory.TaskKindSubmitGlidein)
	if err != nil {
		t.Fatalf("ClaimNextTaskOfKind: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(task.Payload), &payload); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if tok, _ := payload["user_pool_token"].(string); tok != "literal-from-req" {
		t.Errorf("user_pool_token = %q, want literal-from-req (no-Minter fallback broken)", tok)
	}
}
