package factory

import (
	"context"
	"errors"
	"testing"
)

// TestStore_UpdateTaskProgress_OverwritesResultWhileClaimed checks
// the only contract the agent really cares about: a progress POST
// during 'pending' or 'claimed' updates the result column, and a
// progress POST after FinishTask is a no-op (returns ErrNotFound,
// caller ignores it).
func TestStore_UpdateTaskProgress_OverwritesResultWhileClaimed(t *testing.T) {
	s := newTestStore(t)
	clientID, _ := seedClient(t, s)
	ctx := context.Background()

	task := &Task{ClientID: clientID, Kind: TaskKindSubmitTest,
		Payload: "{}"}
	if err := s.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}

	// While pending, progress writes through.
	if err := s.UpdateTaskProgress(ctx, task.ID,
		`{"ok":true,"data":{"step":"1"}}`); err != nil {
		t.Fatalf("progress (pending): %v", err)
	}
	got, _ := s.GetTask(ctx, task.ID)
	if got.Result != `{"ok":true,"data":{"step":"1"}}` {
		t.Errorf("progress not persisted; got %q", got.Result)
	}

	// Move to claimed; another progress write still applies.
	if _, err := s.ClaimNextTask(ctx, clientID); err != nil {
		t.Fatalf("Claim: %v", err)
	}
	if err := s.UpdateTaskProgress(ctx, task.ID,
		`{"ok":true,"data":{"step":"2"}}`); err != nil {
		t.Fatalf("progress (claimed): %v", err)
	}

	// Finalize. A subsequent progress write must NOT clobber the
	// recorded final state.
	finalJSON := `{"ok":true,"data":{"step":"final"}}`
	if err := s.FinishTask(ctx, task.ID, TaskStatusDone, finalJSON, ""); err != nil {
		t.Fatalf("FinishTask: %v", err)
	}
	if err := s.UpdateTaskProgress(ctx, task.ID,
		`{"ok":true,"data":{"step":"late"}}`); !errors.Is(err, ErrNotFound) {
		t.Errorf("late progress write should return ErrNotFound; got %v", err)
	}
	got, _ = s.GetTask(ctx, task.ID)
	if got.Result != finalJSON {
		t.Errorf("late progress overwrote terminal result; got %q want %q",
			got.Result, finalJSON)
	}
}

// TestStore_UpdateTaskProgress_UnknownTask checks the 404 path so
// callers know what to expect when racing against task deletion.
func TestStore_UpdateTaskProgress_UnknownTask(t *testing.T) {
	s := newTestStore(t)
	if err := s.UpdateTaskProgress(context.Background(),
		"does-not-exist", `{"ok":true}`); !errors.Is(err, ErrNotFound) {
		t.Errorf("progress on missing task = %v; want ErrNotFound", err)
	}
}
