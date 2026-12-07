package session

import (
	"context"
	"errors"
	"testing"

	"github.com/curu-labs/vcoder-cloud/internal/queue"
)

func TestCancelledWorkerCannotFinishOrParkReplacementTurn(t *testing.T) {
	store, err := NewMemoryStore()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	meta, err := store.CreateSession(ctx, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := store.TryStartTurn(ctx, meta.SessionID, "old"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, queued, err := store.QueueIfBusy(ctx, meta.SessionID, queue.QueuedItem{UUID: "removed-before-cancel", Prompt: "must not restart after stop"}); err != nil || !queued {
		t.Fatal(queued, err)
	}
	if _, ok, removed, err := store.RequestCancel(ctx, meta.SessionID); err != nil || !ok || len(removed) != 1 || removed[0] != "removed-before-cancel" {
		t.Fatal(ok, removed, err)
	}
	if ok, err := store.TryStartTurn(ctx, meta.SessionID, "too-early"); err != nil || ok {
		t.Fatalf("cancel released an executing worker: %v %v", ok, err)
	}
	if status, ok, err := store.FinishTurn(ctx, meta.SessionID, "old", TurnCompleted); err != nil || !ok || status != TurnCancelled {
		t.Fatalf("cancel lost against completion: %s %v %v", status, ok, err)
	}
	if _, ok, err := store.StartQueuedTurn(ctx, meta.SessionID, "should-not-run"); err != nil || ok {
		t.Fatalf("stop launched queued work: %v %v", ok, err)
	}
	if ok, err := store.TryStartTurn(ctx, meta.SessionID, "new"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, updated, err := store.FinishTurn(ctx, meta.SessionID, "old", TurnFailed); err != nil || updated {
		t.Fatalf("old completion changed new turn: %v %v", updated, err)
	}
	if err := store.SaveCheckpoint(ctx, TurnCheckpoint{SessionID: meta.SessionID, TurnID: "old", GateID: "late-gate"}); !errors.Is(err, ErrTurnNotActive) {
		t.Fatalf("old checkpoint accepted: %v", err)
	}
	current, err := store.GetSession(ctx, meta.SessionID)
	if err != nil || current.ActiveTurnID != "new" || current.TurnStatus != TurnRunning {
		t.Fatalf("replacement was overwritten: %+v %v", current, err)
	}
}

func TestCancelDoesNotRemoveMessagesSubmittedAfterRequest(t *testing.T) {
	store, err := NewMemoryStore()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	ctx := context.Background()
	meta, err := store.CreateSession(ctx, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := store.TryStartTurn(ctx, meta.SessionID, "old"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, ok, err := store.QueueIfBusy(ctx, meta.SessionID, queue.QueuedItem{UUID: "before", Prompt: "before"}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	_, requested, removed, err := store.RequestCancel(ctx, meta.SessionID)
	if err != nil || !requested || len(removed) != 1 || removed[0] != "before" {
		t.Fatal(requested, removed, err)
	}
	if _, ok, err := store.QueueIfBusy(ctx, meta.SessionID, queue.QueuedItem{UUID: "after", Prompt: "after"}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, ok, err := store.FinishTurn(ctx, meta.SessionID, "old", TurnCancelled); err != nil || !ok {
		t.Fatal(ok, err)
	}
	item, started, err := store.StartQueuedTurn(ctx, meta.SessionID, "new")
	if err != nil || !started || item.UUID != "after" {
		t.Fatalf("new prompt removed or old prompt resurrected: %+v %v %v", item, started, err)
	}
}
