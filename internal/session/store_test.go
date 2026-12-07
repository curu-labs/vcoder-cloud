package session

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/curu-labs/vcoder-cloud/internal/tenant"
)

func TestSessionChainForkCompactionAndMultiTenantCheckpoints(t *testing.T) {
	store, err := NewMemoryStore()
	if err != nil {
		t.Fatalf("NewMemoryStore: %v", err)
	}
	defer store.Close()

	alice := tenant.Principal{OrgID: "acme", UserID: "alice"}
	bob := tenant.Principal{OrgID: "acme", UserID: "bob"}
	ctxAlice := tenant.WithPrincipal(context.Background(), alice)

	sess, err := store.CreateSession(ctxAlice, SessionMeta{
		RunnerID: "runner_alice",
		Model:    "claude-sonnet-4-5",
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// Verify multi-tenant authorization rejects Bob accessing Alice's session
	if _, err := store.GetSessionAuthorized(context.Background(), bob, sess.SessionID); !errors.Is(err, tenant.ErrForbidden) {
		t.Fatalf("expected ErrForbidden when Bob reads Alice's session, got %v", err)
	}

	e1, _ := store.AppendEntry(ctxAlice, Entry{SessionID: sess.SessionID, Role: RoleUser, Blocks: []ContentBlock{{Type: "text", Text: "msg 1"}}})
	e2, _ := store.AppendEntry(ctxAlice, Entry{SessionID: sess.SessionID, Role: RoleAssistant, Blocks: []ContentBlock{{Type: "text", Text: "reply 1"}}})
	_, _ = store.AppendEntry(ctxAlice, Entry{SessionID: sess.SessionID, Role: RoleUser, Blocks: []ContentBlock{{Type: "text", Text: "msg 2"}}})
	_, _ = store.AppendEntry(ctxAlice, Entry{SessionID: sess.SessionID, Role: RoleAssistant, Blocks: []ContentBlock{{Type: "text", Text: "reply 2"}}})
	_ = e1

	// Fork from e2
	forked, err := store.ForkSession(ctxAlice, sess.SessionID, e2.ID)
	if err != nil {
		t.Fatalf("ForkSession: %v", err)
	}
	forkChain, err := store.ProjectActiveChain(ctxAlice, forked.SessionID)
	if err != nil || len(forkChain) != 2 {
		t.Fatalf("expected 2 entries in fork, got %d (err=%v)", len(forkChain), err)
	}

	// Compact original session keeping recent 2 entries
	if _, err := store.CompactSession(ctxAlice, sess.SessionID, "Summary: Discussed msg 1", 2); err != nil {
		t.Fatalf("CompactSession: %v", err)
	}
	_, _ = store.AppendEntry(ctxAlice, Entry{SessionID: sess.SessionID, Role: RoleUser, Blocks: []ContentBlock{{Type: "text", Text: "msg 3"}}})

	compactedChain, err := store.ProjectActiveChain(ctxAlice, sess.SessionID)
	if err != nil || len(compactedChain) != 4 {
		t.Fatalf("expected 4 entries after compact+preserved, got %d (err=%v)", len(compactedChain), err)
	}

	// Verify atomic stateless Checkpoint save + single-winner claim
	cp := TurnCheckpoint{
		GateID:    "appr_101",
		GateKind:  "approval",
		SessionID: sess.SessionID,
		OrgID:     alice.OrgID,
		UserID:    alice.UserID,
		TurnID:    "turn_99",
		Iteration: 2,
		RuleKey:   "bash:cargo test",
		GatedCall: PendingToolCall{ID: "call_1", Name: "Bash", Arguments: json.RawMessage(`{"command":"cargo test"}`)},
	}
	if err := store.UpdateTurnState(ctxAlice, sess.SessionID, cp.TurnID, TurnRunning); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveCheckpoint(ctxAlice, cp); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}
	claimed, err := store.ClaimCheckpoint(ctxAlice, "appr_101")
	if err != nil || claimed.TurnID != "turn_99" || claimed.GatedCall.Name != "Bash" {
		t.Fatalf("ClaimCheckpoint failed: %+v, err=%v", claimed, err)
	}
	// Second claim MUST fail with ErrCheckpointNotFound (prevents double-resume across Pods!)
	if _, err := store.ClaimCheckpoint(ctxAlice, "appr_101"); !errors.Is(err, ErrCheckpointNotFound) {
		t.Fatalf("expected second ClaimCheckpoint to fail with ErrCheckpointNotFound, got %v", err)
	}
}
