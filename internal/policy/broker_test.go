package policy

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/protocol"
)

func TestPermissionEvaluationAndSessionApprovalMemory(t *testing.T) {
	b := NewBroker()

	// 1. Read-only tools are allowed immediately
	ev := b.Evaluate("s1", protocol.PermissionModeDefault, "search.grep", json.RawMessage(`{"pattern":"foo"}`))
	if ev.Verdict != VerdictAllow {
		t.Fatalf("expected allow for search.grep, got %+v", ev)
	}

	// 2. Destructive bash is denied even in bypass mode
	ev = b.Evaluate("s1", protocol.PermissionModeBypass, "bash.exec", json.RawMessage(`{"command":"rm -rf /"}`))
	if ev.Verdict != VerdictDeny {
		t.Fatalf("expected deny for rm -rf /, got %+v", ev)
	}

	// 3. Mutating bash asks in default mode, then remembers allow_session
	args := json.RawMessage(`{"command":"cargo test --workspace"}`)
	ev = b.Evaluate("s1", protocol.PermissionModeDefault, "bash.exec", args)
	if ev.Verdict != VerdictAsk || ev.RuleKey != "bash:cargo test" {
		t.Fatalf("expected ask with rule bash:cargo test, got %+v", ev)
	}

	pending := b.CreateApproval("s1", "t1", "call1", "bash.exec", ev.Reason, ev.RuleKey, args)
	go func() {
		time.Sleep(15 * time.Millisecond)
		_ = b.Resolve("s1", pending.ApprovalID, protocol.ApprovalAllowSession, "")
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	outcome, err := b.WaitApproval(ctx, pending.ApprovalID)
	if err != nil || outcome.Decision != protocol.ApprovalAllowSession {
		t.Fatalf("unexpected approval outcome: %+v, err=%v", outcome, err)
	}

	// Subsequent `cargo test` in same session is now auto-allowed!
	ev2 := b.Evaluate("s1", protocol.PermissionModeDefault, "bash.exec", json.RawMessage(`{"command":"cargo test -p vcoder-fs"}`))
	if ev2.Verdict != VerdictAllow {
		t.Fatalf("expected session-memorized allow, got %+v", ev2)
	}
}
