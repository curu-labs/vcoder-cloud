package loop

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/curu-labs/vcoder-cloud/internal/llm"
	"github.com/curu-labs/vcoder-cloud/internal/session"
)

func TestStuckDetector_RepeatingAndPingPong(t *testing.T) {
	det := NewStuckDetector()
	callA := []llm.ToolCall{{ID: "1", Name: "Read", Arguments: json.RawMessage(`{"file_path":"a.go"}`)}}
	callB := []llm.ToolCall{{ID: "2", Name: "Grep", Arguments: json.RawMessage(`{"pattern":"foo"}`)}}
	okRes := []session.ContentBlock{{Type: "tool_result", Content: "ok"}}

	// Step 1, 2: A, B
	if a := det.RecordStep(callA, okRes); a.Stage != StuckNone {
		t.Fatalf("unexpected stage at step 1: %+v", a)
	}
	if a := det.RecordStep(callB, okRes); a.Stage != StuckNone {
		t.Fatalf("unexpected stage at step 2: %+v", a)
	}
	// Step 3: A
	if a := det.RecordStep(callA, okRes); a.Stage != StuckNone {
		t.Fatalf("unexpected stage at step 3: %+v", a)
	}
	// Step 4: B -> completes [A, B, A, B] ping-pong -> StuckWarn
	a4 := det.RecordStep(callB, okRes)
	if a4.Stage != StuckWarn || a4.Pattern != "alternating_ping_pong_cycle" {
		t.Fatalf("expected StuckWarn ping-pong at step 4, got %+v", a4)
	}
	// Step 5: A -> [B, A, B, A] persists after warning -> StuckAbort
	a5 := det.RecordStep(callA, okRes)
	if a5.Stage != StuckAbort {
		t.Fatalf("expected StuckAbort at step 5, got %+v", a5)
	}
}

func TestStuckDetector_RepeatedIdenticalError(t *testing.T) {
	det := NewStuckDetector()
	errRes := []session.ContentBlock{{
		Type:    "tool_result",
		IsError: true,
		Content: "compile error: undefined: FooBar",
	}}
	for i := 1; i <= 3; i++ {
		call := []llm.ToolCall{{ID: "c", Name: "Bash", Arguments: json.RawMessage(`{"command":"go test ./pkg` + string(rune('0'+i)) + `"}`)}}
		if a := det.RecordStep(call, errRes); a.Stage != StuckNone {
			t.Fatalf("unexpected stuck at iter %d: %+v", i, a)
		}
	}
	call4 := []llm.ToolCall{{ID: "c4", Name: "Bash", Arguments: json.RawMessage(`{"command":"go test ./pkg4"}`)}}
	a4 := det.RecordStep(call4, errRes)
	if a4.Stage != StuckWarn || a4.Pattern != "repeating_identical_error" {
		t.Fatalf("expected repeating_identical_error warn, got %+v", a4)
	}
}

func TestMaskStaleObservations_PreservesStoreAndRecentEntries(t *testing.T) {
	var bigLines []string
	for i := 0; i < 120; i++ {
		bigLines = append(bigLines, "line-content-padding-0123456789-abcdefghijklmnopqrstuvwxyz")
	}
	hugeOutput := strings.Join(bigLines, "\n")

	original := []session.Entry{
		{
			ID:   "e1",
			Role: session.RoleUser,
			Blocks: []session.ContentBlock{
				{Type: "tool_result", ToolCallID: "t1", Content: hugeOutput},
			},
		},
		{ID: "e2", Role: session.RoleAssistant, Blocks: []session.ContentBlock{{Type: "text", Text: "step 2"}}},
		{
			ID:   "e3",
			Role: session.RoleUser,
			Blocks: []session.ContentBlock{
				{Type: "tool_result", ToolCallID: "t2", Content: hugeOutput},
			},
		},
	}

	masked := MaskStaleObservations(original, 2, 1000)

	// Original slice must NOT be mutated
	if original[0].Blocks[0].Content != hugeOutput {
		t.Fatalf("original entry was mutated!")
	}
	// Stale entry (index 0, older than recent 2) must be folded
	if !strings.Contains(masked[0].Blocks[0].Content, "older tool output masked from active context") {
		t.Fatalf("expected stale entry 0 to be masked, got len=%d", len(masked[0].Blocks[0].Content))
	}
	// Recent entry (index 2, within keepRecentEntries=2) must remain verbatim
	if masked[2].Blocks[0].Content != hugeOutput {
		t.Fatalf("expected recent entry 2 to stay unmasked")
	}
}
