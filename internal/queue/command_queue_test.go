package queue

import (
	"testing"

	"github.com/curu-labs/vcoder-cloud/internal/protocol"
)

func TestPriorityAndFIFOOrdering(t *testing.T) {
	q := New()
	q.EnqueueNotification("sys-later-1")
	u1 := q.Enqueue(QueuedItem{Prompt: "user-next-1"})
	q.Enqueue(QueuedItem{Prompt: "user-next-2"})
	q.Enqueue(QueuedItem{Prompt: "urgent-now-1", Priority: protocol.PriorityNow})
	q.Enqueue(QueuedItem{Prompt: "urgent-now-2", Priority: protocol.PriorityNow})

	if !q.UpdatePrompt(u1.UUID, "user-next-1-edited") {
		t.Fatalf("expected UpdatePrompt to succeed")
	}

	var got []string
	for {
		it, ok := q.Dequeue()
		if !ok {
			break
		}
		got = append(got, it.Prompt)
	}

	want := []string{
		"urgent-now-1",
		"urgent-now-2",
		"user-next-1-edited",
		"user-next-2",
		"sys-later-1",
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("at %d: got %q, want %q", i, got[i], want[i])
		}
	}
}
