package queue

import (
	"sync"

	"github.com/google/uuid"
	"github.com/curu-labs/vcoder-cloud/internal/protocol"
)

type QueuedItem struct {
	UUID     string                `json:"uuid"`
	Prompt   string                `json:"prompt"`
	Priority protocol.TurnPriority `json:"priority"`
}

func priorityRank(p protocol.TurnPriority) int {
	switch p {
	case protocol.PriorityNow:
		return 0
	case protocol.PriorityLater:
		return 2
	default:
		return 1 // PriorityNext is default for user input
	}
}

// CommandQueue implements VCoder's 3-tier priority queue (`now > next > later`, FIFO within tier).
type CommandQueue struct {
	mu    sync.Mutex
	items []QueuedItem
}

func New() *CommandQueue {
	return &CommandQueue{}
}

func (q *CommandQueue) Enqueue(item QueuedItem) QueuedItem {
	q.mu.Lock()
	defer q.mu.Unlock()
	if item.UUID == "" {
		item.UUID = uuid.NewString()
	}
	if item.Priority == "" {
		item.Priority = protocol.PriorityNext
	}
	q.items = append(q.items, item)
	return item
}

func (q *CommandQueue) EnqueueNotification(prompt string) QueuedItem {
	return q.Enqueue(QueuedItem{
		UUID:     uuid.NewString(),
		Prompt:   prompt,
		Priority: protocol.PriorityLater,
	})
}

func (q *CommandQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

func (q *CommandQueue) Snapshot() []QueuedItem {
	q.mu.Lock()
	defer q.mu.Unlock()
	cp := make([]QueuedItem, len(q.items))
	copy(cp, q.items)
	return cp
}

// Dequeue pops the highest-priority item (`now > next > later`), preserving FIFO within each tier.
func (q *CommandQueue) Dequeue() (QueuedItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) == 0 {
		return QueuedItem{}, false
	}
	bestIdx := 0
	bestRank := priorityRank(q.items[0].Priority)
	for i := 1; i < len(q.items); i++ {
		if r := priorityRank(q.items[i].Priority); r < bestRank {
			bestIdx = i
			bestRank = r
		}
	}
	chosen := q.items[bestIdx]
	q.items = append(q.items[:bestIdx], q.items[bestIdx+1:]...)
	return chosen, true
}

// DrainMaxPriority pops all items whose priority is >= `maxPriority` (e.g. `now` and `next`),
// ordered by priority tier then FIFO.
func (q *CommandQueue) DrainMaxPriority(maxPriority protocol.TurnPriority) []QueuedItem {
	q.mu.Lock()
	defer q.mu.Unlock()
	maxRank := priorityRank(maxPriority)
	var out []QueuedItem
	for tier := 0; tier <= maxRank; tier++ {
		var keep []QueuedItem
		for _, it := range q.items {
			if priorityRank(it.Priority) == tier {
				out = append(out, it)
			} else {
				keep = append(keep, it)
			}
		}
		q.items = keep
	}
	return out
}

func (q *CommandQueue) RemoveByUUID(id string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, it := range q.items {
		if it.UUID == id {
			q.items = append(q.items[:i], q.items[i+1:]...)
			return true
		}
	}
	return false
}

func (q *CommandQueue) UpdatePrompt(id, newPrompt string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i := range q.items {
		if q.items[i].UUID == id {
			q.items[i].Prompt = newPrompt
			return true
		}
	}
	return false
}
