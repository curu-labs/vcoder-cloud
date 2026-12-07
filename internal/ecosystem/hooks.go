package ecosystem

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"sync"
	"time"
)

// ── Command Hooks Protocol (`hooks/commandExecutor.ts` Parity) ───────────────

type HookEvent string

const (
	HookPreToolUse  HookEvent = "PreToolUse"
	HookPostToolUse HookEvent = "PostToolUse"
	HookStop        HookEvent = "Stop"
)

type HookRule struct {
	Event     HookEvent `json:"event"`
	Matcher   string    `json:"matcher,omitempty"` // optional regex on tool_name
	Command   string    `json:"command"`
	TimeoutMs uint64    `json:"timeout_ms,omitempty"`
}

type HookExecRequest struct {
	Command   string          `json:"command"`
	StdinJSON json.RawMessage `json:"stdin_json"`
	TimeoutMs uint64          `json:"timeout_ms"`
}

type HookExecResult struct {
	Kind                string `json:"kind"` // "success" | "blocking" | "non_blocking_error"
	ExitCode            int    `json:"exit_code"`
	Stdout              string `json:"stdout"`
	Stderr              string `json:"stderr"`
	PermissionBehavior  string `json:"permission_behavior,omitempty"` // "allow" | "deny"
	BlockingError       string `json:"blocking_error,omitempty"`
	SystemMessage       string `json:"system_message,omitempty"`
	PreventContinuation bool   `json:"prevent_continuation"`
}

type HookRunner interface {
	ExecHook(ctx context.Context, runnerID string, req HookExecRequest) (HookExecResult, error)
}

type HookRegistry struct {
	mu    sync.RWMutex
	rules []HookRule
}

func NewHookRegistry(rules ...HookRule) *HookRegistry {
	return &HookRegistry{rules: append([]HookRule(nil), rules...)}
}

func (h *HookRegistry) MatchingRules(event HookEvent, toolName string) []HookRule {
	if h == nil {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	var out []HookRule
	for _, r := range h.rules {
		if r.Event != event {
			continue
		}
		if r.Matcher != "" && toolName != "" {
			rx, err := regexp.Compile(r.Matcher)
			if err != nil || !rx.MatchString(toolName) {
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

// ── Enterprise Telemetry / Audit Sink (`services/telemetry-platform` Compatible) ─

type AuditEvent struct {
	TimestampMs  int64  `json:"timestamp_ms"`
	OrgID        string `json:"org_id"`
	UserID       string `json:"user_id"`
	SessionID    string `json:"session_id"`
	TurnID       string `json:"turn_id"`
	Model        string `json:"model"`
	Status       string `json:"status"`
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
	ToolCalls    int    `json:"tool_calls"`
	DurationMs   int64  `json:"duration_ms"`
}

type AuditSink struct {
	endpoint string
	client   *http.Client
	mu       sync.Mutex
	recent   []AuditEvent
}

func NewAuditSink(endpoint string, client *http.Client) *AuditSink {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &AuditSink{endpoint: endpoint, client: client}
}

func (s *AuditSink) Emit(evt AuditEvent) {
	if s == nil {
		return
	}
	if evt.TimestampMs == 0 {
		evt.TimestampMs = time.Now().UnixMilli()
	}
	s.mu.Lock()
	s.recent = append(s.recent, evt)
	if len(s.recent) > 1024 {
		s.recent = s.recent[len(s.recent)-1024:]
	}
	s.mu.Unlock()

	if s.endpoint == "" {
		return
	}
	go func() {
		raw, err := json.Marshal(evt)
		if err != nil {
			return
		}
		req, err := http.NewRequest(http.MethodPost, s.endpoint, bytes.NewReader(raw))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := s.client.Do(req)
		if err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}()
}

func (s *AuditSink) Snapshot() []AuditEvent {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]AuditEvent, len(s.recent))
	copy(cp, s.recent)
	return cp
}
