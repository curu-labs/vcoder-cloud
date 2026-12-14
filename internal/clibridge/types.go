// Package clibridge implements the WebSocket control protocol, multi-pod routing
// hub, headless `vcoder` CLI stream-json bridge, isolated Git worktree ops, and
// local stdio MCP server (`swe_propose_pr`) for VCoder Cloud.
package clibridge

import (
	"context"
	"encoding/json"
	"sync"
	"time"
)

// ToolMCPProposePR is the canonical MCP-qualified tool name exposed to headless
// `vcoder` CLI via `--mcp-config`.
const ToolMCPProposePR = "mcp__vcoder_cloud__swe_propose_pr"

// AgentEvent is a single monotonic task event persisted in SQL and streamed
// over SSE (`/v1/tasks/{taskID}/events`).
type AgentEvent struct {
	Seq         uint64          `json:"seq"`
	TaskID      string          `json:"task_id,omitempty"`
	SessionID   string          `json:"session_id"`
	Kind        string          `json:"kind"`
	Payload     json.RawMessage `json:"payload,omitempty"`
	CreatedAtMs int64           `json:"created_at_ms"`
}

// AgentRoute records which vcoder-cloudd pod currently owns a live outbound
// WebSocket connection from a Coder workspace `vcoder-agentd`.
type AgentRoute struct {
	RunnerID      string `json:"runner_id"`
	OrgID         string `json:"org_id"`
	UserID        string `json:"user_id"`
	PodID         string `json:"pod_id"`
	PodPeerURL    string `json:"pod_peer_url,omitempty"`
	LeaseID       string `json:"lease_id"`
	WorkspaceRoot string `json:"workspace_root,omitempty"`
	CLIVersion    string `json:"cli_version,omitempty"`
	ConnectedAtMs int64  `json:"connected_at_ms"`
	ExpiresAtMs   int64  `json:"expires_at_ms"`
}

// EventBus fans out live task events across pods (Redis Streams or in-memory).
type EventBus interface {
	Publish(ctx context.Context, evt AgentEvent) error
	Subscribe(sessionID string) (<-chan AgentEvent, func())
}

// AgentDirectory stores live runner -> pod routing leases across pods.
type AgentDirectory interface {
	PutRoute(ctx context.Context, route AgentRoute, ttl time.Duration) error
	RefreshRoute(ctx context.Context, route AgentRoute, ttl time.Duration) (bool, error)
	GetRoute(ctx context.Context, runnerID string) (AgentRoute, bool, error)
	DeleteRoute(ctx context.Context, runnerID, podID, leaseID string) error
	ListByOwner(ctx context.Context, orgID, userID string) ([]AgentRoute, error)
}

// MemoryEventBus is an in-process EventBus for single-pod deployments & tests.
type MemoryEventBus struct {
	bufSize int
	mu      sync.RWMutex
	subs    map[string]map[chan AgentEvent]struct{}
}

func NewMemoryEventBus(bufSize int) *MemoryEventBus {
	if bufSize <= 0 {
		bufSize = 256
	}
	return &MemoryEventBus{
		bufSize: bufSize,
		subs:    make(map[string]map[chan AgentEvent]struct{}),
	}
}

func (b *MemoryEventBus) Publish(_ context.Context, evt AgentEvent) error {
	b.mu.RLock()
	set := b.subs[evt.SessionID]
	chans := make([]chan AgentEvent, 0, len(set))
	for ch := range set {
		chans = append(chans, ch)
	}
	b.mu.RUnlock()
	for _, ch := range chans {
		select {
		case ch <- evt:
		default:
		}
	}
	return nil
}

func (b *MemoryEventBus) Subscribe(sessionID string) (<-chan AgentEvent, func()) {
	ch := make(chan AgentEvent, b.bufSize)
	b.mu.Lock()
	if b.subs[sessionID] == nil {
		b.subs[sessionID] = make(map[chan AgentEvent]struct{})
	}
	b.subs[sessionID][ch] = struct{}{}
	b.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			b.mu.Lock()
			if set := b.subs[sessionID]; set != nil {
				delete(set, ch)
				if len(set) == 0 {
					delete(b.subs, sessionID)
				}
			}
			b.mu.Unlock()
			close(ch)
		})
	}
	return ch, unsub
}

// MemoryAgentDirectory is an in-process AgentDirectory for single-pod deployments & tests.
type MemoryAgentDirectory struct {
	mu     sync.RWMutex
	routes map[string]AgentRoute
}

func NewMemoryAgentDirectory() *MemoryAgentDirectory {
	return &MemoryAgentDirectory{routes: make(map[string]AgentRoute)}
}

func (d *MemoryAgentDirectory) PutRoute(_ context.Context, route AgentRoute, ttl time.Duration) error {
	route.ExpiresAtMs = time.Now().Add(ttl).UnixMilli()
	d.mu.Lock()
	d.routes[route.RunnerID] = route
	d.mu.Unlock()
	return nil
}

func (d *MemoryAgentDirectory) RefreshRoute(_ context.Context, route AgentRoute, ttl time.Duration) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cur, ok := d.routes[route.RunnerID]
	if ok && (cur.PodID != route.PodID || cur.LeaseID != route.LeaseID) {
		return false, nil
	}
	route.ExpiresAtMs = time.Now().Add(ttl).UnixMilli()
	d.routes[route.RunnerID] = route
	return true, nil
}

func (d *MemoryAgentDirectory) GetRoute(_ context.Context, runnerID string) (AgentRoute, bool, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	r, ok := d.routes[runnerID]
	if !ok || (r.ExpiresAtMs > 0 && time.Now().UnixMilli() > r.ExpiresAtMs) {
		return AgentRoute{}, false, nil
	}
	return r, true, nil
}

func (d *MemoryAgentDirectory) DeleteRoute(_ context.Context, runnerID, podID, leaseID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	cur, ok := d.routes[runnerID]
	if ok && cur.PodID == podID && cur.LeaseID == leaseID {
		delete(d.routes, runnerID)
	}
	return nil
}

func (d *MemoryAgentDirectory) ListByOwner(_ context.Context, orgID, userID string) ([]AgentRoute, error) {
	nowMs := time.Now().UnixMilli()
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]AgentRoute, 0)
	for _, r := range d.routes {
		if r.ExpiresAtMs > 0 && nowMs > r.ExpiresAtMs {
			continue
		}
		if r.OrgID == orgID && r.UserID == userID {
			out = append(out, r)
		}
	}
	return out, nil
}

// --- JSON-RPC 2.0 WebSocket Wire Protocol (vcoder-cloudd <-> vcoder-agentd) ---

type WireError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *WireError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

// WireFrame is a multiplexed JSON-RPC 2.0 request, response, or notification frame.
type WireFrame struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      string          `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *WireError      `json:"error,omitempty"`
}

// AgentRegisterParams is sent by vcoder-agentd immediately after WSS connect.
type AgentRegisterParams struct {
	RunnerID      string `json:"runner_id"`
	WorkspaceRoot string `json:"workspace_root"`
	CLIVersion    string `json:"cli_version,omitempty"`
	Hostname      string `json:"hostname,omitempty"`
}

// AgentRegisterResult acknowledges agent registration.
type AgentRegisterResult struct {
	LeaseID             string `json:"lease_id"`
	HeartbeatIntervalMs int64  `json:"heartbeat_interval_ms"`
}

// AgentHeartbeatParams keeps the agent lease fresh.
type AgentHeartbeatParams struct {
	RunnerID    string `json:"runner_id"`
	ActiveTasks int    `json:"active_tasks"`
}

// WorktreePrepareParams instructs vcoder-agentd to fetch origin/<base> and create
// an isolated locked Git worktree under ~/.vcoder/worktrees/<slug>.
type WorktreePrepareParams struct {
	TaskID       string `json:"task_id"`
	RepoPath     string `json:"repo_path"`
	BaseBranch   string `json:"base_branch"`
	WorktreeSlug string `json:"worktree_slug"`
	BranchName   string `json:"branch_name"`
}

// WorktreePrepareResult reports the resolved isolated worktree path & branch.
type WorktreePrepareResult struct {
	WorktreePath string `json:"worktree_path"`
	BaseRef      string `json:"base_ref"`
	BranchName   string `json:"branch_name"`
}

// WorktreeCollectParams requests git status, unified diff, and optional base64 blobs.
type WorktreeCollectParams struct {
	WorktreePath string `json:"worktree_path"`
	IncludeBlobs bool   `json:"include_blobs"`
}

// WorktreeFileBlob represents one changed or deleted file inside the worktree.
type WorktreeFileBlob struct {
	Path      string `json:"path"`
	Deleted   bool   `json:"deleted,omitempty"`
	RawBase64 string `json:"raw_base64,omitempty"`
}

// WorktreeCollectResult is returned by worktree.collect_changes.
type WorktreeCollectResult struct {
	ChangedFiles   []string           `json:"changed_files"`
	DeletedFiles   []string           `json:"deleted_files,omitempty"`
	SensitiveFiles []string           `json:"sensitive_files,omitempty"`
	DiffPreview    string             `json:"diff_preview,omitempty"`
	Files          []WorktreeFileBlob `json:"files,omitempty"`
}

// WorktreeCleanupParams removes a finished task's isolated Git worktree.
type WorktreeCleanupParams struct {
	RepoPath     string `json:"repo_path"`
	WorktreePath string `json:"worktree_path"`
}

// TaskStartParams starts (or resumes via --resume) a headless `vcoder` CLI session.
type TaskStartParams struct {
	TaskID          string   `json:"task_id"`
	SessionID       string   `json:"session_id"`
	WorktreePath    string   `json:"worktree_path"`
	Prompt          string   `json:"prompt"`
	Model           string   `json:"model,omitempty"`
	LLMProxyURL     string   `json:"llm_proxy_url"`
	LLMProxyToken   string   `json:"llm_proxy_token"`
	EnableProposePR bool     `json:"enable_propose_pr,omitempty"`
	Resume          bool     `json:"resume,omitempty"`
	AllowedTools    []string `json:"allowed_tools,omitempty"`
	SystemPromptAdd string   `json:"system_prompt_add,omitempty"`
}

// TaskStartResult acknowledges CLI process launch.
type TaskStartResult struct {
	Started bool `json:"started"`
	PID     int  `json:"pid,omitempty"`
}

// TaskSteerParams delivers a live follow-up user prompt into a running CLI session.
type TaskSteerParams struct {
	TaskID    string `json:"task_id"`
	SessionID string `json:"session_id"`
	Prompt    string `json:"prompt"`
	Interrupt bool   `json:"interrupt,omitempty"`
}

// TaskSteerResult reports whether a live CLI process accepted the steer message.
type TaskSteerResult struct {
	Delivered bool `json:"delivered"`
}

// TaskResolveGateParams sends a human approval or question answer to a suspended
// `can_use_tool` gate inside a running `vcoder` CLI process.
type TaskResolveGateParams struct {
	TaskID            string            `json:"task_id"`
	SessionID         string            `json:"session_id"`
	GateID            string            `json:"gate_id"`
	Decision          string            `json:"decision"` // "allow_once" | "allow_session" | "deny"
	Feedback          string            `json:"feedback,omitempty"`
	ModifiedArguments json.RawMessage   `json:"modified_arguments,omitempty"`
	Answers           map[string]string `json:"answers,omitempty"`
}

// TaskResolveGateResult reports whether the live CLI process received the decision.
// When Delivered is false (e.g., workspace hibernated during approval), vcoder-cloudd
// seamlessly falls back to `--resume` with the decision context.
type TaskResolveGateResult struct {
	Delivered bool `json:"delivered"`
}

// TaskCancelParams terminates a running headless CLI process for a task.
type TaskCancelParams struct {
	TaskID    string `json:"task_id"`
	SessionID string `json:"session_id"`
}

// TaskCancelResult reports whether a live process was terminated.
type TaskCancelResult struct {
	Cancelled bool `json:"cancelled"`
}

// TaskEventNotification streams normalized CLI events to vcoder-cloudd.
type TaskEventNotification struct {
	TaskID    string          `json:"task_id"`
	SessionID string          `json:"session_id"`
	Kind      string          `json:"kind"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// TaskGateNotification informs vcoder-cloudd that the CLI paused on a human gate.
type TaskGateNotification struct {
	TaskID          string          `json:"task_id"`
	SessionID       string          `json:"session_id"`
	GateID          string          `json:"gate_id"`
	GateKind        string          `json:"gate_kind"` // "approval" | "question"
	ToolName        string          `json:"tool_name"`
	Reason          string          `json:"reason,omitempty"`
	Arguments       json.RawMessage `json:"arguments,omitempty"`
	OutboundPreview json.RawMessage `json:"outbound_preview,omitempty"`
}

// TaskCompletedNotification signals clean turn completion from headless `vcoder`.
type TaskCompletedNotification struct {
	TaskID       string `json:"task_id"`
	SessionID    string `json:"session_id"`
	Summary      string `json:"summary"`
	InputTokens  int    `json:"input_tokens,omitempty"`
	OutputTokens int    `json:"output_tokens,omitempty"`
	NumTurns     int    `json:"num_turns,omitempty"`
}

// TaskFailedNotification signals turn or process failure from headless `vcoder`.
type TaskFailedNotification struct {
	TaskID    string `json:"task_id"`
	SessionID string `json:"session_id"`
	Error     string `json:"error"`
}

// PublishPRRequest is sent by vcoder-agentd's local MCP PR handler over WSS so
// vcoder-cloudd performs zero-secret GitForge branch + PR publishing.
type PublishPRRequest struct {
	TaskID        string             `json:"task_id"`
	SessionID     string             `json:"session_id"`
	Repo          string             `json:"repo,omitempty"`
	BaseBranch    string             `json:"base_branch,omitempty"`
	BranchName    string             `json:"branch_name,omitempty"`
	CommitMessage string             `json:"commit_message,omitempty"`
	Title         string             `json:"title"`
	Body          string             `json:"body,omitempty"`
	Files         []WorktreeFileBlob `json:"files"`
}

// PublishPRResponse returns the created PR metadata back to the MCP tool call.
type PublishPRResponse struct {
	Number     int    `json:"number"`
	HTMLURL    string `json:"html_url"`
	BranchName string `json:"branch_name"`
	CommitSHA  string `json:"commit_sha,omitempty"`
}
