package protocol

import (
	"encoding/json"
	"fmt"
)

const JSONRPCVersion = "2.0"

const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
)

type RpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RpcError) Error() string {
	return fmt.Sprintf("rpc error (%d): %s", e.Code, e.Message)
}

// RawFrame represents a symmetric JSON-RPC 2.0 frame (Request, Notification, or Response).
type RawFrame struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RpcError       `json:"error,omitempty"`
}

func (f *RawFrame) HasID() bool {
	return len(f.ID) > 0 && string(f.ID) != "null"
}

func (f *RawFrame) IsRequest() bool {
	return f.Method != "" && f.HasID()
}

func (f *RawFrame) IsNotification() bool {
	return f.Method != "" && !f.HasID()
}

func (f *RawFrame) IsResponse() bool {
	return f.Method == "" && f.HasID()
}

func NormalizeIDKey(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return "s:" + s
	}
	return "r:" + string(raw)
}

// ── Runner ↔ Cloud Payloads ──────────────────────────────────────────────────

type RunnerMode string

const (
	RunnerModeDesktopLocal RunnerMode = "desktop_local"
	RunnerModeCloudVM      RunnerMode = "cloud_vm"
)

type RunnerRegisterParams struct {
	RunnerID      string     `json:"runner_id"`
	OrgID         string     `json:"org_id,omitempty"`
	OwnerUserID   string     `json:"owner_user_id,omitempty"`
	Mode          RunnerMode `json:"mode"`
	Hostname      string     `json:"hostname"`
	OS            string     `json:"os"`
	Arch          string     `json:"arch"`
	WorkspaceRoot string     `json:"workspace_root"`
	Capabilities  []string   `json:"capabilities"`
	AuthToken     string     `json:"auth_token,omitempty"`
}

type RunnerRegisterResult struct {
	LeaseID             string `json:"lease_id"`
	HeartbeatIntervalMs uint64 `json:"heartbeat_interval_ms"`
	ServerVersion       string `json:"server_version"`
}

type RunnerHeartbeatParams struct {
	RunnerID         string `json:"runner_id"`
	LeaseID          string `json:"lease_id"`
	ActiveExecutions int    `json:"active_executions"`
	TimestampMs      uint64 `json:"timestamp_ms"`
}

type SandboxPolicy struct {
	EnforceOSSandbox bool     `json:"enforce_os_sandbox"`
	AllowNetwork     bool     `json:"allow_network"`
	WritableRoots    []string `json:"writable_roots,omitempty"`
}

type ToolExecuteParams struct {
	ExecutionID    string          `json:"execution_id"`
	IdempotencyKey string          `json:"idempotency_key"`
	SessionID      string          `json:"session_id"`
	TurnID         string          `json:"turn_id"`
	ToolName       string          `json:"tool_name"`
	Arguments      json.RawMessage `json:"arguments"`
	TimeoutMs      uint64          `json:"timeout_ms"`
	SandboxPolicy  SandboxPolicy   `json:"sandbox_policy"`
}

type ToolStatus string

const (
	ToolStatusOk        ToolStatus = "ok"
	ToolStatusError     ToolStatus = "error"
	ToolStatusDenied    ToolStatus = "denied"
	ToolStatusCancelled ToolStatus = "cancelled"
)

type ToolExecuteResult struct {
	ExecutionID string     `json:"execution_id"`
	Status      ToolStatus `json:"status"`
	Output      string     `json:"output"`
	UnifiedDiff string     `json:"unified_diff,omitempty"`
	ExitCode    *int       `json:"exit_code,omitempty"`
	Cached      bool       `json:"cached"`
}

type ToolCancelParams struct {
	ExecutionID string `json:"execution_id"`
	Reason      string `json:"reason,omitempty"`
}

type ToolCancelResult struct {
	Cancelled bool `json:"cancelled"`
}

type StreamChannel string

const (
	StreamStdout StreamChannel = "stdout"
	StreamStderr StreamChannel = "stderr"
	StreamPty    StreamChannel = "pty"
)

type ToolStreamParams struct {
	ExecutionID    string        `json:"execution_id"`
	IdempotencyKey string        `json:"idempotency_key"`
	Stream         StreamChannel `json:"stream"`
	Seq            uint64        `json:"seq"`
	Chunk          string        `json:"chunk"`
	EOF            bool          `json:"eof"`
}

type WorkspaceSnapshotParams struct {
	MaxFiles        int  `json:"max_files"`
	IncludeGit      bool `json:"include_git"`
	IncludeSkills   bool `json:"include_skills"`
	IncludeVcoderMd bool `json:"include_vcoder_md"`
}

type SkillSummary struct {
	Name         string `json:"name"`
	Description  string `json:"description"`
	RelativePath string `json:"relative_path"`
}

type WorkspaceSnapshotResult struct {
	WorkspaceRoot  string         `json:"workspace_root"`
	VcoderMd       string         `json:"vcoder_md,omitempty"`
	GitBranch      string         `json:"git_branch,omitempty"`
	GitStatusShort string         `json:"git_status_short,omitempty"`
	Skills         []SkillSummary `json:"skills"`
	TopFiles       []string       `json:"top_files"`
}

// ── Client (Web Bot / Desktop / CLI) ↔ Cloud Payloads ────────────────────────

type PermissionMode string

const (
	PermissionModeDefault  PermissionMode = "default"
	PermissionModeAutoEdit PermissionMode = "auto_edit"
	PermissionModePlan     PermissionMode = "plan"
	PermissionModeBypass   PermissionMode = "bypass"
)

type SessionCreateParams struct {
	RunnerID       string         `json:"runner_id"`
	Model          string         `json:"model,omitempty"`
	PermissionMode PermissionMode `json:"permission_mode,omitempty"`
	SystemPrompt   string         `json:"system_prompt,omitempty"`
}

type SessionCreateResult struct {
	SessionID string `json:"session_id"`
}

type SessionForkParams struct {
	SourceSessionID string `json:"source_session_id"`
	FromEntryID     string `json:"from_entry_id,omitempty"`
}

type TurnPriority string

const (
	PriorityNow   TurnPriority = "now"
	PriorityNext  TurnPriority = "next"
	PriorityLater TurnPriority = "later"
)

type TurnSubmitParams struct {
	MessageID string       `json:"message_id,omitempty"`
	SessionID string       `json:"session_id"`
	Prompt    string       `json:"prompt"`
	Priority  TurnPriority `json:"priority,omitempty"`
}

type TurnSubmitResult struct {
	TurnID string `json:"turn_id"`
	Queued bool   `json:"queued"`
}

type TurnCancelParams struct {
	SessionID string `json:"session_id"`
}

type ApprovalDecision string

const (
	ApprovalAllowOnce      ApprovalDecision = "allow_once"
	ApprovalAllowWithPatch ApprovalDecision = "allow_with_patch"
	ApprovalAllowSession   ApprovalDecision = "allow_session"
	ApprovalDeny           ApprovalDecision = "deny"
)

type ApprovalRespondParams struct {
	SessionID         string           `json:"session_id"`
	ApprovalID        string           `json:"approval_id"`
	Decision          ApprovalDecision `json:"decision"`
	Feedback          string           `json:"feedback,omitempty"`
	ModifiedArguments json.RawMessage  `json:"modified_arguments,omitempty"`
}

type QuestionRespondParams struct {
	SessionID  string            `json:"session_id"`
	QuestionID string            `json:"question_id"`
	Answers    map[string]string `json:"answers"`
}

type WorkspaceRewindParams struct {
	SessionID  string   `json:"session_id"`
	FromTurnID string   `json:"from_turn_id,omitempty"`
	TurnIDs    []string `json:"turn_ids,omitempty"`
}

type WorkspaceRewindResult struct {
	RestoredFiles   []string    `json:"restored_files"`
	DeletedNewFiles []string    `json:"deleted_new_files"`
	FailedFiles     [][2]string `json:"failed_files,omitempty"`
}

type SessionRewindParams struct {
	SessionID          string   `json:"session_id"`
	ToEntryID          string   `json:"to_entry_id,omitempty"`
	FromTurnID         string   `json:"from_turn_id,omitempty"`
	TurnIDs            []string `json:"turn_ids,omitempty"`
	RewindCode         *bool    `json:"rewind_code,omitempty"`
	RewindConversation *bool    `json:"rewind_conversation,omitempty"`
}

type SessionSubscribeParams struct {
	SessionID string `json:"session_id"`
	AfterSeq  uint64 `json:"after_seq"`
}

type SessionEventParams struct {
	SessionID   string          `json:"session_id"`
	TurnID      string          `json:"turn_id"`
	Seq         uint64          `json:"seq"`
	TimestampMs uint64          `json:"timestamp_ms"`
	Kind        string          `json:"kind"`
	Payload     json.RawMessage `json:"payload"`
}
