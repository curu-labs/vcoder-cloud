//! Symmetric JSON-RPC 2.0 wire protocol shared between `services/agent-core` (Go)
//! and `crates/vcoder-runner` (Rust).

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const JSONRPC_VERSION: &str = "2.0";

/// JSON-RPC 2.0 request/response identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RpcId {
    String(String),
    Number(i64),
}

impl From<&str> for RpcId {
    fn from(s: &str) -> Self {
        Self::String(s.to_string())
    }
}

impl From<String> for RpcId {
    fn from(s: String) -> Self {
        Self::String(s)
    }
}

/// Standard JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcError {
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;

    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(Self::METHOD_NOT_FOUND, format!("method not found: {method}"))
    }

    pub fn invalid_params(msg: impl Into<String>) -> Self {
        Self::new(Self::INVALID_PARAMS, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(Self::INTERNAL_ERROR, msg)
    }
}

/// JSON-RPC 2.0 request frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    pub id: RpcId,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl RpcRequest {
    pub fn new(id: impl Into<RpcId>, method: impl Into<String>, params: impl Serialize) -> Result<Self, serde_json::Error> {
        Ok(Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id: id.into(),
            method: method.into(),
            params: Some(serde_json::to_value(params)?),
        })
    }
}

/// JSON-RPC 2.0 notification frame (no `id`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcNotification {
    pub jsonrpc: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl RpcNotification {
    pub fn new(method: impl Into<String>, params: impl Serialize) -> Result<Self, serde_json::Error> {
        Ok(Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            method: method.into(),
            params: Some(serde_json::to_value(params)?),
        })
    }
}

/// JSON-RPC 2.0 response frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: RpcId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl RpcResponse {
    pub fn ok(id: RpcId, result: impl Serialize) -> Result<Self, serde_json::Error> {
        Ok(Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: Some(serde_json::to_value(result)?),
            error: None,
        })
    }

    pub fn err(id: RpcId, error: RpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_string(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

/// Raw incoming JSON-RPC envelope discriminated by fields (`method` vs `result`/`error`, `id` presence).
#[derive(Debug, Clone, PartialEq)]
pub enum RpcEnvelope {
    Request(RpcRequest),
    Notification(RpcNotification),
    Response(RpcResponse),
}

impl RpcEnvelope {
    pub fn parse_json(raw: &str) -> Result<Self, RpcError> {
        let val: Value = serde_json::from_str(raw)
            .map_err(|e| RpcError::new(RpcError::PARSE_ERROR, e.to_string()))?;
        let obj = val
            .as_object()
            .ok_or_else(|| RpcError::new(RpcError::INVALID_REQUEST, "frame must be a JSON object"))?;

        if obj.contains_key("method") {
            if obj.contains_key("id") && !obj.get("id").unwrap().is_null() {
                let req: RpcRequest = serde_json::from_value(val)
                    .map_err(|e| RpcError::new(RpcError::INVALID_REQUEST, e.to_string()))?;
                Ok(Self::Request(req))
            } else {
                let notif: RpcNotification = serde_json::from_value(val)
                    .map_err(|e| RpcError::new(RpcError::INVALID_REQUEST, e.to_string()))?;
                Ok(Self::Notification(notif))
            }
        } else if obj.contains_key("id") {
            let resp: RpcResponse = serde_json::from_value(val)
                .map_err(|e| RpcError::new(RpcError::INVALID_REQUEST, e.to_string()))?;
            Ok(Self::Response(resp))
        } else {
            Err(RpcError::new(
                RpcError::INVALID_REQUEST,
                "missing both method and id fields",
            ))
        }
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        match self {
            Self::Request(r) => serde_json::to_string(r),
            Self::Notification(n) => serde_json::to_string(n),
            Self::Response(r) => serde_json::to_string(r),
        }
    }
}

// ── Domain Payloads: Runner ↔ Cloud ──────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerMode {
    DesktopLocal,
    CloudVm,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerRegisterParams {
    pub runner_id: String,
    pub mode: RunnerMode,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub workspace_root: String,
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerRegisterResult {
    pub lease_id: String,
    pub heartbeat_interval_ms: u64,
    pub server_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerHeartbeatParams {
    pub runner_id: String,
    pub lease_id: String,
    pub active_executions: usize,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    #[serde(default)]
    pub enforce_os_sandbox: bool,
    #[serde(default)]
    pub allow_network: bool,
    #[serde(default)]
    pub writable_roots: Vec<String>,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            enforce_os_sandbox: false,
            allow_network: false,
            writable_roots: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolExecuteParams {
    pub execution_id: String,
    pub idempotency_key: String,
    pub session_id: String,
    pub turn_id: String,
    pub tool_name: String,
    pub arguments: Value,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub sandbox_policy: SandboxPolicy,
}

fn default_timeout_ms() -> u64 {
    60_000
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolStatus {
    Ok,
    Error,
    Denied,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolExecuteResult {
    pub execution_id: String,
    pub status: ToolStatus,
    pub output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unified_diff: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub cached: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCancelParams {
    pub execution_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCancelResult {
    pub cancelled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamChannel {
    Stdout,
    Stderr,
    Pty,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolStreamParams {
    pub execution_id: String,
    pub idempotency_key: String,
    pub stream: StreamChannel,
    pub seq: u64,
    pub chunk: String,
    pub eof: bool,
}

// ── Workspace Snapshot (Single-RTT Context Prefetch) ─────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSnapshotParams {
    #[serde(default = "default_max_snapshot_files")]
    pub max_files: usize,
    #[serde(default = "default_true")]
    pub include_git: bool,
    #[serde(default = "default_true")]
    pub include_skills: bool,
    #[serde(default = "default_true")]
    pub include_vcoder_md: bool,
}

impl Default for WorkspaceSnapshotParams {
    fn default() -> Self {
        Self {
            max_files: default_max_snapshot_files(),
            include_git: true,
            include_skills: true,
            include_vcoder_md: true,
        }
    }
}

fn default_max_snapshot_files() -> usize {
    200
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSummary {
    pub name: String,
    pub description: String,
    pub relative_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSnapshotResult {
    pub workspace_root: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcoder_md: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_status_short: Option<String>,
    #[serde(default)]
    pub skills: Vec<SkillSummary>,
    #[serde(default)]
    pub top_files: Vec<String>,
}

// ── PTY Session Payloads ─────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtyOpenParams {
    pub pty_id: String,
    #[serde(default = "default_rows")]
    pub rows: u16,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

fn default_rows() -> u16 {
    24
}

fn default_cols() -> u16 {
    80
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtyInputParams {
    pub pty_id: String,
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtyResizeParams {
    pub pty_id: String,
    pub rows: u16,
    pub cols: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySnapshotParams {
    pub pty_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySnapshotResult {
    pub pty_id: String,
    pub rows: u16,
    pub cols: u16,
    pub cursor_row: usize,
    pub cursor_col: usize,
    pub screen_text: String,
    pub exited: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEventParams {
    pub session_id: String,
    pub turn_id: String,
    pub seq: u64,
    pub timestamp_ms: u64,
    pub kind: String,
    pub payload: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRewindParams {
    pub session_id: String,
    #[serde(default)]
    pub from_turn_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub turn_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRewindResult {
    pub restored_files: Vec<String>,
    pub deleted_new_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_files: Vec<[String; 2]>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HookExecParams {
    pub command: String,
    pub stdin_json: Value,
    #[serde(default = "default_hook_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_hook_timeout_ms() -> u64 {
    15_000
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn validates_golden_vectors_contract() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let golden_path = manifest_dir.join("../../specs/agent-rpc/golden_vectors.json");
        let raw = std::fs::read_to_string(&golden_path).expect("read golden_vectors.json");
        let root: Value = serde_json::from_str(&raw).expect("parse golden_vectors.json");

        // 1. runner.register request
        let reg_req_str = serde_json::to_string(&root["runner_register_request"]).unwrap();
        let RpcEnvelope::Request(reg_req) = RpcEnvelope::parse_json(&reg_req_str).unwrap() else {
            panic!("expected Request");
        };
        assert_eq!(reg_req.method, "runner.register");
        let reg_params: RunnerRegisterParams =
            serde_json::from_value(reg_req.params.unwrap()).unwrap();
        assert_eq!(reg_params.runner_id, "runner_mac_local_01");
        assert_eq!(reg_params.mode, RunnerMode::DesktopLocal);

        // 2. runner.register response
        let reg_resp_str = serde_json::to_string(&root["runner_register_response"]).unwrap();
        let RpcEnvelope::Response(reg_resp) = RpcEnvelope::parse_json(&reg_resp_str).unwrap() else {
            panic!("expected Response");
        };
        let reg_res: RunnerRegisterResult =
            serde_json::from_value(reg_resp.result.unwrap()).unwrap();
        assert_eq!(reg_res.lease_id, "lease_99a1");

        // 3. tool.execute request & response
        let exec_req_str = serde_json::to_string(&root["tool_execute_request"]).unwrap();
        let RpcEnvelope::Request(exec_req) = RpcEnvelope::parse_json(&exec_req_str).unwrap() else {
            panic!("expected Request");
        };
        let exec_params: ToolExecuteParams =
            serde_json::from_value(exec_req.params.unwrap()).unwrap();
        assert_eq!(exec_params.tool_name, "fs.edit");
        assert_eq!(exec_params.idempotency_key, "sess_01:turn_01:call_edit_01");

        let exec_resp_str = serde_json::to_string(&root["tool_execute_response"]).unwrap();
        let RpcEnvelope::Response(exec_resp) = RpcEnvelope::parse_json(&exec_resp_str).unwrap() else {
            panic!("expected Response");
        };
        let exec_res: ToolExecuteResult =
            serde_json::from_value(exec_resp.result.unwrap()).unwrap();
        assert_eq!(exec_res.status, ToolStatus::Ok);
        assert!(exec_res.unified_diff.unwrap().contains("+println!(\"hello vcoder\");"));

        // 4. tool.stream notification
        let stream_str = serde_json::to_string(&root["tool_stream_notification"]).unwrap();
        let RpcEnvelope::Notification(stream_notif) = RpcEnvelope::parse_json(&stream_str).unwrap() else {
            panic!("expected Notification");
        };
        let stream_params: ToolStreamParams =
            serde_json::from_value(stream_notif.params.unwrap()).unwrap();
        assert_eq!(stream_params.stream, StreamChannel::Stdout);
        assert_eq!(stream_params.seq, 1);

        // 5. session.event notification
        let evt_str = serde_json::to_string(&root["session_event_notification"]).unwrap();
        let RpcEnvelope::Notification(evt_notif) = RpcEnvelope::parse_json(&evt_str).unwrap() else {
            panic!("expected Notification");
        };
        let evt_params: SessionEventParams =
            serde_json::from_value(evt_notif.params.unwrap()).unwrap();
        assert_eq!(evt_params.kind, "approval_requested");
        assert_eq!(evt_params.seq, 7);
    }
}
