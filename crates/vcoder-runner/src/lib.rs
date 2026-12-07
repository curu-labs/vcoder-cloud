//! Homogeneous VCoder Edge/VM Runner engine:
//! - Outbound WebSocket JSON-RPC 2.0 connection to Go Control Plane (`services/agent-core`)
//! - Idempotency key deduplication (`idempotency_key` cache + in-flight coalescing)
//! - Concurrent tool execution (`fs.*`, `search.*`, `bash.exec`, `workspace.snapshot`, `pty.*`)
//! - Live `tool.stream` chunk notifications & `tool.cancel` propagation

pub mod ws;

use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::process::Command;
use vcoder_fs::{
    edit_file_tracked_with_history, read_file_tracked, write_file_tracked_with_history,
    SessionFileHistory, SessionFileStateTracker, WorkspaceGuard,
};
use vcoder_protocol::*;
use vcoder_pty::PtyManager;
use vcoder_sandbox::{execute_bash_controlled, execute_command_hook, BackgroundTaskPool};
use vcoder_search::{
    collect_workspace_snapshot, glob_confined, grep_confined, GrepOptions, GrepOutputMode,
};
use ws::{WsClient, WsConnectionControl, WsFrame};

#[derive(Debug, Clone)]
pub struct RunnerConfig {
    pub runner_id: String,
    pub mode: RunnerMode,
    pub workspace_root: PathBuf,
    pub auth_token: Option<String>,
}

#[derive(Clone)]
enum IdempotencyEntry {
    InFlight,
    Completed(ToolExecuteResult),
}

/// Ensures retried `tool.execute` calls with the same `idempotency_key` never re-run
/// side-effecting operations (`fs.write`, `fs.edit`, `bash.exec`).
#[derive(Default, Clone)]
pub struct IdempotencyStore {
    inner: Arc<(Mutex<HashMap<String, IdempotencyEntry>>, Condvar)>,
}

impl IdempotencyStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `Some(cached_result)` if already completed (or waits if currently in-flight),
    /// or `None` after marking the key `InFlight` so the caller executes it once.
    pub fn acquire_or_wait(&self, key: &str, execution_id: &str) -> Option<ToolExecuteResult> {
        if key.is_empty() {
            return None;
        }
        let (lock, cvar) = &*self.inner;
        let mut map = lock.lock().unwrap();
        loop {
            match map.get(key) {
                Some(IdempotencyEntry::Completed(prev)) => {
                    let mut hit = prev.clone();
                    hit.execution_id = execution_id.to_string();
                    hit.cached = true;
                    return Some(hit);
                }
                Some(IdempotencyEntry::InFlight) => {
                    map = cvar.wait(map).unwrap();
                }
                None => {
                    map.insert(key.to_string(), IdempotencyEntry::InFlight);
                    return None;
                }
            }
        }
    }

    pub fn complete(&self, key: &str, result: ToolExecuteResult) {
        if key.is_empty() {
            return;
        }
        let (lock, cvar) = &*self.inner;
        let mut map = lock.lock().unwrap();
        map.insert(key.to_string(), IdempotencyEntry::Completed(result));
        cvar.notify_all();
    }

    pub fn abort_inflight(&self, key: &str) {
        if key.is_empty() {
            return;
        }
        let (lock, cvar) = &*self.inner;
        let mut map = lock.lock().unwrap();
        if matches!(map.get(key), Some(IdempotencyEntry::InFlight)) {
            map.remove(key);
            cvar.notify_all();
        }
    }
}

struct IdempotencyGuard<'a> {
    store: &'a IdempotencyStore,
    key: String,
    settled: bool,
}

impl<'a> IdempotencyGuard<'a> {
    fn new(store: &'a IdempotencyStore, key: &str) -> Self {
        Self {
            store,
            key: key.to_string(),
            settled: key.is_empty(),
        }
    }

    fn finish(mut self, result: ToolExecuteResult) {
        self.settled = true;
        let is_transient_stop = result.status == ToolStatus::Cancelled
            || (result.status == ToolStatus::Error && result.output == "runner is stopped");
        if is_transient_stop {
            self.store.abort_inflight(&self.key);
        } else {
            self.store.complete(&self.key, result);
        }
    }
}

impl Drop for IdempotencyGuard<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.store.abort_inflight(&self.key);
        }
    }
}

#[derive(Default)]
struct RunnerLifecycle {
    stopped: bool,
    generation: u64,
    requests: usize,
}

struct RequestPermit(Arc<(Mutex<RunnerLifecycle>, Condvar)>);
impl Drop for RequestPermit {
    fn drop(&mut self) {
        let (state, idle) = &*self.0;
        state.lock().unwrap().requests -= 1;
        idle.notify_all();
    }
}

#[derive(Clone)]
pub struct RunnerEngine {
    guard: WorkspaceGuard,
    lifecycle: Arc<(Mutex<RunnerLifecycle>, Condvar)>,
    connection: Arc<Mutex<Option<WsConnectionControl>>>,
    session_worktrees: Arc<Mutex<HashMap<String, WorkspaceGuard>>>,
    locked_worktrees: Arc<Mutex<HashSet<String>>>,
    file_states: SessionFileStateTracker,
    file_history: SessionFileHistory,
    bg_tasks: BackgroundTaskPool,
    pty_mgr: PtyManager,
    idempotency: IdempotencyStore,
    active_cancels: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
}

impl RunnerEngine {
    pub fn new(workspace_root: impl Into<PathBuf>) -> anyhow::Result<Self> {
        let guard = WorkspaceGuard::new(workspace_root.into())?;
        Ok(Self {
            guard,
            lifecycle: Arc::new((Mutex::new(RunnerLifecycle::default()), Condvar::new())),
            connection: Arc::new(Mutex::new(None)),
            session_worktrees: Arc::new(Mutex::new(HashMap::new())),
            locked_worktrees: Arc::new(Mutex::new(HashSet::new())),
            file_states: SessionFileStateTracker::new(),
            file_history: SessionFileHistory::new(),
            bg_tasks: BackgroundTaskPool::new(),
            pty_mgr: PtyManager::new(),
            idempotency: IdempotencyStore::new(),
            active_cancels: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    fn acquire_request(&self, generation: u64) -> Option<RequestPermit> {
        let mut state = self.lifecycle.0.lock().unwrap();
        if state.stopped || state.generation != generation { return None; }
        state.requests += 1;
        Some(RequestPermit(self.lifecycle.clone()))
    }

    /// Stops accepting work, closes the live tunnel, and waits for accepted work to quiesce.
    /// A failed wait leaves the runner stopped; callers must not switch the workspace on error.
    pub fn stop(&self, timeout: Duration) -> anyhow::Result<()> {
        {
            let mut state = self.lifecycle.0.lock().unwrap();
            state.stopped = true;
            state.generation += 1;
        }
        if let Some(connection) = self.connection.lock().unwrap().take() { connection.shutdown(); }
        for flag in self.active_cancels.lock().unwrap().values() { flag.store(true, Ordering::Relaxed); }
        self.bg_tasks.request_stop_all();
        let deadline = Instant::now() + timeout;
        let (lock, idle) = &*self.lifecycle;
        let mut state = lock.lock().unwrap();
        while state.requests != 0 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                anyhow::bail!("runner is still stopping; workspace was not switched");
            };
            state = idle.wait_timeout(state, remaining).unwrap().0;
        }
        drop(state);
        self.pty_mgr.close_all();
        anyhow::ensure!(self.bg_tasks.stop_all(deadline.saturating_duration_since(Instant::now())), "background tasks are still stopping; workspace was not switched");
        Ok(())
    }

    pub fn resume(&self) -> anyhow::Result<()> {
        let mut state = self.lifecycle.0.lock().unwrap();
        anyhow::ensure!(state.requests == 0, "runner still has active requests");
        anyhow::ensure!(self.bg_tasks.is_idle(), "background tasks are still stopping");
        state.stopped = false;
        Ok(())
    }

    /// Commit a connection change only while idle, excluding new work until the
    /// old engine has been retired. A failed callback leaves the engine unchanged.
    /// Returns false for active tools, background jobs, or interactive PTYs.
    pub fn stop_if_idle_with<F>(&self, before_stop: F) -> anyhow::Result<bool>
    where F: FnOnce() -> anyhow::Result<()> {
        let mut state = self.lifecycle.0.lock().unwrap();
        if state.requests != 0 || !self.bg_tasks.is_idle() || self.pty_mgr.has_live_sessions() {
            return Ok(false);
        }
        before_stop()?;
        state.stopped = true;
        state.generation += 1;
        drop(state);
        if let Some(connection) = self.connection.lock().unwrap().take() { connection.shutdown(); }
        self.pty_mgr.close_all();
        Ok(true)
    }

    fn effective_guard(&self, session_id: &str) -> WorkspaceGuard {
        if !session_id.is_empty() {
            if let Some(wt) = self.session_worktrees.lock().unwrap().get(session_id) {
                return wt.clone();
            }
        }
        self.guard.clone()
    }

    pub fn bind_session_worktree(
        &self,
        session_id: &str,
        worktree_path: &std::path::Path,
    ) -> Result<(), vcoder_fs::FsToolError> {
        if session_id.is_empty() {
            return Ok(());
        }
        let path_str = worktree_path.to_string_lossy();
        let confined = self.guard.resolve_confined(&path_str, false)?;
        let wt_guard = WorkspaceGuard::new(confined)?;
        self.session_worktrees
            .lock()
            .unwrap()
            .insert(session_id.to_string(), wt_guard);
        Ok(())
    }

    pub fn unbind_session_worktree(&self, session_id: &str) {
        if !session_id.is_empty() {
            self.session_worktrees.lock().unwrap().remove(session_id);
        }
    }

    pub fn active_count(&self) -> usize {
        self.active_cancels.lock().unwrap().len()
    }

    pub fn cancel_execution(&self, execution_id: &str) -> bool {
        if let Some(flag) = self.active_cancels.lock().unwrap().get(execution_id) {
            flag.store(true, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Executes any incoming Cloud -> Runner RPC request synchronously on a worker thread.
    pub fn handle_request<F>(&self, req: RpcRequest, emit_notification: F) -> RpcResponse
    where
        F: Fn(RpcNotification) + Send + Sync + 'static,
    {
        let generation = self.lifecycle.0.lock().unwrap().generation;
        self.handle_request_in_generation(req, emit_notification, generation)
    }

    fn handle_request_in_generation<F>(&self, req: RpcRequest, emit_notification: F, generation: u64) -> RpcResponse
    where F: Fn(RpcNotification) + Send + Sync + 'static {
        let id = req.id.clone();
        let Some(_permit) = self.acquire_request(generation) else {
            return RpcResponse::err(id, RpcError::internal("runner is stopped"));
        };
        match req.method.as_str() {
            "workspace.snapshot" => {
                let params: WorkspaceSnapshotParams = req
                    .params
                    .and_then(|v| serde_json::from_value(v).ok())
                    .unwrap_or_default();
                match collect_workspace_snapshot(&self.guard, &params) {
                    Ok(snap) => RpcResponse::ok(id, snap).unwrap(),
                    Err(e) => RpcResponse::err(id, RpcError::internal(e.to_string())),
                }
            }
            "tool.cancel" => {
                let Some(params_val) = req.params else {
                    return RpcResponse::err(id, RpcError::invalid_params("missing params"));
                };
                let Ok(params) = serde_json::from_value::<ToolCancelParams>(params_val) else {
                    return RpcResponse::err(id, RpcError::invalid_params("invalid ToolCancelParams"));
                };
                let cancelled = self.cancel_execution(&params.execution_id);
                RpcResponse::ok(id, ToolCancelResult { cancelled }).unwrap()
            }
            "tool.execute" => {
                let Some(params_val) = req.params else {
                    return RpcResponse::err(id, RpcError::invalid_params("missing params"));
                };
                let params: ToolExecuteParams = match serde_json::from_value(params_val) {
                    Ok(p) => p,
                    Err(e) => return RpcResponse::err(id, RpcError::invalid_params(e.to_string())),
                };
                let res = self.execute_tool(params, emit_notification);
                RpcResponse::ok(id, res).unwrap()
            }
            "pty.open" => {
                let Some(v) = req.params else {
                    return RpcResponse::err(id, RpcError::invalid_params("missing params"));
                };
                let Ok(p) = serde_json::from_value::<PtyOpenParams>(v) else {
                    return RpcResponse::err(id, RpcError::invalid_params("invalid PtyOpenParams"));
                };
                let cwd = match p.cwd.as_deref() {
                    Some(sub) => match self.guard.resolve_confined(sub, false) {
                        Ok(dir) => dir,
                        Err(e) => return RpcResponse::err(id, RpcError::invalid_params(e.to_string())),
                    },
                    None => self.guard.root().to_path_buf(),
                };
                let seq = Arc::new(AtomicU64::new(0));
                let open_res = self.pty_mgr.open(&p.pty_id, &cwd, p.rows, p.cols, move |pty_id, chunk| {
                    let s = seq.fetch_add(1, Ordering::Relaxed) + 1;
                    if let Ok(notif) = RpcNotification::new(
                        "tool.stream",
                        ToolStreamParams {
                            execution_id: pty_id.to_string(),
                            idempotency_key: String::new(),
                            stream: StreamChannel::Pty,
                            seq: s,
                            chunk: chunk.to_string(),
                            eof: false,
                        },
                    ) {
                        emit_notification(notif);
                    }
                });
                match open_res {
                    Ok(()) => RpcResponse::ok(id, json!({ "opened": true })).unwrap(),
                    Err(e) => RpcResponse::err(id, RpcError::internal(e.to_string())),
                }
            }
            "pty.input" => {
                let Ok(p) = serde_json::from_value::<PtyInputParams>(req.params.unwrap_or_default()) else {
                    return RpcResponse::err(id, RpcError::invalid_params("invalid PtyInputParams"));
                };
                match self.pty_mgr.write_input(&p.pty_id, &p.data) {
                    Ok(()) => RpcResponse::ok(id, json!({ "ok": true })).unwrap(),
                    Err(e) => RpcResponse::err(id, RpcError::internal(e.to_string())),
                }
            }
            "pty.resize" => {
                let Ok(p) = serde_json::from_value::<PtyResizeParams>(req.params.unwrap_or_default()) else {
                    return RpcResponse::err(id, RpcError::invalid_params("invalid PtyResizeParams"));
                };
                match self.pty_mgr.resize(&p.pty_id, p.rows, p.cols) {
                    Ok(()) => RpcResponse::ok(id, json!({ "ok": true })).unwrap(),
                    Err(e) => RpcResponse::err(id, RpcError::internal(e.to_string())),
                }
            }
            "pty.snapshot" => {
                let Ok(p) = serde_json::from_value::<PtySnapshotParams>(req.params.unwrap_or_default()) else {
                    return RpcResponse::err(id, RpcError::invalid_params("invalid PtySnapshotParams"));
                };
                match self.pty_mgr.snapshot(&p.pty_id) {
                    Ok(snap) => RpcResponse::ok(id, snap).unwrap(),
                    Err(e) => RpcResponse::err(id, RpcError::internal(e.to_string())),
                }
            }
            "pty.close" => {
                let Ok(p) = serde_json::from_value::<PtySnapshotParams>(req.params.unwrap_or_default()) else {
                    return RpcResponse::err(id, RpcError::invalid_params("invalid pty_id"));
                };
                match self.pty_mgr.close(&p.pty_id) {
                    Ok(()) => RpcResponse::ok(id, json!({ "closed": true })).unwrap(),
                    Err(e) => RpcResponse::err(id, RpcError::internal(e.to_string())),
                }
            }
            "workspace.rewind" => {
                let Ok(p) = serde_json::from_value::<WorkspaceRewindParams>(req.params.unwrap_or_default()) else {
                    return RpcResponse::err(id, RpcError::invalid_params("invalid WorkspaceRewindParams"));
                };
                let g = self.effective_guard(&p.session_id);
                match self.file_history.rewind_turns(
                    &g,
                    Some(&self.file_states),
                    &p.session_id,
                    &p.from_turn_id,
                    &p.turn_ids,
                ) {
                    Ok(rep) => RpcResponse::ok(
                        id,
                        WorkspaceRewindResult {
                            restored_files: rep.restored_files,
                            deleted_new_files: rep.deleted_new_files,
                            failed_files: rep
                                .failed_files
                                .into_iter()
                                .map(|(path, reason)| [path, reason])
                                .collect(),
                        },
                    )
                    .unwrap(),
                    Err(e) => RpcResponse::err(id, RpcError::internal(e.to_string())),
                }
            }
            "hook.exec" => {
                let Ok(p) = serde_json::from_value::<HookExecParams>(req.params.unwrap_or_default()) else {
                    return RpcResponse::err(id, RpcError::invalid_params("invalid HookExecParams"));
                };
                let dur = Duration::from_millis(p.timeout_ms.clamp(100, 600_000));
                match execute_command_hook(&p.command, self.guard.root(), &p.stdin_json, dur) {
                    Ok(res) => RpcResponse::ok(id, res).unwrap(),
                    Err(e) => RpcResponse::err(id, RpcError::internal(e.to_string())),
                }
            }
            other => RpcResponse::err(id, RpcError::method_not_found(other)),
        }
    }

    pub fn execute_tool<F>(&self, params: ToolExecuteParams, emit_notification: F) -> ToolExecuteResult
    where
        F: Fn(RpcNotification) + Send + Sync,
    {
        let generation = self.lifecycle.0.lock().unwrap().generation;
        let Some(_permit) = self.acquire_request(generation) else { return err_result(params.execution_id, "runner is stopped"); };
        if let Some(cached) = self
            .idempotency
            .acquire_or_wait(&params.idempotency_key, &params.execution_id)
        {
            return cached;
        }
        let idem_guard = IdempotencyGuard::new(&self.idempotency, &params.idempotency_key);

        let lifecycle = self.lifecycle.0.lock().unwrap();
        let cancel_flag = Arc::new(AtomicBool::new(lifecycle.stopped));
        self.active_cancels
            .lock()
            .unwrap()
            .insert(params.execution_id.clone(), cancel_flag.clone());
        drop(lifecycle);

        let result = self.dispatch_tool_inner(&params, cancel_flag, &emit_notification);

        self.active_cancels
            .lock()
            .unwrap()
            .remove(&params.execution_id);
        idem_guard.finish(result.clone());
        result
    }

    fn dispatch_tool_inner<F>(
        &self,
        params: &ToolExecuteParams,
        cancel_flag: Arc<AtomicBool>,
        emit_notification: &F,
    ) -> ToolExecuteResult
    where
        F: Fn(RpcNotification) + Send + Sync,
    {
        let args = &params.arguments;
        let exec_id = params.execution_id.clone();
        if cancel_flag.load(Ordering::Relaxed) { return err_result(exec_id, "runner is stopped"); }
        let active_guard = self.effective_guard(&params.session_id);

        match params.tool_name.as_str() {
            "fs.read" | "Read" => {
                let Some(path) = str_arg(args, &["file_path", "path"]) else {
                    return err_result(exec_id, "missing file_path");
                };
                let offset = u64_arg(args, "offset").map(|v| v as usize);
                let limit = u64_arg(args, "limit").map(|v| v as usize);
                match read_file_tracked(
                    &active_guard,
                    Some(&self.file_states),
                    &params.session_id,
                    path,
                    offset,
                    limit,
                ) {
                    Ok(out) => ToolExecuteResult {
                        execution_id: exec_id,
                        status: ToolStatus::Ok,
                        output: out.content,
                        unified_diff: None,
                        exit_code: Some(0),
                        cached: false,
                    },
                    Err(e) => err_result(exec_id, e.to_string()),
                }
            }
            "fs.read_raw" => {
                use base64::Engine as _;
                let Some(path) = str_arg(args, &["file_path", "path"]) else {
                    return err_result(exec_id, "missing file_path");
                };
                match active_guard.resolve_confined(path, false) {
                    Ok(resolved) => match std::fs::read(&resolved) {
                        Ok(bytes) => {
                            if bytes.len() > 10 * 1024 * 1024 {
                                return err_result(exec_id, "file exceeds 10 MiB raw limit");
                            }
                            ToolExecuteResult {
                                execution_id: exec_id,
                                status: ToolStatus::Ok,
                                output: base64::engine::general_purpose::STANDARD.encode(&bytes),
                                unified_diff: None,
                                exit_code: Some(0),
                                cached: false,
                            }
                        }
                        Err(e) => err_result(exec_id, e.to_string()),
                    },
                    Err(e) => denied_result(exec_id, e.to_string()),
                }
            }
            "fs.write_raw" => {
                use base64::Engine as _;
                let Some(path) = str_arg(args, &["file_path", "path"]) else {
                    return err_result(exec_id, "missing file_path");
                };
                let Some(b64) = str_arg(args, &["content_base64", "content"]) else {
                    return err_result(exec_id, "missing content_base64");
                };
                let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) else {
                    return err_result(exec_id, "invalid base64 payload");
                };
                if bytes.len() > 10 * 1024 * 1024 {
                    return err_result(exec_id, "upload exceeds 10 MiB limit");
                }
                match active_guard.resolve_confined(path, true) {
                    Ok(resolved) => {
                        if let Some(parent) = resolved.parent() {
                            if let Err(e) = std::fs::create_dir_all(parent) {
                                return err_result(exec_id, e.to_string());
                            }
                        }
                        match std::fs::write(&resolved, &bytes) {
                            Ok(()) => ToolExecuteResult {
                                execution_id: exec_id,
                                status: ToolStatus::Ok,
                                output: format!("Uploaded {} ({} bytes)", path, bytes.len()),
                                unified_diff: None,
                                exit_code: Some(0),
                                cached: false,
                            },
                            Err(e) => err_result(exec_id, e.to_string()),
                        }
                    }
                    Err(e) => denied_result(exec_id, e.to_string()),
                }
            }
            "fs.write" | "Write" => {
                let Some(path) = str_arg(args, &["file_path", "path"]) else {
                    return err_result(exec_id, "missing file_path");
                };
                let Some(content) = str_arg(args, &["content"]) else {
                    return err_result(exec_id, "missing content");
                };
                match write_file_tracked_with_history(
                    &active_guard,
                    Some(&self.file_states),
                    Some(&self.file_history),
                    &params.session_id,
                    &params.turn_id,
                    path,
                    content,
                ) {
                    Ok(m) => ToolExecuteResult {
                        execution_id: exec_id,
                        status: ToolStatus::Ok,
                        output: format!("Wrote {}", m.relative_path),
                        unified_diff: Some(m.unified_diff),
                        exit_code: Some(0),
                        cached: false,
                    },
                    Err(vcoder_fs::FsToolError::ScopeEscape { workspace, requested }) => {
                        denied_result(exec_id, format!("scope escape ({workspace}): {requested}"))
                    }
                    Err(vcoder_fs::FsToolError::ProtectedWritePath(p)) => {
                        denied_result(exec_id, format!("protected write path: {p}"))
                    }
                    Err(e) => err_result(exec_id, e.to_string()),
                }
            }
            "fs.edit" | "Edit" => {
                let Some(path) = str_arg(args, &["file_path", "path"]) else {
                    return err_result(exec_id, "missing file_path");
                };
                let Some(old_s) = str_arg(args, &["old_string"]) else {
                    return err_result(exec_id, "missing old_string");
                };
                let Some(new_s) = str_arg(args, &["new_string"]) else {
                    return err_result(exec_id, "missing new_string");
                };
                let replace_all = args
                    .get("replace_all")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                match edit_file_tracked_with_history(
                    &active_guard,
                    Some(&self.file_states),
                    Some(&self.file_history),
                    &params.session_id,
                    &params.turn_id,
                    path,
                    old_s,
                    new_s,
                    replace_all,
                ) {
                    Ok(m) => ToolExecuteResult {
                        execution_id: exec_id,
                        status: ToolStatus::Ok,
                        output: format!(
                            "Updated {} ({} replacement{})",
                            m.relative_path,
                            m.replacements,
                            if m.replacements == 1 { "" } else { "s" }
                        ),
                        unified_diff: Some(m.unified_diff),
                        exit_code: Some(0),
                        cached: false,
                    },
                    Err(vcoder_fs::FsToolError::ScopeEscape { workspace, requested }) => {
                        denied_result(exec_id, format!("scope escape ({workspace}): {requested}"))
                    }
                    Err(vcoder_fs::FsToolError::ProtectedWritePath(p)) => {
                        denied_result(exec_id, format!("protected write path: {p}"))
                    }
                    Err(e) => err_result(exec_id, e.to_string()),
                }
            }
            "search.glob" | "Glob" => {
                let Some(pattern) = str_arg(args, &["pattern"]) else {
                    return err_result(exec_id, "missing pattern");
                };
                let subpath = str_arg(args, &["path", "subpath"]);
                let limit = u64_arg(args, "limit").unwrap_or(200) as usize;
                match glob_confined(&active_guard, pattern, subpath, limit) {
                    Ok(files) => ToolExecuteResult {
                        execution_id: exec_id,
                        status: ToolStatus::Ok,
                        output: files.join("\n"),
                        unified_diff: None,
                        exit_code: Some(0),
                        cached: false,
                    },
                    Err(e) => err_result(exec_id, e.to_string()),
                }
            }
            "search.grep" | "Grep" => {
                let Some(pattern) = str_arg(args, &["pattern"]) else {
                    return err_result(exec_id, "missing pattern");
                };
                let mode = match str_arg(args, &["output_mode", "mode"]).unwrap_or("content") {
                    "files_with_matches" => GrepOutputMode::FilesWithMatches,
                    "count" => GrepOutputMode::Count,
                    _ => GrepOutputMode::Content,
                };
                let opts = GrepOptions {
                    pattern: pattern.to_string(),
                    subpath: str_arg(args, &["path", "subpath"]).map(String::from),
                    file_glob: str_arg(args, &["glob"]).map(String::from),
                    case_insensitive: args
                        .get("case_insensitive")
                        .or_else(|| args.get("-i"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    mode,
                    context_lines: u64_arg(args, "context").unwrap_or(0) as usize,
                    head_limit: u64_arg(args, "head_limit").unwrap_or(200) as usize,
                };
                match grep_confined(&active_guard, &opts) {
                    Ok(out) => ToolExecuteResult {
                        execution_id: exec_id,
                        status: ToolStatus::Ok,
                        output: out,
                        unified_diff: None,
                        exit_code: Some(0),
                        cached: false,
                    },
                    Err(e) => err_result(exec_id, e.to_string()),
                }
            }
            "bash.exec" | "Bash" => {
                let Some(cmd) = str_arg(args, &["command"]) else {
                    return err_result(exec_id, "missing command");
                };
                let cwd = match str_arg(args, &["cwd"]) {
                    Some(sub) => match active_guard.resolve_confined(sub, false) {
                        Ok(d) => d,
                        Err(e) => return denied_result(exec_id, e.to_string()),
                    },
                    None => active_guard.root().to_path_buf(),
                };
                let timeout = Duration::from_millis(params.timeout_ms.clamp(100, 600_000));

                // Background execution mode (`run_in_background: true`)
                if args.get("run_in_background").and_then(Value::as_bool) == Some(true) {
                    return match self.bg_tasks.spawn_background(cmd, &cwd, timeout, &params.sandbox_policy) {
                        Ok(task_id) => ToolExecuteResult {
                            execution_id: exec_id,
                            status: ToolStatus::Ok,
                            output: format!(
                                "Command started in background with task_id={task_id}. Use TaskOutput(task_id=\"{task_id}\") to inspect output or TaskStop(task_id=\"{task_id}\") to terminate."
                            ),
                            unified_diff: None,
                            exit_code: Some(0),
                            cached: false,
                        },
                        Err(vcoder_sandbox::SandboxExecError::PolicyBlocked { code, reason }) => {
                            denied_result(exec_id, format!("[{code}] {reason}"))
                        }
                        Err(e) => err_result(exec_id, e.to_string()),
                    };
                }

                let mut seq = 0u64;
                let exec_id_cb = exec_id.clone();
                let idem_cb = params.idempotency_key.clone();

                match execute_bash_controlled(
                    cmd,
                    &cwd,
                    timeout,
                    &params.sandbox_policy,
                    cancel_flag,
                    |stream, chunk| {
                        seq += 1;
                        if let Ok(notif) = RpcNotification::new(
                            "tool.stream",
                            ToolStreamParams {
                                execution_id: exec_id_cb.clone(),
                                idempotency_key: idem_cb.clone(),
                                stream,
                                seq,
                                chunk: chunk.to_string(),
                                eof: false,
                            },
                        ) {
                            emit_notification(notif);
                        }
                    },
                ) {
                    Ok(out) => {
                        let status = if out.cancelled {
                            ToolStatus::Cancelled
                        } else if out.timed_out || out.exit_code != 0 {
                            ToolStatus::Error
                        } else {
                            ToolStatus::Ok
                        };
                        let mut text = out.combined_output;
                        if out.timed_out {
                            text.push_str("\n[command timed out]");
                        }
                        ToolExecuteResult {
                            execution_id: exec_id,
                            status,
                            output: text,
                            unified_diff: None,
                            exit_code: Some(out.exit_code),
                            cached: false,
                        }
                    }
                    Err(vcoder_sandbox::SandboxExecError::PolicyBlocked { code, reason }) => {
                        denied_result(exec_id, format!("[{code}] {reason}"))
                    }
                    Err(e) => err_result(exec_id, e.to_string()),
                }
            }
            "TaskOutput" => {
                let Some(task_id) = str_arg(args, &["task_id"]) else {
                    return err_result(exec_id, "missing task_id");
                };
                let offset = u64_arg(args, "offset").unwrap_or(0) as usize;
                let block = args.get("block").and_then(Value::as_bool).unwrap_or(false);
                let wait_ms = u64_arg(args, "timeout").unwrap_or(5_000).clamp(50, 60_000);
                match self.bg_tasks.poll_output(task_id, offset, block, Duration::from_millis(wait_ms)) {
                    Some(snap) => ToolExecuteResult {
                        execution_id: exec_id,
                        status: ToolStatus::Ok,
                        output: serde_json::to_string(&snap).unwrap_or_default(),
                        unified_diff: None,
                        exit_code: snap.exit_code,
                        cached: false,
                    },
                    None => err_result(exec_id, format!("background task not found: {task_id}")),
                }
            }
            "TaskStop" => {
                let Some(task_id) = str_arg(args, &["task_id"]) else {
                    return err_result(exec_id, "missing task_id");
                };
                if self.bg_tasks.stop_task(task_id) {
                    ToolExecuteResult {
                        execution_id: exec_id,
                        status: ToolStatus::Ok,
                        output: format!("Stopped background task {task_id}"),
                        unified_diff: None,
                        exit_code: Some(0),
                        cached: false,
                    }
                } else {
                    err_result(exec_id, format!("background task not found: {task_id}"))
                }
            }
            "EnterWorktree" => {
                let slug_raw = str_arg(args, &["name"]).unwrap_or("worktree");
                let slug: String = slug_raw
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '-' })
                    .collect();
                let repo_dir = if let Some(rel) = str_arg(args, &["repo_path"]) {
                    if rel.trim().is_empty() {
                        self.guard.root().to_path_buf()
                    } else {
                        match self.guard.resolve_confined(rel.trim(), false) {
                            Ok(p) => p,
                            Err(e) => return err_result(exec_id, format!("invalid repo_path: {e}")),
                        }
                    }
                } else {
                    self.guard.root().to_path_buf()
                };
                let base_ref = str_arg(args, &["base_ref"])
                    .filter(|s| !s.trim().is_empty() && !s.starts_with('-'))
                    .unwrap_or("HEAD");
                let lock_wt = args.get("lock").and_then(Value::as_bool).unwrap_or(false);

                let wt_dir = self.guard.root().join(".vcoder/worktrees").join(&slug);
                if let Some(parent) = wt_dir.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let branch = format!("vcoder/{slug}");
                if !wt_dir.exists() {
                    let out = Command::new("git")
                        .args(["worktree", "add", "-B", &branch, &wt_dir.display().to_string(), base_ref])
                        .current_dir(&repo_dir)
                        .output();
                    if let Err(e) = out {
                        return err_result(exec_id, format!("git worktree add failed: {e}"));
                    }
                    let o = out.unwrap();
                    if !o.status.success() {
                        return err_result(
                            exec_id,
                            format!("git worktree add failed: {}", String::from_utf8_lossy(&o.stderr).trim()),
                        );
                    }
                }
                match WorkspaceGuard::new(&wt_dir) {
                    Ok(wt_guard) => {
                        self.session_worktrees
                            .lock()
                            .unwrap()
                            .insert(params.session_id.clone(), wt_guard);
                        if lock_wt && !params.session_id.is_empty() {
                            self.locked_worktrees
                                .lock()
                                .unwrap()
                                .insert(params.session_id.clone());
                        }
                        ToolExecuteResult {
                            execution_id: exec_id,
                            status: ToolStatus::Ok,
                            output: format!("Switched session into worktree {} (branch {branch})", wt_dir.display()),
                            unified_diff: None,
                            exit_code: Some(0),
                            cached: false,
                        }
                    }
                    Err(e) => err_result(exec_id, e.to_string()),
                }
            }
            "ExitWorktree" => {
                if self.locked_worktrees.lock().unwrap().contains(&params.session_id) {
                    return err_result(
                        exec_id,
                        "worktree is locked by cloud task policy to protect primary workspace; ExitWorktree is denied",
                    );
                }
                self.session_worktrees.lock().unwrap().remove(&params.session_id);
                ToolExecuteResult {
                    execution_id: exec_id,
                    status: ToolStatus::Ok,
                    output: format!("Exited worktree and returned to {}", self.guard.root().display()),
                    unified_diff: None,
                    exit_code: Some(0),
                    cached: false,
                }
            }
            unknown => err_result(exec_id, format!("unsupported tool: {unknown}")),
        }
    }

    /// Connects to the Go Control Plane (`ws://.../ws/runner`), performs `runner.register`,
    /// spawns periodic heartbeats, and serves bidirectional tool RPCs until disconnected.
    pub fn serve_websocket_session(&self, url: &str, cfg: &RunnerConfig) -> anyhow::Result<()> {
        self.serve_websocket_session_with_status(url, cfg, &AtomicBool::new(false))
    }

    pub fn serve_websocket_session_with_status(&self, url: &str, cfg: &RunnerConfig, connected: &AtomicBool) -> anyhow::Result<()> {
        let generation = self.lifecycle.0.lock().unwrap().generation;
        let result = (|| {
        let mut client = WsClient::connect_controlled(url, cfg.auth_token.as_deref(), |control| {
            let state = self.lifecycle.0.lock().unwrap();
            if state.stopped || state.generation != generation {
                control.shutdown();
                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "runner stopped"));
            }
            *self.connection.lock().unwrap() = Some(control);
            Ok(())
        })?;
        let sender = Arc::new(client.try_clone_sender()?);

        // 1. Send `runner.register` request and await lease response.
        let hostname = std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .unwrap_or_else(|_| "vcoder-host".to_string());
        let reg_req = RpcRequest::new(
            "reg_init",
            "runner.register",
            RunnerRegisterParams {
                runner_id: cfg.runner_id.clone(),
                mode: cfg.mode,
                hostname,
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                workspace_root: self.guard.root().display().to_string(),
                capabilities: vec![
                    "fs.read".into(),
                    "fs.write".into(),
                    "fs.edit".into(),
                    "search.glob".into(),
                    "search.grep".into(),
                    "bash.exec".into(),
                    "workspace.snapshot".into(),
                    "pty".into(),
                ],
                auth_token: cfg.auth_token.clone(),
            },
        )?;
        sender.send_text(&serde_json::to_string(&reg_req)?)?;

        let reg_lease = loop {
            match client.read_frame()? {
                WsFrame::Text(raw) => {
                    if let Ok(RpcEnvelope::Response(resp)) = RpcEnvelope::parse_json(&raw) {
                        if resp.id == RpcId::from("reg_init") {
                            if let Some(err) = resp.error {
                                anyhow::bail!("runner registration rejected: {}", err.message);
                            }
                            let res: RunnerRegisterResult =
                                serde_json::from_value(resp.result.unwrap_or_default())?;
                            break res;
                        }
                    }
                }
                WsFrame::Ping(p) => sender.send_pong(&p)?,
                WsFrame::Close => anyhow::bail!("connection closed during registration"),
                WsFrame::Pong(_) => {}
            }
        };

        {
            let state = self.lifecycle.0.lock().unwrap();
            anyhow::ensure!(!state.stopped && state.generation == generation, "runner stopped during registration");
            connected.store(true, Ordering::Relaxed);
        }
        // 2. Spawn heartbeat emitter thread.
        let alive = Arc::new(AtomicBool::new(true));
        let alive_hb = alive.clone();
        let sender_hb = sender.clone();
        let engine_hb = self.clone();
        let runner_id = cfg.runner_id.clone();
        let lease_id = reg_lease.lease_id.clone();
        let hb_interval = Duration::from_millis(reg_lease.heartbeat_interval_ms.clamp(500, 60_000));

        thread::spawn(move || {
            while alive_hb.load(Ordering::Relaxed) {
                thread::sleep(hb_interval);
                if !alive_hb.load(Ordering::Relaxed) {
                    break;
                }
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                if let Ok(notif) = RpcNotification::new(
                    "runner.heartbeat",
                    RunnerHeartbeatParams {
                        runner_id: runner_id.clone(),
                        lease_id: lease_id.clone(),
                        active_executions: engine_hb.active_count(),
                        timestamp_ms: now_ms,
                    },
                ) {
                    if let Ok(raw) = serde_json::to_string(&notif) {
                        if sender_hb.send_text(&raw).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        // 3. Main frame dispatch loop: each incoming Request runs on its own worker thread
        // so `tool.cancel` or concurrent `fs.read`/`search.grep` never block behind `bash.exec`.
        let loop_res: anyhow::Result<()> = (|| loop {
            match client.read_frame()? {
                WsFrame::Text(raw) => match RpcEnvelope::parse_json(&raw) {
                    Ok(RpcEnvelope::Request(req)) => {
                        let eng = self.clone();
                        let tx = sender.clone();
                        thread::spawn(move || {
                            let tx_stream = tx.clone();
                            let resp = eng.handle_request_in_generation(req, move |notif| {
                                if let Ok(s) = serde_json::to_string(&notif) {
                                    let _ = tx_stream.send_text(&s);
                                }
                            }, generation);
                            if let Ok(s) = serde_json::to_string(&resp) {
                                let _ = tx.send_text(&s);
                            }
                        });
                    }
                    Ok(RpcEnvelope::Notification(_)) | Ok(RpcEnvelope::Response(_)) => {}
                    Err(rpc_err) => {
                        let resp = RpcResponse::err(RpcId::from("invalid"), rpc_err);
                        let _ = sender.send_text(&serde_json::to_string(&resp)?);
                    }
                },
                WsFrame::Ping(p) => sender.send_pong(&p)?,
                WsFrame::Pong(_) => {}
                WsFrame::Close => return Ok(()),
            }
        })();

        alive.store(false, Ordering::Relaxed);
        let _ = sender.send_close();
        loop_res
        })();
        connected.store(false, Ordering::Relaxed);
        if let Some(connection) = self.connection.lock().unwrap().take() { connection.shutdown(); }
        result
    }
}

fn str_arg<'a>(args: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = args.get(*k).and_then(Value::as_str) {
            return Some(s);
        }
    }
    None
}

fn u64_arg(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(Value::as_u64)
}

fn err_result(execution_id: String, msg: impl Into<String>) -> ToolExecuteResult {
    ToolExecuteResult {
        execution_id,
        status: ToolStatus::Error,
        output: msg.into(),
        unified_diff: None,
        exit_code: Some(1),
        cached: false,
    }
}

fn denied_result(execution_id: String, msg: impl Into<String>) -> ToolExecuteResult {
    ToolExecuteResult {
        execution_id,
        status: ToolStatus::Denied,
        output: msg.into(),
        unified_diff: None,
        exit_code: Some(126),
        cached: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tempfile::TempDir;

    #[test]
    fn idempotency_prevents_duplicate_side_effects() {
        let ws = TempDir::new().unwrap();
        let engine = RunnerEngine::new(ws.path()).unwrap();

        let params = ToolExecuteParams {
            execution_id: "exec_1".into(),
            idempotency_key: "sess_a:turn_1:write_1".into(),
            session_id: "sess_a".into(),
            turn_id: "turn_1".into(),
            tool_name: "fs.write".into(),
            arguments: json!({
                "file_path": "counter.txt",
                "content": "initial\n"
            }),
            timeout_ms: 5000,
            sandbox_policy: SandboxPolicy::default(),
        };

        let r1 = engine.execute_tool(params.clone(), |_| {});
        assert_eq!(r1.status, ToolStatus::Ok);
        assert!(!r1.cached);

        // Mutate file externally, then replay with SAME idempotency_key -> must return cached result
        // without overwriting external mutation!
        std::fs::write(ws.path().join("counter.txt"), "external-change\n").unwrap();
        let mut retry = params;
        retry.execution_id = "exec_1_retry".into();
        let r2 = engine.execute_tool(retry, |_| {});
        assert_eq!(r2.execution_id, "exec_1_retry");
        assert!(r2.cached);
        assert_eq!(
            std::fs::read_to_string(ws.path().join("counter.txt")).unwrap(),
            "external-change\n"
        );

        // Also test bash streaming notifications
        let stream_count = Arc::new(AtomicUsize::new(0));
        let sc = stream_count.clone();
        let bash_res = engine.execute_tool(
            ToolExecuteParams {
                execution_id: "exec_bash_1".into(),
                idempotency_key: "sess_a:turn_1:bash_1".into(),
                session_id: "sess_a".into(),
                turn_id: "turn_1".into(),
                tool_name: "bash.exec".into(),
                arguments: json!({ "command": "printf 'a\\nb\\n'" }),
                timeout_ms: 5000,
                sandbox_policy: SandboxPolicy::default(),
            },
            move |_notif| {
                sc.fetch_add(1, Ordering::Relaxed);
            },
        );
        assert_eq!(bash_res.status, ToolStatus::Ok);
        assert!(stream_count.load(Ordering::Relaxed) >= 2);
    }
    #[test]
    fn stopping_cancels_running_tools_and_rejects_old_generation_after_resume() {
        let ws = TempDir::new().unwrap();
        let engine = RunnerEngine::new(ws.path()).unwrap();
        let generation = engine.lifecycle.0.lock().unwrap().generation;
        let worker_engine = engine.clone();
        let worker = thread::spawn(move || worker_engine.execute_tool(ToolExecuteParams {
            execution_id:"running".into(), idempotency_key:String::new(), session_id:"test".into(), turn_id:"test".into(),
            tool_name:"bash.exec".into(), arguments:json!({"command":"printf ready > started; sleep 20; printf late > unexpected"}),
            timeout_ms:30000, sandbox_policy:SandboxPolicy::default(),
        }, |_| {}));
        let deadline = Instant::now() + Duration::from_secs(3);
        while !ws.path().join("started").exists() && Instant::now() < deadline { thread::sleep(Duration::from_millis(10)); }
        assert!(ws.path().join("started").exists());
        engine.stop(Duration::from_secs(3)).unwrap();
        assert_eq!(worker.join().unwrap().status, ToolStatus::Cancelled);
        assert_eq!(engine.active_count(), 0);
        engine.resume().unwrap();
        let request = RpcRequest::new("old", "tool.execute", ToolExecuteParams {
            execution_id:"old".into(), idempotency_key:String::new(), session_id:"test".into(), turn_id:"test".into(),
            tool_name:"fs.write".into(), arguments:json!({"file_path":"unexpected", "content":"old tunnel"}),
            timeout_ms:1000, sandbox_policy:SandboxPolicy::default(),
        }).unwrap();
        assert!(engine.handle_request_in_generation(request, |_| {}, generation).error.is_some());
        assert!(!ws.path().join("unexpected").exists());
    }

    #[test]
    fn enter_worktree_supports_subrepo_inside_home_and_locked_confinement() {
        let home = TempDir::new().unwrap();
        let subrepo = home.path().join("workspace/order-svc");
        std::fs::create_dir_all(&subrepo).unwrap();
        Command::new("git").args(["init", "-b", "main"]).current_dir(&subrepo).output().unwrap();
        Command::new("git").args(["config", "user.email", "bot@curu.dev"]).current_dir(&subrepo).output().unwrap();
        Command::new("git").args(["config", "user.name", "Bot"]).current_dir(&subrepo).output().unwrap();
        std::fs::write(subrepo.join("main.go"), "package main\n").unwrap();
        Command::new("git").args(["add", "."]).current_dir(&subrepo).output().unwrap();
        Command::new("git").args(["commit", "-m", "init"]).current_dir(&subrepo).output().unwrap();

        let engine = RunnerEngine::new(home.path()).unwrap();
        let enter = engine.execute_tool(
            ToolExecuteParams {
                execution_id: "wt_enter".into(),
                idempotency_key: String::new(),
                session_id: "sess_coder_1".into(),
                turn_id: "t1".into(),
                tool_name: "EnterWorktree".into(),
                arguments: json!({
                    "name": "order-svc-t1",
                    "repo_path": "workspace/order-svc",
                    "base_ref": "HEAD",
                    "lock": true
                }),
                timeout_ms: 5000,
                sandbox_policy: SandboxPolicy::default(),
            },
            |_| {},
        );
        assert_eq!(enter.status, ToolStatus::Ok, "enter output: {}", enter.output);

        // Writes in session must land inside `~/.vcoder/worktrees/order-svc-t1`, NOT primary `workspace/order-svc`
        let wr = engine.execute_tool(
            ToolExecuteParams {
                execution_id: "wt_write".into(),
                idempotency_key: String::new(),
                session_id: "sess_coder_1".into(),
                turn_id: "t1".into(),
                tool_name: "fs.write".into(),
                arguments: json!({"file_path": "feature.go", "content": "package main\n// isolated\n"}),
                timeout_ms: 5000,
                sandbox_policy: SandboxPolicy::default(),
            },
            |_| {},
        );
        assert_eq!(wr.status, ToolStatus::Ok);
        assert!(!subrepo.join("feature.go").exists(), "primary checkout must remain untouched");
        assert!(home.path().join(".vcoder/worktrees/order-svc-t1/feature.go").exists());

        // Attempting to escape via `../workspace/order-svc/main.go` or `ExitWorktree` is hard-blocked
        let escape = engine.execute_tool(
            ToolExecuteParams {
                execution_id: "wt_escape".into(),
                idempotency_key: String::new(),
                session_id: "sess_coder_1".into(),
                turn_id: "t1".into(),
                tool_name: "ExitWorktree".into(),
                arguments: json!({}),
                timeout_ms: 5000,
                sandbox_policy: SandboxPolicy::default(),
            },
            |_| {},
        );
        assert_eq!(escape.status, ToolStatus::Error);
    }

}
