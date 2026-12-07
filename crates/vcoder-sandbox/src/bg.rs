//! Phase P3 + P4 Sandbox capabilities:
//! 1. Lazy Login Shell environment snapshot (`shellSnapshot.ts` parity: preserves nvm/pyenv/cargo PATH + disables extglob)
//! 2. Background Shell Task Pool (`run_in_background`, `TaskOutput` incremental/blocking poll, `TaskStop`)
//! 3. Command Hook Executor (`hooks/commandExecutor.ts` parity: stdin JSON+`\n`, exit code 0 vs 2 blocking, JSON decision evaluation)

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use vcoder_protocol::SandboxPolicy;

use crate::{analyze_bash_command, build_scrubbed_env, SandboxExecError};

// ── 1. Login Shell Environment Snapshot (`shellSnapshot.ts` Parity) ──────────

static LOGIN_ENV_CACHE: OnceLock<HashMap<String, String>> = OnceLock::new();

/// Captures the user's login shell `PATH` and safe environment once per runner process,
/// scrubbing secrets while preserving developer toolchains (`nvm`, `pyenv`, `cargo`, `homebrew`).
pub fn cached_login_shell_env() -> HashMap<String, String> {
    LOGIN_ENV_CACHE
        .get_or_init(|| {
            let mut base = build_scrubbed_env();
            #[cfg(unix)]
            {
                let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/bash".to_string());
                if Path::new(&shell).exists() {
                    if let Ok(mut child) = Command::new(&shell)
                        .args(["-l", "-c", "printf '%s' \"$PATH\""])
                        .stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::null())
                        .spawn()
                    {
                        let deadline = Instant::now() + Duration::from_secs(3);
                        loop {
                            if let Ok(Some(st)) = child.try_wait() {
                                if st.success() {
                                    if let Some(mut out) = child.stdout.take() {
                                        let mut path_val = String::new();
                                        let _ = std::io::Read::read_to_string(&mut out, &mut path_val);
                                        if !path_val.trim().is_empty() {
                                            base.insert("PATH".to_string(), path_val.trim().to_string());
                                        }
                                    }
                                }
                                break;
                            }
                            if Instant::now() >= deadline {
                                let _ = child.kill();
                                let _ = child.wait();
                                break;
                            }
                            thread::sleep(Duration::from_millis(15));
                        }
                    }
                }
            }
            base
        })
        .clone()
}

/// Prepends extglob disable guard (`shopt -u extglob`) aligned with `shellSnapshot.ts` B7.
pub fn wrap_with_extglob_guard(cmd: &str) -> String {
    format!("shopt -u extglob 2>/dev/null || true; {cmd}")
}

// ── 2. Background Shell Task Pool (`run_in_background` + `TaskOutput` + `TaskStop`) ─

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BgTaskStatus {
    Running,
    Completed,
    Failed,
    Stopped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BgTaskSnapshot {
    pub task_id: String,
    pub status: BgTaskStatus,
    pub exit_code: Option<i32>,
    pub output: String,
    pub next_offset: usize,
}

struct BgTaskInner {
    status: BgTaskStatus,
    exit_code: Option<i32>,
    output: String,
    cancel_flag: Arc<AtomicBool>,
}

#[derive(Default, Clone)]
pub struct BackgroundTaskPool {
    seq: Arc<AtomicU64>,
    tasks: Arc<Mutex<HashMap<String, Arc<(Mutex<BgTaskInner>, Condvar)>>>>,
}

impl BackgroundTaskPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn spawn_background(
        &self,
        command_str: &str,
        cwd: &Path,
        timeout: Duration,
        policy: &SandboxPolicy,
    ) -> Result<String, SandboxExecError> {
        if let Some(v) = analyze_bash_command(command_str) {
            if v.require_hard_block {
                return Err(SandboxExecError::PolicyBlocked {
                    code: v.code,
                    reason: v.reason,
                });
            }
        }

        let id = format!("bg_{}", self.seq.fetch_add(1, Ordering::Relaxed) + 1);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let entry = Arc::new((
            Mutex::new(BgTaskInner {
                status: BgTaskStatus::Running,
                exit_code: None,
                output: String::new(),
                cancel_flag: cancel_flag.clone(),
            }),
            Condvar::new(),
        ));

        self.tasks.lock().unwrap().insert(id.clone(), entry.clone());

        let cmd_owned = wrap_with_extglob_guard(command_str);
        let cwd_owned = cwd.to_path_buf();
        let policy_owned = policy.clone();

        thread::spawn(move || {
            let entry_stream = entry.clone();
            let res = crate::execute_bash_controlled(
                &cmd_owned,
                &cwd_owned,
                timeout,
                &policy_owned,
                cancel_flag,
                move |_ch, chunk| {
                    let (lock, cvar) = &*entry_stream;
                    let mut st = lock.lock().unwrap();
                    if st.output.len() < 512 * 1024 {
                        st.output.push_str(chunk);
                    }
                    cvar.notify_all();
                },
            );

            let (lock, cvar) = &*entry;
            let mut st = lock.lock().unwrap();
            match res {
                Ok(out) => {
                    st.exit_code = Some(out.exit_code);
                    st.status = if out.cancelled {
                        BgTaskStatus::Stopped
                    } else if out.exit_code == 0 && !out.timed_out {
                        BgTaskStatus::Completed
                    } else {
                        BgTaskStatus::Failed
                    };
                }
                Err(e) => {
                    st.output.push_str(&format!("\n[spawn error: {e}]"));
                    st.status = BgTaskStatus::Failed;
                }
            }
            cvar.notify_all();
        });

        Ok(id)
    }

    pub fn poll_output(
        &self,
        task_id: &str,
        offset: usize,
        block: bool,
        timeout: Duration,
    ) -> Option<BgTaskSnapshot> {
        let entry = self.tasks.lock().unwrap().get(task_id)?.clone();
        let (lock, cvar) = &*entry;
        let mut st = lock.lock().unwrap();
        if block && st.status == BgTaskStatus::Running {
            let deadline = Instant::now() + timeout;
            while st.status == BgTaskStatus::Running {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (next_st, _) = cvar.wait_timeout(st, deadline - now).unwrap();
                st = next_st;
            }
        }
        let mut start = offset.min(st.output.len());
        while start > 0 && !st.output.is_char_boundary(start) {
            start -= 1;
        }
        let slice = st.output[start..].to_string();
        let next_offset = st.output.len();
        Some(BgTaskSnapshot {
            task_id: task_id.to_string(),
            status: st.status,
            exit_code: st.exit_code,
            output: slice,
            next_offset,
        })
    }

    pub fn is_idle(&self) -> bool {
        self.tasks.lock().unwrap().values().all(|entry| entry.0.lock().unwrap().status != BgTaskStatus::Running)
    }

    pub fn request_stop_all(&self) {
        for entry in self.tasks.lock().unwrap().values() {
            entry.0.lock().unwrap().cancel_flag.store(true, Ordering::Relaxed);
        }
    }

    pub fn stop_all(&self, timeout: Duration) -> bool {
        let entries: Vec<_> = self.tasks.lock().unwrap().values().cloned().collect();
        for entry in &entries { entry.0.lock().unwrap().cancel_flag.store(true, Ordering::Relaxed); }
        let deadline = Instant::now() + timeout;
        for entry in entries {
            let (lock, changed) = &*entry;
            let mut state = lock.lock().unwrap();
            while state.status == BgTaskStatus::Running {
                let Some(remaining) = deadline.checked_duration_since(Instant::now()) else { return false; };
                state = changed.wait_timeout(state, remaining).unwrap().0;
            }
        }
        true
    }

    pub fn stop_task(&self, task_id: &str) -> bool {
        let Some(entry) = self.tasks.lock().unwrap().get(task_id).cloned() else {
            return false;
        };
        let (lock, _) = &*entry;
        let st = lock.lock().unwrap();
        st.cancel_flag.store(true, Ordering::Relaxed);
        true
    }
}

// ── 3. Command Hook Executor (`hooks/commandExecutor.ts` Parity) ─────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookOutcomeKind {
    Success,
    Blocking,
    NonBlockingError,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookExecutionResult {
    pub kind: HookOutcomeKind,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_behavior: Option<String>, // "allow" | "deny"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_message: Option<String>,
    pub prevent_continuation: bool,
}

/// Runs a command hook with `stdin` JSON + `\n` framing, evaluating exit code (`0` success,
/// `2` blocking error, other non-blocking) and structured JSON output (`decision` / `continue`).
pub fn execute_command_hook(
    command_str: &str,
    cwd: &Path,
    stdin_json: &Value,
    timeout: Duration,
) -> Result<HookExecutionResult, std::io::Error> {
    let mut env = cached_login_shell_env();
    env.insert("CLAUDE_PROJECT_DIR".to_string(), cwd.display().to_string());

    #[cfg(not(target_os = "windows"))]
    let mut cmd = {
        let mut c = Command::new("/bin/bash");
        c.args(["-c", command_str]);
        c
    };
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = Command::new("cmd");
        c.args(["/C", command_str]);
        c
    };

    cmd.current_dir(cwd)
        .env_clear()
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let mut line = serde_json::to_string(stdin_json).unwrap_or_else(|_| "{}".to_string());
        line.push('\n');
        let _ = stdin.write_all(line.as_bytes());
        let _ = stdin.flush();
    }

    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();

    let out_handle = thread::spawn(move || {
        let mut s = String::new();
        let mut r = BufReader::new(stdout);
        let mut line = String::new();
        while r.read_line(&mut line).unwrap_or(0) > 0 {
            if s.len() < 128 * 1024 {
                s.push_str(&line);
            }
            line.clear();
        }
        s
    });
    let err_handle = thread::spawn(move || {
        let mut s = String::new();
        let mut r = BufReader::new(stderr);
        let mut line = String::new();
        while r.read_line(&mut line).unwrap_or(0) > 0 {
            if s.len() < 128 * 1024 {
                s.push_str(&line);
            }
            line.clear();
        }
        s
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            break child.wait()?;
        }
        thread::sleep(Duration::from_millis(10));
    };

    let stdout_str = out_handle.join().unwrap_or_default();
    let stderr_str = err_handle.join().unwrap_or_default();
    let code = status.code().unwrap_or(1);

    // Exit code 2 is the canonical VCoder/Claude blocking hook exit code (`commandExecutor.ts`).
    if code == 2 {
        let reason = if !stderr_str.trim().is_empty() {
            stderr_str.trim().to_string()
        } else {
            stdout_str.trim().to_string()
        };
        return Ok(HookExecutionResult {
            kind: HookOutcomeKind::Blocking,
            exit_code: code,
            stdout: stdout_str,
            stderr: stderr_str,
            permission_behavior: Some("deny".to_string()),
            blocking_error: Some(reason),
            system_message: None,
            prevent_continuation: false,
        });
    }

    if code != 0 {
        return Ok(HookExecutionResult {
            kind: HookOutcomeKind::NonBlockingError,
            exit_code: code,
            stdout: stdout_str,
            stderr: stderr_str,
            permission_behavior: None,
            blocking_error: None,
            system_message: None,
            prevent_continuation: false,
        });
    }

    // Parse optional structured JSON decision on stdout
    let mut perm = None;
    let mut blocking_err = None;
    let mut sys_msg = None;
    let mut prevent_cont = false;
    let mut kind = HookOutcomeKind::Success;

    if let Ok(json_out) = serde_json::from_str::<Value>(stdout_str.trim()) {
        if json_out.get("continue").and_then(Value::as_bool) == Some(false) {
            prevent_cont = true;
        }
        if let Some(sm) = json_out.get("systemMessage").and_then(Value::as_str) {
            sys_msg = Some(sm.to_string());
        }
        if let Some(dec) = json_out.get("decision").and_then(Value::as_str) {
            match dec {
                "deny" | "block" => {
                    kind = HookOutcomeKind::Blocking;
                    perm = Some("deny".to_string());
                    blocking_err = json_out
                        .get("reason")
                        .and_then(Value::as_str)
                        .map(String::from)
                        .or_else(|| Some("blocked by hook".to_string()));
                }
                "allow" | "approve" => {
                    perm = Some("allow".to_string());
                }
                _ => {}
            }
        }
    }

    Ok(HookExecutionResult {
        kind,
        exit_code: code,
        stdout: stdout_str,
        stderr: stderr_str,
        permission_behavior: perm,
        blocking_error: blocking_err,
        system_message: sys_msg,
        prevent_continuation: prevent_cont,
    })
}
