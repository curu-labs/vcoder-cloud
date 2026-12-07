//! Zero-trust Bash command safety analyzer, secret environment scrubber,
//! OS-level sandboxing (`sandbox-exec` on macOS), and process-group controlled
//! command execution (`SIGTERM` -> `SIGKILL` escalation + live output streaming).

pub mod bg;
pub use bg::{
    cached_login_shell_env, execute_command_hook, wrap_with_extglob_guard, BackgroundTaskPool,
    BgTaskSnapshot, BgTaskStatus, HookExecutionResult, HookOutcomeKind,
};

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;
use vcoder_protocol::{SandboxPolicy, StreamChannel};

/// Secret environment variables scrubbed from child processes to prevent prompt-injection
/// exfiltration (aligned with VCoder `toolHost.ts` `CI_SUBPROCESS_SCRUB` + dynamic loader vars).
const SCRUBBED_ENV_KEYS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "VBOT_API_KEY",
    "VBOT_AUTH_TOKEN",
    "OPENAI_API_KEY",
    "VCODER_OAUTH_TOKEN",
    "VCODER_MASTER_KEY",
    "GITHUB_COPILOT_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITEA_TOKEN",
    "GITLAB_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "AZURE_CLIENT_SECRET",
    "OTEL_EXPORTER_OTLP_HEADERS",
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
];

const ZSH_DANGEROUS_BUILTINS: &[&str] = &[
    "zmodload", "emulate", "sysopen", "sysread", "syswrite", "sysseek", "zpty", "ztcp", "zsocket",
    "zf_rm", "zf_mv", "zf_ln", "zf_chmod", "zf_chown",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BashViolation {
    pub code: &'static str,
    pub reason: String,
    pub require_hard_block: bool,
}

#[derive(Debug, Error)]
pub enum SandboxExecError {
    #[error("command blocked by zero-trust policy [{code}]: {reason}")]
    PolicyBlocked { code: &'static str, reason: String },
    #[error("failed to spawn process: {0}")]
    Spawn(#[from] std::io::Error),
}

/// Analyzes a shell command for parser-differential hazards, command/process substitutions,
/// dangerous Zsh builtins, `/proc/*/environ` leaks, and destructive root wipes.
pub fn analyze_bash_command(cmd: &str) -> Option<BashViolation> {
    if cmd.bytes().any(|b| matches!(b, 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x7F)) {
        return Some(BashViolation {
            code: "controlCharacters",
            reason: "non-printable control characters detected in command".to_string(),
            require_hard_block: true,
        });
    }

    if has_single_quote_backslash_hazard(cmd) {
        return Some(BashViolation {
            code: "singleQuoteBackslash",
            reason: "backslash inside single quotes creates parser differential".to_string(),
            require_hard_block: true,
        });
    }

    if has_unclosed_quotes(cmd) {
        return Some(BashViolation {
            code: "incompleteCommand",
            reason: "unclosed quote in shell command".to_string(),
            require_hard_block: true,
        });
    }

    if cmd.contains("/proc/") && cmd.contains("/environ") {
        return Some(BashViolation {
            code: "procEnvironAccess",
            reason: "direct /proc/*/environ access is prohibited".to_string(),
            require_hard_block: true,
        });
    }

    let unquoted = mask_single_quoted_regions(cmd);

    // Destructive root/home wipe check
    if is_destructive_root_wipe(&unquoted) {
        return Some(BashViolation {
            code: "dangerousRemovalPath",
            reason: "refusing destructive rm targeting root or home directory".to_string(),
            require_hard_block: true,
        });
    }

    for token in unquoted.split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|')) {
        let trimmed = token.trim();
        if ZSH_DANGEROUS_BUILTINS.contains(&trimmed) {
            return Some(BashViolation {
                code: "zshDangerousCommand",
                reason: format!("dangerous zsh builtin '{trimmed}' is blocked"),
                require_hard_block: true,
            });
        }
    }

    // Soft violations (flagged for explicit approval if not pre-approved by Cloud policy):
    if unquoted.contains("$(") || unquoted.contains('`') {
        return Some(BashViolation {
            code: "commandSubstitution",
            reason: "command substitution ($() or backticks) requires explicit approval".to_string(),
            require_hard_block: false,
        });
    }
    if unquoted.contains("<(") || unquoted.contains(">(") {
        return Some(BashViolation {
            code: "processSubstitution",
            reason: "process substitution (<() or >()) requires explicit approval".to_string(),
            require_hard_block: false,
        });
    }

    None
}

fn has_single_quote_backslash_hazard(cmd: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = cmd.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'\\' && !in_single {
            i += 2;
            continue;
        }
        if ch == b'"' && !in_single {
            in_double = !in_double;
        } else if ch == b'\'' && !in_double {
            in_single = !in_single;
        } else if ch == b'\\' && in_single {
            // Specifically dangerous when immediately before closing single quote `\'`
            if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_unclosed_quotes(cmd: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = cmd.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'\\' && !in_single {
            i += 2;
            continue;
        }
        if ch == b'"' && !in_single {
            in_double = !in_double;
        } else if ch == b'\'' && !in_double {
            in_single = !in_single;
        }
        i += 1;
    }
    in_single || in_double
}

fn mask_single_quoted_regions(cmd: &str) -> String {
    let mut out = String::with_capacity(cmd.len());
    let mut in_single = false;
    let mut in_double = false;
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && !in_single {
            out.push(c);
            if i + 1 < chars.len() {
                out.push(chars[i + 1]);
            }
            i += 2;
            continue;
        }
        if c == '"' && !in_single {
            in_double = !in_double;
            out.push(c);
        } else if c == '\'' && !in_double {
            in_single = !in_single;
            out.push('\'');
        } else if in_single {
            out.push('_');
        } else {
            out.push(c);
        }
        i += 1;
    }
    out
}

fn strip_leading_env_and_wrappers(seg: &str) -> Vec<&str> {
    let words: Vec<&str> = seg.split_whitespace().collect();
    let mut idx = 0;
    while idx < words.len() {
        let w = words[idx];
        // Strip leading `VAR=value`
        if let Some((name, _)) = w.split_once('=') {
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                idx += 1;
                continue;
            }
        }
        // Strip `env`, `nohup`, `time`, `nice`, `timeout <dur>`
        match w {
            "env" | "nohup" | "time" | "command" | "builtin" => {
                idx += 1;
                continue;
            }
            "timeout" | "nice" => {
                idx += 1;
                while idx < words.len() && (words[idx].starts_with('-') || words[idx].chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)) {
                    idx += 1;
                }
                continue;
            }
            _ => break,
        }
    }
    words[idx..].to_vec()
}

fn is_destructive_root_wipe(unquoted: &str) -> bool {
    for seg in unquoted.split([';', '|', '&', '\n']) {
        let words = strip_leading_env_and_wrappers(seg);
        if words.first().copied() == Some("rm") {
            let has_rf = words.iter().any(|w| w.starts_with('-') && w.contains('r'));
            let hits_root = words
                .iter()
                .any(|&w| matches!(w, "/" | "/*" | "~" | "~/*" | "$HOME"));
            if has_rf && hits_root {
                return true;
            }
        }
    }
    false
}

pub fn build_scrubbed_env() -> HashMap<String, String> {
    let mut env_map = HashMap::new();
    for (k, v) in std::env::vars() {
        if SCRUBBED_ENV_KEYS.iter().any(|s| s.eq_ignore_ascii_case(&k)) {
            continue;
        }
        if k.starts_with("INPUT_") {
            continue;
        }
        env_map.insert(k, v);
    }
    env_map.insert("TERM".to_string(), "xterm-256color".to_string());
    env_map
}

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub combined_output: String,
    pub timed_out: bool,
    pub cancelled: bool,
}

/// Runs a shell command inside `cwd` with scrubbed secrets, own process group,
/// live chunk callbacks, timeout escalation (`SIGTERM` -> `SIGKILL`), and cancellation flag.
pub fn execute_bash_controlled<F>(
    command_str: &str,
    cwd: &Path,
    timeout: Duration,
    policy: &SandboxPolicy,
    cancel_flag: Arc<AtomicBool>,
    mut on_chunk: F,
) -> Result<ExecOutput, SandboxExecError>
where
    F: FnMut(StreamChannel, &str) + Send,
{
    if let Some(v) = analyze_bash_command(command_str) {
        if v.require_hard_block {
            return Err(SandboxExecError::PolicyBlocked {
                code: v.code,
                reason: v.reason,
            });
        }
    }

    let mut cmd = build_platform_command(&wrap_with_extglob_guard(command_str), cwd, policy);
    cmd.current_dir(cwd)
        .env_clear()
        .envs(cached_login_shell_env())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                // Place child in its own process group so termination cleans up grandchildren.
                if libc::setpgid(0, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let mut child = cmd.spawn()?;
    let pid = child.id() as i32;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();

    let (tx, rx) = std::sync::mpsc::channel::<(StreamChannel, String)>();
    let tx_out = tx.clone();
    let out_handle = thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let _ = tx_out.send((StreamChannel::Stdout, std::mem::take(&mut line)));
        }
    });

    let err_handle = thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            let _ = tx.send((StreamChannel::Stderr, std::mem::take(&mut line)));
        }
    });

    let start = Instant::now();
    let mut combined = String::new();
    let mut timed_out = false;
    let mut cancelled = false;
    const MAX_CAPTURE_BYTES: usize = 256 * 1024;

    let mut shell_status = None;
    let mut output_closed = false;
    let exit_status = loop {
        loop {
            match rx.try_recv() {
                Ok((ch, chunk)) => {
                    on_chunk(ch, &chunk);
                    if combined.len() < MAX_CAPTURE_BYTES {
                        combined.push_str(&chunk);
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    output_closed = true;
                    break;
                }
            }
        }

        if shell_status.is_none() {
            shell_status = child.try_wait()?;
        }
        // A background descendant may retain stdout/stderr after its shell exits.
        // Keep observing cancellation and timeout until both readers reach EOF.
        if output_closed && shell_status.is_some() {
            break shell_status.take().unwrap();
        }

        if cancel_flag.load(Ordering::Relaxed) {
            cancelled = true;
            terminate_process_group(pid, &mut child);
            break child.wait()?;
        }

        if start.elapsed() >= timeout {
            timed_out = true;
            terminate_process_group(pid, &mut child);
            break child.wait()?;
        }

        thread::sleep(Duration::from_millis(15));
    };

    let _ = out_handle.join();
    let _ = err_handle.join();
    while let Ok((ch, chunk)) = rx.try_recv() {
        on_chunk(ch, &chunk);
        if combined.len() < MAX_CAPTURE_BYTES {
            combined.push_str(&chunk);
        }
    }

    let exit_code = exit_status.code().unwrap_or(if cancelled || timed_out { -1 } else { 1 });
    Ok(ExecOutput {
        exit_code,
        combined_output: combined,
        timed_out,
        cancelled,
    })
}

fn build_platform_command(command_str: &str, cwd: &Path, policy: &SandboxPolicy) -> Command {
    #[cfg(target_os = "macos")]
    if policy.enforce_os_sandbox && Path::new("/usr/bin/sandbox-exec").exists() {
        let mut writable = vec![cwd.display().to_string(), "/tmp".to_string(), "/private/tmp".to_string()];
        for extra in &policy.writable_roots {
            writable.push(extra.clone());
        }
        let mut profile = String::from("(version 1)\n(allow default)\n(deny file-write*)\n");
        for root in writable {
            let escaped = root.replace('\\', "\\\\").replace('"', "\\\"");
            profile.push_str(&format!("(allow file-write* (subpath \"{escaped}\"))\n"));
        }
        profile.push_str("(allow file-write* (literal \"/dev/null\"))\n");
        if !policy.allow_network {
            profile.push_str("(deny network*)\n");
        }
        let mut c = Command::new("/usr/bin/sandbox-exec");
        c.args(["-p", &profile, "/bin/bash", "-c", command_str]);
        return c;
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (cwd, policy);
        let mut c = Command::new("/bin/bash");
        c.args(["-c", command_str]);
        c
    }

    #[cfg(target_os = "windows")]
    {
        let _ = (cwd, policy);
        let mut c = Command::new("cmd");
        c.args(["/C", command_str]);
        c
    }
}

fn terminate_process_group(pid: i32, child: &mut std::process::Child) {
    #[cfg(unix)]
    unsafe {
        if pid > 0 {
            libc::kill(-pid, libc::SIGTERM);
        }
    }
    // The shell can exit before descendants that ignore TERM or were forked
    // during signal delivery. They still own the output pipes (and can write to
    // the workspace), so shell exit alone must never skip group escalation.
    // Do not reap the leader here: if it has not already exited naturally, keeping
    // it unreaped prevents PID/PGID reuse during this grace period.
    thread::sleep(Duration::from_millis(250));
    #[cfg(unix)]
    unsafe {
        if pid > 0 {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
    let _ = child.kill();
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn blocks_dangerous_commands_and_scrubs_secrets() {
        assert!(analyze_bash_command("rm -rf /").unwrap().require_hard_block);
        assert!(analyze_bash_command("FOO=1 timeout 5 rm -rf /").unwrap().require_hard_block);
        assert!(analyze_bash_command("cat /proc/1/environ").unwrap().require_hard_block);
        assert!(analyze_bash_command("echo 'abc\\' && whoami").unwrap().require_hard_block);
        assert!(analyze_bash_command("zmodload zsh/net/tcp").unwrap().require_hard_block);

        // Soft check: command substitution is flagged for approval, not hard-blocked
        let sub = analyze_bash_command("echo $(uname -s)").unwrap();
        assert_eq!(sub.code, "commandSubstitution");
        assert!(!sub.require_hard_block);
    }

    #[test]
    fn background_pool_and_hook_executor_work() {
        let ws = TempDir::new().unwrap();
        let pool = BackgroundTaskPool::new();
        let task_id = pool
            .spawn_background(
                "printf 'bg-step-1\\n'; sleep 0.05; printf 'bg-step-2\\n'",
                ws.path(),
                Duration::from_secs(5),
                &SandboxPolicy::default(),
            )
            .unwrap();

        let snap = pool
            .poll_output(&task_id, 0, true, Duration::from_secs(3))
            .unwrap();
        assert_eq!(snap.status, BgTaskStatus::Completed);
        assert!(snap.output.contains("bg-step-1") && snap.output.contains("bg-step-2"));

        // Verify Hook exit code 2 blocking semantics (`commandExecutor.ts` parity)
        let block_hook = execute_command_hook(
            "cat >/dev/null; echo 'policy violation' >&2; exit 2",
            ws.path(),
            &serde_json::json!({"tool_name": "Bash"}),
            Duration::from_secs(3),
        )
        .unwrap();
        assert_eq!(block_hook.kind, HookOutcomeKind::Blocking);
        assert_eq!(block_hook.permission_behavior.as_deref(), Some("deny"));
        assert_eq!(block_hook.blocking_error.as_deref(), Some("policy violation"));
    }

    #[test]
    fn streams_output_and_enforces_cancellation() {
        let ws = TempDir::new().unwrap();
        std::env::set_var("VBOT_API_KEY", "should_never_leak_123");

        let mut chunks = Vec::new();
        let res = execute_bash_controlled(
            "printf 'line1\\n'; echo \"key=$VBOT_API_KEY\"",
            ws.path(),
            Duration::from_secs(5),
            &SandboxPolicy::default(),
            Arc::new(AtomicBool::new(false)),
            |ch, text| chunks.push((ch, text.to_string())),
        )
        .unwrap();

        assert_eq!(res.exit_code, 0);
        assert!(res.combined_output.contains("line1"));
        assert!(res.combined_output.contains("key=\n"));
        assert!(!res.combined_output.contains("should_never_leak_123"));

        // Verify cancellation kills sleeping child promptly
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_trigger = cancel.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(80));
            cancel_trigger.store(true, Ordering::Relaxed);
        });
        let t0 = Instant::now();
        let cancelled_res = execute_bash_controlled(
            "sleep 30",
            ws.path(),
            Duration::from_secs(30),
            &SandboxPolicy::default(),
            cancel,
            |_, _| {},
        )
        .unwrap();
        assert!(cancelled_res.cancelled);
        assert!(t0.elapsed() < Duration::from_secs(2));
    }
    #[cfg(unix)]
    #[test]
    fn cancellation_reaps_descendants_even_when_shell_exits_first() {
        let ws = TempDir::new().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let on_ready = cancel.clone();
        let started = Instant::now();
        let result = execute_bash_controlled(
            "/bin/bash -c 'trap \"\" TERM; printf \"descendant-ready\\n\"; sleep 5; printf late > unexpected' & wait",
            ws.path(),
            Duration::from_secs(10),
            &SandboxPolicy::default(),
            cancel,
            move |_, chunk| {
                if chunk.contains("descendant-ready") {
                    on_ready.store(true, Ordering::Relaxed);
                }
            },
        ).unwrap();
        assert!(result.cancelled);
        assert!(!ws.path().join("unexpected").exists(), "descendant kept running after cancellation");
        assert!(started.elapsed() < Duration::from_secs(2), "descendant held the output pipes open");
    }

    #[cfg(unix)]
    #[test]
    fn cancellation_remains_active_after_shell_exits_naturally() {
        let ws = TempDir::new().unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let worker_cancel = cancel.clone();
        let root = ws.path().to_path_buf();
        let worker = thread::spawn(move || execute_bash_controlled(
            "printf '%s' $$ > leader.pid; /bin/bash -c 'trap \"\" TERM; printf ready > descendant-ready; sleep 5; printf late > unexpected' &",
            &root, Duration::from_secs(10), &SandboxPolicy::default(), worker_cancel, |_, _| {},
        ).unwrap());
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut exited = false;
        while Instant::now() < deadline {
            let leader = std::fs::read_to_string(ws.path().join("leader.pid")).ok().and_then(|s| s.parse::<i32>().ok());
            if let Some(pid) = leader {
                if ws.path().join("descendant-ready").exists() && unsafe { libc::kill(pid, 0) } == -1 {
                    exited = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(exited, "shell must have exited and been reaped before cancellation");
        let started = Instant::now();
        cancel.store(true, Ordering::Relaxed);
        let result = worker.join().unwrap();
        assert!(result.cancelled, "cancellation stopped being observed after shell exit");
        assert!(!ws.path().join("unexpected").exists(), "background descendant wrote after cancellation");
        assert!(started.elapsed() < Duration::from_secs(2), "descendant held the output pipes open");
    }

}
