//! Safe workspace filesystem primitives (`Read`, `Write`, `Edit`)
//! with symlink escape prevention, device-path blocking, per-session `FileStateCache`
//! (`Read-Before-Edit/Write` + external `mtime` modification guard), curly-quote fuzzy matching,
//! desanitization, and multi-hunk LCS unified diff generation.

pub mod history;
pub use history::{RewindReport, SessionFileHistory};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;
use thiserror::Error;

pub const LEFT_SINGLE_CURLY_QUOTE: char = '\u{2018}';
pub const RIGHT_SINGLE_CURLY_QUOTE: char = '\u{2019}';
pub const LEFT_DOUBLE_CURLY_QUOTE: char = '\u{201C}';
pub const RIGHT_DOUBLE_CURLY_QUOTE: char = '\u{201D}';

/// Exact CLI/Core parity error messages from `packages/agent-core/src/tools/executors.ts`.
pub const FILE_NOT_READ_ERROR: &str =
    "File has not been read yet. Read it first before writing to it.";
pub const FILE_UNEXPECTEDLY_MODIFIED_ERROR: &str =
    "File has been modified since read, either by the user or by a linter. Read it again before attempting to write it.";

pub const READ_FILE_STATE_CACHE_SIZE: usize = 100;
const MAX_TRACKED_SESSIONS: usize = 256;
const DIFF_CONTEXT_LINES: usize = 3;

const BLOCKED_DEVICE_PATHS: &[&str] = &[
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
    "/dev/full",
    "/dev/tty",
    "/dev/stdin",
    "/dev/stdout",
    "/dev/stderr",
];

const DESANITIZATIONS: &[(&str, &str)] = &[
    ("<fnr>", "<function_results>"),
    ("<n>", "<name>"),
    ("</n>", "</name>"),
    ("<o>", "<output>"),
    ("</o>", "</output>"),
    ("<e>", "<error>"),
    ("</e>", "</error>"),
    ("<s>", "<system>"),
    ("</s>", "</system>"),
    ("<r>", "<result>"),
    ("</r>", "</result>"),
    ("< META_START >", "<META_START>"),
    ("< META_END >", "<META_END>"),
    ("< EOT >", "<EOT>"),
    ("< META >", "<META>"),
    ("< SOS >", "<SOS>"),
    ("\n\nH:", "\n\nHuman:"),
    ("\n\nA:", "\n\nAssistant:"),
];

#[derive(Debug, Error)]
pub enum FsToolError {
    #[error("path escapes workspace boundary ({workspace}): {requested}")]
    ScopeEscape {
        workspace: String,
        requested: String,
    },
    #[error("access to device path is blocked: {0}")]
    BlockedDevicePath(String),
    #[error("refusing to modify protected path: {0}")]
    ProtectedWritePath(String),
    #[error("file appears to be binary: {0}")]
    BinaryFile(String),
    #[error("file not found: {path}{suggestion}")]
    NotFound { path: String, suggestion: String },
    #[error("{0}")]
    ReadBeforeWriteViolation(&'static str),
    #[error("old_string not found in {0}")]
    EditTargetNotFound(String),
    #[error("old_string appears {count} times in {path}; set replace_all=true or provide more context")]
    AmbiguousEdit { path: String, count: usize },
    #[error("old_string and new_string are identical")]
    NoOpEdit,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

// ── Per-Session FileStateCache (1:1 Port of `tools/fileState.ts`) ────────────

#[derive(Debug, Clone)]
pub struct FileSnapshot {
    pub mtime_ms: u128,
    pub content_hash: u64,
    pub is_partial_view: bool,
}

#[derive(Default)]
struct PerSessionCache {
    order: VecDeque<PathBuf>,
    entries: HashMap<PathBuf, FileSnapshot>,
}

impl PerSessionCache {
    fn put(&mut self, canonical_path: PathBuf, snap: FileSnapshot) {
        if !self.entries.contains_key(&canonical_path) {
            self.order.push_back(canonical_path.clone());
            if self.order.len() > READ_FILE_STATE_CACHE_SIZE {
                if let Some(evicted) = self.order.pop_front() {
                    self.entries.remove(&evicted);
                }
            }
        }
        self.entries.insert(canonical_path, snap);
    }

    fn get(&self, canonical_path: &Path) -> Option<&FileSnapshot> {
        self.entries.get(canonical_path)
    }

    fn remove(&mut self, canonical_path: &Path) {
        self.entries.remove(canonical_path);
        self.order.retain(|p| p != canonical_path);
    }
}

/// Bounded multi-session `FileStateCache` enforcing `Read-Before-Edit/Write` and
/// staleness checks when external tools/users modify files between turns.
#[derive(Default, Clone)]
pub struct SessionFileStateTracker {
    inner: Arc<Mutex<(VecDeque<String>, HashMap<String, PerSessionCache>)>>,
}

impl SessionFileStateTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn evict_file(&self, session_id: &str, canonical_path: &Path) {
        if session_id.is_empty() {
            return;
        }
        let mut guard = self.inner.lock().unwrap();
        if let Some(sess_cache) = guard.1.get_mut(session_id) {
            sess_cache.remove(canonical_path);
        }
    }

    pub fn record_snapshot(&self, session_id: &str, canonical_path: &Path, content: &[u8], is_partial_view: bool) {
        if session_id.is_empty() {
            return;
        }
        let mtime_ms = file_mtime_ms(canonical_path).unwrap_or(0);
        let snap = FileSnapshot {
            mtime_ms,
            content_hash: hash_bytes(content),
            is_partial_view,
        };
        let mut guard = self.inner.lock().unwrap();
        let (ref mut order, ref mut map) = *guard;
        if !map.contains_key(session_id) {
            order.push_back(session_id.to_string());
            if order.len() > MAX_TRACKED_SESSIONS {
                if let Some(oldest) = order.pop_front() {
                    map.remove(&oldest);
                }
            }
        }
        map.entry(session_id.to_string())
            .or_default()
            .put(canonical_path.to_path_buf(), snap);
    }

    /// Validates that an existing file was previously read in `session_id` and has not been
    /// externally modified on disk since that read/write.
    pub fn verify_can_modify(
        &self,
        session_id: &str,
        canonical_path: &Path,
        current_bytes: &[u8],
    ) -> Result<(), FsToolError> {
        if session_id.is_empty() {
            return Ok(());
        }
        let guard = self.inner.lock().unwrap();
        let Some(sess_cache) = guard.1.get(session_id) else {
            return Err(FsToolError::ReadBeforeWriteViolation(FILE_NOT_READ_ERROR));
        };
        let Some(prev) = sess_cache.get(canonical_path) else {
            return Err(FsToolError::ReadBeforeWriteViolation(FILE_NOT_READ_ERROR));
        };
        if prev.is_partial_view {
            return Err(FsToolError::ReadBeforeWriteViolation(FILE_NOT_READ_ERROR));
        }
        let disk_mtime = file_mtime_ms(canonical_path).unwrap_or(0);
        if disk_mtime != prev.mtime_ms && hash_bytes(current_bytes) != prev.content_hash {
            return Err(FsToolError::ReadBeforeWriteViolation(
                FILE_UNEXPECTEDLY_MODIFIED_ERROR,
            ));
        }
        Ok(())
    }
}

fn file_mtime_ms(p: &Path) -> Option<u128> {
    fs::metadata(p)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis())
}

fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut h);
    h.finish()
}

/// Enforces zero-trust workspace path confinement with symlink canonicalization.
#[derive(Debug, Clone)]
pub struct WorkspaceGuard {
    canonical_root: PathBuf,
}

impl WorkspaceGuard {
    pub fn new(root: impl AsRef<Path>) -> Result<Self, FsToolError> {
        let canonical_root = fs::canonicalize(root.as_ref())?;
        Ok(Self { canonical_root })
    }

    pub fn root(&self) -> &Path {
        &self.canonical_root
    }

    pub fn resolve_confined(&self, input: &str, for_write: bool) -> Result<PathBuf, FsToolError> {
        let trimmed = input.trim();
        if BLOCKED_DEVICE_PATHS.contains(&trimmed) {
            return Err(FsToolError::BlockedDevicePath(trimmed.to_string()));
        }

        let candidate = if Path::new(trimmed).is_absolute() {
            PathBuf::from(trimmed)
        } else {
            self.canonical_root.join(trimmed)
        };

        let mut normalized = PathBuf::new();
        for comp in candidate.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    normalized.pop();
                }
                other => normalized.push(other.as_os_str()),
            }
        }

        let mut probe = normalized.as_path();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let canonical_base = loop {
            if probe.exists() {
                break fs::canonicalize(probe)?;
            }
            if let Some(name) = probe.file_name() {
                tail.push(name.to_os_string());
            } else {
                return Err(FsToolError::ScopeEscape {
                    workspace: self.canonical_root.display().to_string(),
                    requested: input.to_string(),
                });
            }
            match probe.parent() {
                Some(p) => probe = p,
                None => {
                    return Err(FsToolError::ScopeEscape {
                        workspace: self.canonical_root.display().to_string(),
                        requested: input.to_string(),
                    });
                }
            }
        };

        if normalized.symlink_metadata().is_ok() && !normalized.exists() {
            return Err(FsToolError::ScopeEscape {
                workspace: self.canonical_root.display().to_string(),
                requested: input.to_string(),
            });
        }

        let mut resolved = canonical_base;
        for seg in tail.into_iter().rev() {
            resolved.push(seg);
        }

        if !resolved.starts_with(&self.canonical_root) {
            return Err(FsToolError::ScopeEscape {
                workspace: self.canonical_root.display().to_string(),
                requested: input.to_string(),
            });
        }

        if for_write {
            if let Ok(rel) = resolved.strip_prefix(&self.canonical_root) {
                let rel_slash = rel.to_string_lossy().replace('\\', "/");
                if is_protected_write_relpath(&rel_slash) {
                    return Err(FsToolError::ProtectedWritePath(rel_slash));
                }
            }
        }

        Ok(resolved)
    }

    pub fn relative_display(&self, resolved: &Path) -> String {
        resolved
            .strip_prefix(&self.canonical_root)
            .unwrap_or(resolved)
            .to_string_lossy()
            .replace('\\', "/")
    }
}

fn is_protected_write_relpath(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower == ".git"
        || lower == ".git/config"
        || lower.starts_with(".git/hooks/")
        || lower == ".git/hooks"
        || lower == ".ssh"
        || lower.starts_with(".ssh/")
}

// ── Read Tool ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct ReadOutput {
    pub content: String,
    pub total_lines: usize,
    pub start_line: usize,
    pub end_line: usize,
}

pub fn read_file_confined(
    guard: &WorkspaceGuard,
    file_path: &str,
    offset_line: Option<usize>,
    limit_lines: Option<usize>,
) -> Result<ReadOutput, FsToolError> {
    read_file_tracked(guard, None, "", file_path, offset_line, limit_lines)
}

pub fn read_file_tracked(
    guard: &WorkspaceGuard,
    tracker: Option<&SessionFileStateTracker>,
    session_id: &str,
    file_path: &str,
    offset_line: Option<usize>,
    limit_lines: Option<usize>,
) -> Result<ReadOutput, FsToolError> {
    let resolved = guard.resolve_confined(file_path, false)?;
    if !resolved.exists() {
        let suggestion = enoent_suggestion(&resolved);
        return Err(FsToolError::NotFound {
            path: file_path.to_string(),
            suggestion,
        });
    }

    let bytes = fs::read(&resolved)?;

    // Multimodal image support (`Read` tool parity for PNG/JPEG/GIF/WEBP)
    if let Some(mime) = detect_image_mime(&resolved) {
        let encoded = BASE64.encode(&bytes);
        return Ok(ReadOutput {
            content: format!("[image:{mime};bytes={};base64={encoded}]", bytes.len()),
            total_lines: 1,
            start_line: 1,
            end_line: 1,
        });
    }

    let check_len = bytes.len().min(8192);
    if bytes[..check_len].contains(&0) {
        return Err(FsToolError::BinaryFile(guard.relative_display(&resolved)));
    }

    if let Some(tr) = tracker {
        tr.record_snapshot(session_id, &resolved, &bytes, false);
    }

    // Jupyter `.ipynb` structured cell rendering
    if resolved.extension().and_then(|s| s.to_str()) == Some("ipynb") {
        if let Some(rendered) = render_ipynb_cells(&bytes) {
            return Ok(ReadOutput {
                total_lines: rendered.lines().count(),
                start_line: 1,
                end_line: rendered.lines().count(),
                content: rendered,
            });
        }
    }

    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    let total_lines = lines.len();
    let start_idx = offset_line.unwrap_or(1).saturating_sub(1).min(total_lines);
    let max_count = limit_lines.unwrap_or(2000);
    let end_idx = (start_idx + max_count).min(total_lines);

    let mut formatted = String::new();
    if bytes.is_empty() {
        formatted.push_str("<system-reminder>Warning: the file exists but is empty.</system-reminder>\n");
    } else {
        for (idx, line) in lines[start_idx..end_idx].iter().enumerate() {
            let line_no = start_idx + idx + 1;
            let truncated = if line.len() > 2000 {
                let mut cut = 2000;
                while cut > 0 && !line.is_char_boundary(cut) {
                    cut -= 1;
                }
                format!("{}...[truncated]", &line[..cut])
            } else {
                (*line).to_string()
            };
            formatted.push_str(&format!("{line_no:>6}\t{truncated}\n"));
        }
    }

    Ok(ReadOutput {
        content: formatted,
        total_lines,
        start_line: if total_lines == 0 { 0 } else { start_idx + 1 },
        end_line: end_idx,
    })
}

fn detect_image_mime(path: &Path) -> Option<&'static str> {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("png") => Some("image/png"),
        Some("jpg" | "jpeg") => Some("image/jpeg"),
        Some("gif") => Some("image/gif"),
        Some("webp") => Some("image/webp"),
        _ => None,
    }
}

fn render_ipynb_cells(bytes: &[u8]) -> Option<String> {
    let doc: Value = serde_json::from_slice(bytes).ok()?;
    let cells = doc.get("cells")?.as_array()?;
    let mut out = String::new();
    for (idx, cell) in cells.iter().enumerate() {
        let ctype = cell.get("cell_type").and_then(Value::as_str).unwrap_or("unknown");
        out.push_str(&format!("--- Cell {} [{}] ---\n", idx, ctype));
        if let Some(src) = cell.get("source") {
            match src {
                Value::String(s) => {
                    out.push_str(s);
                    if !s.ends_with('\n') {
                        out.push('\n');
                    }
                }
                Value::Array(lines) => {
                    for l in lines.iter().filter_map(Value::as_str) {
                        out.push_str(l);
                    }
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                }
                _ => {}
            }
        }
    }
    Some(out)
}

fn enoent_suggestion(missing: &Path) -> String {
    let Some(parent) = missing.parent() else {
        return String::new();
    };
    let Some(target_name) = missing.file_name().map(|n| n.to_string_lossy().to_lowercase()) else {
        return String::new();
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return String::new();
    };
    let target_stem = Path::new(&target_name)
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let lower = name.to_lowercase();
        if lower == target_name
            || (!target_stem.is_empty() && lower.starts_with(&target_stem))
            || target_name.starts_with(&lower)
        {
            return format!(" (did you mean '{}'?)", name);
        }
    }
    String::new()
}

// ── Write & Edit Tools (with Read-Before-Edit + Multi-Hunk Unified Diff) ─────

#[derive(Debug, Clone)]
pub struct MutationOutput {
    pub relative_path: String,
    pub unified_diff: String,
    pub replacements: usize,
}

pub fn write_file_confined(
    guard: &WorkspaceGuard,
    file_path: &str,
    content: &str,
) -> Result<MutationOutput, FsToolError> {
    write_file_tracked(guard, None, "", file_path, content)
}

pub fn write_file_tracked(
    guard: &WorkspaceGuard,
    tracker: Option<&SessionFileStateTracker>,
    session_id: &str,
    file_path: &str,
    content: &str,
) -> Result<MutationOutput, FsToolError> {
    write_file_tracked_with_history(guard, tracker, None, session_id, "", file_path, content)
}

pub fn write_file_tracked_with_history(
    guard: &WorkspaceGuard,
    tracker: Option<&SessionFileStateTracker>,
    history: Option<&SessionFileHistory>,
    session_id: &str,
    turn_id: &str,
    file_path: &str,
    content: &str,
) -> Result<MutationOutput, FsToolError> {
    let resolved = guard.resolve_confined(file_path, true)?;
    let previous = if resolved.exists() {
        let existing_bytes = fs::read(&resolved)?;
        if let Some(tr) = tracker {
            tr.verify_can_modify(session_id, &resolved, &existing_bytes)?;
        }
        String::from_utf8_lossy(&existing_bytes).into_owned()
    } else {
        String::new()
    };

    if let Some(h) = history {
        h.record_before_mutation(session_id, turn_id, &resolved);
    }

    if let Some(parent) = resolved.parent() {
        fs::create_dir_all(parent)?;
    }
    atomic_write(&resolved, content.as_bytes())?;
    if let Some(tr) = tracker {
        tr.record_snapshot(session_id, &resolved, content.as_bytes(), false);
    }

    let rel = guard.relative_display(&resolved);
    let diff = build_unified_diff(&rel, &previous, content);
    Ok(MutationOutput {
        relative_path: rel,
        unified_diff: diff,
        replacements: 1,
    })
}

pub fn edit_file_confined(
    guard: &WorkspaceGuard,
    file_path: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Result<MutationOutput, FsToolError> {
    edit_file_tracked(guard, None, "", file_path, old_string, new_string, replace_all)
}

pub fn edit_file_tracked(
    guard: &WorkspaceGuard,
    tracker: Option<&SessionFileStateTracker>,
    session_id: &str,
    file_path: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Result<MutationOutput, FsToolError> {
    edit_file_tracked_with_history(
        guard,
        tracker,
        None,
        session_id,
        "",
        file_path,
        old_string,
        new_string,
        replace_all,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn edit_file_tracked_with_history(
    guard: &WorkspaceGuard,
    tracker: Option<&SessionFileStateTracker>,
    history: Option<&SessionFileHistory>,
    session_id: &str,
    turn_id: &str,
    file_path: &str,
    old_string: &str,
    new_string: &str,
    replace_all: bool,
) -> Result<MutationOutput, FsToolError> {
    if old_string == new_string {
        return Err(FsToolError::NoOpEdit);
    }
    let resolved = guard.resolve_confined(file_path, true)?;
    if !resolved.exists() {
        let suggestion = enoent_suggestion(&resolved);
        return Err(FsToolError::NotFound {
            path: file_path.to_string(),
            suggestion,
        });
    }

    let raw_bytes = fs::read(&resolved)?;
    if let Some(tr) = tracker {
        tr.verify_can_modify(session_id, &resolved, &raw_bytes)?;
    }

    let file_content = String::from_utf8_lossy(&raw_bytes).into_owned();
    let rel = guard.relative_display(&resolved);

    let (effective_old, mut effective_new) = match find_actual_string(&file_content, old_string) {
        Some(actual) => (actual, new_string.to_string()),
        None => {
            let desan_old = desanitize_match_string(old_string);
            match find_actual_string(&file_content, &desan_old) {
                Some(actual) => (actual, desanitize_match_string(new_string)),
                None => return Err(FsToolError::EditTargetNotFound(rel)),
            }
        }
    };

    effective_new = preserve_quote_style(old_string, &effective_old, &effective_new);
    if file_content.contains("\r\n") && !effective_new.contains("\r\n") {
        effective_new = effective_new.replace('\n', "\r\n");
    }

    let match_count = file_content.matches(&effective_old).count();
    if match_count == 0 {
        return Err(FsToolError::EditTargetNotFound(rel));
    }
    if !replace_all && match_count > 1 {
        return Err(FsToolError::AmbiguousEdit {
            path: rel,
            count: match_count,
        });
    }

    if let Some(h) = history {
        h.record_before_mutation(session_id, turn_id, &resolved);
    }

    let updated = if replace_all {
        file_content.replace(&effective_old, &effective_new)
    } else {
        file_content.replacen(&effective_old, &effective_new, 1)
    };

    atomic_write(&resolved, updated.as_bytes())?;
    if let Some(tr) = tracker {
        tr.record_snapshot(session_id, &resolved, updated.as_bytes(), false);
    }
    let diff = build_unified_diff(&rel, &file_content, &updated);

    Ok(MutationOutput {
        relative_path: rel,
        unified_diff: diff,
        replacements: if replace_all { match_count } else { 1 },
    })
}

pub fn normalize_quotes(input: &str) -> String {
    input
        .chars()
        .map(|c| match c {
            LEFT_SINGLE_CURLY_QUOTE | RIGHT_SINGLE_CURLY_QUOTE => '\'',
            LEFT_DOUBLE_CURLY_QUOTE | RIGHT_DOUBLE_CURLY_QUOTE => '"',
            other => other,
        })
        .collect()
}

pub fn desanitize_match_string(input: &str) -> String {
    let mut out = input.to_string();
    for (from, to) in DESANITIZATIONS {
        if out.contains(from) {
            out = out.replace(from, to);
        }
    }
    out
}

pub fn find_actual_string(file_content: &str, search_string: &str) -> Option<String> {
    if search_string.is_empty() {
        return None;
    }
    if file_content.contains(search_string) {
        return Some(search_string.to_string());
    }

    let norm_search: Vec<char> = normalize_quotes(search_string).chars().collect();
    let orig_chars: Vec<char> = file_content.chars().collect();
    let norm_file: Vec<char> = orig_chars
        .iter()
        .map(|&c| match c {
            LEFT_SINGLE_CURLY_QUOTE | RIGHT_SINGLE_CURLY_QUOTE => '\'',
            LEFT_DOUBLE_CURLY_QUOTE | RIGHT_DOUBLE_CURLY_QUOTE => '"',
            other => other,
        })
        .collect();

    if norm_search.len() > norm_file.len() {
        return None;
    }
    for start in 0..=(norm_file.len() - norm_search.len()) {
        if norm_file[start..start + norm_search.len()] == norm_search[..] {
            return Some(orig_chars[start..start + norm_search.len()].iter().collect());
        }
    }
    None
}

pub fn preserve_quote_style(old_str: &str, actual_old: &str, new_str: &str) -> String {
    if old_str == actual_old {
        return new_str.to_string();
    }
    let has_double = actual_old.contains(LEFT_DOUBLE_CURLY_QUOTE)
        || actual_old.contains(RIGHT_DOUBLE_CURLY_QUOTE);
    let has_single = actual_old.contains(LEFT_SINGLE_CURLY_QUOTE)
        || actual_old.contains(RIGHT_SINGLE_CURLY_QUOTE);
    if !has_double && !has_single {
        return new_str.to_string();
    }

    let mut chars: Vec<char> = new_str.chars().collect();
    if has_double {
        let snap = chars.clone();
        for (i, ch) in chars.iter_mut().enumerate() {
            if *ch == '"' {
                *ch = if is_opening_quote_context(&snap, i) {
                    LEFT_DOUBLE_CURLY_QUOTE
                } else {
                    RIGHT_DOUBLE_CURLY_QUOTE
                };
            }
        }
    }
    if has_single {
        let snap = chars.clone();
        for (i, ch) in chars.iter_mut().enumerate() {
            if *ch == '\'' {
                *ch = if is_opening_quote_context(&snap, i) {
                    LEFT_SINGLE_CURLY_QUOTE
                } else {
                    RIGHT_SINGLE_CURLY_QUOTE
                };
            }
        }
    }
    chars.into_iter().collect()
}

fn is_opening_quote_context(chars: &[char], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    matches!(
        chars[idx - 1],
        ' ' | '\t' | '\n' | '\r' | '(' | '[' | '{' | '—' | '–'
    )
}

pub fn strip_trailing_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        let line_start = i;
        while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
            i += 1;
        }
        let line = &input[line_start..i];
        out.push_str(line.trim_end_matches([' ', '\t']));
        if i < bytes.len() {
            if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                out.push_str("\r\n");
                i += 2;
            } else {
                out.push(bytes[i] as char);
                i += 1;
            }
        }
    }
    out
}

fn atomic_write(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .map(|f| f.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let nonce = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{file_name}.vcoder-tmp-{}-{nonce}", std::process::id()));

    let existing_perms = fs::metadata(target).ok().map(|m| m.permissions());
    {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if let Some(perms) = existing_perms {
        let _ = fs::set_permissions(&tmp_path, perms);
    }
    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

// ── True Multi-Hunk LCS Unified Diff (Parity with `executors.ts`) ────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffOp<'a> {
    Equal(&'a str, usize, usize), // (line, old_idx, new_idx)
    Delete(&'a str, usize, usize),
    Insert(&'a str, usize, usize),
}

/// Generates a multi-hunk unified diff (`--- a/path` / `+++ b/path`), splitting disjoint edits
/// separated by more than `2 * DIFF_CONTEXT_LINES` unchanged lines into independent `@@ ... @@` hunks.
pub fn build_unified_diff(rel_path: &str, before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }
    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();

    // Trim shared outer prefix/suffix before running DP so huge files stay fast.
    let mut prefix = 0;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > prefix
        && new_end > prefix
        && old_lines[old_end - 1] == new_lines[new_end - 1]
    {
        old_end -= 1;
        new_end -= 1;
    }

    let mid_old = &old_lines[prefix..old_end];
    let mid_new = &new_lines[prefix..new_end];

    let mut ops: Vec<DiffOp<'_>> = Vec::new();
    for (i, &l) in old_lines[..prefix].iter().enumerate() {
        ops.push(DiffOp::Equal(l, i, i));
    }

    // Run banded/bounded LCS on the middle changed region (fallback to single replace block if >2000 lines).
    if mid_old.len().saturating_mul(mid_new.len()) <= 4_000_000 {
        let m = mid_old.len();
        let n = mid_new.len();
        let stride = n + 1;
        let mut dp = vec![0u32; (m + 1) * stride];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i * stride + j] = if mid_old[i] == mid_new[j] {
                    dp[(i + 1) * stride + j + 1] + 1
                } else {
                    dp[(i + 1) * stride + j].max(dp[i * stride + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < m && j < n {
            if mid_old[i] == mid_new[j] {
                ops.push(DiffOp::Equal(mid_old[i], prefix + i, prefix + j));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * stride + j] >= dp[i * stride + j + 1] {
                ops.push(DiffOp::Delete(mid_old[i], prefix + i, prefix + j));
                i += 1;
            } else {
                ops.push(DiffOp::Insert(mid_new[j], prefix + i, prefix + j));
                j += 1;
            }
        }
        while i < m {
            ops.push(DiffOp::Delete(mid_old[i], prefix + i, prefix + j));
            i += 1;
        }
        while j < n {
            ops.push(DiffOp::Insert(mid_new[j], prefix + i, prefix + j));
            j += 1;
        }
    } else {
        for (i, &l) in mid_old.iter().enumerate() {
            ops.push(DiffOp::Delete(l, prefix + i, prefix));
        }
        for (j, &l) in mid_new.iter().enumerate() {
            ops.push(DiffOp::Insert(l, old_end, prefix + j));
        }
    }

    for (k, &l) in old_lines[old_end..].iter().enumerate() {
        ops.push(DiffOp::Equal(l, old_end + k, new_end + k));
    }

    // Group non-Equal ops into hunks with `DIFF_CONTEXT_LINES` context on each side.
    let change_positions: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Equal(..))).then_some(idx))
        .collect();
    if change_positions.is_empty() {
        return String::new();
    }

    let mut hunks: Vec<(usize, usize)> = Vec::new();
    let mut cur_start = change_positions[0].saturating_sub(DIFF_CONTEXT_LINES);
    let mut cur_end = (change_positions[0] + DIFF_CONTEXT_LINES + 1).min(ops.len());

    for &pos in &change_positions[1..] {
        let next_start = pos.saturating_sub(DIFF_CONTEXT_LINES);
        let next_end = (pos + DIFF_CONTEXT_LINES + 1).min(ops.len());
        if next_start <= cur_end {
            cur_end = next_end;
        } else {
            hunks.push((cur_start, cur_end));
            cur_start = next_start;
            cur_end = next_end;
        }
    }
    hunks.push((cur_start, cur_end));

    let mut out = format!("--- a/{rel_path}\n+++ b/{rel_path}\n");
    for (hs, he) in hunks {
        let slice = &ops[hs..he];
        let (first_old, first_new) = match slice[0] {
            DiffOp::Equal(_, o, n) | DiffOp::Delete(_, o, n) | DiffOp::Insert(_, o, n) => (o, n),
        };
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        for op in slice {
            match op {
                DiffOp::Equal(..) => {
                    old_count += 1;
                    new_count += 1;
                }
                DiffOp::Delete(..) => old_count += 1,
                DiffOp::Insert(..) => new_count += 1,
            }
        }
        let old_hdr_start = if old_count == 0 { first_old } else { first_old + 1 };
        let new_hdr_start = if new_count == 0 { first_new } else { first_new + 1 };
        out.push_str(&format!(
            "@@ -{old_hdr_start},{old_count} +{new_hdr_start},{new_count} @@\n"
        ));
        for op in slice {
            match op {
                DiffOp::Equal(l, ..) => out.push_str(&format!(" {l}\n")),
                DiffOp::Delete(l, ..) => out.push_str(&format!("-{l}\n")),
                DiffOp::Insert(l, ..) => out.push_str(&format!("+{l}\n")),
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn blocks_parent_and_symlink_escape() {
        let ws = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let secret = outside.path().join("secret.txt");
        fs::write(&secret, "top-secret").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), ws.path().join("escape_link")).unwrap();

        let guard = WorkspaceGuard::new(ws.path()).unwrap();
        assert!(matches!(
            guard.resolve_confined("../outside.txt", false),
            Err(FsToolError::ScopeEscape { .. })
        ));
        #[cfg(unix)]
        assert!(matches!(
            guard.resolve_confined("escape_link/secret.txt", false),
            Err(FsToolError::ScopeEscape { .. })
        ));
    }

    #[test]
    fn enforces_read_before_edit_and_detects_external_modification() {
        let ws = TempDir::new().unwrap();
        let guard = WorkspaceGuard::new(ws.path()).unwrap();
        let tracker = SessionFileStateTracker::new();
        fs::write(ws.path().join("main.go"), "package main\nfunc a() {}\n").unwrap();

        // 1. Edit without prior Read in session "sess_1" MUST fail with FILE_NOT_READ_ERROR
        let err = edit_file_tracked(
            &guard,
            Some(&tracker),
            "sess_1",
            "main.go",
            "func a() {}",
            "func b() {}",
            false,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), FILE_NOT_READ_ERROR);

        // 2. Read in "sess_1", then Edit succeeds!
        read_file_tracked(&guard, Some(&tracker), "sess_1", "main.go", None, None).unwrap();
        edit_file_tracked(
            &guard,
            Some(&tracker),
            "sess_1",
            "main.go",
            "func a() {}",
            "func b() {}",
            false,
        )
        .unwrap();

        // 3. Consecutive Edit in "sess_1" ALSO succeeds because write updated FileState
        edit_file_tracked(
            &guard,
            Some(&tracker),
            "sess_1",
            "main.go",
            "func b() {}",
            "func c() {}",
            false,
        )
        .unwrap();

        // 4. External modification on disk invalidates stale cache -> FILE_UNEXPECTEDLY_MODIFIED_ERROR!
        std::thread::sleep(std::time::Duration::from_millis(5));
        fs::write(ws.path().join("main.go"), "package main\n// linter touched\nfunc c() {}\n").unwrap();
        let stale_err = edit_file_tracked(
            &guard,
            Some(&tracker),
            "sess_1",
            "main.go",
            "func c() {}",
            "func d() {}",
            false,
        )
        .unwrap_err();
        assert_eq!(stale_err.to_string(), FILE_UNEXPECTEDLY_MODIFIED_ERROR);
    }

    #[test]
    fn multi_hunk_unified_diff_splits_distant_changes() {
        let mut before_lines = Vec::new();
        for i in 1..=20 {
            before_lines.push(format!("line {i}"));
        }
        let mut after_lines = before_lines.clone();
        after_lines[1] = "line 2 modified".to_string();
        after_lines[18] = "line 19 modified".to_string();

        let diff = build_unified_diff("demo.txt", &before_lines.join("\n"), &after_lines.join("\n"));
        let hunk_count = diff.lines().filter(|l| l.starts_with("@@ ")).count();
        assert_eq!(hunk_count, 2, "expected 2 separate hunks, got:\n{diff}");
    }

    #[test]
    fn curly_quote_fuzzy_edit_and_style_preservation() {
        let ws = TempDir::new().unwrap();
        let guard = WorkspaceGuard::new(ws.path()).unwrap();
        write_file_confined(
            &guard,
            "src/greeting.ts",
            "const msg = \u{201C}Hello world\u{201D};\nexport default msg;\n",
        )
        .unwrap();

        edit_file_confined(
            &guard,
            "src/greeting.ts",
            "const msg = \"Hello world\";",
            "const msg = \"Hello VCoder\";",
            false,
        )
        .unwrap();

        let final_text = fs::read_to_string(ws.path().join("src/greeting.ts")).unwrap();
        assert_eq!(
            final_text,
            "const msg = \u{201C}Hello VCoder\u{201D};\nexport default msg;\n"
        );
    }

    #[test]
    fn rewind_turns_collapses_multi_turn_create_then_edit_and_protects_worktree_git_file() {
        let ws = TempDir::new().unwrap();
        fs::write(ws.path().join(".git"), "gitdir: /tmp/main/.git/worktrees/wt1\n").unwrap();
        fs::write(ws.path().join("existing.rs"), "fn v0() {}\n").unwrap();

        let guard = WorkspaceGuard::new(ws.path()).unwrap();
        let tracker = SessionFileStateTracker::new();
        let history = SessionFileHistory::new();

        // `.git` file in a linked git worktree must never be writable (even case-insensitively).
        assert!(matches!(
            guard.resolve_confined(".git", true),
            Err(FsToolError::ProtectedWritePath(_))
        ));
        assert!(matches!(
            guard.resolve_confined(".GIT", true),
            Err(FsToolError::ProtectedWritePath(_))
        ));

        // Turn 1: modify existing.rs + create created.rs
        read_file_tracked(&guard, Some(&tracker), "sess_rw", "existing.rs", None, None).unwrap();
        edit_file_tracked_with_history(
            &guard,
            Some(&tracker),
            Some(&history),
            "sess_rw",
            "turn-1",
            "existing.rs",
            "fn v0() {}",
            "fn v1() {}",
            false,
        )
        .unwrap();
        write_file_tracked_with_history(
            &guard,
            Some(&tracker),
            Some(&history),
            "sess_rw",
            "turn-1",
            "created.rs",
            "pub const STEP: u8 = 1;\n",
        )
        .unwrap();

        // Turn 2: edit created.rs (which did not exist before Turn 1)
        edit_file_tracked_with_history(
            &guard,
            Some(&tracker),
            Some(&history),
            "sess_rw",
            "turn-2",
            "created.rs",
            "pub const STEP: u8 = 1;",
            "pub const STEP: u8 = 2;",
            false,
        )
        .unwrap();

        // Turn 3: read-only turn on a >2000-byte multi-byte UTF-8 line (no file history entry, no UTF-8 slice panic)
        let long_utf8 = "中文字符".repeat(260);
        fs::write(ws.path().join("utf8.txt"), format!("{long_utf8}\n")).unwrap();
        let read_out =
            read_file_tracked(&guard, Some(&tracker), "sess_rw", "utf8.txt", None, None).unwrap();
        assert!(read_out.content.contains("...[truncated]"));

        // Turn 4: modify existing.rs again
        edit_file_tracked_with_history(
            &guard,
            Some(&tracker),
            Some(&history),
            "sess_rw",
            "turn-4",
            "existing.rs",
            "fn v1() {}",
            "fn v4() {}",
            false,
        )
        .unwrap();

        // Rewinding [turn-3, turn-4] skips read-only turn-3 and restores existing.rs to post-turn-1 (`v1`).
        let partial = history
            .rewind_turns(
                &guard,
                Some(&tracker),
                "sess_rw",
                "turn-3",
                &["turn-3".to_string(), "turn-4".to_string()],
            )
            .unwrap();
        assert_eq!(partial.restored_files, vec!["existing.rs".to_string()]);
        assert!(partial.deleted_new_files.is_empty());
        assert_eq!(fs::read_to_string(ws.path().join("existing.rs")).unwrap(), "fn v1() {}\n");
        assert_eq!(
            fs::read_to_string(ws.path().join("created.rs")).unwrap(),
            "pub const STEP: u8 = 2;\n"
        );

        // Rewinding [turn-1, turn-2] collapses created.rs back to DidNotExist (deletes it + evicts tracker)
        // and restores existing.rs to v0.
        let full = history
            .rewind_turns(
                &guard,
                Some(&tracker),
                "sess_rw",
                "turn-1",
                &["turn-1".to_string(), "turn-2".to_string()],
            )
            .unwrap();
        assert_eq!(full.restored_files, vec!["existing.rs".to_string()]);
        assert_eq!(full.deleted_new_files, vec!["created.rs".to_string()]);
        assert!(!ws.path().join("created.rs").exists());
        assert_eq!(fs::read_to_string(ws.path().join("existing.rs")).unwrap(), "fn v0() {}\n");

        // Verify tracker evicted created.rs: if an external file now appears at created.rs,
        // editing without reading must fail with FILE_NOT_READ_ERROR rather than trusting a stale snapshot.
        fs::write(ws.path().join("created.rs"), "pub const STEP: u8 = 99;\n").unwrap();
        let err = edit_file_tracked(
            &guard,
            Some(&tracker),
            "sess_rw",
            "created.rs",
            "pub const STEP: u8 = 99;",
            "pub const STEP: u8 = 100;",
            false,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), FILE_NOT_READ_ERROR);
    }
}
