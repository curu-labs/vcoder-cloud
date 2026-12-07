//! Fast in-process `search.glob`, `search.grep`, and single-RTT `workspace.snapshot`
//! (collecting `VCODER.md`, `.vcoder/skills` frontmatter, Git status, and root layout).

use regex::{Regex, RegexBuilder};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::SystemTime;
use thiserror::Error;
use vcoder_fs::{FsToolError, WorkspaceGuard};
use vcoder_protocol::{SkillSummary, WorkspaceSnapshotParams, WorkspaceSnapshotResult};
use walkdir::{DirEntry, WalkDir};

const EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    ".turbo",
    ".next",
    "dist",
];

#[derive(Debug, Error)]
pub enum SearchError {
    #[error(transparent)]
    Fs(#[from] FsToolError),
    #[error("invalid regex or glob pattern: {0}")]
    Pattern(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

fn is_skipped_dir(entry: &DirEntry, root: &Path) -> bool {
    if entry.path() == root {
        return false;
    }
    if !entry.file_type().is_dir() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    EXCLUDED_DIRS.contains(&name.as_ref())
}

/// Compiles a glob expression (`**`, `*`, `?`, `{a,b}`, `[abc]`) into an anchored Regex.
pub fn compile_glob(pattern: &str) -> Result<Regex, SearchError> {
    let norm = pattern.trim().trim_start_matches("./").replace('\\', "/");
    let mut rx = String::from("^");
    let chars: Vec<char> = norm.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    if i + 2 < chars.len() && chars[i + 2] == '/' {
                        rx.push_str("(?:.+/)?");
                        i += 3;
                    } else {
                        rx.push_str(".*");
                        i += 2;
                    }
                } else {
                    rx.push_str("[^/]*");
                    i += 1;
                }
            }
            '?' => {
                rx.push_str("[^/]");
                i += 1;
            }
            '{' => {
                if let Some(end) = chars[i + 1..].iter().position(|&c| c == '}') {
                    let inner: String = chars[i + 1..i + 1 + end].iter().collect();
                    let alts: Vec<String> = inner.split(',').map(regex::escape).collect();
                    rx.push_str(&format!("(?:{})", alts.join("|")));
                    i += end + 2;
                } else {
                    rx.push_str("\\{");
                    i += 1;
                }
            }
            '.' | '+' | '(' | ')' | '|' | '^' | '$' => {
                rx.push('\\');
                rx.push(chars[i]);
                i += 1;
            }
            other => {
                rx.push(other);
                i += 1;
            }
        }
    }
    rx.push('$');
    Regex::new(&rx).map_err(|e| SearchError::Pattern(e.to_string()))
}

pub fn glob_confined(
    guard: &WorkspaceGuard,
    pattern: &str,
    subpath: Option<&str>,
    limit: usize,
) -> Result<Vec<String>, SearchError> {
    let search_root = match subpath {
        Some(p) if !p.trim().is_empty() => guard.resolve_confined(p, false)?,
        _ => guard.root().to_path_buf(),
    };
    let glob_rx = compile_glob(pattern)?;
    let match_basename_only = !pattern.contains('/');

    let mut hits: Vec<(SystemTime, String)> = Vec::new();
    let walker = WalkDir::new(&search_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !is_skipped_dir(e, &search_root));

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let rel_to_search = entry
            .path()
            .strip_prefix(&search_root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        let basename = entry.file_name().to_string_lossy();

        let matched = glob_rx.is_match(&rel_to_search)
            || (match_basename_only && glob_rx.is_match(&basename));
        if matched {
            let mtime = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            hits.push((mtime, guard.relative_display(entry.path())));
        }
    }

    // Sort newest first, with deterministic lexicographical tie-breaker.
    hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let max_items = if limit == 0 { 500 } else { limit };
    Ok(hits.into_iter().take(max_items).map(|(_, p)| p).collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrepOutputMode {
    FilesWithMatches,
    Content,
    Count,
}

#[derive(Debug, Clone)]
pub struct GrepOptions {
    pub pattern: String,
    pub subpath: Option<String>,
    pub file_glob: Option<String>,
    pub case_insensitive: bool,
    pub mode: GrepOutputMode,
    pub context_lines: usize,
    pub head_limit: usize,
}

pub fn grep_confined(guard: &WorkspaceGuard, opts: &GrepOptions) -> Result<String, SearchError> {
    let search_root = match opts.subpath.as_deref() {
        Some(p) if !p.trim().is_empty() => guard.resolve_confined(p, false)?,
        _ => guard.root().to_path_buf(),
    };

    let rx = RegexBuilder::new(&opts.pattern)
        .case_insensitive(opts.case_insensitive)
        .build()
        .map_err(|e| SearchError::Pattern(e.to_string()))?;

    let glob_filters: Vec<Regex> = match opts.file_glob.as_deref() {
        Some(g) if !g.trim().is_empty() => g
            .split_whitespace()
            .flat_map(|part| part.split(','))
            .filter(|s| !s.is_empty())
            .map(compile_glob)
            .collect::<Result<Vec<_>, _>>()?,
        _ => Vec::new(),
    };

    let limit = if opts.head_limit == 0 { 250 } else { opts.head_limit };
    let mut output_rows: Vec<String> = Vec::new();

    if search_root.is_file() {
        grep_single_file(guard, &search_root, &rx, opts, &mut output_rows, limit);
    } else {
        let walker = WalkDir::new(&search_root)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter()
            .filter_entry(|e| !is_skipped_dir(e, &search_root));

        for entry in walker.flatten() {
            if output_rows.len() >= limit {
                break;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            if !glob_filters.is_empty() {
                let rel = guard.relative_display(entry.path());
                let base = entry.file_name().to_string_lossy();
                if !glob_filters.iter().any(|g| g.is_match(&rel) || g.is_match(&base)) {
                    continue;
                }
            }
            grep_single_file(guard, entry.path(), &rx, opts, &mut output_rows, limit);
        }
    }

    Ok(output_rows.join("\n"))
}

fn grep_single_file(
    guard: &WorkspaceGuard,
    file_path: &Path,
    rx: &Regex,
    opts: &GrepOptions,
    output_rows: &mut Vec<String>,
    limit: usize,
) {
    let Ok(bytes) = fs::read(file_path) else {
        return;
    };
    if bytes[..bytes.len().min(4096)].contains(&0) {
        return; // skip binary files
    }
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return;
    };
    let rel = guard.relative_display(file_path);
    let lines: Vec<&str> = text.lines().collect();

    let mut matched_indices: Vec<usize> = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        if rx.is_match(line) {
            matched_indices.push(idx);
        }
    }
    if matched_indices.is_empty() {
        return;
    }

    match opts.mode {
        GrepOutputMode::FilesWithMatches => {
            output_rows.push(rel);
        }
        GrepOutputMode::Count => {
            output_rows.push(format!("{rel}:{}", matched_indices.len()));
        }
        GrepOutputMode::Content => {
            let mut emitted = vec![false; lines.len()];
            for &m_idx in &matched_indices {
                let start = m_idx.saturating_sub(opts.context_lines);
                let end = (m_idx + opts.context_lines + 1).min(lines.len());
                for idx in start..end {
                    if output_rows.len() >= limit {
                        return;
                    }
                    if emitted[idx] {
                        continue;
                    }
                    emitted[idx] = true;
                    let sep = if idx == m_idx { ':' } else { '-' };
                    output_rows.push(format!("{rel}{sep}{}{sep}{}", idx + 1, lines[idx]));
                }
            }
        }
    }
}

// ── Single-RTT Workspace Snapshot ────────────────────────────────────────────

pub fn collect_workspace_snapshot(
    guard: &WorkspaceGuard,
    params: &WorkspaceSnapshotParams,
) -> Result<WorkspaceSnapshotResult, SearchError> {
    let root = guard.root();

    let vcoder_md = if params.include_vcoder_md {
        read_first_existing(root, &["VCODER.md", ".vcoder/VCODER.md", "CLAUDE.md"])
    } else {
        None
    };

    let (git_branch, git_status_short) = if params.include_git && root.join(".git").exists() {
        let branch = Command::new("git")
            .args(["rev-parse", "--abbrev-ref", "HEAD"])
            .current_dir(root)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());

        let status = Command::new("git")
            .args(["status", "--short"])
            .current_dir(root)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                let raw = String::from_utf8_lossy(&o.stdout);
                raw.lines().take(100).collect::<Vec<_>>().join("\n")
            });
        (branch, status)
    } else {
        (None, None)
    };

    let skills = if params.include_skills {
        discover_workspace_skills(guard)
    } else {
        Vec::new()
    };

    let mut top_files = Vec::new();
    let max_files = params.max_files.clamp(1, 500);
    let walker = WalkDir::new(root)
        .max_depth(3)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| !is_skipped_dir(e, root));

    for entry in walker.flatten() {
        if entry.path() == root {
            continue;
        }
        if top_files.len() >= max_files {
            break;
        }
        let mut rel = guard.relative_display(entry.path());
        if entry.file_type().is_dir() {
            rel.push('/');
        }
        top_files.push(rel);
    }

    Ok(WorkspaceSnapshotResult {
        workspace_root: root.display().to_string(),
        vcoder_md,
        git_branch,
        git_status_short,
        skills,
        top_files,
    })
}

fn read_first_existing(root: &Path, candidates: &[&str]) -> Option<String> {
    for rel in candidates {
        let p = root.join(rel);
        if p.is_file() {
            if let Ok(text) = fs::read_to_string(&p) {
                let capped = if text.len() > 32_768 {
                    let mut cut = 32_768;
                    while cut > 0 && !text.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    format!("{}...\n[truncated]", &text[..cut])
                } else {
                    text
                };
                return Some(capped);
            }
        }
    }
    None
}

fn discover_workspace_skills(guard: &WorkspaceGuard) -> Vec<SkillSummary> {
    let skills_dir = guard.root().join(".vcoder/skills");
    if !skills_dir.is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(&skills_dir) else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let skill_md = if path.is_dir() {
            path.join("SKILL.md")
        } else if path.extension().and_then(|s| s.to_str()) == Some("md") {
            path.clone()
        } else {
            continue;
        };
        if !skill_md.is_file() {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&skill_md) else {
            continue;
        };
        let default_name = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "skill".to_string());
        let (name, description, user_invocable) = parse_skill_frontmatter(&raw, &default_name);
        if !user_invocable {
            continue;
        }
        out.push(SkillSummary {
            name,
            description,
            relative_path: guard.relative_display(&skill_md),
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn parse_skill_frontmatter(raw: &str, fallback_name: &str) -> (String, String, bool) {
    let mut name = fallback_name.to_string();
    let mut desc = String::new();
    let mut invocable = true;

    let trimmed = raw.trim_start();
    if let Some(rest) = trimmed.strip_prefix("---") {
        if let Some(end_idx) = rest.find("\n---") {
            let fm = &rest[..end_idx];
            for line in fm.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim();
                    let val = v.trim().trim_matches(['"', '\'']);
                    match key {
                        "name" if !val.is_empty() => name = val.to_string(),
                        "description" if !val.is_empty() => desc = val.to_string(),
                        "user-invocable" | "userInvocable" if val.eq_ignore_ascii_case("false") => {
                            invocable = false
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    if desc.is_empty() {
        desc = raw
            .lines()
            .find(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with("---") && !t.starts_with('#')
            })
            .unwrap_or("")
            .trim()
            .to_string();
    }
    (name, desc, invocable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use vcoder_fs::write_file_confined;

    #[test]
    fn glob_grep_and_snapshot_work_end_to_end() {
        let ws = TempDir::new().unwrap();
        let guard = WorkspaceGuard::new(ws.path()).unwrap();

        write_file_confined(&guard, "VCODER.md", "# Rules\nAlways run tests.").unwrap();
        write_file_confined(
            &guard,
            ".vcoder/skills/deploy/SKILL.md",
            "---\nname: deploy-check\ndescription: Verify deployment readiness\n---\nSteps...",
        )
        .unwrap();
        write_file_confined(&guard, "src/lib.rs", "pub fn compute_answer() -> i32 { 42 }\n").unwrap();
        write_file_confined(&guard, "node_modules/pkg/index.js", "compute_answer()").unwrap();

        let files = glob_confined(&guard, "**/*.rs", None, 50).unwrap();
        assert_eq!(files, vec!["src/lib.rs"]);

        let grep_out = grep_confined(
            &guard,
            &GrepOptions {
                pattern: "compute_answer".to_string(),
                subpath: None,
                file_glob: Some("*.rs".to_string()),
                case_insensitive: false,
                mode: GrepOutputMode::Content,
                context_lines: 0,
                head_limit: 50,
            },
        )
        .unwrap();
        assert_eq!(grep_out, "src/lib.rs:1:pub fn compute_answer() -> i32 { 42 }");

        let snap = collect_workspace_snapshot(&guard, &WorkspaceSnapshotParams::default()).unwrap();
        assert!(snap.vcoder_md.unwrap().contains("Always run tests."));
        assert_eq!(snap.skills.len(), 1);
        assert_eq!(snap.skills[0].name, "deploy-check");
    }
}
