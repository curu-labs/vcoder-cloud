//! Per-session, turn-indexed pre-write file history checkpoints (`fileHistory/index.ts` parity)
//! enabling atomic `/rewind` restoration of workspace files modified or created by the agent.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::{FsToolError, SessionFileStateTracker, WorkspaceGuard};

pub const MAX_SNAPSHOTS_PER_SESSION: usize = 100;

#[derive(Debug, Clone)]
enum FilePreImage {
    Existed(Vec<u8>),
    DidNotExist,
}

#[derive(Debug, Clone)]
struct TurnFileSnapshot {
    turn_id: String,
    /// Captures the state of each touched file BEFORE its first mutation in `turn_id`.
    pre_images: HashMap<PathBuf, FilePreImage>,
}

#[derive(Debug, Clone, Default)]
pub struct RewindReport {
    pub restored_files: Vec<String>,
    pub deleted_new_files: Vec<String>,
    pub failed_files: Vec<(String, String)>,
}

#[derive(Default, Clone)]
pub struct SessionFileHistory {
    /// session_id -> ordered list of TurnFileSnapshots (oldest turn -> newest turn)
    inner: Arc<Mutex<HashMap<String, Vec<TurnFileSnapshot>>>>,
}

impl SessionFileHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the pre-mutation state of `canonical_target` before `Write` or `Edit` in `(session_id, turn_id)`.
    /// Only the FIRST mutation of a given file within a `turn_id` is recorded so rewinding that turn
    /// restores the exact pre-turn bytes (or deletes the file if the turn created it).
    pub fn record_before_mutation(&self, session_id: &str, turn_id: &str, canonical_target: &Path) {
        if session_id.is_empty() || turn_id.is_empty() {
            return;
        }
        let pre = if canonical_target.exists() {
            match fs::read(canonical_target) {
                Ok(bytes) => FilePreImage::Existed(bytes),
                Err(_) => return,
            }
        } else {
            FilePreImage::DidNotExist
        };

        let mut map = self.inner.lock().unwrap();
        let list = map.entry(session_id.to_string()).or_default();

        if let Some(existing_turn) = list.iter_mut().find(|s| s.turn_id == turn_id) {
            existing_turn
                .pre_images
                .entry(canonical_target.to_path_buf())
                .or_insert(pre);
            return;
        }

        let mut pre_images = HashMap::new();
        pre_images.insert(canonical_target.to_path_buf(), pre);
        list.push(TurnFileSnapshot {
            turn_id: turn_id.to_string(),
            pre_images,
        });
        if list.len() > MAX_SNAPSHOTS_PER_SESSION {
            list.remove(0);
        }
    }

    /// Rewinds workspace changes made in `from_turn_id` and any turns AFTER `from_turn_id`
    /// in reverse chronological order (newest turn undone first), syncing `SessionFileStateTracker`.
    pub fn rewind_from_turn(
        &self,
        guard: &WorkspaceGuard,
        tracker: Option<&SessionFileStateTracker>,
        session_id: &str,
        from_turn_id: &str,
    ) -> Result<RewindReport, FsToolError> {
        self.rewind_turns(guard, tracker, session_id, from_turn_id, &[])
    }

    /// Rewinds workspace changes across an explicit set of rewound `turn_ids` (or `from_turn_id`
    /// fallback when `turn_ids` is empty), collapsing each touched path to its earliest pre-image
    /// in the rewound range so multi-turn create-then-edit sequences restore atomically.
    pub fn rewind_turns(
        &self,
        guard: &WorkspaceGuard,
        tracker: Option<&SessionFileStateTracker>,
        session_id: &str,
        from_turn_id: &str,
        turn_ids: &[String],
    ) -> Result<RewindReport, FsToolError> {
        let turns_to_undo: Vec<TurnFileSnapshot> = {
            let mut map = self.inner.lock().unwrap();
            let Some(list) = map.get_mut(session_id) else {
                return Ok(RewindReport::default());
            };
            if list.is_empty() {
                return Ok(RewindReport::default());
            }
            let start_idx = if !turn_ids.is_empty() {
                match list
                    .iter()
                    .position(|s| turn_ids.iter().any(|tid| tid == &s.turn_id))
                {
                    Some(i) => i,
                    None => return Ok(RewindReport::default()),
                }
            } else if from_turn_id.is_empty() {
                list.len().saturating_sub(1)
            } else {
                match list.iter().position(|s| s.turn_id == from_turn_id) {
                    Some(i) => i,
                    None => return Ok(RewindReport::default()),
                }
            };
            list.drain(start_idx..).collect()
        };

        // Collapse oldest -> newest so each path keeps its pre-image BEFORE the earliest undone turn.
        let mut net_pre_images: HashMap<PathBuf, FilePreImage> = HashMap::new();
        for snap in turns_to_undo {
            for (path, pre) in snap.pre_images {
                net_pre_images.entry(path).or_insert(pre);
            }
        }

        let mut report = RewindReport::default();
        for (path, pre) in net_pre_images {
            let rel = guard.relative_display(&path);
            match pre {
                FilePreImage::Existed(orig_bytes) => {
                    if let Some(parent) = path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    match fs::write(&path, &orig_bytes) {
                        Ok(()) => {
                            if let Some(tr) = tracker {
                                tr.record_snapshot(session_id, &path, &orig_bytes, false);
                            }
                            report.restored_files.push(rel);
                        }
                        Err(e) => report.failed_files.push((rel, e.to_string())),
                    }
                }
                FilePreImage::DidNotExist => {
                    if path.exists() {
                        match fs::remove_file(&path) {
                            Ok(()) => {
                                if let Some(tr) = tracker {
                                    tr.evict_file(session_id, &path);
                                }
                                report.deleted_new_files.push(rel);
                            }
                            Err(e) => report.failed_files.push((rel, e.to_string())),
                        }
                    } else if let Some(tr) = tracker {
                        tr.evict_file(session_id, &path);
                    }
                }
            }
        }
        report.restored_files.sort();
        report.deleted_new_files.sort();
        report.failed_files.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(report)
    }
}
