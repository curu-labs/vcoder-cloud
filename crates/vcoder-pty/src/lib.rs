//! Stateful PTY manager with headless VTE screen-grid tracking so reconnecting
//! Web Bot or Desktop clients can instantly recover the live terminal screen.

use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use thiserror::Error;
use vcoder_protocol::PtySnapshotResult;
use vcoder_sandbox::build_scrubbed_env;
use vte::{Params, Parser, Perform};

#[derive(Debug, Error)]
pub enum PtyError {
    #[error("pty session not found: {0}")]
    NotFound(String),
    #[error("pty failure: {0}")]
    Backend(String),
}

/// Lightweight headless terminal screen buffer driven by `vte::Parser`.
pub struct ScreenGrid {
    rows: usize,
    cols: usize,
    cells: Vec<Vec<char>>,
    cursor_row: usize,
    cursor_col: usize,
}

impl ScreenGrid {
    pub fn new(rows: u16, cols: u16) -> Self {
        let r = rows.max(1) as usize;
        let c = cols.max(1) as usize;
        Self {
            rows: r,
            cols: c,
            cells: vec![vec![' '; c]; r],
            cursor_row: 0,
            cursor_col: 0,
        }
    }

    pub fn resize(&mut self, rows: u16, cols: u16) {
        let r = rows.max(1) as usize;
        let c = cols.max(1) as usize;
        let mut next = vec![vec![' '; c]; r];
        for (ri, row) in self.cells.iter().take(r).enumerate() {
            for (ci, &ch) in row.iter().take(c).enumerate() {
                next[ri][ci] = ch;
            }
        }
        self.rows = r;
        self.cols = c;
        self.cells = next;
        self.cursor_row = self.cursor_row.min(r - 1);
        self.cursor_col = self.cursor_col.min(c - 1);
    }

    pub fn render_text(&self) -> String {
        let mut lines: Vec<String> = self
            .cells
            .iter()
            .map(|row| row.iter().collect::<String>().trim_end().to_string())
            .collect();
        while lines.last().map(|l| l.is_empty()).unwrap_or(false) {
            lines.pop();
        }
        lines.join("\n")
    }

    fn newline(&mut self) {
        if self.cursor_row + 1 < self.rows {
            self.cursor_row += 1;
        } else {
            self.cells.remove(0);
            self.cells.push(vec![' '; self.cols]);
        }
    }
}

impl Perform for ScreenGrid {
    fn print(&mut self, c: char) {
        if self.cursor_col >= self.cols {
            self.cursor_col = 0;
            self.newline();
        }
        if self.cursor_row < self.rows && self.cursor_col < self.cols {
            self.cells[self.cursor_row][self.cursor_col] = c;
            self.cursor_col += 1;
        }
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            b'\n' => {
                self.newline();
            }
            b'\r' => {
                self.cursor_col = 0;
            }
            0x08 => {
                self.cursor_col = self.cursor_col.saturating_sub(1);
            }
            b'\t' => {
                let next_tab = ((self.cursor_col / 8) + 1) * 8;
                self.cursor_col = next_tab.min(self.cols - 1);
            }
            _ => {}
        }
    }

    fn csi_dispatch(&mut self, params: &Params, _intermediates: &[u8], _ignore: bool, action: char) {
        let first_param = params
            .iter()
            .next()
            .and_then(|s| s.first().copied())
            .unwrap_or(0) as usize;

        match action {
            'H' | 'f' => {
                let mut iter = params.iter();
                let r = iter
                    .next()
                    .and_then(|s| s.first().copied())
                    .unwrap_or(1)
                    .max(1) as usize;
                let c = iter
                    .next()
                    .and_then(|s| s.first().copied())
                    .unwrap_or(1)
                    .max(1) as usize;
                self.cursor_row = (r - 1).min(self.rows - 1);
                self.cursor_col = (c - 1).min(self.cols - 1);
            }
            'J' => {
                if first_param == 2 {
                    for row in &mut self.cells {
                        row.fill(' ');
                    }
                    self.cursor_row = 0;
                    self.cursor_col = 0;
                }
            }
            'K' => {
                if self.cursor_row < self.rows {
                    for c in self.cursor_col..self.cols {
                        self.cells[self.cursor_row][c] = ' ';
                    }
                }
            }
            'A' => {
                let n = first_param.max(1);
                self.cursor_row = self.cursor_row.saturating_sub(n);
            }
            'B' => {
                let n = first_param.max(1);
                self.cursor_row = (self.cursor_row + n).min(self.rows - 1);
            }
            'C' => {
                let n = first_param.max(1);
                self.cursor_col = (self.cursor_col + n).min(self.cols - 1);
            }
            'D' => {
                let n = first_param.max(1);
                self.cursor_col = self.cursor_col.saturating_sub(n);
            }
            _ => {}
        }
    }
}

struct PtySessionState {
    grid: ScreenGrid,
    parser: Parser,
    exited: bool,
}

struct ManagedPty {
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    state: Arc<Mutex<PtySessionState>>,
}

#[derive(Default, Clone)]
pub struct PtyManager {
    sessions: Arc<Mutex<HashMap<String, ManagedPty>>>,
}

impl PtyManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open<F>(
        &self,
        pty_id: &str,
        cwd: &Path,
        rows: u16,
        cols: u16,
        mut on_output: F,
    ) -> Result<(), PtyError>
    where
        F: FnMut(&str, &str) + Send + 'static,
    {
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: rows.max(1),
                cols: cols.max(1),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| PtyError::Backend(e.to_string()))?;

        #[cfg(not(target_os = "windows"))]
        let shell = "/bin/bash";
        #[cfg(target_os = "windows")]
        let shell = "cmd.exe";

        let mut cmd = CommandBuilder::new(shell);
        cmd.cwd(cwd);
        cmd.env_clear();
        for (k, v) in build_scrubbed_env() {
            cmd.env(k, v);
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| PtyError::Backend(e.to_string()))?;
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| PtyError::Backend(e.to_string()))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| PtyError::Backend(e.to_string()))?;

        let state = Arc::new(Mutex::new(PtySessionState {
            grid: ScreenGrid::new(rows, cols),
            parser: Parser::new(),
            exited: false,
        }));

        let state_reader = state.clone();
        let id_owned = pty_id.to_string();
        thread::spawn(move || {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        if let Ok(mut st) = state_reader.lock() {
                            st.exited = true;
                        }
                        break;
                    }
                    Ok(n) => {
                        if let Ok(mut st) = state_reader.lock() {
                            let PtySessionState {
                                ref mut grid,
                                ref mut parser,
                                ..
                            } = *st;
                            for &b in &buf[..n] {
                                parser.advance(grid, b);
                            }
                        }
                        let chunk = String::from_utf8_lossy(&buf[..n]);
                        on_output(&id_owned, &chunk);
                    }
                }
            }
        });

        let mut map = self.sessions.lock().unwrap();
        map.insert(
            pty_id.to_string(),
            ManagedPty {
                master: pair.master,
                writer,
                child,
                state,
            },
        );
        Ok(())
    }

    pub fn write_input(&self, pty_id: &str, data: &str) -> Result<(), PtyError> {
        let mut map = self.sessions.lock().unwrap();
        let sess = map
            .get_mut(pty_id)
            .ok_or_else(|| PtyError::NotFound(pty_id.to_string()))?;
        sess.writer
            .write_all(data.as_bytes())
            .and_then(|_| sess.writer.flush())
            .map_err(|e| PtyError::Backend(e.to_string()))
    }

    pub fn resize(&self, pty_id: &str, rows: u16, cols: u16) -> Result<(), PtyError> {
        let map = self.sessions.lock().unwrap();
        let sess = map
            .get(pty_id)
            .ok_or_else(|| PtyError::NotFound(pty_id.to_string()))?;
        sess.master
            .resize(PtySize {
                rows: rows.max(1),
                cols: cols.max(1),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| PtyError::Backend(e.to_string()))?;
        if let Ok(mut st) = sess.state.lock() {
            st.grid.resize(rows, cols);
        }
        Ok(())
    }

    pub fn snapshot(&self, pty_id: &str) -> Result<PtySnapshotResult, PtyError> {
        let mut map = self.sessions.lock().unwrap();
        let sess = map
            .get_mut(pty_id)
            .ok_or_else(|| PtyError::NotFound(pty_id.to_string()))?;
        let child_done = sess.child.try_wait().ok().flatten().is_some();
        let st = sess.state.lock().unwrap();
        Ok(PtySnapshotResult {
            pty_id: pty_id.to_string(),
            rows: st.grid.rows as u16,
            cols: st.grid.cols as u16,
            cursor_row: st.grid.cursor_row,
            cursor_col: st.grid.cursor_col,
            screen_text: st.grid.render_text(),
            exited: st.exited || child_done,
        })
    }

    pub fn close_all(&self) {
        for (_, mut session) in self.sessions.lock().unwrap().drain() {
            let _ = session.child.kill();
            let _ = session.child.wait();
        }
    }

    /// A control-plane switch must not terminate an interactive remote shell.
    pub fn has_live_sessions(&self) -> bool {
        self.sessions.lock().unwrap().values_mut().any(|session| {
            session.child.try_wait().ok().flatten().is_none()
        })
    }

    pub fn close(&self, pty_id: &str) -> Result<(), PtyError> {
        let mut map = self.sessions.lock().unwrap();
        if let Some(mut sess) = map.remove(pty_id) {
            let _ = sess.child.kill();
            Ok(())
        } else {
            Err(PtyError::NotFound(pty_id.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_grid_handles_ansi_cursor_and_clear() {
        let mut grid = ScreenGrid::new(10, 40);
        let mut parser = Parser::new();
        let stream = b"hello\r\n\x1b[32mworld\x1b[0m\x1b[1;7HVCoder";
        for &b in stream {
            parser.advance(&mut grid, b);
        }
        assert_eq!(grid.render_text(), "hello VCoder\nworld");
    }
}
