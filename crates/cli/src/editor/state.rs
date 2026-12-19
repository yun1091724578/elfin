use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};

pub(crate) const MAX_HISTORY_ENTRIES: usize = 500;
const MAX_COMPLETIONS: usize = 6;
const PASTE_FOLD_MIN_LINES: usize = 4;
const PASTE_FOLD_MIN_CHARS: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptOutcome {
    Submit(String),
    CyclePermissionMode,
    OpenFoldInspector,
    Interrupt,
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionItem {
    pub insert: String,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct EditorState {
    buf: String,
    cursor_byte: usize,
    history: Vec<String>,
    history_idx: Option<usize>,
    draft_before_history: String,
    completions: Vec<CompletionItem>,
    completion_idx: usize,
    pastes: Vec<(usize, String)>,
    next_paste_id: usize,
}

impl EditorState {
    pub fn new(history: Vec<String>) -> Self {
        Self {
            buf: String::new(),
            cursor_byte: 0,
            history,
            history_idx: None,
            draft_before_history: String::new(),
            completions: Vec::new(),
            completion_idx: 0,
            pastes: Vec::new(),
            next_paste_id: 1,
        }
    }

    pub fn text(&self) -> &str {
        &self.buf
    }

    pub fn cursor_byte(&self) -> usize {
        self.cursor_byte
    }

    pub fn completions(&self) -> &[CompletionItem] {
        &self.completions
    }

    pub fn completion_idx(&self) -> usize {
        self.completion_idx
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.cursor_byte = 0;
        self.history_idx = None;
        self.draft_before_history.clear();
        self.completions.clear();
        self.completion_idx = 0;
        self.pastes.clear();
        self.next_paste_id = 1;
    }

    pub fn insert_char(&mut self, ch: char) {
        self.buf.insert(self.cursor_byte, ch);
        self.cursor_byte += ch.len_utf8();
        self.history_idx = None;
    }

    pub fn insert_str(&mut self, s: &str) {
        let normalized = s.replace("\r\n", "\n").replace('\r', "\n");
        self.buf.insert_str(self.cursor_byte, &normalized);
        self.cursor_byte += normalized.len();
        self.history_idx = None;
    }

    /// Insert pasted text, collapsing large multi-line or long single-line pastes into an atomic
    /// `[paste #N +L lines]` / `[paste #N C chars]` marker while retaining the full payload for
    /// lossless expansion on submit (`expand_pastes`).
    pub fn insert_pasted(&mut self, s: &str) {
        let normalized = s.replace("\r\n", "\n").replace('\r', "\n");
        let line_count = normalized.split('\n').count();
        let char_count = normalized.chars().count();
        if line_count >= PASTE_FOLD_MIN_LINES || char_count >= PASTE_FOLD_MIN_CHARS {
            let id = self.next_paste_id;
            self.next_paste_id = self.next_paste_id.saturating_add(1);
            let marker = if line_count >= PASTE_FOLD_MIN_LINES {
                format!("[paste #{id} +{line_count} lines]")
            } else {
                format!("[paste #{id} {char_count} chars]")
            };
            self.pastes.push((id, normalized));
            self.buf.insert_str(self.cursor_byte, &marker);
            self.cursor_byte += marker.len();
            self.history_idx = None;
        } else {
            self.buf.insert_str(self.cursor_byte, &normalized);
            self.cursor_byte += normalized.len();
            self.history_idx = None;
        }
    }

    /// Expand all active `[paste #N ...]` markers back to their original pasted content.
    pub fn expand_pastes(&self) -> String {
        if self.pastes.is_empty() || !self.buf.contains("[paste #") {
            return self.buf.clone();
        }
        let mut out = String::with_capacity(self.buf.len());
        let mut pos = 0usize;
        while pos < self.buf.len() {
            if let Some((end, id)) = self.parse_paste_marker_at(pos) {
                if let Some((_, body)) = self.pastes.iter().find(|(pid, _)| *pid == id) {
                    out.push_str(body);
                    pos = end;
                    continue;
                }
            }
            if let Some(ch) = self.buf[pos..].chars().next() {
                out.push(ch);
                pos += ch.len_utf8();
            } else {
                break;
            }
        }
        out
    }

    fn parse_paste_marker_at(&self, start: usize) -> Option<(usize, usize)> {
        let rest = self.buf.get(start..)?.strip_prefix("[paste #")?;
        let close = rest.find(']')?;
        let inside = &rest[..close];
        let id_str = inside.split(' ').next()?;
        let id: usize = id_str.parse().ok()?;
        if !self.pastes.iter().any(|(pid, _)| *pid == id) {
            return None;
        }
        Some((start + "[paste #".len() + close + 1, id))
    }

    fn paste_marker_ending_at(&self, end: usize) -> Option<usize> {
        if self.pastes.is_empty() || end == 0 || !self.buf[..end].ends_with(']') {
            return None;
        }
        let open = self.buf[..end].rfind("[paste #")?;
        let (parsed_end, _) = self.parse_paste_marker_at(open)?;
        (parsed_end == end).then_some(open)
    }

    fn paste_marker_containing(&self, pos: usize) -> Option<(usize, usize)> {
        if self.pastes.is_empty() || pos == 0 || pos >= self.buf.len() {
            return None;
        }
        for (open, _) in self.buf.match_indices("[paste #") {
            if open >= pos {
                break;
            }
            if let Some((end, _)) = self.parse_paste_marker_at(open) {
                if pos < end {
                    return Some((open, end));
                }
            }
        }
        None
    }

    fn snap_cursor_out_of_paste(&mut self, prefer_right: bool) {
        if let Some((start, end)) = self.paste_marker_containing(self.cursor_byte) {
            self.cursor_byte = if prefer_right { end } else { start };
        }
    }

    pub fn insert_newline(&mut self) {
        self.insert_char('\n');
    }

    fn prune_orphan_pastes(&mut self) {
        if self.pastes.is_empty() {
            return;
        }
        let buf = &self.buf;
        self.pastes.retain(|(id, _)| {
            let prefix = format!("[paste #{id} ");
            buf.contains(&prefix)
        });
    }

    pub fn backspace(&mut self) {
        if self.cursor_byte == 0 {
            return;
        }
        if let Some(start) = self.paste_marker_ending_at(self.cursor_byte) {
            self.buf.drain(start..self.cursor_byte);
            self.cursor_byte = start;
            self.prune_orphan_pastes();
            self.history_idx = None;
            return;
        }
        if let Some((prev_idx, _)) = self.buf[..self.cursor_byte].char_indices().next_back() {
            self.buf.drain(prev_idx..self.cursor_byte);
            self.cursor_byte = prev_idx;
            self.prune_orphan_pastes();
            self.history_idx = None;
        }
    }

    pub fn delete_forward(&mut self) {
        if self.cursor_byte >= self.buf.len() {
            return;
        }
        if let Some((end, _)) = self.parse_paste_marker_at(self.cursor_byte) {
            self.buf.drain(self.cursor_byte..end);
            self.prune_orphan_pastes();
            self.history_idx = None;
            return;
        }
        if let Some(ch) = self.buf[self.cursor_byte..].chars().next() {
            self.buf
                .drain(self.cursor_byte..self.cursor_byte + ch.len_utf8());
            self.prune_orphan_pastes();
            self.history_idx = None;
        }
    }

    pub fn delete_word_backward(&mut self) {
        if self.cursor_byte == 0 {
            return;
        }
        if let Some(start) = self.paste_marker_ending_at(self.cursor_byte) {
            self.buf.drain(start..self.cursor_byte);
            self.cursor_byte = start;
            self.prune_orphan_pastes();
            self.history_idx = None;
            return;
        }
        let target = self.prev_word_boundary(self.cursor_byte);
        self.buf.drain(target..self.cursor_byte);
        self.cursor_byte = target;
        self.prune_orphan_pastes();
        self.history_idx = None;
    }

    pub fn clear_to_line_start(&mut self) {
        if self.cursor_byte == 0 {
            return;
        }
        let line_start = self.buf[..self.cursor_byte]
            .rfind('\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        if line_start < self.cursor_byte {
            self.buf.drain(line_start..self.cursor_byte);
            self.cursor_byte = line_start;
            self.prune_orphan_pastes();
            self.history_idx = None;
        }
    }

    pub fn kill_to_line_end(&mut self) {
        let line_end = self.buf[self.cursor_byte..]
            .find('\n')
            .map(|i| self.cursor_byte + i)
            .unwrap_or(self.buf.len());
        if line_end > self.cursor_byte {
            self.buf.drain(self.cursor_byte..line_end);
            self.prune_orphan_pastes();
            self.history_idx = None;
        }
    }

    pub fn move_left(&mut self) {
        if self.cursor_byte == 0 {
            return;
        }
        if let Some(start) = self.paste_marker_ending_at(self.cursor_byte) {
            self.cursor_byte = start;
            return;
        }
        if let Some((prev_idx, _)) = self.buf[..self.cursor_byte].char_indices().next_back() {
            self.cursor_byte = prev_idx;
        }
    }

    pub fn move_right(&mut self) {
        if self.cursor_byte >= self.buf.len() {
            return;
        }
        if let Some((end, _)) = self.parse_paste_marker_at(self.cursor_byte) {
            self.cursor_byte = end;
            return;
        }
        if let Some(ch) = self.buf[self.cursor_byte..].chars().next() {
            self.cursor_byte += ch.len_utf8();
        }
    }

    pub fn move_line_start(&mut self) {
        self.cursor_byte = self.buf[..self.cursor_byte]
            .rfind('\n')
            .map(|i| i + 1)
            .unwrap_or(0);
    }

    pub fn move_line_end(&mut self) {
        self.cursor_byte = self.buf[self.cursor_byte..]
            .find('\n')
            .map(|i| self.cursor_byte + i)
            .unwrap_or(self.buf.len());
    }

    /// Move cursor to the previous logical line if one exists, preserving char column.
    pub fn move_line_up(&mut self) -> bool {
        let Some(cur_line_nl) = self.buf[..self.cursor_byte].rfind('\n') else {
            return false;
        };
        let col_chars = self.buf[cur_line_nl + 1..self.cursor_byte].chars().count();
        let prev_line_start = self.buf[..cur_line_nl]
            .rfind('\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        let prev_line = &self.buf[prev_line_start..cur_line_nl];
        let byte_off = prev_line
            .char_indices()
            .nth(col_chars)
            .map(|(i, _)| i)
            .unwrap_or(prev_line.len());
        self.cursor_byte = prev_line_start + byte_off;
        self.snap_cursor_out_of_paste(false);
        true
    }

    /// Move cursor to the next logical line if one exists, preserving char column.
    pub fn move_line_down(&mut self) -> bool {
        let Some(rel_nl) = self.buf[self.cursor_byte..].find('\n') else {
            return false;
        };
        let cur_line_start = self.buf[..self.cursor_byte]
            .rfind('\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        let col_chars = self.buf[cur_line_start..self.cursor_byte].chars().count();
        let next_line_start = self.cursor_byte + rel_nl + 1;
        let next_line_end = self.buf[next_line_start..]
            .find('\n')
            .map(|i| next_line_start + i)
            .unwrap_or(self.buf.len());
        let next_line = &self.buf[next_line_start..next_line_end];
        let byte_off = next_line
            .char_indices()
            .nth(col_chars)
            .map(|(i, _)| i)
            .unwrap_or(next_line.len());
        self.cursor_byte = next_line_start + byte_off;
        self.snap_cursor_out_of_paste(false);
        true
    }

    pub fn move_word_left(&mut self) {
        self.cursor_byte = self.prev_word_boundary(self.cursor_byte);
        self.snap_cursor_out_of_paste(false);
    }

    pub fn move_word_right(&mut self) {
        self.cursor_byte = self.next_word_boundary(self.cursor_byte);
        self.snap_cursor_out_of_paste(true);
    }

    fn prev_word_boundary(&self, from: usize) -> usize {
        let mut idx = from;
        while idx > 0 {
            let Some((prev, ch)) = self.buf[..idx].char_indices().next_back() else {
                break;
            };
            if !ch.is_whitespace() {
                break;
            }
            idx = prev;
        }
        while idx > 0 {
            let Some((prev, ch)) = self.buf[..idx].char_indices().next_back() else {
                break;
            };
            if ch.is_whitespace() {
                break;
            }
            idx = prev;
        }
        idx
    }

    fn next_word_boundary(&self, from: usize) -> usize {
        let mut idx = from;
        while idx < self.buf.len() {
            let Some(ch) = self.buf[idx..].chars().next() else {
                break;
            };
            if !ch.is_whitespace() {
                break;
            }
            idx += ch.len_utf8();
        }
        while idx < self.buf.len() {
            let Some(ch) = self.buf[idx..].chars().next() else {
                break;
            };
            if ch.is_whitespace() {
                break;
            }
            idx += ch.len_utf8();
        }
        idx
    }

    pub fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        match self.history_idx {
            None => {
                self.draft_before_history = self.buf.clone();
                let idx = self.history.len() - 1;
                self.history_idx = Some(idx);
                self.buf = self.history[idx].clone();
                self.cursor_byte = self.buf.len();
            }
            Some(0) => {}
            Some(idx) => {
                let next = idx - 1;
                self.history_idx = Some(next);
                self.buf = self.history[next].clone();
                self.cursor_byte = self.buf.len();
            }
        }
    }

    pub fn history_next(&mut self) {
        let Some(idx) = self.history_idx else {
            return;
        };
        if idx + 1 < self.history.len() {
            let next = idx + 1;
            self.history_idx = Some(next);
            self.buf = self.history[next].clone();
            self.cursor_byte = self.buf.len();
        } else {
            self.history_idx = None;
            self.buf = std::mem::take(&mut self.draft_before_history);
            self.cursor_byte = self.buf.len();
        }
    }

    pub fn next_completion(&mut self) {
        if !self.completions.is_empty() {
            self.completion_idx = (self.completion_idx + 1) % self.completions.len();
        }
    }

    pub fn prev_completion(&mut self) {
        if !self.completions.is_empty() {
            self.completion_idx = if self.completion_idx == 0 {
                self.completions.len() - 1
            } else {
                self.completion_idx - 1
            };
        }
    }

    pub fn close_completions(&mut self) {
        self.completions.clear();
        self.completion_idx = 0;
    }

    pub fn update_completions(&mut self, slash_cmds: &[(&str, &str)], workspace_files: &[String]) {
        self.completions.clear();
        self.completion_idx = 0;

        if self.buf.starts_with('/') && !self.buf.contains('\n') {
            let query = &self.buf[1..];
            let mut scored: Vec<(usize, CompletionItem)> = slash_cmds
                .iter()
                .filter_map(|&(cmd, desc)| {
                    let body = cmd.strip_prefix('/').unwrap_or(cmd);
                    if query.contains(' ') && !body.starts_with(query) {
                        return None;
                    }
                    fuzzy_score(query, body).map(|score| {
                        (
                            score,
                            CompletionItem {
                                insert: cmd.to_string(),
                                label: format!("{cmd:<20} {desc}"),
                            },
                        )
                    })
                })
                .collect();
            scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.insert.cmp(&b.1.insert)));
            self.completions = scored
                .into_iter()
                .take(MAX_COMPLETIONS)
                .map(|(_, item)| item)
                .collect();
            return;
        }

        if let Some((start, query)) = active_at_token(&self.buf, self.cursor_byte) {
            let _ = start;
            let mut scored: Vec<(usize, CompletionItem)> = workspace_files
                .iter()
                .filter_map(|path| {
                    fuzzy_score(query, path).map(|score| {
                        (
                            score,
                            CompletionItem {
                                insert: format!("@{path} "),
                                label: path.clone(),
                            },
                        )
                    })
                })
                .collect();
            scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.label.cmp(&b.1.label)));
            self.completions = scored
                .into_iter()
                .take(MAX_COMPLETIONS)
                .map(|(_, item)| item)
                .collect();
        }
    }

    pub fn accept_completion(&mut self) -> bool {
        let Some(item) = self.completions.get(self.completion_idx).cloned() else {
            return false;
        };
        if self.buf.starts_with('/') && !self.buf.contains('\n') {
            self.buf = item.insert;
            self.cursor_byte = self.buf.len();
            self.close_completions();
            return true;
        }
        if let Some((start, _)) = active_at_token(&self.buf, self.cursor_byte) {
            self.buf
                .replace_range(start..self.cursor_byte, &item.insert);
            self.cursor_byte = start + item.insert.len();
            self.close_completions();
            return true;
        }
        false
    }
}

pub(crate) fn active_at_token(buf: &str, cursor_byte: usize) -> Option<(usize, &str)> {
    let before = &buf[..cursor_byte];
    let token_start = before
        .char_indices()
        .rev()
        .find(|&(_, c)| c.is_whitespace())
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(0);
    let token = &before[token_start..];
    token.strip_prefix('@').map(|q| (token_start, q))
}

fn fuzzy_score(query: &str, candidate: &str) -> Option<usize> {
    if query.is_empty() {
        return Some(100);
    }
    let q = query.to_ascii_lowercase();
    let c = candidate.to_ascii_lowercase();
    if c.starts_with(&q) {
        return Some(10_000usize.saturating_sub(c.len()));
    }
    if let Some(pos) = c.find(&q) {
        return Some(5_000usize.saturating_sub(pos * 10 + c.len()));
    }
    let mut q_chars = q.chars().peekable();
    for (idx, ch) in c.char_indices() {
        if q_chars.peek() == Some(&ch) {
            q_chars.next();
            if q_chars.peek().is_none() {
                return Some(1_000usize.saturating_sub(idx));
            }
        }
    }
    None
}

pub fn default_history_path() -> Option<PathBuf> {
    elfin_fs::user_home_dir()
        .filter(|p| p.is_absolute())
        .map(|home| home.join(".elfin").join("history"))
}

pub fn load_history_sync(path: &Path) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut items: Vec<String> = raw
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            if trimmed.starts_with('"') {
                serde_json::from_str::<String>(trimmed).ok()
            } else {
                Some(trimmed.to_string())
            }
        })
        .collect();
    if items.len() > MAX_HISTORY_ENTRIES {
        let drop_n = items.len() - MAX_HISTORY_ENTRIES;
        items.drain(..drop_n);
    }
    items
}

pub fn should_record_history(entry: &str) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut parts = trimmed.split_whitespace();
    let Some(cmd) = parts.next() else {
        return false;
    };
    let Some(sub) = parts.next() else {
        return true;
    };
    let cmd_lower = cmd.to_ascii_lowercase();
    let sub_lower = sub.to_ascii_lowercase();
    !(matches!(cmd_lower.as_str(), "/settings" | "/config")
        && matches!(sub_lower.as_str(), "api_key" | "apikey" | "key"))
}

pub fn append_history_sync(path: &Path, entry: &str) {
    if !should_record_history(entry) {
        return;
    }
    let scrubbed = elfin_ir::redact_secrets_in_text(entry.trim());
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = elfin_fs::create_private_dir_all(parent);
    }
    if let Ok(encoded) = serde_json::to_string(&scrubbed) {
        if let Ok(mut file) = elfin_fs::open_private_append(path) {
            let _ = writeln!(file, "{encoded}");
        }
    }
}

pub fn scan_workspace_files_sync(root: &Path, max_files: usize) -> Vec<String> {
    scan_workspace_files_cancellable(root, max_files, &corin::core::CancelToken::new())
}

pub fn scan_workspace_files_cancellable(
    root: &Path,
    max_files: usize,
    cancel: &corin::core::CancelToken,
) -> Vec<String> {
    let mut files = Vec::new();
    let mut queue = VecDeque::new();
    queue.push_back(root.to_path_buf());
    while let Some(dir) = queue.pop_front() {
        if cancel.is_cancelled() {
            return files;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<(PathBuf, std::fs::FileType)> = entries
            .filter_map(|e| {
                let entry = e.ok()?;
                let ft = entry.file_type().ok()?;
                Some((entry.path(), ft))
            })
            .collect();
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (path, ft) in children {
            if ft.is_symlink() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if ft.is_dir() {
                if matches!(
                    name,
                    ".git"
                        | "target"
                        | "node_modules"
                        | "__pycache__"
                        | ".venv"
                        | ".pytest_cache"
                        | "dist"
                        | "build"
                ) {
                    continue;
                }
                queue.push_back(path);
            } else if let Ok(rel) = path.strip_prefix(root) {
                let norm = rel.to_string_lossy().replace('\\', "/");
                files.push(norm);
                if files.len() >= max_files {
                    return files;
                }
            }
        }
    }
    files
}

fn is_wide_char(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x1100..=0x115F
            | 0x2E80..=0x303E
            | 0x3041..=0x33FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xA960..=0xA97C
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6B
            | 0xFF01..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1FAFF
            | 0x20000..=0x3FFFD
    )
}

fn is_dangerous_unicode_format(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x061C              // Arabic Letter Mark
            | 0x200E..=0x200F // LRM, RLM
            | 0x202A..=0x202E // Bidi embeddings & overrides (Trojan Source)
            | 0x2066..=0x2069 // Bidi isolates
            | 0xE0000..=0xE007F // Unicode Tag characters
    )
}

pub fn char_display_width(c: char) -> usize {
    if c.is_control() || is_dangerous_unicode_format(c) {
        0
    } else if is_wide_char(c) {
        2
    } else {
        1
    }
}

pub fn display_width(s: &str) -> usize {
    s.chars().map(char_display_width).sum()
}

pub fn mask_sensitive_input(text: &str, cursor_byte: usize) -> (String, usize) {
    let clamped_cursor = cursor_byte.min(text.len());
    let first_line_end = text.find('\n').unwrap_or(text.len());
    let first_line = &text[..first_line_end];

    let mut pos = first_line
        .find(|c: char| !matches!(c, ' ' | '\t'))
        .unwrap_or(first_line.len());
    let after_lead = &first_line[pos..];
    let cmd_len = after_lead.find([' ', '\t']).unwrap_or(after_lead.len());
    let cmd = &after_lead[..cmd_len];
    if !(cmd.eq_ignore_ascii_case("/settings") || cmd.eq_ignore_ascii_case("/config")) {
        return (text.to_string(), clamped_cursor);
    }
    pos += cmd_len;

    let ws1_len = first_line[pos..]
        .find(|c: char| !matches!(c, ' ' | '\t'))
        .unwrap_or(first_line.len() - pos);
    if ws1_len == 0 {
        return (text.to_string(), clamped_cursor);
    }
    pos += ws1_len;

    let sub_len = first_line[pos..]
        .find([' ', '\t'])
        .unwrap_or(first_line.len() - pos);
    let sub = &first_line[pos..pos + sub_len];
    if !(sub.eq_ignore_ascii_case("api_key")
        || sub.eq_ignore_ascii_case("apikey")
        || sub.eq_ignore_ascii_case("key"))
    {
        return (text.to_string(), clamped_cursor);
    }
    pos += sub_len;

    let ws2_len = first_line[pos..]
        .find(|c: char| !matches!(c, ' ' | '\t'))
        .unwrap_or(first_line.len() - pos);
    if ws2_len == 0 {
        return (text.to_string(), clamped_cursor);
    }
    let secret_start = pos + ws2_len;
    if secret_start >= text.len() || text[secret_start..].starts_with("${") {
        return (text.to_string(), clamped_cursor);
    }

    let mut out = String::with_capacity(text.len());
    let mut masked_cursor = None;
    for (idx, ch) in text.char_indices() {
        if idx == clamped_cursor {
            masked_cursor = Some(out.len());
        }
        if idx >= secret_start && ch != '\n' {
            out.push('*');
        } else {
            out.push(ch);
        }
    }
    let final_cursor = masked_cursor.unwrap_or(out.len());
    (out, final_cursor)
}

pub fn sanitize_terminal_text(input: &str) -> String {
    let needs_sanitize = input.chars().any(|c| {
        c == '\x1b'
            || c == '\r'
            || c == '\x7f'
            || is_dangerous_unicode_format(c)
            || (c.is_control() && !matches!(c, '\n' | '\t'))
    });
    if !needs_sanitize {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
                out.push('\n');
            }
            continue;
        }
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for esc in chars.by_ref() {
                        if ('\x40'..='\x7e').contains(&esc) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    chars.next();
                    while let Some(osc) = chars.next() {
                        if osc == '\x07' || osc == '\u{9c}' {
                            break;
                        }
                        if osc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if c == '\u{9b}' {
            for esc in chars.by_ref() {
                if ('\x40'..='\x7e').contains(&esc) {
                    break;
                }
            }
            continue;
        }
        if matches!(c, '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}') {
            while let Some(osc) = chars.next() {
                if osc == '\x07' || osc == '\u{9c}' {
                    break;
                }
                if osc == '\x1b' && chars.peek() == Some(&'\\') {
                    chars.next();
                    break;
                }
            }
            continue;
        }
        if (c.is_control() && !matches!(c, '\n' | '\t'))
            || c == '\x7f'
            || is_dangerous_unicode_format(c)
        {
            continue;
        }
        out.push(c);
    }
    out
}
