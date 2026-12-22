use super::history_edit::{
    compute_reverse_search_matches, EditorSnapshot, KillRing, LastEditKind, ReverseSearchState,
    UndoHistory,
};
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
    undo: UndoHistory,
    kill_ring: KillRing,
    reverse_search: Option<ReverseSearchState>,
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
            undo: UndoHistory::default(),
            kill_ring: KillRing::default(),
            reverse_search: None,
        }
    }

    fn snapshot(&self) -> EditorSnapshot {
        EditorSnapshot {
            buf: self.buf.clone(),
            cursor_byte: self.cursor_byte,
            pastes: self.pastes.clone(),
            next_paste_id: self.next_paste_id,
        }
    }

    fn restore(&mut self, snap: EditorSnapshot) {
        self.buf = snap.buf;
        self.cursor_byte = snap.cursor_byte.min(self.buf.len());
        self.pastes = snap.pastes;
        self.next_paste_id = snap.next_paste_id;
        self.history_idx = None;
        self.completions.clear();
        self.completion_idx = 0;
        self.kill_ring.last_yank = None;
    }

    fn record_undo(&mut self, kind: LastEditKind) {
        let snap = self.snapshot();
        self.undo.record_before_edit(kind, snap);
    }

    fn break_edit_group(&mut self) {
        self.undo.last_edit = LastEditKind::None;
        self.kill_ring.last_yank = None;
    }

    fn expand_slice(&self, start: usize, end: usize) -> String {
        let slice = &self.buf[start..end];
        if self.pastes.is_empty() || !slice.contains("[paste #") {
            return slice.to_string();
        }
        let mut out = String::with_capacity(slice.len());
        let mut pos = start;
        while pos < end {
            if let Some((m_end, id)) = self.parse_paste_marker_at(pos) {
                if m_end <= end {
                    if let Some((_, body)) = self.pastes.iter().find(|(pid, _)| *pid == id) {
                        out.push_str(body);
                        pos = m_end;
                        continue;
                    }
                }
            }
            if let Some(ch) = self.buf[pos..end].chars().next() {
                out.push(ch);
                pos += ch.len_utf8();
            } else {
                break;
            }
        }
        out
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
        self.reverse_search = None;
        self.break_edit_group();
    }

    /// Clear the prompt buffer while pushing a restorable snapshot onto the undo stack.
    pub fn clear_with_undo(&mut self) {
        if !self.buf.is_empty() {
            self.record_undo(LastEditKind::Other);
        }
        self.clear();
    }

    pub fn undo(&mut self) -> bool {
        self.reverse_search = None;
        let current = self.snapshot();
        let Some(prev) = self.undo.undo(current) else {
            return false;
        };
        self.restore(prev);
        true
    }

    pub fn redo(&mut self) -> bool {
        self.reverse_search = None;
        let current = self.snapshot();
        let Some(next) = self.undo.redo(current) else {
            return false;
        };
        self.restore(next);
        true
    }

    pub fn yank(&mut self) -> bool {
        let Some(entry) = self.kill_ring.latest().map(str::to_string) else {
            return false;
        };
        self.record_undo(LastEditKind::Other);
        let start = self.cursor_byte;
        self.buf.insert_str(start, &entry);
        self.cursor_byte = start + entry.len();
        self.history_idx = None;
        self.kill_ring.last_yank = Some((start, entry.len(), 0));
        true
    }

    pub fn yank_pop(&mut self) -> bool {
        if self.kill_ring.len() < 2 {
            return false;
        }
        let Some((start, prev_len, prev_offset)) = self.kill_ring.last_yank else {
            return false;
        };
        let end = start.saturating_add(prev_len);
        if end > self.buf.len() || self.cursor_byte != end {
            return false;
        }
        let next_offset = (prev_offset + 1) % self.kill_ring.len();
        let Some(next_text) = self
            .kill_ring
            .get_from_back(next_offset)
            .map(str::to_string)
        else {
            return false;
        };
        self.record_undo(LastEditKind::Other);
        self.buf.replace_range(start..end, &next_text);
        self.cursor_byte = start + next_text.len();
        self.kill_ring.last_yank = Some((start, next_text.len(), next_offset));
        true
    }

    pub fn in_reverse_search(&self) -> bool {
        self.reverse_search.is_some()
    }

    pub fn start_or_next_reverse_search(&mut self) {
        self.completions.clear();
        self.completion_idx = 0;
        if let Some(rs) = self.reverse_search.as_mut() {
            if !rs.matches.is_empty() {
                rs.match_pos = (rs.match_pos + 1) % rs.matches.len();
                let entry = self.history[rs.matches[rs.match_pos]].clone();
                self.buf = entry;
                self.cursor_byte = self.buf.len();
            }
            return;
        }
        let pre_draft = self.snapshot();
        let matches = compute_reverse_search_matches(&self.history, "");
        if let Some(&idx) = matches.first() {
            self.buf = self.history[idx].clone();
            self.cursor_byte = self.buf.len();
        }
        self.reverse_search = Some(ReverseSearchState {
            query: String::new(),
            pre_draft,
            matches,
            match_pos: 0,
        });
    }

    pub fn reverse_search_push_char(&mut self, ch: char) {
        let Some(rs) = self.reverse_search.as_mut() else {
            return;
        };
        rs.query.push(ch);
        rs.matches = compute_reverse_search_matches(&self.history, &rs.query);
        rs.match_pos = 0;
        if let Some(&idx) = rs.matches.first() {
            self.buf = self.history[idx].clone();
            self.cursor_byte = self.buf.len();
        }
    }

    pub fn reverse_search_backspace(&mut self) {
        let Some(rs) = self.reverse_search.as_mut() else {
            return;
        };
        rs.query.pop();
        rs.matches = compute_reverse_search_matches(&self.history, &rs.query);
        rs.match_pos = 0;
        if let Some(&idx) = rs.matches.first() {
            self.buf = self.history[idx].clone();
            self.cursor_byte = self.buf.len();
        }
    }

    pub fn accept_reverse_search(&mut self) {
        if let Some(rs) = self.reverse_search.take() {
            let snap = rs.pre_draft;
            self.undo.record_before_edit(LastEditKind::Other, snap);
            self.pastes.clear();
            self.next_paste_id = 1;
            self.cursor_byte = self.buf.len();
            self.history_idx = None;
            self.kill_ring.last_yank = None;
        }
    }

    pub fn cancel_reverse_search(&mut self) -> bool {
        let Some(rs) = self.reverse_search.take() else {
            return false;
        };
        self.restore(rs.pre_draft);
        true
    }

    pub fn reverse_search_line(&self) -> Option<String> {
        let rs = self.reverse_search.as_ref()?;
        let status = if rs.matches.is_empty() {
            "no match".to_string()
        } else {
            format!("{}/{}", rs.match_pos + 1, rs.matches.len())
        };
        Some(format!(
            "(reverse-i-search `{}` [{status}]): Esc cancel · Ctrl+R older · Enter accept",
            rs.query
        ))
    }

    pub fn insert_char(&mut self, ch: char) {
        self.record_undo(LastEditKind::InsertChar);
        self.kill_ring.last_yank = None;
        self.buf.insert(self.cursor_byte, ch);
        self.cursor_byte += ch.len_utf8();
        self.history_idx = None;
    }

    pub fn insert_str(&mut self, s: &str) {
        self.record_undo(LastEditKind::Other);
        self.kill_ring.last_yank = None;
        let normalized = s.replace("\r\n", "\n").replace('\r', "\n");
        self.buf.insert_str(self.cursor_byte, &normalized);
        self.cursor_byte += normalized.len();
        self.history_idx = None;
    }

    /// Insert pasted text, collapsing large multi-line or long single-line pastes into an atomic
    /// `[paste #N +L lines]` / `[paste #N C chars]` marker while retaining the full payload for
    /// lossless expansion on submit (`expand_pastes`).
    pub fn insert_pasted(&mut self, s: &str) {
        self.record_undo(LastEditKind::Other);
        self.kill_ring.last_yank = None;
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
        self.record_undo(LastEditKind::Delete);
        self.kill_ring.last_yank = None;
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
        self.record_undo(LastEditKind::Delete);
        self.kill_ring.last_yank = None;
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
        let coalesce = self.undo.last_edit == LastEditKind::Kill;
        self.record_undo(LastEditKind::Kill);
        if let Some(start) = self.paste_marker_ending_at(self.cursor_byte) {
            let killed = self.expand_slice(start, self.cursor_byte);
            self.kill_ring.push(killed, coalesce, true);
            self.buf.drain(start..self.cursor_byte);
            self.cursor_byte = start;
            self.prune_orphan_pastes();
            self.history_idx = None;
            return;
        }
        let target = self.prev_word_boundary(self.cursor_byte);
        let killed = self.expand_slice(target, self.cursor_byte);
        self.kill_ring.push(killed, coalesce, true);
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
            let coalesce = self.undo.last_edit == LastEditKind::Kill;
            self.record_undo(LastEditKind::Kill);
            let killed = self.expand_slice(line_start, self.cursor_byte);
            self.kill_ring.push(killed, coalesce, true);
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
            let coalesce = self.undo.last_edit == LastEditKind::Kill;
            self.record_undo(LastEditKind::Kill);
            let killed = self.expand_slice(self.cursor_byte, line_end);
            self.kill_ring.push(killed, coalesce, false);
            self.buf.drain(self.cursor_byte..line_end);
            self.prune_orphan_pastes();
            self.history_idx = None;
        }
    }

    pub fn move_left(&mut self) {
        self.break_edit_group();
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
        self.break_edit_group();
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
        self.break_edit_group();
        self.cursor_byte = self.buf[..self.cursor_byte]
            .rfind('\n')
            .map(|i| i + 1)
            .unwrap_or(0);
    }

    pub fn move_line_end(&mut self) {
        self.break_edit_group();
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
        self.break_edit_group();
        self.cursor_byte = self.prev_word_boundary(self.cursor_byte);
        self.snap_cursor_out_of_paste(false);
    }

    pub fn move_word_right(&mut self) {
        self.break_edit_group();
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
                                label: format!(
                                    "{cmd:<16}  {}",
                                    crate::ui_text::description(cmd, desc)
                                ),
                            },
                        )
                    })
                })
                .collect();
            if !query.is_empty() {
                scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.insert.cmp(&b.1.insert)));
            }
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
    use std::collections::VecDeque;
    use std::io::{BufRead, BufReader, Read};

    const LINE_BUF_SHRINK_CAP: usize = 64 * 1024;
    const MAX_HISTORY_LINE_BYTES: usize = 256 * 1024;

    let Ok(file) = std::fs::File::open(path) else {
        return Vec::new();
    };
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut items: VecDeque<String> = VecDeque::with_capacity(MAX_HISTORY_ENTRIES.min(64));
    let mut raw_line = Vec::with_capacity(1024);

    loop {
        raw_line.clear();
        if raw_line.capacity() > LINE_BUF_SHRINK_CAP {
            raw_line.shrink_to(LINE_BUF_SHRINK_CAP);
        }
        let Ok(n) = reader
            .by_ref()
            .take((MAX_HISTORY_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut raw_line)
        else {
            break;
        };
        if n == 0 {
            break;
        }
        if raw_line.len() > MAX_HISTORY_LINE_BYTES && !raw_line.ends_with(b"\n") {
            // Drain the rest of the oversized line in bounded chunks without growing `raw_line`.
            loop {
                match reader.fill_buf() {
                    Ok([]) | Err(_) => break,
                    Ok(buf) => {
                        if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                            reader.consume(nl + 1);
                            break;
                        }
                        let len = buf.len();
                        reader.consume(len);
                    }
                }
            }
            continue;
        }
        if raw_line.len() > MAX_HISTORY_LINE_BYTES {
            continue;
        }
        let Ok(line) = std::str::from_utf8(&raw_line) else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let entry = if trimmed.starts_with('"') {
            match serde_json::from_str::<String>(trimmed) {
                Ok(parsed) => parsed,
                Err(_) => continue,
            }
        } else {
            trimmed.to_string()
        };
        if items.len() == MAX_HISTORY_ENTRIES {
            items.pop_front();
        }
        items.push_back(entry);
    }
    items.into_iter().collect()
}
