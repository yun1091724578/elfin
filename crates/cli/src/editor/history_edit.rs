//! Bounded Fish-style undo/redo snapshots, kill ring, and reverse incremental history search
//! helpers for [`super::state::EditorState`].

use std::collections::VecDeque;

pub(super) const MAX_UNDO_ENTRIES: usize = 1_000;
pub(super) const MAX_KILL_RING_ENTRIES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum LastEditKind {
    #[default]
    None,
    InsertChar,
    Delete,
    Kill,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EditorSnapshot {
    pub(super) buf: String,
    pub(super) cursor_byte: usize,
    pub(super) pastes: Vec<(usize, String)>,
    pub(super) next_paste_id: usize,
}

#[derive(Debug, Default, Clone)]
pub(super) struct UndoHistory {
    undo: VecDeque<EditorSnapshot>,
    redo: Vec<EditorSnapshot>,
    pub(super) last_edit: LastEditKind,
}

impl UndoHistory {
    pub(super) fn record_before_edit(&mut self, kind: LastEditKind, snap: EditorSnapshot) {
        let should_push = kind == LastEditKind::Other || kind != self.last_edit;
        if should_push {
            if self.undo.len() >= MAX_UNDO_ENTRIES {
                self.undo.pop_front();
            }
            self.undo.push_back(snap);
        }
        self.last_edit = kind;
        self.redo.clear();
    }

    pub(super) fn undo(&mut self, current: EditorSnapshot) -> Option<EditorSnapshot> {
        let prev = self.undo.pop_back()?;
        if self.redo.len() >= MAX_UNDO_ENTRIES {
            self.redo.remove(0);
        }
        self.redo.push(current);
        self.last_edit = LastEditKind::None;
        Some(prev)
    }

    pub(super) fn redo(&mut self, current: EditorSnapshot) -> Option<EditorSnapshot> {
        let next = self.redo.pop()?;
        if self.undo.len() >= MAX_UNDO_ENTRIES {
            self.undo.pop_front();
        }
        self.undo.push_back(current);
        self.last_edit = LastEditKind::None;
        Some(next)
    }
}

#[derive(Debug, Default, Clone)]
pub(super) struct KillRing {
    entries: VecDeque<String>,
    /// `(byte_start, byte_len, entry_idx_from_back)` for `Alt+Y` yank-pop rotation.
    pub(super) last_yank: Option<(usize, usize, usize)>,
}

impl KillRing {
    pub(super) fn push(&mut self, text: String, coalesce: bool, prepend: bool) {
        if text.is_empty() {
            return;
        }
        self.last_yank = None;
        if coalesce {
            if let Some(back) = self.entries.back_mut() {
                if prepend {
                    let mut combined = text;
                    combined.push_str(back);
                    *back = combined;
                } else {
                    back.push_str(&text);
                }
                return;
            }
        }
        if self.entries.len() >= MAX_KILL_RING_ENTRIES {
            self.entries.pop_front();
        }
        self.entries.push_back(text);
    }

    pub(super) fn latest(&self) -> Option<&str> {
        self.entries.back().map(String::as_str)
    }

    pub(super) fn get_from_back(&self, offset: usize) -> Option<&str> {
        let len = self.entries.len();
        if len == 0 {
            return None;
        }
        self.entries
            .get(len - 1 - (offset % len))
            .map(String::as_str)
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[derive(Debug, Clone)]
pub(super) struct ReverseSearchState {
    pub(super) query: String,
    pub(super) pre_draft: EditorSnapshot,
    pub(super) matches: Vec<usize>,
    pub(super) match_pos: usize,
}

/// Rank history indices newest-first, strictly placing literal case-insensitive substring matches
/// ahead of fuzzy subsequence-only matches.
pub(super) fn compute_reverse_search_matches(history: &[String], query: &str) -> Vec<usize> {
    if history.is_empty() {
        return Vec::new();
    }
    if query.is_empty() {
        return (0..history.len()).rev().collect();
    }
    let q_lower = query.to_ascii_lowercase();
    let mut literal = Vec::new();
    let mut fuzzy = Vec::new();
    for (idx, entry) in history.iter().enumerate().rev() {
        let e_lower = entry.to_ascii_lowercase();
        if e_lower.contains(&q_lower) {
            literal.push(idx);
        } else if is_subsequence(&q_lower, &e_lower) {
            fuzzy.push(idx);
        }
    }
    literal.extend(fuzzy);
    literal
}

fn is_subsequence(needle: &str, haystack: &str) -> bool {
    let mut chars = needle.chars().peekable();
    for ch in haystack.chars() {
        if chars.peek() == Some(&ch) {
            chars.next();
            if chars.peek().is_none() {
                return true;
            }
        }
    }
    false
}
