//! Shared single-writer state for the docked live steer composer during active runs.
//!
//! The keyboard watcher thread mutates [`LiveSteerState`] and wakes the event loop via
//! [`LiveSteerState::notified`] without ever writing directly to stdout. `TurnRenderer` remains
//! the sole writer to stdout and renders the docked composer inside its bottom `LiveRegion`
//! directly above the sticky status bar.

use super::text_util::sanitize_terminal_text;
use corin::core::sync::Mutex;
use tokio::sync::Notify;

/// Maximum UTF-8 bytes accepted in the docked live steer composer so accidental multi-kilobyte
/// pastes can never bloat memory or overflow the terminal viewport.
pub const MAX_LIVE_STEER_BYTES: usize = 64 * 1024;
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SteerTruncationState {
    #[default]
    Normal,
    Truncated {
        dropped_bytes: usize,
    },
    Confirming {
        dropped_bytes: usize,
    },
}
impl SteerTruncationState {
    fn dropped(self) -> usize {
        match self {
            Self::Normal => 0,
            Self::Truncated { dropped_bytes } | Self::Confirming { dropped_bytes } => dropped_bytes,
        }
    }
}

/// Sanitize and flatten arbitrary user text into a safe single-line steer buffer (no ANSI/CSI/OSC,
/// no Bidi overrides, no literal newlines or tabs that would break `LiveRegion` row measurement).
fn normalize_single_line_steer(raw: &str) -> String {
    sanitize_terminal_text(raw)
        .chars()
        .filter_map(|c| match c {
            '\n' | '\r' | '\t' => Some(' '),
            c if c.is_control() => None,
            other => Some(other),
        })
        .collect()
}

fn truncate_to_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LiveSteerSnapshot {
    pub text: String,
    pub cursor_byte: usize,
    pub queued_steers: usize,
    pub active: bool,
}

#[derive(Debug, Default)]
struct LiveSteerInner {
    truncation: SteerTruncationState,
    pending_warning: usize,
    text: String,
    cursor_byte: usize,
    queued_steers: usize,
    active: bool,
}

impl LiveSteerInner {
    fn edited(&mut self, dropped: usize) {
        let dropped_bytes = self.truncation.dropped().saturating_add(dropped);
        self.truncation = if self.text.is_empty() || dropped_bytes == 0 {
            SteerTruncationState::Normal
        } else {
            SteerTruncationState::Truncated { dropped_bytes }
        };
    }
    fn apply_bounded_insert(&mut self, text: &str) {
        let clipped =
            truncate_to_utf8_bytes(text, MAX_LIVE_STEER_BYTES.saturating_sub(self.text.len()));
        self.text.insert_str(self.cursor_byte, clipped);
        self.cursor_byte += clipped.len();
        self.edited(text.len() - clipped.len());
    }
}
/// Thread-safe live steer composer state shared between the raw-mode keyboard watcher and
/// `TurnRenderer`.
#[derive(Debug, Default)]
pub struct LiveSteerState {
    inner: Mutex<LiveSteerInner>,
    notify: Notify,
}

impl LiveSteerState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Activate or deactivate the docked composer for an interactive run, resetting per-run
    /// queued counter while leaving any explicitly loaded draft untouched.
    pub fn set_active(&self, active: bool) {
        {
            let mut st = self.inner.lock();
            st.active = active;
            if !active {
                st.queued_steers = 0;
            }
        }
        self.notify.notify_one();
    }

    pub fn is_active(&self) -> bool {
        self.inner.lock().active
    }

    // Bound each paint's copy, keeping enough UTF-8 on both sides for four rows and markers.
    pub(crate) fn render_snapshot(&self, cols: usize) -> (LiveSteerSnapshot, SteerTruncationState) {
        let st = self.inner.lock();
        let radius = cols.saturating_mul(16).saturating_add(8);
        let start = st
            .text
            .floor_char_boundary(st.cursor_byte.saturating_sub(radius));
        let end = st
            .text
            .floor_char_boundary(st.cursor_byte.saturating_add(radius));
        (
            LiveSteerSnapshot {
                text: st.text[start..end].into(),
                cursor_byte: st.cursor_byte - start,
                active: st.active,
                queued_steers: st.queued_steers,
            },
            st.truncation,
        )
    }
    pub fn snapshot(&self) -> LiveSteerSnapshot {
        let st = self.inner.lock();
        LiveSteerSnapshot {
            text: st.text.clone(),
            cursor_byte: st.cursor_byte.min(st.text.len()),
            queued_steers: st.queued_steers,
            active: st.active,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().text.is_empty()
    }

    /// Wait for the next composer mutation, terminal resize, or explicit repaint wake-up.
    pub fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.notify.notified()
    }

    pub fn trigger_repaint(&self) {
        self.notify.notify_one();
    }

    pub fn insert_char(&self, ch: char) {
        let s = ch.to_string();
        self.insert_str(&s);
    }

    pub fn insert_str(&self, raw: &str) {
        let single_line = normalize_single_line_steer(raw);
        if single_line.is_empty() {
            return;
        }
        self.inner.lock().apply_bounded_insert(&single_line);
        self.notify.notify_one();
    }
    pub fn truncation_state(&self) -> SteerTruncationState {
        self.inner.lock().truncation
    }
    pub(super) fn record_draft_warning(&self, dropped: usize) {
        let mut st = self.inner.lock();
        st.pending_warning = st.pending_warning.saturating_add(dropped);
    }
    pub(crate) fn take_draft_warning(&self) -> usize {
        std::mem::take(&mut self.inner.lock().pending_warning)
    }
    pub fn backspace(&self) -> bool {
        let changed = {
            let mut st = self.inner.lock();
            let pos = st.cursor_byte.min(st.text.len());
            if pos == 0 {
                false
            } else if let Some((prev_idx, _)) = st.text[..pos].char_indices().next_back() {
                st.text.drain(prev_idx..pos);
                st.edited(0);
                st.cursor_byte = prev_idx;
                true
            } else {
                false
            }
        };
        if changed {
            self.notify.notify_one();
        }
        changed
    }

    pub fn delete(&self) -> bool {
        let changed = {
            let mut st = self.inner.lock();
            let pos = st.cursor_byte.min(st.text.len());
            if pos >= st.text.len() {
                false
            } else if let Some(ch) = st.text[pos..].chars().next() {
                st.text.drain(pos..pos + ch.len_utf8());
                st.edited(0);
                true
            } else {
                false
            }
        };
        if changed {
            self.notify.notify_one();
        }
        changed
    }

    pub fn delete_word_backward(&self) -> bool {
        let changed = {
            let mut st = self.inner.lock();
            let pos = st.cursor_byte.min(st.text.len());
            if pos == 0 {
                false
            } else {
                let mut start = pos;
                let before = &st.text[..pos];
                let mut chars: Vec<(usize, char)> = before.char_indices().collect();
                while let Some(&(idx, ch)) = chars.last() {
                    if ch.is_whitespace() {
                        start = idx;
                        chars.pop();
                    } else {
                        break;
                    }
                }
                while let Some(&(idx, ch)) = chars.last() {
                    if !ch.is_whitespace() {
                        start = idx;
                        chars.pop();
                    } else {
                        break;
                    }
                }
                if start < pos {
                    st.text.drain(start..pos);
                    st.edited(0);
                    st.cursor_byte = start;
                    true
                } else {
                    false
                }
            }
        };
        if changed {
            self.notify.notify_one();
        }
        changed
    }

    pub fn delete_to_start(&self) -> bool {
        let changed = {
            let mut st = self.inner.lock();
            let pos = st.cursor_byte.min(st.text.len());
            if pos == 0 {
                false
            } else {
                st.text.drain(..pos);
                st.edited(0);
                st.cursor_byte = 0;
                true
            }
        };
        if changed {
            self.notify.notify_one();
        }
        changed
    }

    pub fn delete_to_end(&self) -> bool {
        let changed = {
            let mut st = self.inner.lock();
            let pos = st.cursor_byte.min(st.text.len());
            if pos >= st.text.len() {
                false
            } else {
                st.text.truncate(pos);
                st.edited(0);
                true
            }
        };
        if changed {
            self.notify.notify_one();
        }
        changed
    }

    pub fn move_left(&self) -> bool {
        let changed = {
            let mut st = self.inner.lock();
            let pos = st.cursor_byte.min(st.text.len());
            if let Some((prev_idx, _)) = st.text[..pos].char_indices().next_back() {
                st.cursor_byte = prev_idx;
                true
            } else {
                false
            }
        };
        if changed {
            self.notify.notify_one();
        }
        changed
    }

    pub fn move_right(&self) -> bool {
        let changed = {
            let mut st = self.inner.lock();
            let pos = st.cursor_byte.min(st.text.len());
            if let Some(ch) = st.text[pos..].chars().next() {
                st.cursor_byte = pos + ch.len_utf8();
                true
            } else {
                false
            }
        };
        if changed {
            self.notify.notify_one();
        }
        changed
    }

    pub fn move_home(&self) -> bool {
        let changed = {
            let mut st = self.inner.lock();
            if st.cursor_byte == 0 {
                false
            } else {
                st.cursor_byte = 0;
                true
            }
        };
        if changed {
            self.notify.notify_one();
        }
        changed
    }

    pub fn move_end(&self) -> bool {
        let changed = {
            let mut st = self.inner.lock();
            let len = st.text.len();
            if st.cursor_byte == len {
                false
            } else {
                st.cursor_byte = len;
                true
            }
        };
        if changed {
            self.notify.notify_one();
        }
        changed
    }

    /// Clear any non-empty draft (used by layered `Esc`). Returns `true` if text was cleared.
    pub fn clear(&self) -> bool {
        let changed = {
            let mut st = self.inner.lock();
            if st.text.is_empty() {
                false
            } else {
                st.text.clear();
                st.edited(0);
                st.cursor_byte = 0;
                true
            }
        };
        if changed {
            self.notify.notify_one();
        }
        changed
    }

    /// Take and clear the current draft if non-blank for steer submission on `Enter`.
    pub fn take_submit(&self) -> Option<String> {
        self.take_submit_with_kind(false)
    }
    pub fn take_submit_with_kind(&self, is_repeat: bool) -> Option<String> {
        use SteerTruncationState::*;
        let mut st = self.inner.lock();
        if st.text.trim().is_empty() || (is_repeat && st.truncation != Normal) {
            return None;
        }
        let submitted = if let Truncated { dropped_bytes } = st.truncation {
            st.truncation = Confirming { dropped_bytes };
            None
        } else {
            let text = st.text.trim().to_owned();
            st.text.clear();
            st.cursor_byte = 0;
            st.truncation = Normal;
            Some(text)
        };
        drop(st);
        self.notify.notify_one();
        submitted
    }
    pub fn take_draft(&self) -> Option<String> {
        self.take_draft_with_truncation().map(|(text, _)| text)
    }
    pub fn take_draft_with_truncation(&self) -> Option<(String, usize)> {
        let mut st = self.inner.lock();
        let raw = std::mem::take(&mut st.text);
        let dropped = std::mem::take(&mut st.truncation).dropped();
        st.cursor_byte = 0;
        (!raw.trim().is_empty()).then_some((raw, dropped))
    }
    pub fn load_draft(&self, draft: &str) {
        let text = normalize_single_line_steer(draft);
        let mut st = self.inner.lock();
        if st.text.is_empty() && !text.trim().is_empty() {
            st.apply_bounded_insert(&text);
            drop(st);
            self.notify.notify_one();
        }
    }
    pub fn inc_queued(&self) {
        {
            let mut st = self.inner.lock();
            st.queued_steers = st.queued_steers.saturating_add(1);
        }
        self.notify.notify_one();
    }

    pub fn dec_queued(&self, count: usize) {
        {
            let mut st = self.inner.lock();
            st.queued_steers = st.queued_steers.saturating_sub(count);
        }
        self.notify.notify_one();
    }
}

/// Merge an unapplied finish-line steer or unfinished draft into the shared pending-draft slot
/// without overwriting earlier preserved text.
pub(crate) fn merge_pending_steer_draft(slot: &Mutex<Option<String>>, draft: String) {
    let trimmed = draft.trim();
    if trimmed.is_empty() {
        return;
    }
    let mut guard = slot.lock();
    match guard.as_mut() {
        Some(existing) if !existing.trim().is_empty() => {
            existing.push('\n');
            existing.push_str(trimmed);
        }
        _ => *guard = Some(draft),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_survives_edits_repeats_and_handoff() {
        use SteerTruncationState::*;
        let st = LiveSteerState::new();
        st.load_draft(&("a".repeat(MAX_LIVE_STEER_BYTES) + "中"));
        st.insert_str("X");
        assert_eq!(st.take_submit_with_kind(true), None);
        assert_eq!(st.truncation_state(), Truncated { dropped_bytes: 4 });
        assert_eq!(st.take_submit(), None);
        st.move_left();
        assert_eq!(st.take_submit_with_kind(true), None);
        assert_eq!(st.truncation_state(), Confirming { dropped_bytes: 4 });
        st.delete();
        assert_eq!(st.truncation_state(), Truncated { dropped_bytes: 4 });
        assert!(st.take_submit().is_none());
        st.insert_char('z');
        assert!(st.take_submit().is_none());
        assert_eq!(st.take_submit().unwrap().len(), MAX_LIVE_STEER_BYTES);
        assert_eq!(st.truncation_state(), Normal);
        st.insert_str(&"中".repeat(22000));
        st.backspace();
        st.set_active(false);
        assert_eq!(
            st.take_draft_with_truncation().unwrap().1,
            66000 - MAX_LIVE_STEER_BYTES / 3 * 3
        );
        st.load_draft(&"x".repeat(70000));
        st.clear();
        assert_eq!(st.truncation_state(), Normal);
    }
    #[test]
    fn live_steer_state_supports_cjk_editing_layered_esc_submit_and_draft_preservation() {
        let st = LiveSteerState::new();
        assert!(!st.is_active());
        st.set_active(true);
        assert!(st.is_active());
        assert!(st.is_empty());

        st.insert_str("先修 tests");
        st.move_left();
        st.insert_char('_');
        assert_eq!(st.snapshot().text, "先修 test_s");

        st.backspace();
        assert_eq!(st.snapshot().text, "先修 tests");

        st.move_end();
        st.delete_word_backward();
        assert_eq!(st.snapshot().text, "先修 ");

        st.insert_str("核心逻辑\n换行");
        assert_eq!(st.snapshot().text, "先修 核心逻辑 换行");

        // Layered Esc clears non-empty draft first, then reports false when already empty.
        assert!(st.clear());
        assert!(!st.clear());

        st.insert_str("  pivot to unit tests  ");
        assert_eq!(st.take_submit().as_deref(), Some("pivot to unit tests"));
        assert!(st.is_empty());

        st.insert_str("unfinished thought");
        st.set_active(false);
        assert!(!st.is_active());
        assert_eq!(st.take_draft().as_deref(), Some("unfinished thought"));
        assert!(st.is_empty());

        // `load_draft` must flatten newlines/tabs/ANSI and enforce MAX_LIVE_STEER_BYTES safely on CJK.
        st.load_draft("line1\nline2\t\x1b[31mred\x1b[0m");
        assert_eq!(st.snapshot().text, "line1 line2 red");
        st.clear();
        let huge = "中".repeat(MAX_LIVE_STEER_BYTES);
        st.insert_str(&huge);
        assert!(st.snapshot().text.len() <= MAX_LIVE_STEER_BYTES);
        assert!(!st.snapshot().text.is_empty());

        // Merging multiple finish-line steers / unfinished drafts preserves every entry in order.
        let slot = Mutex::new(None);
        merge_pending_steer_draft(&slot, "first steer".to_string());
        merge_pending_steer_draft(&slot, "   ".to_string());
        merge_pending_steer_draft(&slot, "second draft".to_string());
        assert_eq!(slot.lock().as_deref(), Some("first steer\nsecond draft"));
    }
}
