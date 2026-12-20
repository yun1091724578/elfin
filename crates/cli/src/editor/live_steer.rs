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
pub const MAX_LIVE_STEER_BYTES: usize = 4096;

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
    text: String,
    cursor_byte: usize,
    queued_steers: usize,
    active: bool,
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
        let changed = {
            let mut st = self.inner.lock();
            let remain = MAX_LIVE_STEER_BYTES.saturating_sub(st.text.len());
            let clipped = truncate_to_utf8_bytes(&single_line, remain);
            if clipped.is_empty() {
                false
            } else {
                let pos = st.cursor_byte.min(st.text.len());
                st.text.insert_str(pos, clipped);
                st.cursor_byte = pos + clipped.len();
                true
            }
        };
        if changed {
            self.notify.notify_one();
        }
    }

    pub fn backspace(&self) -> bool {
        let changed = {
            let mut st = self.inner.lock();
            let pos = st.cursor_byte.min(st.text.len());
            if pos == 0 {
                false
            } else if let Some((prev_idx, _)) = st.text[..pos].char_indices().next_back() {
                st.text.drain(prev_idx..pos);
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
        let submitted = {
            let mut st = self.inner.lock();
            let trimmed = st.text.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                st.text.clear();
                st.cursor_byte = 0;
                Some(trimmed)
            }
        };
        if submitted.is_some() {
            self.notify.notify_one();
        }
        submitted
    }

    /// Take any unfinished non-blank draft when a run completes so the idle prompt can pre-fill it.
    pub fn take_draft(&self) -> Option<String> {
        let mut st = self.inner.lock();
        let raw = std::mem::take(&mut st.text);
        st.cursor_byte = 0;
        (!raw.trim().is_empty()).then_some(raw)
    }

    pub fn load_draft(&self, draft: &str) {
        let single_line = normalize_single_line_steer(draft);
        let clipped = truncate_to_utf8_bytes(&single_line, MAX_LIVE_STEER_BYTES);
        if clipped.trim().is_empty() {
            return;
        }
        let changed = {
            let mut st = self.inner.lock();
            if st.text.is_empty() {
                st.cursor_byte = clipped.len();
                st.text = clipped.to_string();
                true
            } else {
                false
            }
        };
        if changed {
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
    fn live_steer_state_supports_cjk_editing_layered_esc_submit_and_draft_preservation() {
        let st = LiveSteerState::new();
        st.set_active(true);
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
