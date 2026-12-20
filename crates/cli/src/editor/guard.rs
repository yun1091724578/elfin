//! Process-wide terminal mode refcounting, crash/signal restoration, and steer output coordination.
//!
//! Tracks active raw mode, bracketed paste, alternate screen, mouse capture, hidden cursor, and
//! DEC Mode 2026 synchronized output via atomic counters/flags so:
//! - Nested `RawModeGuard` drops never prematurely disable raw mode (`disable_raw_mode()` runs
//!   strictly on the `1 -> 0` transition);
//! - `InspectorScreenGuard` participates in the same `RAW_MODE_DEPTH` refcount;
//! - Panic hooks and signal handlers can call [`restore_terminal_state`] idempotently to leave
//!   the developer's terminal usable;
//! - Concurrent `TurnRenderer` output never overwrites an active `[steer]> ` prompt mid-keystroke.

use corin::core::sync::Mutex;
use crossterm::cursor::{Hide, Show};
use crossterm::event::{
    DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::OnceLock;

static RAW_MODE_DEPTH: AtomicUsize = AtomicUsize::new(0);
static BRACKETED_PASTE_DEPTH: AtomicUsize = AtomicUsize::new(0);
static ALT_SCREEN_DEPTH: AtomicUsize = AtomicUsize::new(0);
static MOUSE_CAPTURE_DEPTH: AtomicUsize = AtomicUsize::new(0);
static CURSOR_HIDDEN_DEPTH: AtomicUsize = AtomicUsize::new(0);
static SYNC_OUTPUT_ACTIVE: AtomicBool = AtomicBool::new(false);
static LIVE_REGION_CURSOR_ROW: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
static LIVE_REGION_ACTIVE: AtomicBool = AtomicBool::new(false);
static LIVE_REGION_CLEARED_EXTERNALLY: AtomicBool = AtomicBool::new(false);
static SYNC_OUTPUT_SUPPORTED: OnceLock<bool> = OnceLock::new();

/// DEC Mode 2026 synchronized output is disabled under `tmux` where proxy fragmentation can
/// break frame atomicity (matching official terminal-compatibility best practice).
pub(crate) fn sync_output_supported() -> bool {
    *SYNC_OUTPUT_SUPPORTED.get_or_init(|| std::env::var_os("TMUX").is_none_or(|v| v.is_empty()))
}

pub(crate) fn note_live_region_state(active: bool, cursor_row_from_top: u16) {
    LIVE_REGION_ACTIVE.store(active, Ordering::Release);
    LIVE_REGION_CURSOR_ROW.store(cursor_row_from_top, Ordering::Release);
}

pub(crate) fn take_live_region_cleared_externally() -> bool {
    LIVE_REGION_CLEARED_EXTERNALLY.swap(false, Ordering::AcqRel)
}

const MAX_DEFERRED_STEER_BYTES: usize = 256 * 1024;

#[derive(Default)]
struct SteerOutputState {
    steer_active: bool,
    deferred: Vec<(bool, String)>, // (is_stderr, text)
    deferred_bytes: usize,
}

static STEER_OUTPUT_GATE: OnceLock<Mutex<SteerOutputState>> = OnceLock::new();

fn steer_output_gate() -> &'static Mutex<SteerOutputState> {
    STEER_OUTPUT_GATE.get_or_init(|| Mutex::new(SteerOutputState::default()))
}

fn dec_refcount_reached_zero(counter: &AtomicUsize) -> bool {
    counter
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_sub(1))
        .is_ok_and(|prev| prev == 1)
}

pub fn is_raw_mode_active() -> bool {
    RAW_MODE_DEPTH.load(Ordering::Acquire) > 0
}

/// RAII guard for terminal raw mode (and optional bracketed paste) with accurate refcounting.
///
/// `disable_raw_mode()` is called ONLY on the `1 -> 0` depth transition (never on nested `2 -> 1`
/// drops), and cannot underflow if [`restore_terminal_state`] already reset global flags.
pub(crate) struct RawModeGuard {
    active: bool,
    bracketed_paste: bool,
}

impl RawModeGuard {
    pub(crate) fn enter(bracketed_paste: bool) -> Result<Self, String> {
        let prev = RAW_MODE_DEPTH.fetch_add(1, Ordering::AcqRel);
        if prev == 0 {
            if let Err(err) = enable_raw_mode() {
                let _ = dec_refcount_reached_zero(&RAW_MODE_DEPTH);
                return Err(format!("enable raw mode: {err}"));
            }
        }
        if bracketed_paste && BRACKETED_PASTE_DEPTH.fetch_add(1, Ordering::AcqRel) == 0 {
            let _ = execute!(io::stdout(), EnableBracketedPaste);
        }
        Ok(Self {
            active: true,
            bracketed_paste,
        })
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            if self.bracketed_paste && dec_refcount_reached_zero(&BRACKETED_PASTE_DEPTH) {
                let _ = execute!(io::stdout(), DisableBracketedPaste);
            }
            if dec_refcount_reached_zero(&RAW_MODE_DEPTH) {
                let _ = disable_raw_mode();
            }
        }
    }
}

/// RAII guard for the full-screen fold inspector, unified with [`RawModeGuard`] and global
/// crash/signal terminal restoration tracking.
pub(crate) struct InspectorScreenGuard {
    active: bool,
    _raw: RawModeGuard,
}

impl InspectorScreenGuard {
    pub(crate) fn enter() -> Result<Self, String> {
        let raw = RawModeGuard::enter(false)?;
        let mut out = io::stdout();
        if ALT_SCREEN_DEPTH.fetch_add(1, Ordering::AcqRel) == 0 {
            let _ = execute!(out, EnterAlternateScreen);
        }
        if MOUSE_CAPTURE_DEPTH.fetch_add(1, Ordering::AcqRel) == 0 {
            let _ = execute!(out, EnableMouseCapture);
        }
        if CURSOR_HIDDEN_DEPTH.fetch_add(1, Ordering::AcqRel) == 0 {
            let _ = execute!(out, Hide);
        }
        Ok(Self {
            active: true,
            _raw: raw,
        })
    }
}

impl Drop for InspectorScreenGuard {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            let mut out = io::stdout();
            if dec_refcount_reached_zero(&MOUSE_CAPTURE_DEPTH) {
                let _ = execute!(out, DisableMouseCapture);
            }
            if dec_refcount_reached_zero(&CURSOR_HIDDEN_DEPTH) {
                let _ = execute!(out, Show);
            }
            if dec_refcount_reached_zero(&ALT_SCREEN_DEPTH) {
                let _ = execute!(out, LeaveAlternateScreen);
            }
            let _ = out.flush();
        }
    }
}

/// RAII guard for DEC Mode 2026 synchronized output (`\x1b[?2026h` .. `\x1b[?2026l`).
/// Automatically becomes a plain flush guard inside `tmux`.
pub(crate) struct SyncOutputGuard<'a, W: Write> {
    out: &'a mut W,
    enabled: bool,
}

impl<'a, W: Write> SyncOutputGuard<'a, W> {
    pub(crate) fn begin(out: &'a mut W) -> Self {
        let enabled = sync_output_supported();
        if enabled {
            SYNC_OUTPUT_ACTIVE.store(true, Ordering::Release);
            let _ = write!(out, "\x1b[?2026h");
        }
        Self { out, enabled }
    }

    pub(crate) fn writer(&mut self) -> &mut W {
        self.out
    }
}

impl<W: Write> Drop for SyncOutputGuard<'_, W> {
    fn drop(&mut self) {
        if self.enabled {
            let _ = write!(self.out, "\x1b[?2026l");
            SYNC_OUTPUT_ACTIVE.store(false, Ordering::Release);
        }
        let _ = self.out.flush();
    }
}

/// Idempotent process-wide terminal restoration for panic hooks, shutdown signals, and exit paths.
///
/// Only emits terminal reset sequences when at least one tracked terminal mode is active so
/// headless / `--json` stdout streams are never corrupted.
pub fn restore_terminal_state() {
    let was_bp = BRACKETED_PASTE_DEPTH.swap(0, Ordering::AcqRel) > 0;
    let was_mouse = MOUSE_CAPTURE_DEPTH.swap(0, Ordering::AcqRel) > 0;
    let was_hidden = CURSOR_HIDDEN_DEPTH.swap(0, Ordering::AcqRel) > 0;
    let was_alt = ALT_SCREEN_DEPTH.swap(0, Ordering::AcqRel) > 0;
    let was_sync = SYNC_OUTPUT_ACTIVE.swap(false, Ordering::AcqRel);
    let was_raw = RAW_MODE_DEPTH.swap(0, Ordering::AcqRel) > 0;

    if was_bp || was_mouse || was_hidden || was_alt || was_sync || was_raw {
        let mut out = io::stdout();
        if was_bp {
            let _ = execute!(out, DisableBracketedPaste);
        }
        if was_mouse {
            let _ = execute!(out, DisableMouseCapture);
        }
        if was_alt {
            let _ = execute!(out, LeaveAlternateScreen);
        }
        // Always clear DEC 2026 synchronized output and restore visible cursor.
        let _ = write!(out, "\x1b[?2026l\x1b[?25h");
        let _ = out.flush();
    }
    if was_raw {
        let _ = disable_raw_mode();
    }
}

#[cfg(unix)]
fn normalize_raw_newlines(text: &str) -> String {
    let mut normalized = String::with_capacity(text.len() + 8);
    let mut prev_cr = false;
    for ch in text.chars() {
        if ch == '\n' && !prev_cr {
            normalized.push('\r');
        }
        normalized.push(ch);
        prev_cr = ch == '\r';
    }
    normalized
}

fn write_raw_aware(is_stderr: bool, text: &str) {
    #[cfg(unix)]
    if is_raw_mode_active() && text.contains('\n') {
        let normalized = normalize_raw_newlines(text);
        if is_stderr {
            eprint!("{normalized}");
        } else {
            print!("{normalized}");
        }
        return;
    }
    if is_stderr {
        eprint!("{text}");
    } else {
        print!("{text}");
    }
}

/// Write stdout text coordinated against an active `[steer]> ` prompt and external approval
/// live-region clears so concurrent terminal writers never interleave mid-escape.
pub(crate) fn write_stdout_coordinated(text: &str) {
    let mut state = steer_output_gate().lock();
    if state.steer_active {
        push_deferred(&mut state, false, text);
        return;
    }
    write_raw_aware(false, text);
}

/// Write stderr text coordinated against an active `[steer]> ` prompt and external approval
/// live-region clears.
pub(crate) fn write_stderr_coordinated(text: &str) {
    let mut state = steer_output_gate().lock();
    if state.steer_active {
        push_deferred(&mut state, true, text);
        return;
    }
    write_raw_aware(true, text);
}

pub(crate) fn steer_prompt_active() -> bool {
    steer_output_gate().lock().steer_active
}

/// Flush stdout/stderr when no steer prompt currently owns the live line.
pub(crate) fn flush_coordinated() {
    if steer_prompt_active() {
        return;
    }
    let _ = io::stdout().flush();
    let _ = io::stderr().flush();
}

/// Strip any trailing incomplete ANSI/C1 escape sequence (CSI, OSC, DCS, APC, PM, SOS, or bare
/// ESC) so truncating buffered output never emits a broken escape prefix to the terminal.
fn strip_incomplete_trailing_escape(s: &str) -> &str {
    if !s.bytes().any(|b| b == 0x1b || b == 0xc2) {
        return s;
    }
    let mut iter = s.char_indices().peekable();
    while let Some((start, ch)) = iter.next() {
        if ch == '\x1b' {
            match iter.peek().copied() {
                Some((_, '[')) => {
                    iter.next();
                    let mut closed = false;
                    for (_, c) in iter.by_ref() {
                        if ('\x40'..='\x7e').contains(&c) {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return &s[..start];
                    }
                }
                Some((_, ']' | 'P' | '_' | '^' | 'X')) => {
                    iter.next();
                    let mut closed = false;
                    while let Some((_, c)) = iter.next() {
                        if c == '\x07' || c == '\u{9c}' {
                            closed = true;
                            break;
                        }
                        if c == '\x1b' && iter.peek().is_some_and(|&(_, next)| next == '\\') {
                            iter.next();
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return &s[..start];
                    }
                }
                Some((_, _)) => {
                    iter.next();
                }
                None => return &s[..start],
            }
        } else if ch == '\u{9b}' {
            let mut closed = false;
            for (_, c) in iter.by_ref() {
                if ('\x40'..='\x7e').contains(&c) {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return &s[..start];
            }
        } else if matches!(ch, '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}') {
            let mut closed = false;
            while let Some((_, c)) = iter.next() {
                if c == '\x07' || c == '\u{9c}' {
                    closed = true;
                    break;
                }
                if c == '\x1b' && iter.peek().is_some_and(|&(_, next)| next == '\\') {
                    iter.next();
                    closed = true;
                    break;
                }
            }
            if !closed {
                return &s[..start];
            }
        }
    }
    s
}

fn truncate_safe_ansi_prefix(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = &text[..end];
    let candidate = if let Some(nl) = prefix.rfind('\n') {
        &prefix[..=nl]
    } else {
        prefix
    };
    strip_incomplete_trailing_escape(candidate)
}

fn push_deferred(state: &mut SteerOutputState, is_stderr: bool, text: &str) {
    if state.deferred_bytes >= MAX_DEFERRED_STEER_BYTES {
        return;
    }
    let remain = MAX_DEFERRED_STEER_BYTES - state.deferred_bytes;
    let safe = truncate_safe_ansi_prefix(text, remain);
    if safe.is_empty() {
        state.deferred_bytes = MAX_DEFERRED_STEER_BYTES;
        return;
    }
    state.deferred_bytes = state.deferred_bytes.saturating_add(safe.len());
    state.deferred.push((is_stderr, safe.to_string()));
}

fn clear_active_live_region_locked() {
    let was_active = LIVE_REGION_ACTIVE.swap(false, Ordering::AcqRel);
    let up_rows = LIVE_REGION_CURSOR_ROW.swap(0, Ordering::AcqRel);
    if !was_active {
        return;
    }
    LIVE_REGION_CLEARED_EXTERNALLY.store(true, Ordering::Release);
    let mut out = io::stdout();
    if up_rows > 0 {
        let _ = write!(out, "\x1b[{up_rows}A");
    }
    let _ = write!(out, "\r\x1b[J\x1b[?25h");
    let _ = out.flush();
}

/// Clear any active bottom [`LiveRegion`] before an external interactive prompt (e.g. approval or
/// sandbox escalation) writes to stdout, serialized under the same output gate as
/// [`write_stdout_coordinated`] so `TurnRenderer` frames never interleave with approval prompts.
pub(crate) fn clear_active_live_region_externally() {
    let _gate = steer_output_gate().lock();
    clear_active_live_region_locked();
}

/// RAII guard active while `read_steer_line_crossterm` owns the terminal line.
///
/// Defers concurrent `TurnRenderer` output while the user types and replays it immediately on drop.
pub(crate) struct SteerPromptGuard {
    active: bool,
}

impl SteerPromptGuard {
    pub(crate) fn enter(initial_draft: &str) -> Self {
        let mut state = steer_output_gate().lock();
        state.steer_active = true;
        clear_active_live_region_locked();
        let mut out = io::stdout();
        let _ = write!(out, "\r\n[steer]> {initial_draft}");
        let _ = out.flush();
        Self { active: true }
    }

    pub(crate) fn write_live(&self, s: &str) {
        let mut out = io::stdout();
        let _ = write!(out, "{s}");
        let _ = out.flush();
    }
}

impl Drop for SteerPromptGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let queued = {
            let mut state = steer_output_gate().lock();
            state.steer_active = false;
            state.deferred_bytes = 0;
            std::mem::take(&mut state.deferred)
        };
        let mut out = io::stdout();
        let _ = write!(out, "\r\n");
        for (is_stderr, chunk) in queued {
            write_raw_aware(is_stderr, &chunk);
        }
        let _ = out.flush();
        let _ = io::stderr().flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RefcountHarness {
        depth: AtomicUsize,
        enable_calls: AtomicUsize,
        disable_calls: AtomicUsize,
    }

    impl RefcountHarness {
        fn new() -> Self {
            Self {
                depth: AtomicUsize::new(0),
                enable_calls: AtomicUsize::new(0),
                disable_calls: AtomicUsize::new(0),
            }
        }

        fn enter(&self) {
            if self.depth.fetch_add(1, Ordering::AcqRel) == 0 {
                self.enable_calls.fetch_add(1, Ordering::AcqRel);
            }
        }

        fn leave(&self) {
            if dec_refcount_reached_zero(&self.depth) {
                self.disable_calls.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    #[test]
    fn raw_mode_refcount_disables_only_on_one_to_zero_and_never_underflows() {
        let h = RefcountHarness::new();
        h.enter(); // 0 -> 1
        assert_eq!(h.enable_calls.load(Ordering::Acquire), 1);
        assert_eq!(h.disable_calls.load(Ordering::Acquire), 0);

        h.enter(); // 1 -> 2 (nested guard, e.g. fold inspector or approval)
        assert_eq!(h.enable_calls.load(Ordering::Acquire), 1);
        assert_eq!(h.disable_calls.load(Ordering::Acquire), 0);

        h.leave(); // 2 -> 1 MUST NOT disable raw mode!
        assert_eq!(h.depth.load(Ordering::Acquire), 1);
        assert_eq!(
            h.disable_calls.load(Ordering::Acquire),
            0,
            "nested 2 -> 1 drop must NOT disable raw mode"
        );

        h.leave(); // 1 -> 0 MUST disable raw mode!
        assert_eq!(h.depth.load(Ordering::Acquire), 0);
        assert_eq!(h.disable_calls.load(Ordering::Acquire), 1);

        // Extra leave after global restore_terminal_state() must not underflow or double-disable.
        h.leave();
        assert_eq!(h.depth.load(Ordering::Acquire), 0);
        assert_eq!(h.disable_calls.load(Ordering::Acquire), 1);
    }

    #[test]
    fn restore_terminal_state_is_idempotent_when_inactive() {
        // With all depths at 0, repeated calls are safe no-ops and leave counters at 0.
        restore_terminal_state();
        restore_terminal_state();
        assert!(!is_raw_mode_active());
        assert_eq!(BRACKETED_PASTE_DEPTH.load(Ordering::Acquire), 0);
        assert_eq!(ALT_SCREEN_DEPTH.load(Ordering::Acquire), 0);
        assert_eq!(MOUSE_CAPTURE_DEPTH.load(Ordering::Acquire), 0);
        assert_eq!(CURSOR_HIDDEN_DEPTH.load(Ordering::Acquire), 0);
        assert!(!SYNC_OUTPUT_ACTIVE.load(Ordering::Acquire));
    }

    #[test]
    fn steer_output_gate_buffers_while_active_and_bounds_memory() {
        let mut state = SteerOutputState {
            steer_active: true,
            ..Default::default()
        };
        push_deferred(&mut state, false, "chunk-1");
        push_deferred(&mut state, true, "err-1");
        assert_eq!(state.deferred.len(), 2);
        assert_eq!(state.deferred[0], (false, "chunk-1".to_string()));
        assert_eq!(state.deferred[1], (true, "err-1".to_string()));
        assert_eq!(state.deferred_bytes, 12);
    }

    #[test]
    fn push_deferred_never_slices_mid_ansi_escape_at_cap() {
        // Multi-line chunk drops trailing partial line cleanly at newline boundary.
        let mut state = SteerOutputState {
            steer_active: true,
            deferred_bytes: MAX_DEFERRED_STEER_BYTES - 12,
            ..Default::default()
        };
        push_deferred(&mut state, false, "line1\n\x1b[31;1mred\x1b[0m\n");
        assert_eq!(state.deferred, vec![(false, "line1\n".to_string())]);

        // Single-line chunk with mid-CSI or mid-OSC at the cap strips the dangling escape prefix.
        assert_eq!(truncate_safe_ansi_prefix("abc\x1b[31;1mdef", 8), "abc");
        assert_eq!(truncate_safe_ansi_prefix("ok\x1b]0;title\x07end", 9), "ok");
        assert_eq!(truncate_safe_ansi_prefix("hi\x1b[31m", 3), "hi");
        assert_eq!(strip_incomplete_trailing_escape("hi\x1b"), "hi");
        assert_eq!(
            truncate_safe_ansi_prefix("ok\x1b[32mhi\x1b[0m", 14),
            "ok\x1b[32mhi\x1b[0m"
        );
    }
}
