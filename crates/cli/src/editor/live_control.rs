//! Live interrupt/steer input watcher (`Esc` / `Ctrl+C` / `Ctrl+S`) and masked secret input
//! reader extracted from `terminal.rs`.

use super::guard::{RawModeGuard, SteerPromptGuard};
use super::live_steer::{merge_pending_steer_draft, LiveSteerState};
use super::terminal::{
    event_indicates_paste_followup, peek_non_release_with, should_treat_enter_as_paste_newline,
};
use super::text_util::{char_display_width, sanitize_terminal_text};
use corin::core::sync::{Condvar, Mutex};
use corin::core::CancelToken;
use crossterm::event::{poll, read, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SteerInputOutcome {
    Submitted(String),
    Draft(String),
    Cancelled,
}

/// Shared synchronization primitives coordinating the live interrupt/steer watcher with
/// interactive approval prompts and draft preservation.
pub struct LiveControlSync<'a> {
    pub stop: &'a AtomicBool,
    pub paused: &'a AtomicBool,
    pub watcher_in_raw: &'a (Mutex<bool>, Condvar),
    pub stdin_lock: &'a Mutex<()>,
    pub steer_tx: Option<&'a tokio::sync::mpsc::UnboundedSender<String>>,
    pub pending_draft: Option<&'a Mutex<Option<String>>>,
    pub live_steer: Option<&'a LiveSteerState>,
}

struct WatcherRawFlagReset<'a> {
    flag: &'a (Mutex<bool>, Condvar),
}

impl Drop for WatcherRawFlagReset<'_> {
    fn drop(&mut self) {
        let mut g = self.flag.0.lock();
        *g = false;
        self.flag.1.notify_all();
    }
}

pub fn watch_interrupt_crossterm(
    cancel: &CancelToken,
    stop: &AtomicBool,
    paused: &AtomicBool,
    watcher_in_raw: &(Mutex<bool>, Condvar),
    stdin_lock: &Mutex<()>,
) {
    watch_interrupt_or_steer_crossterm(
        cancel,
        &LiveControlSync {
            stop,
            paused,
            watcher_in_raw,
            stdin_lock,
            steer_tx: None,
            pending_draft: None,
            live_steer: None,
        },
    );
}

/// Watch for `Esc` / `Ctrl+C` cancellation and (when `steer_tx` is provided) `Ctrl+S` mid-run
/// steer prompts while the model is streaming in TTY mode.
///
/// Serializes all `crossterm::event::{poll, read}` calls under `sync.stdin_lock` and guarantees
/// via an RAII drop guard that `watcher_in_raw` is always cleared and notified on pause, exit,
/// or panic so approval prompts never race a live watcher thread.
pub fn watch_interrupt_or_steer_crossterm(cancel: &CancelToken, sync: &LiveControlSync<'_>) {
    let _always_reset = WatcherRawFlagReset {
        flag: sync.watcher_in_raw,
    };
    if let Some(live) = sync.live_steer {
        if let Some(prev_draft) = sync.pending_draft.and_then(|slot| slot.lock().take()) {
            live.load_draft(&prev_draft);
        }
        live.set_active(true);
    }
    let set_raw_flag = |val: bool| {
        let mut g = sync.watcher_in_raw.0.lock();
        *g = val;
        sync.watcher_in_raw.1.notify_all();
    };
    let mut pending = None;
    let interrupted = || {
        sync.paused.load(Ordering::Acquire)
            || sync.stop.load(Ordering::Acquire)
            || cancel.is_cancelled()
    };
    let mut raw_guard: Option<RawModeGuard> = None;
    let mut last_char_at: Option<Instant> = None;
    let mut burst_chars: usize = 0;
    while !sync.stop.load(Ordering::Acquire) && !cancel.is_cancelled() {
        if sync.paused.load(Ordering::Acquire) {
            if raw_guard.take().is_some() {
                set_raw_flag(false);
            }
            let guard = sync.watcher_in_raw.0.lock();
            let _ = sync
                .watcher_in_raw
                .1
                .wait_timeout(guard, Duration::from_millis(25));
            continue;
        }

        let _stdin_guard = sync.stdin_lock.lock();
        if sync.paused.load(Ordering::Acquire)
            || sync.stop.load(Ordering::Acquire)
            || cancel.is_cancelled()
        {
            if raw_guard.take().is_some() {
                set_raw_flag(false);
            }
            continue;
        }
        if raw_guard.is_none() {
            match RawModeGuard::enter(true) {
                Ok(g) => {
                    raw_guard = Some(g);
                    set_raw_flag(true);
                }
                Err(_) => break,
            }
        }
        match if pending.is_some() {
            Ok(true)
        } else {
            poll(Duration::from_millis(40))
        } {
            Ok(true) if !sync.paused.load(Ordering::Acquire) => {
                let mut burst_buf = String::new();
                let mut stop_watcher = false;
                loop {
                    if interrupted() {
                        break;
                    }
                    match pending.take().map_or_else(read, Ok) {
                        Ok(Event::Resize(_, _)) => {
                            if let Some(live) = sync.live_steer {
                                if !burst_buf.is_empty() {
                                    live.insert_str(&burst_buf);
                                    burst_buf.clear();
                                }
                                live.trigger_repaint();
                            }
                        }
                        Ok(Event::Paste(text)) => {
                            if let Some(live) = sync.live_steer {
                                if sync.steer_tx.is_some() {
                                    if !burst_buf.is_empty() {
                                        live.insert_str(&burst_buf);
                                        burst_buf.clear();
                                    }
                                    live.insert_str(&text);
                                    last_char_at = None;
                                    burst_chars = 0;
                                }
                            }
                        }
                        Ok(Event::Key(KeyEvent {
                            code,
                            modifiers,
                            kind: kind @ (KeyEventKind::Press | KeyEventKind::Repeat),
                            ..
                        })) => {
                            let now = Instant::now();
                            let ctrl = modifiers.contains(KeyModifiers::CONTROL);
                            let alt = modifiers.contains(KeyModifiers::ALT);
                            if ctrl && code == KeyCode::Char('c') {
                                if let Some(live) = sync.live_steer {
                                    if !burst_buf.is_empty() {
                                        live.insert_str(&burst_buf);
                                        burst_buf.clear();
                                    }
                                }
                                cancel.cancel();
                                stop_watcher = true;
                                break;
                            }
                            if let (Some(live), Some(tx)) = (sync.live_steer, sync.steer_tx) {
                                if let KeyCode::Char(ch) = code {
                                    if !ctrl && !alt && !matches!(ch, '\x08' | '\x7f') {
                                        if last_char_at.is_some_and(|t| {
                                            now.saturating_duration_since(t)
                                                <= Duration::from_millis(25)
                                        }) {
                                            burst_chars = burst_chars.saturating_add(1);
                                        } else {
                                            burst_chars = 1;
                                        }
                                        last_char_at = Some(now);
                                        burst_buf.push(ch);
                                        if interrupted()
                                            || (pending.is_none()
                                                && !poll(Duration::ZERO).unwrap_or(false))
                                        {
                                            break;
                                        }
                                        continue;
                                    }
                                }
                                if code == KeyCode::Enter {
                                    // Repeating Enter cannot confirm a clipped paste, even if
                                    // more keys are queued. Leave those keys for the next read.
                                    if kind == KeyEventKind::Repeat
                                        && live.truncation_state()
                                            != super::live_steer::SteerTruncationState::Normal
                                    {
                                        break;
                                    }
                                    let deadline = now + Duration::from_millis(10);
                                    pending = match peek_non_release_with(
                                        deadline,
                                        Instant::now,
                                        |d| {
                                            if interrupted() {
                                                Ok(false)
                                            } else {
                                                poll(d).map(|ready| ready && !interrupted())
                                            }
                                        },
                                        read,
                                    ) {
                                        Ok(next) => next,
                                        Err(_) => {
                                            stop_watcher = true;
                                            break;
                                        }
                                    };
                                    if sync.stop.load(Ordering::Acquire) || cancel.is_cancelled() {
                                        break;
                                    }
                                    let since =
                                        last_char_at.map(|t| now.saturating_duration_since(t));
                                    let paste = pending.as_ref().map_or_else(
                                        || {
                                            should_treat_enter_as_paste_newline(
                                                false,
                                                burst_chars,
                                                since,
                                            )
                                        },
                                        event_indicates_paste_followup,
                                    );
                                    if paste {
                                        burst_buf.push(' ');
                                        last_char_at = Some(now);
                                        burst_chars = burst_chars.saturating_add(1);
                                        if pending.is_none() {
                                            break;
                                        }
                                        continue;
                                    }
                                }
                                if !burst_buf.is_empty() {
                                    live.insert_str(&burst_buf);
                                    burst_buf.clear();
                                }
                                burst_chars = 0;
                                last_char_at = None;
                                if handle_docked_live_key(code, ctrl, alt, kind, live, tx, cancel) {
                                    stop_watcher = true;
                                    break;
                                }
                            } else {
                                if code == KeyCode::Esc {
                                    cancel.cancel();
                                    stop_watcher = true;
                                    break;
                                }
                                if ctrl && code == KeyCode::Char('s') {
                                    if let Some(tx) = sync.steer_tx {
                                        let initial_draft = sync
                                            .pending_draft
                                            .and_then(|slot| slot.lock().take())
                                            .unwrap_or_default();
                                        match read_steer_line_crossterm(
                                            cancel,
                                            sync.stop,
                                            sync.paused,
                                            &initial_draft,
                                        ) {
                                            SteerInputOutcome::Submitted(msg) => {
                                                let _ = tx.send(msg);
                                            }
                                            SteerInputOutcome::Draft(draft) => {
                                                if let Some(slot) = sync.pending_draft {
                                                    merge_pending_steer_draft(slot, draft);
                                                }
                                            }
                                            SteerInputOutcome::Cancelled => {}
                                        }
                                    }
                                }
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(_) => {
                            stop_watcher = true;
                            break;
                        }
                    }
                    if sync.paused.load(Ordering::Acquire)
                        || sync.stop.load(Ordering::Acquire)
                        || cancel.is_cancelled()
                        || (pending.is_none() && !poll(Duration::ZERO).unwrap_or(false))
                    {
                        break;
                    }
                }
                if !burst_buf.is_empty() {
                    if let Some(live) = sync.live_steer {
                        live.insert_str(&burst_buf);
                    }
                }
                if stop_watcher {
                    break;
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    if let Some(live) = sync.live_steer {
        if let Some((draft, dropped)) = live.take_draft_with_truncation() {
            live.record_draft_warning(dropped);
            if let Some(slot) = sync.pending_draft {
                merge_pending_steer_draft(slot, draft);
            }
        }
        live.set_active(false);
    }
    if raw_guard.take().is_some() {
        set_raw_flag(false);
    }
}

/// Process a single keystroke for the non-blocking docked live steer composer.
/// Returns `true` when the watcher should stop immediately (active run cancelled).
fn handle_docked_live_key(
    code: KeyCode,
    ctrl: bool,
    alt: bool,
    kind: KeyEventKind,
    live: &LiveSteerState,
    steer_tx: &tokio::sync::mpsc::UnboundedSender<String>,
    cancel: &CancelToken,
) -> bool {
    match code {
        KeyCode::Esc => {
            // Layered Esc: clear an in-progress steer draft first; cancel the run when empty.
            if !live.clear() {
                cancel.cancel();
                return true;
            }
        }
        KeyCode::Enter => {
            if let Some(msg) = live.take_submit_with_kind(kind != KeyEventKind::Press) {
                let _ = steer_tx.send(msg);
            }
        }
        KeyCode::Backspace if ctrl || alt => {
            live.delete_word_backward();
        }
        KeyCode::Backspace | KeyCode::Char('\x08' | '\x7f') => {
            live.backspace();
        }
        KeyCode::Char('h') if ctrl => {
            live.backspace();
        }
        KeyCode::Char('w') if ctrl => {
            live.delete_word_backward();
        }
        KeyCode::Char('u') if ctrl => {
            live.delete_to_start();
        }
        KeyCode::Char('k') if ctrl => {
            live.delete_to_end();
        }
        KeyCode::Char('a') if ctrl => {
            live.move_home();
        }
        KeyCode::Char('e') if ctrl => {
            live.move_end();
        }
        KeyCode::Char('s') if ctrl => {
            // Backward-compatible focus trigger (composer is already docked).
            live.trigger_repaint();
        }
        KeyCode::Delete => {
            live.delete();
        }
        KeyCode::Left => {
            live.move_left();
        }
        KeyCode::Right => {
            live.move_right();
        }
        KeyCode::Home => {
            live.move_home();
        }
        KeyCode::End => {
            live.move_end();
        }
        KeyCode::Char(ch) if !ctrl && !alt => {
            live.insert_char(ch);
        }
        _ => {}
    }
    false
}

/// Cooperatively cancellable single-line steer prompt running inside raw mode with 40ms poll
/// intervals so stream completion, approval pauses, or cancellation never hang waiting on stdin.
///
/// Coordinates stdout via [`SteerPromptGuard`] so `TurnRenderer` never overwrites `[steer]> `
/// mid-keystroke, and returns any unfinished draft as [`SteerInputOutcome::Draft`] when the turn
/// ends or pauses for approval instead of silently discarding user input.
fn read_steer_line_crossterm(
    cancel: &CancelToken,
    stop: &AtomicBool,
    paused: &AtomicBool,
    initial_draft: &str,
) -> SteerInputOutcome {
    let clean_initial = sanitize_terminal_text(initial_draft);
    let guard = SteerPromptGuard::enter(&clean_initial);
    let mut buf = clean_initial;
    while !stop.load(Ordering::Acquire) && !cancel.is_cancelled() && !paused.load(Ordering::Acquire)
    {
        match poll(Duration::from_millis(40)) {
            Ok(true) => match read() {
                Ok(Event::Paste(text)) => {
                    let clean = sanitize_terminal_text(&text);
                    let single_line: String = clean
                        .chars()
                        .map(|c| if c == '\n' { ' ' } else { c })
                        .collect();
                    if !single_line.is_empty() {
                        buf.push_str(&single_line);
                        guard.write_live(&single_line);
                    }
                }
                Ok(Event::Key(KeyEvent {
                    code,
                    modifiers,
                    kind: KeyEventKind::Press | KeyEventKind::Repeat,
                    ..
                })) => {
                    let ctrl = modifiers.contains(KeyModifiers::CONTROL);
                    match code {
                        KeyCode::Char('c') if ctrl => {
                            cancel.cancel();
                            return SteerInputOutcome::Cancelled;
                        }
                        KeyCode::Esc => {
                            return SteerInputOutcome::Cancelled;
                        }
                        KeyCode::Enter => {
                            let trimmed = buf.trim();
                            return if trimmed.is_empty() {
                                SteerInputOutcome::Cancelled
                            } else {
                                SteerInputOutcome::Submitted(trimmed.to_string())
                            };
                        }
                        KeyCode::Backspace | KeyCode::Char('\x08' | '\x7f') => {
                            if let Some(ch) = buf.pop() {
                                let cols = char_display_width(ch).max(1);
                                let erase = "\x08 \x08".repeat(cols);
                                guard.write_live(&erase);
                            }
                        }
                        KeyCode::Char('h') if ctrl => {
                            if let Some(ch) = buf.pop() {
                                let cols = char_display_width(ch).max(1);
                                let erase = "\x08 \x08".repeat(cols);
                                guard.write_live(&erase);
                            }
                        }
                        KeyCode::Char(ch) if !ctrl && !modifiers.contains(KeyModifiers::ALT) => {
                            let clean = sanitize_terminal_text(&ch.to_string());
                            if !clean.is_empty() {
                                buf.push_str(&clean);
                                guard.write_live(&clean);
                            }
                        }
                        _ => {}
                    }
                }
                Ok(_) => {}
                Err(_) => return preserve_steer_draft(buf),
            },
            Ok(false) => {}
            Err(_) => return preserve_steer_draft(buf),
        }
    }
    preserve_steer_draft(buf)
}

pub(crate) fn preserve_steer_draft(buf: String) -> SteerInputOutcome {
    if buf.trim().is_empty() {
        SteerInputOutcome::Cancelled
    } else {
        SteerInputOutcome::Draft(buf)
    }
}

/// Read a single secret line in raw mode while echoing `*` per character instead of plaintext.
pub fn read_secret_line_crossterm(cancel: &CancelToken) -> Result<Option<String>, String> {
    let _guard = RawModeGuard::enter(true)?;
    let mut out = io::stdout();
    let mut buf = String::new();
    while !cancel.is_cancelled() {
        if !poll(Duration::from_millis(40)).map_err(|e| format!("poll secret input: {e}"))? {
            continue;
        }
        match read().map_err(|e| format!("read secret input: {e}"))? {
            Event::Paste(text) => {
                for ch in text.chars() {
                    if ch != '\r' && ch != '\n' {
                        buf.push(ch);
                        let _ = write!(out, "*");
                    }
                }
                let _ = out.flush();
            }
            Event::Key(KeyEvent {
                code,
                modifiers,
                kind: KeyEventKind::Press | KeyEventKind::Repeat,
                ..
            }) => {
                let ctrl = modifiers.contains(KeyModifiers::CONTROL);
                match code {
                    KeyCode::Char('c') if ctrl => {
                        let _ = write!(out, "\r\n");
                        let _ = out.flush();
                        return Ok(None);
                    }
                    KeyCode::Esc => {
                        let _ = write!(out, "\r\n");
                        let _ = out.flush();
                        return Ok(None);
                    }
                    KeyCode::Enter => {
                        let _ = write!(out, "\r\n");
                        let _ = out.flush();
                        return Ok(Some(buf));
                    }
                    KeyCode::Backspace | KeyCode::Char('\x08' | '\x7f') => {
                        if buf.pop().is_some() {
                            let _ = write!(out, "\x08 \x08");
                            let _ = out.flush();
                        }
                    }
                    KeyCode::Char('h') if ctrl => {
                        if buf.pop().is_some() {
                            let _ = write!(out, "\x08 \x08");
                            let _ = out.flush();
                        }
                    }
                    KeyCode::Char(ch) if !ctrl && !modifiers.contains(KeyModifiers::ALT) => {
                        buf.push(ch);
                        let _ = write!(out, "*");
                        let _ = out.flush();
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    let _ = write!(out, "\r\n");
    let _ = out.flush();
    Ok(None)
}

#[cfg(test)]
mod docked_tests {
    use super::*;
    #[test]
    fn only_independent_presses_send_a_clipped_draft() {
        let state = LiveSteerState::new();
        state.load_draft(&"x".repeat(crate::editor::MAX_LIVE_STEER_BYTES + 3));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let cancel = CancelToken::new();
        let enter = |kind| {
            assert!(!handle_docked_live_key(
                KeyCode::Enter,
                false,
                false,
                kind,
                &state,
                &tx,
                &cancel
            ))
        };
        enter(KeyEventKind::Press);
        enter(KeyEventKind::Repeat);
        enter(KeyEventKind::Release);
        assert!(rx.try_recv().is_err());
        enter(KeyEventKind::Press);
        assert_eq!(
            rx.try_recv().unwrap().len(),
            crate::editor::MAX_LIVE_STEER_BYTES
        );
        assert!(rx.try_recv().is_err());
    }
    #[test]
    fn stopped_watcher_hands_off_draft_and_one_warning() {
        let state = LiveSteerState::new();
        let pending = Mutex::new(Some("x".repeat(crate::editor::MAX_LIVE_STEER_BYTES + 13)));
        watch_interrupt_or_steer_crossterm(
            &CancelToken::new(),
            &LiveControlSync {
                stop: &AtomicBool::new(true),
                paused: &AtomicBool::new(false),
                watcher_in_raw: &(Mutex::new(false), Condvar::new()),
                stdin_lock: &Mutex::new(()),
                steer_tx: None,
                pending_draft: Some(&pending),
                live_steer: Some(&state),
            },
        );
        assert_eq!(
            pending.lock().as_ref().unwrap().len(),
            crate::editor::MAX_LIVE_STEER_BYTES
        );
        assert_eq!(state.take_draft_warning(), 13);
        assert_eq!(state.take_draft_warning(), 0);
        assert!(!state.is_active());
    }
}
