use super::guard::{RawModeGuard, SteerPromptGuard};
use super::live_region::{FrameLine, LiveFrame, LiveRegion};
use super::state::{EditorState, PromptOutcome};
use super::text_util::{char_display_width, mask_sensitive_input, sanitize_terminal_text};
use corin::core::sync::{Condvar, Mutex};
use corin::core::CancelToken;
use crossterm::cursor::{MoveToColumn, MoveUp};
use crossterm::event::{poll, read, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{size, Clear, ClearType};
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
}

fn clear_rendered_block(out: &mut impl Write, region: &mut LiveRegion) {
    let seq = region.take_clear_sequence();
    if !seq.is_empty() {
        let _ = out.write_all(seq.as_bytes());
        let _ = out.flush();
    }
}

/// Compute exact terminal visual rows and ending column for a single logical line with
/// `prefix_w` leading columns, accounting for wide CJK characters that wrap to column 0 of the
/// next row when they do not fit in the remaining 1 column at the right edge.
pub(crate) fn measure_wrapped_line(prefix_w: usize, text: &str, term_w: usize) -> (u16, u16) {
    let w = term_w.max(1);
    let mut rows: usize = 1;
    let mut col: usize = 0;
    if prefix_w > 0 {
        rows = (prefix_w - 1) / w + 1;
        col = (prefix_w - 1) % w + 1;
    }
    for ch in text.chars() {
        let cw = char_display_width(ch);
        if cw == 0 {
            continue;
        }
        if col + cw > w {
            rows += 1;
            col = cw.min(w);
        } else {
            col += cw;
        }
    }
    (rows as u16, col.min(w.saturating_sub(1)) as u16)
}

/// Decide whether an unmodified `Enter` key event is part of a Windows/ConPTY clipboard paste
/// burst rather than an intentional human submit.
pub(crate) fn should_treat_enter_as_paste_newline(
    has_queued_followup: bool,
    burst_chars: usize,
    since_last_char: Option<Duration>,
) -> bool {
    if has_queued_followup {
        return true;
    }
    burst_chars >= 4 && since_last_char.is_some_and(|d| d <= Duration::from_millis(25))
}

fn redraw_editor(
    out: &mut impl Write,
    region: &mut LiveRegion,
    prompt_prefix: &str,
    prompt_cols: u16,
    mode_hint: &str,
    state: &EditorState,
) {
    let (masked_text, masked_cursor) = mask_sensitive_input(state.text(), state.cursor_byte());
    let text = masked_text.as_str();
    let lines: Vec<&str> = text.split('\n').collect();

    let before_cursor = &text[..masked_cursor];
    let cursor_line_idx = before_cursor.bytes().filter(|&b| b == b'\n').count();
    let line_start_byte = before_cursor.rfind('\n').map(|i| i + 1).unwrap_or(0);
    let clean_before_cursor = sanitize_terminal_text(&before_cursor[line_start_byte..]);
    let term_w_u16 = size().map(|(w, _)| w.max(20)).unwrap_or(80);
    let term_w = usize::from(term_w_u16);
    let mut frame_lines = Vec::new();
    let mut visual_rows_before_cursor = 0u16;
    let mut cursor_col = 0u16;
    for (idx, line) in lines.iter().enumerate() {
        let prefix_w = if idx == 0 {
            usize::from(prompt_cols)
        } else {
            4
        };
        let clean_line = sanitize_terminal_text(line);
        let (wrapped, _) = measure_wrapped_line(prefix_w, &clean_line, term_w);
        if idx < cursor_line_idx {
            visual_rows_before_cursor = visual_rows_before_cursor.saturating_add(wrapped);
        } else if idx == cursor_line_idx {
            let (cur_rows, cur_c) = measure_wrapped_line(prefix_w, &clean_before_cursor, term_w);
            visual_rows_before_cursor =
                visual_rows_before_cursor.saturating_add(cur_rows.saturating_sub(1));
            cursor_col = cur_c;
        }
        let rendered = if idx == 0 {
            format!("{prompt_prefix}{clean_line}")
        } else {
            format!("  · {clean_line}")
        };
        frame_lines.push(FrameLine::new(rendered, wrapped));
    }

    if let Some(search_line) = state.reverse_search_line() {
        let clean_search = sanitize_terminal_text(&search_line);
        let (wrapped, _) = measure_wrapped_line(2, &clean_search, term_w);
        frame_lines.push(FrameLine::new(
            format!("  \x1b[33m{clean_search}\x1b[0m"),
            wrapped,
        ));
    }

    for (idx, item) in state.completions().iter().enumerate() {
        let marker = if idx == state.completion_idx() {
            "▸"
        } else {
            " "
        };
        let clean_label = sanitize_terminal_text(&item.label);
        let (wrapped, _) = measure_wrapped_line(4, &clean_label, term_w);
        frame_lines.push(FrameLine::new(
            format!("  \x1b[36m{marker} {clean_label}\x1b[0m"),
            wrapped,
        ));
    }

    for (hint_idx, hint_line) in mode_hint.split('\n').enumerate() {
        let clean_hint = sanitize_terminal_text(hint_line);
        let (hint_rows, _) = measure_wrapped_line(2, &clean_hint, term_w);
        let code = if hint_idx == 0 { "2;36" } else { "2" };
        frame_lines.push(FrameLine::new(
            format!("  \x1b[{code}m{clean_hint}\x1b[0m"),
            hint_rows,
        ));
    }

    region.render_immediate_to(
        out,
        &LiveFrame {
            lines: frame_lines,
            cursor_row_from_top: visual_rows_before_cursor,
            cursor_col,
            hide_cursor: false,
            term_w: term_w_u16,
        },
    );
}

pub struct PromptReadParams<'a> {
    pub prompt_prefix: &'a str,
    pub prompt_cols: u16,
    pub mode_hint: &'a str,
    pub history: &'a [String],
    pub slash_cmds: &'a [(&'a str, &'a str)],
    pub workspace_files: &'a [String],
    pub initial_draft: Option<&'a str>,
}

pub fn read_prompt_crossterm(
    prompt_prefix: &str,
    prompt_cols: u16,
    mode_hint: &str,
    history: &[String],
    slash_cmds: &[(&str, &str)],
    workspace_files: &[String],
    cancel: &CancelToken,
) -> Result<PromptOutcome, String> {
    read_prompt_crossterm_with_prefill(
        &PromptReadParams {
            prompt_prefix,
            prompt_cols,
            mode_hint,
            history,
            slash_cmds,
            workspace_files,
            initial_draft: None,
        },
        cancel,
    )
}

pub fn read_prompt_crossterm_with_prefill(
    params: &PromptReadParams<'_>,
    cancel: &CancelToken,
) -> Result<PromptOutcome, String> {
    read_prompt_crossterm_preserving_draft(params, cancel).map(|(outcome, _)| outcome)
}

pub(crate) fn read_prompt_crossterm_preserving_draft(
    params: &PromptReadParams<'_>,
    cancel: &CancelToken,
) -> Result<(PromptOutcome, Option<String>), String> {
    let prompt_prefix = params.prompt_prefix;
    let prompt_cols = params.prompt_cols;
    let mode_hint = params.mode_hint;
    let slash_cmds = params.slash_cmds;
    let workspace_files = params.workspace_files;
    let _guard = RawModeGuard::enter(true)?;
    let mut state = EditorState::new(params.history.to_vec());
    if let Some(draft) = params.initial_draft.filter(|d| !d.is_empty()) {
        state.insert_str(&sanitize_terminal_text(draft));
    }
    let mut out = io::stdout();
    let mut region = LiveRegion::new();
    redraw_editor(
        &mut out,
        &mut region,
        prompt_prefix,
        prompt_cols,
        mode_hint,
        &state,
    );

    let mut last_char_at: Option<Instant> = None;
    let mut burst_chars: usize = 0;

    loop {
        if cancel.is_cancelled() {
            clear_rendered_block(&mut out, &mut region);
            return Err("cancelled".to_string());
        }
        let has_event = poll(Duration::from_millis(40)).map_err(|e| format!("poll event: {e}"))?;
        if !has_event {
            continue;
        }
        let mut dirty = false;
        let mut burst_buf = String::new();
        // Coalesce rapid pasted events (Windows ConPTY delivers pastes as bursts of Key events)
        // into a single paste insertion & single redraw.
        loop {
            let ev = read().map_err(|e| format!("read event: {e}"))?;
            let now = Instant::now();
            match ev {
                Event::Resize(_, _) => {
                    dirty = true;
                }
                Event::Paste(pasted) => {
                    if !burst_buf.is_empty() {
                        state.insert_pasted(&burst_buf);
                        burst_buf.clear();
                    }
                    let clean = sanitize_terminal_text(&pasted);
                    state.insert_pasted(&clean);
                    last_char_at = Some(now);
                    burst_chars = burst_chars.saturating_add(clean.chars().count().max(4));
                    dirty = true;
                }
                Event::Key(KeyEvent {
                    code,
                    modifiers,
                    kind: KeyEventKind::Press | KeyEventKind::Repeat,
                    ..
                }) => {
                    let ctrl = modifiers.contains(KeyModifiers::CONTROL);
                    let shift = modifiers.contains(KeyModifiers::SHIFT);
                    let alt = modifiers.contains(KeyModifiers::ALT);

                    let is_burst_text_key = matches!(code, KeyCode::Char(_) if !ctrl && !alt)
                        || (matches!(code, KeyCode::Enter) && !shift && !alt && !ctrl);
                    if !is_burst_text_key && !burst_buf.is_empty() {
                        state.insert_pasted(&burst_buf);
                        burst_buf.clear();
                    }

                    if state.in_reverse_search() {
                        match code {
                            KeyCode::Char('r') if ctrl => {
                                state.start_or_next_reverse_search();
                                dirty = true;
                            }
                            KeyCode::Esc => {
                                state.cancel_reverse_search();
                                dirty = true;
                            }
                            KeyCode::Enter => {
                                state.accept_reverse_search();
                                dirty = true;
                            }
                            KeyCode::Backspace => {
                                state.reverse_search_backspace();
                                dirty = true;
                            }
                            KeyCode::Char('c') if ctrl => {
                                state.cancel_reverse_search();
                                dirty = true;
                            }
                            KeyCode::Char(ch) if !ctrl && !alt => {
                                state.reverse_search_push_char(ch);
                                dirty = true;
                            }
                            _ => {
                                state.accept_reverse_search();
                                dirty = true;
                            }
                        }
                        if !poll(Duration::ZERO).unwrap_or(false) {
                            break;
                        }
                        continue;
                    }

                    match code {
                        KeyCode::BackTab => {
                            let draft = state.expand_pastes();
                            clear_rendered_block(&mut out, &mut region);
                            let _ = out.flush();
                            return Ok((
                                PromptOutcome::CyclePermissionMode,
                                (!draft.is_empty()).then_some(draft),
                            ));
                        }
                        KeyCode::Enter if shift || alt => {
                            state.insert_newline();
                            dirty = true;
                        }
                        KeyCode::Char('j') if ctrl => {
                            state.insert_newline();
                            dirty = true;
                        }
                        KeyCode::Enter => {
                            let since_last = last_char_at.map(|t| now.saturating_duration_since(t));
                            let has_queued = poll(Duration::from_millis(10)).unwrap_or(false);
                            if should_treat_enter_as_paste_newline(
                                has_queued,
                                burst_chars,
                                since_last,
                            ) {
                                burst_buf.push('\n');
                                last_char_at = Some(now);
                                dirty = true;
                            } else {
                                if !burst_buf.is_empty() {
                                    state.insert_pasted(&burst_buf);
                                    burst_buf.clear();
                                }
                                let display_raw = state.text().to_string();
                                let submitted = state.expand_pastes();
                                state.close_completions();
                                redraw_editor(
                                    &mut out,
                                    &mut region,
                                    prompt_prefix,
                                    prompt_cols,
                                    mode_hint,
                                    &state,
                                );
                                clear_rendered_block(&mut out, &mut region);
                                let (display_submitted, _) =
                                    mask_sensitive_input(&display_raw, display_raw.len());
                                for (idx, line) in display_submitted.split('\n').enumerate() {
                                    let clean = sanitize_terminal_text(line);
                                    if idx == 0 {
                                        let _ = write!(out, "{prompt_prefix}{clean}\r\n");
                                    } else {
                                        let _ = write!(out, "  · {clean}\r\n");
                                    }
                                }
                                let _ = out.flush();
                                return Ok((PromptOutcome::Submit(submitted), None));
                            }
                        }
                        KeyCode::Tab => {
                            burst_chars = 0;
                            if !state.completions().is_empty() {
                                let _ = state.accept_completion();
                            }
                            dirty = true;
                        }
                        KeyCode::Up => {
                            burst_chars = 0;
                            if !state.completions().is_empty() {
                                state.prev_completion();
                            } else if !state.move_line_up() {
                                state.history_prev();
                            }
                            dirty = true;
                        }
                        KeyCode::Down => {
                            burst_chars = 0;
                            if !state.completions().is_empty() {
                                state.next_completion();
                            } else if !state.move_line_down() {
                                state.history_next();
                            }
                            dirty = true;
                        }
                        KeyCode::Left if ctrl || alt => {
                            burst_chars = 0;
                            state.move_word_left();
                            dirty = true;
                        }
                        KeyCode::Right if ctrl || alt => {
                            burst_chars = 0;
                            state.move_word_right();
                            dirty = true;
                        }
                        KeyCode::Left => {
                            burst_chars = 0;
                            state.move_left();
                            dirty = true;
                        }
                        KeyCode::Right => {
                            burst_chars = 0;
                            state.move_right();
                            dirty = true;
                        }
                        KeyCode::Home => {
                            burst_chars = 0;
                            state.move_line_start();
                            dirty = true;
                        }
                        KeyCode::End => {
                            burst_chars = 0;
                            state.move_line_end();
                            dirty = true;
                        }
                        KeyCode::Char('a') if ctrl => {
                            burst_chars = 0;
                            state.move_line_start();
                            dirty = true;
                        }
                        KeyCode::Char('e') if ctrl => {
                            burst_chars = 0;
                            state.move_line_end();
                            dirty = true;
                        }
                        KeyCode::Char('w') if ctrl => {
                            burst_chars = 0;
                            state.delete_word_backward();
                            dirty = true;
                        }
                        KeyCode::Char('u') if ctrl => {
                            burst_chars = 0;
                            state.clear_to_line_start();
                            dirty = true;
                        }
                        KeyCode::Char('k') if ctrl => {
                            burst_chars = 0;
                            state.kill_to_line_end();
                            dirty = true;
                        }
                        KeyCode::Char('r') if ctrl => {
                            burst_chars = 0;
                            state.start_or_next_reverse_search();
                            dirty = true;
                        }
                        KeyCode::Char('z' | '_') if ctrl => {
                            burst_chars = 0;
                            let _ = state.undo();
                            dirty = true;
                        }
                        KeyCode::Char('z') if alt => {
                            burst_chars = 0;
                            let _ = state.redo();
                            dirty = true;
                        }
                        KeyCode::Char('y') if ctrl => {
                            burst_chars = 0;
                            let _ = state.yank();
                            dirty = true;
                        }
                        KeyCode::Char('y') if alt => {
                            burst_chars = 0;
                            let _ = state.yank_pop();
                            dirty = true;
                        }
                        KeyCode::Char('c') if ctrl => {
                            if state.text().is_empty() {
                                clear_rendered_block(&mut out, &mut region);
                                let _ = write!(out, "{prompt_prefix}^C\r\n");
                                let _ = out.flush();
                                return Ok((PromptOutcome::Interrupt, None));
                            }
                            burst_chars = 0;
                            state.clear_with_undo();
                            dirty = true;
                        }
                        KeyCode::Char('d') if ctrl && state.text().is_empty() => {
                            clear_rendered_block(&mut out, &mut region);
                            let _ = out.flush();
                            return Ok((PromptOutcome::Eof, None));
                        }
                        KeyCode::Char('o') if ctrl => {
                            let draft = state.expand_pastes();
                            clear_rendered_block(&mut out, &mut region);
                            let _ = out.flush();
                            return Ok((
                                PromptOutcome::OpenFoldInspector,
                                (!draft.is_empty()).then_some(draft),
                            ));
                        }
                        KeyCode::Esc => {
                            burst_chars = 0;
                            if !state.cancel_reverse_search() {
                                if !state.completions().is_empty() {
                                    state.close_completions();
                                } else {
                                    state.clear_with_undo();
                                }
                            }
                            dirty = true;
                        }
                        KeyCode::Backspace => {
                            burst_chars = 0;
                            state.backspace();
                            dirty = true;
                        }
                        KeyCode::Delete => {
                            burst_chars = 0;
                            state.delete_forward();
                            dirty = true;
                        }
                        KeyCode::Char(ch) if !ctrl && !alt => {
                            let rapid = last_char_at.is_some_and(|t| {
                                now.saturating_duration_since(t) <= Duration::from_millis(20)
                            });
                            burst_chars = if rapid {
                                burst_chars.saturating_add(1)
                            } else {
                                1
                            };
                            last_char_at = Some(now);
                            burst_buf.push(ch);
                            dirty = true;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }

            if !poll(Duration::ZERO).unwrap_or(false) {
                break;
            }
        }
        if !burst_buf.is_empty() {
            state.insert_pasted(&burst_buf);
            burst_buf.clear();
        }
        if dirty {
            if !state.in_reverse_search() {
                state.update_completions(slash_cmds, workspace_files);
            }
            redraw_editor(
                &mut out,
                &mut region,
                prompt_prefix,
                prompt_cols,
                mode_hint,
                &state,
            );
        }
    }
}

pub fn read_single_approval_key_crossterm(cancel: &CancelToken) -> Result<Option<char>, String> {
    let _guard = RawModeGuard::enter(false)?;
    let mut out = io::stdout();
    loop {
        if cancel.is_cancelled() {
            return Err("cancelled".to_string());
        }
        if !poll(Duration::from_millis(40)).map_err(|e| format!("poll approval key: {e}"))? {
            continue;
        }
        if let Event::Key(KeyEvent {
            code,
            modifiers,
            kind: KeyEventKind::Press | KeyEventKind::Repeat,
            ..
        }) = read().map_err(|e| format!("read approval key: {e}"))?
        {
            let ctrl = modifiers.contains(KeyModifiers::CONTROL);
            let ch = match code {
                KeyCode::Char('c') if ctrl => Some('n'),
                KeyCode::Char(c) if !ctrl && !modifiers.contains(KeyModifiers::ALT) => Some(c),
                KeyCode::Esc | KeyCode::Enter => Some('n'),
                _ => None,
            };
            if let Some(c) = ch {
                let echo = sanitize_terminal_text(&c.to_string());
                let _ = write!(out, "{echo}\r\n");
                let _ = out.flush();
                return Ok(Some(c));
            }
        }
    }
}

pub fn select_menu_crossterm(
    title: &str,
    items: &[String],
    cancel: &CancelToken,
) -> Result<Option<usize>, String> {
    if items.is_empty() {
        return Ok(None);
    }
    let _guard = RawModeGuard::enter(false)?;
    let mut out = io::stdout();
    let mut selected = 0usize;
    let mut scroll_top = 0usize;
    let clean_title = sanitize_terminal_text(title);
    let clean_items: Vec<String> = items.iter().map(|s| sanitize_terminal_text(s)).collect();
    let window_cap = || -> usize {
        size()
            .map(|(_, h)| usize::from(h).saturating_sub(4).max(3))
            .unwrap_or(15)
    };
    let compute_rows = |start: usize, count: usize| -> u16 {
        let term_w = size().map(|(w, _)| usize::from(w).max(20)).unwrap_or(80);
        let mut rows = measure_wrapped_line(0, &clean_title, term_w).0.max(1);
        for item in clean_items.iter().skip(start).take(count) {
            rows = rows.saturating_add(measure_wrapped_line(4, item, term_w).0.max(1));
        }
        if clean_items.len() > count {
            rows = rows.saturating_add(1);
        }
        rows.saturating_add(1)
    };

    let draw = |out: &mut io::Stdout,
                sel: usize,
                start: usize,
                count: usize,
                first: bool,
                prev_rows: u16|
     -> u16 {
        if !first {
            let _ = execute!(
                out,
                MoveUp(prev_rows.saturating_sub(1)),
                MoveToColumn(0),
                Clear(ClearType::FromCursorDown)
            );
        }
        let _ = write!(out, "\x1b[1;36m{clean_title}\x1b[0m\r\n");
        let end = (start + count).min(clean_items.len());
        for (idx, item) in clean_items.iter().enumerate().take(end).skip(start) {
            if idx == sel {
                let _ = write!(out, "  \x1b[1;36m▸ {item}\x1b[0m\r\n");
            } else {
                let _ = write!(out, "    {item}\r\n");
            }
        }
        if clean_items.len() > count {
            let _ = write!(
                out,
                "  \x1b[2m({}-{}/{})\x1b[0m\r\n",
                start + 1,
                end,
                clean_items.len()
            );
        }
        let _ = write!(
            out,
            "  \x1b[2m↑/↓: move | PgUp/PgDn: page | Enter: select | Esc: back\x1b[0m"
        );
        let _ = out.flush();
        compute_rows(start, count)
    };

    let mut vis = window_cap();
    let mut total_rows = draw(&mut out, selected, scroll_top, vis, true, 0);

    loop {
        if cancel.is_cancelled() {
            let _ = execute!(
                out,
                MoveUp(total_rows.saturating_sub(1)),
                MoveToColumn(0),
                Clear(ClearType::FromCursorDown)
            );
            return Ok(None);
        }
        if !poll(Duration::from_millis(40)).map_err(|e| format!("poll menu: {e}"))? {
            continue;
        }
        match read().map_err(|e| format!("read menu: {e}"))? {
            Event::Resize(_, _) => {
                vis = window_cap();
                if selected < scroll_top {
                    scroll_top = selected;
                } else if selected >= scroll_top + vis {
                    scroll_top = selected + 1 - vis;
                }
                total_rows = draw(&mut out, selected, scroll_top, vis, false, total_rows);
            }
            Event::Key(KeyEvent {
                code,
                modifiers,
                kind: KeyEventKind::Press | KeyEventKind::Repeat,
                ..
            }) => {
                let ctrl = modifiers.contains(KeyModifiers::CONTROL);
                match code {
                    KeyCode::Up | KeyCode::Char('k') => {
                        selected = if selected == 0 {
                            items.len() - 1
                        } else {
                            selected - 1
                        };
                        if selected < scroll_top {
                            scroll_top = selected;
                        } else if selected >= scroll_top + vis {
                            scroll_top = selected + 1 - vis;
                        }
                        total_rows = draw(&mut out, selected, scroll_top, vis, false, total_rows);
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        selected = (selected + 1) % items.len();
                        if selected < scroll_top {
                            scroll_top = selected;
                        } else if selected >= scroll_top + vis {
                            scroll_top = selected + 1 - vis;
                        }
                        total_rows = draw(&mut out, selected, scroll_top, vis, false, total_rows);
                    }
                    KeyCode::PageUp => {
                        selected = selected.saturating_sub(vis);
                        if selected < scroll_top {
                            scroll_top = selected;
                        }
                        total_rows = draw(&mut out, selected, scroll_top, vis, false, total_rows);
                    }
                    KeyCode::PageDown => {
                        selected = (selected + vis).min(items.len() - 1);
                        if selected >= scroll_top + vis {
                            scroll_top = selected + 1 - vis;
                        }
                        total_rows = draw(&mut out, selected, scroll_top, vis, false, total_rows);
                    }
                    KeyCode::Home => {
                        selected = 0;
                        scroll_top = 0;
                        total_rows = draw(&mut out, selected, scroll_top, vis, false, total_rows);
                    }
                    KeyCode::End => {
                        selected = items.len() - 1;
                        scroll_top = items.len().saturating_sub(vis);
                        total_rows = draw(&mut out, selected, scroll_top, vis, false, total_rows);
                    }
                    KeyCode::Enter => {
                        let _ = execute!(
                            out,
                            MoveUp(total_rows.saturating_sub(1)),
                            MoveToColumn(0),
                            Clear(ClearType::FromCursorDown)
                        );
                        let _ = out.flush();
                        return Ok(Some(selected));
                    }
                    KeyCode::Esc | KeyCode::Char('q') => {
                        let _ = execute!(
                            out,
                            MoveUp(total_rows.saturating_sub(1)),
                            MoveToColumn(0),
                            Clear(ClearType::FromCursorDown)
                        );
                        let _ = out.flush();
                        return Ok(None);
                    }
                    KeyCode::Char('c') if ctrl => {
                        let _ = execute!(
                            out,
                            MoveUp(total_rows.saturating_sub(1)),
                            MoveToColumn(0),
                            Clear(ClearType::FromCursorDown)
                        );
                        let _ = out.flush();
                        return Ok(None);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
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
    let set_raw_flag = |val: bool| {
        let mut g = sync.watcher_in_raw.0.lock();
        *g = val;
        sync.watcher_in_raw.1.notify_all();
    };
    let mut raw_guard: Option<RawModeGuard> = None;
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
                Err(_) => return,
            }
        }
        match poll(Duration::from_millis(40)) {
            Ok(true) if !sync.paused.load(Ordering::Acquire) => {
                if let Ok(Event::Key(KeyEvent {
                    code,
                    modifiers,
                    kind: KeyEventKind::Press | KeyEventKind::Repeat,
                    ..
                })) = read()
                {
                    let ctrl = modifiers.contains(KeyModifiers::CONTROL);
                    if code == KeyCode::Esc || (ctrl && code == KeyCode::Char('c')) {
                        cancel.cancel();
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
                                        *slot.lock() = Some(draft);
                                    }
                                }
                                SteerInputOutcome::Cancelled => {}
                            }
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    if raw_guard.take().is_some() {
        set_raw_flag(false);
    }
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
                        KeyCode::Backspace => {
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
                    KeyCode::Backspace => {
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
