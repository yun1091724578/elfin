use super::state::{
    display_width, mask_sensitive_input, sanitize_terminal_text, EditorState, PromptOutcome,
};
use corin::core::CancelToken;
use crossterm::cursor::{MoveToColumn, MoveUp};
use crossterm::event::{
    poll, read, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent,
    KeyEventKind, KeyModifiers,
};
use crossterm::execute;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, size, Clear, ClearType};
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

static RAW_MODE_DEPTH: AtomicUsize = AtomicUsize::new(0);

pub fn is_raw_mode_active() -> bool {
    RAW_MODE_DEPTH.load(Ordering::Acquire) > 0
}

struct RawModeGuard {
    active: bool,
    bracketed_paste: bool,
}

impl RawModeGuard {
    fn enter(bracketed_paste: bool) -> Result<Self, String> {
        enable_raw_mode().map_err(|e| format!("enable raw mode: {e}"))?;
        RAW_MODE_DEPTH.fetch_add(1, Ordering::AcqRel);
        if bracketed_paste {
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
            if self.bracketed_paste {
                let _ = execute!(io::stdout(), DisableBracketedPaste);
            }
            let _ = disable_raw_mode();
            RAW_MODE_DEPTH.fetch_sub(1, Ordering::AcqRel);
            self.active = false;
        }
    }
}

struct RenderedBlock {
    total_rows: u16,
    cursor_row_from_top: u16,
}

fn clear_rendered_block(out: &mut impl Write, prev: &RenderedBlock) {
    if prev.total_rows == 0 {
        return;
    }
    if prev.cursor_row_from_top > 0 {
        let _ = execute!(out, MoveUp(prev.cursor_row_from_top));
    }
    let _ = execute!(out, MoveToColumn(0), Clear(ClearType::FromCursorDown));
}

fn redraw_editor(
    out: &mut impl Write,
    prev: &RenderedBlock,
    prompt_prefix: &str,
    prompt_cols: u16,
    mode_hint: &str,
    state: &EditorState,
) -> RenderedBlock {
    clear_rendered_block(out, prev);

    let (masked_text, masked_cursor) = mask_sensitive_input(state.text(), state.cursor_byte());
    let text = masked_text.as_str();
    let lines: Vec<&str> = text.split('\n').collect();

    let before_cursor = &text[..masked_cursor];
    let cursor_line_idx = before_cursor.bytes().filter(|&b| b == b'\n').count();
    let line_start_byte = before_cursor.rfind('\n').map(|i| i + 1).unwrap_or(0);
    let col_in_line = display_width(&before_cursor[line_start_byte..]) as u16;
    let term_w = size().map(|(w, _)| usize::from(w).max(20)).unwrap_or(80);
    let mut visual_rows_before_cursor = 0u16;
    let mut total_text_rows = 0u16;
    for (idx, line) in lines.iter().enumerate() {
        let prefix_w = if idx == 0 {
            usize::from(prompt_cols)
        } else {
            4
        };
        let clean_line = sanitize_terminal_text(line);
        let line_w = prefix_w.saturating_add(display_width(&clean_line));
        let wrapped = line_w.max(1).div_ceil(term_w) as u16;
        if idx < cursor_line_idx {
            visual_rows_before_cursor = visual_rows_before_cursor.saturating_add(wrapped);
        } else if idx == cursor_line_idx {
            let cur_w = prefix_w.saturating_add(usize::from(col_in_line));
            let cur_row_in_line = (cur_w / term_w) as u16;
            visual_rows_before_cursor = visual_rows_before_cursor.saturating_add(cur_row_in_line);
        }
        total_text_rows = total_text_rows.saturating_add(wrapped);
        if idx == 0 {
            let _ = write!(out, "{prompt_prefix}{clean_line}\r\n");
        } else {
            let _ = write!(out, "  · {clean_line}\r\n");
        }
    }
    let cursor_col = if cursor_line_idx == 0 {
        (usize::from(prompt_cols).saturating_add(usize::from(col_in_line)) % term_w) as u16
    } else {
        (4usize.saturating_add(usize::from(col_in_line)) % term_w) as u16
    };

    let mut comp_rows = 0u16;
    for (idx, item) in state.completions().iter().enumerate() {
        let marker = if idx == state.completion_idx() {
            "▸"
        } else {
            " "
        };
        let clean_label = sanitize_terminal_text(&item.label);
        let label_w = 4usize.saturating_add(display_width(&clean_label));
        comp_rows = comp_rows.saturating_add(label_w.max(1).div_ceil(term_w) as u16);
        let _ = write!(out, "  \x1b[36m{marker} {clean_label}\x1b[0m\r\n");
    }

    let clean_hint = sanitize_terminal_text(mode_hint);
    let hint_rows = 2usize
        .saturating_add(display_width(&clean_hint))
        .max(1)
        .div_ceil(term_w) as u16;
    let _ = write!(out, "  \x1b[2m{clean_hint}\x1b[0m");
    let total_rows = total_text_rows
        .saturating_add(comp_rows)
        .saturating_add(hint_rows);
    let rows_up = total_rows.saturating_sub(1 + visual_rows_before_cursor);
    if rows_up > 0 {
        let _ = execute!(out, MoveUp(rows_up));
    }
    let _ = execute!(out, MoveToColumn(cursor_col));
    let _ = out.flush();

    RenderedBlock {
        total_rows,
        cursor_row_from_top: cursor_line_idx as u16,
    }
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
    let _guard = RawModeGuard::enter(true)?;
    let mut state = EditorState::new(history.to_vec());
    let mut out = io::stdout();
    let mut rendered = RenderedBlock {
        total_rows: 0,
        cursor_row_from_top: 0,
    };
    rendered = redraw_editor(
        &mut out,
        &rendered,
        prompt_prefix,
        prompt_cols,
        mode_hint,
        &state,
    );

    loop {
        if cancel.is_cancelled() {
            clear_rendered_block(&mut out, &rendered);
            return Err("cancelled".to_string());
        }
        let has_event = poll(Duration::from_millis(40)).map_err(|e| format!("poll event: {e}"))?;
        if !has_event {
            continue;
        }
        let ev = read().map_err(|e| format!("read event: {e}"))?;
        match ev {
            Event::Paste(pasted) => {
                let clean = sanitize_terminal_text(&pasted);
                state.insert_str(&clean);
                state.update_completions(slash_cmds, workspace_files);
                rendered = redraw_editor(
                    &mut out,
                    &rendered,
                    prompt_prefix,
                    prompt_cols,
                    mode_hint,
                    &state,
                );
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

                match code {
                    KeyCode::BackTab => {
                        clear_rendered_block(&mut out, &rendered);
                        let _ = out.flush();
                        return Ok(PromptOutcome::CyclePermissionMode);
                    }
                    KeyCode::Enter if shift || alt => {
                        state.insert_newline();
                        state.update_completions(slash_cmds, workspace_files);
                    }
                    KeyCode::Char('j') if ctrl => {
                        state.insert_newline();
                        state.update_completions(slash_cmds, workspace_files);
                    }
                    KeyCode::Enter => {
                        let submitted = state.text().to_string();
                        state.close_completions();
                        rendered = redraw_editor(
                            &mut out,
                            &rendered,
                            prompt_prefix,
                            prompt_cols,
                            mode_hint,
                            &state,
                        );
                        clear_rendered_block(&mut out, &rendered);
                        let (display_submitted, _) =
                            mask_sensitive_input(&submitted, submitted.len());
                        for (idx, line) in display_submitted.split('\n').enumerate() {
                            let clean = sanitize_terminal_text(line);
                            if idx == 0 {
                                let _ = write!(out, "{prompt_prefix}{clean}\r\n");
                            } else {
                                let _ = write!(out, "  · {clean}\r\n");
                            }
                        }
                        let _ = out.flush();
                        return Ok(PromptOutcome::Submit(submitted));
                    }
                    KeyCode::Tab => {
                        if !state.completions().is_empty() {
                            let _ = state.accept_completion();
                            state.update_completions(slash_cmds, workspace_files);
                        } else {
                            state.update_completions(slash_cmds, workspace_files);
                        }
                    }
                    KeyCode::Up => {
                        if !state.completions().is_empty() {
                            state.prev_completion();
                        } else {
                            state.history_prev();
                            state.update_completions(slash_cmds, workspace_files);
                        }
                    }
                    KeyCode::Down => {
                        if !state.completions().is_empty() {
                            state.next_completion();
                        } else {
                            state.history_next();
                            state.update_completions(slash_cmds, workspace_files);
                        }
                    }
                    KeyCode::Left if ctrl || alt => state.move_word_left(),
                    KeyCode::Right if ctrl || alt => state.move_word_right(),
                    KeyCode::Left => state.move_left(),
                    KeyCode::Right => state.move_right(),
                    KeyCode::Home => state.move_line_start(),
                    KeyCode::End => state.move_line_end(),
                    KeyCode::Char('a') if ctrl => state.move_line_start(),
                    KeyCode::Char('e') if ctrl => state.move_line_end(),
                    KeyCode::Char('w') if ctrl => {
                        state.delete_word_backward();
                        state.update_completions(slash_cmds, workspace_files);
                    }
                    KeyCode::Char('u') if ctrl => {
                        state.clear_to_line_start();
                        state.update_completions(slash_cmds, workspace_files);
                    }
                    KeyCode::Char('k') if ctrl => {
                        state.kill_to_line_end();
                        state.update_completions(slash_cmds, workspace_files);
                    }
                    KeyCode::Char('c') if ctrl => {
                        if state.text().is_empty() {
                            clear_rendered_block(&mut out, &rendered);
                            let _ = write!(out, "{prompt_prefix}^C\r\n");
                            let _ = out.flush();
                            return Ok(PromptOutcome::Interrupt);
                        }
                        state.clear();
                    }
                    KeyCode::Char('d') if ctrl && state.text().is_empty() => {
                        clear_rendered_block(&mut out, &rendered);
                        let _ = out.flush();
                        return Ok(PromptOutcome::Eof);
                    }
                    KeyCode::Esc => {
                        if !state.completions().is_empty() {
                            state.close_completions();
                        } else {
                            state.clear();
                        }
                    }
                    KeyCode::Backspace => {
                        state.backspace();
                        state.update_completions(slash_cmds, workspace_files);
                    }
                    KeyCode::Delete => {
                        state.delete_forward();
                        state.update_completions(slash_cmds, workspace_files);
                    }
                    KeyCode::Char(ch) if !ctrl && !alt => {
                        state.insert_char(ch);
                        state.update_completions(slash_cmds, workspace_files);
                    }
                    _ => {}
                }
                rendered = redraw_editor(
                    &mut out,
                    &rendered,
                    prompt_prefix,
                    prompt_cols,
                    mode_hint,
                    &state,
                );
            }
            _ => {}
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
                KeyCode::Char(c) if !ctrl => Some(c),
                KeyCode::Esc | KeyCode::Enter => Some('n'),
                _ => None,
            };
            if let Some(c) = ch {
                let _ = write!(out, "{c}\r\n");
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
    let term_w = size().map(|(w, _)| usize::from(w).max(20)).unwrap_or(80);
    let clean_title = sanitize_terminal_text(title);
    let clean_items: Vec<String> = items.iter().map(|s| sanitize_terminal_text(s)).collect();
    let mut total_rows = display_width(&clean_title).max(1).div_ceil(term_w) as u16;
    for item in &clean_items {
        total_rows = total_rows.saturating_add(
            4usize
                .saturating_add(display_width(item))
                .max(1)
                .div_ceil(term_w) as u16,
        );
    }
    total_rows = total_rows.saturating_add(1);

    let draw = |out: &mut io::Stdout, sel: usize, first: bool| {
        if !first {
            let _ = execute!(
                out,
                MoveUp(total_rows.saturating_sub(1)),
                MoveToColumn(0),
                Clear(ClearType::FromCursorDown)
            );
        }
        let _ = write!(out, "\x1b[1;36m{clean_title}\x1b[0m\r\n");
        for (idx, item) in clean_items.iter().enumerate() {
            if idx == sel {
                let _ = write!(out, "  \x1b[1;36m▸ {item}\x1b[0m\r\n");
            } else {
                let _ = write!(out, "    {item}\r\n");
            }
        }
        let _ = write!(out, "  \x1b[2m↑/↓: move | Enter: select | Esc: back\x1b[0m");
        let _ = out.flush();
    };

    draw(&mut out, selected, true);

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
        if let Event::Key(KeyEvent {
            code,
            modifiers,
            kind: KeyEventKind::Press | KeyEventKind::Repeat,
            ..
        }) = read().map_err(|e| format!("read menu: {e}"))?
        {
            let ctrl = modifiers.contains(KeyModifiers::CONTROL);
            match code {
                KeyCode::Up | KeyCode::Char('k') => {
                    selected = if selected == 0 {
                        items.len() - 1
                    } else {
                        selected - 1
                    };
                    draw(&mut out, selected, false);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    selected = (selected + 1) % items.len();
                    draw(&mut out, selected, false);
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
    }
}

pub fn watch_interrupt_crossterm(
    cancel: &CancelToken,
    stop: &AtomicBool,
    paused: &AtomicBool,
    watcher_in_raw: &(Mutex<bool>, Condvar),
) {
    let set_raw_flag = |val: bool| {
        let mut g = watcher_in_raw.0.lock().unwrap_or_else(|e| e.into_inner());
        *g = val;
        watcher_in_raw.1.notify_all();
    };
    let mut raw_guard: Option<RawModeGuard> = None;
    while !stop.load(Ordering::Acquire) && !cancel.is_cancelled() {
        if paused.load(Ordering::Acquire) {
            if raw_guard.take().is_some() {
                set_raw_flag(false);
            }
            std::thread::sleep(Duration::from_millis(25));
            continue;
        }
        if raw_guard.is_none() {
            match RawModeGuard::enter(false) {
                Ok(g) => {
                    raw_guard = Some(g);
                    set_raw_flag(true);
                }
                Err(_) => return,
            }
        }
        match poll(Duration::from_millis(40)) {
            Ok(true) if !paused.load(Ordering::Acquire) => {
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
