//! Interactive clickable (mouse + keyboard) accordion viewer for collapsed thinking and
//! tool-call process items.
//!
//! Enters alternate screen + mouse capture ONLY while the inspector is open and restores the
//! main terminal (leaving native scrollback and drag-to-copy intact) via an RAII guard on exit.

use super::state::sanitize_terminal_text;
use corin::core::CancelToken;
use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::event::{
    poll, read, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, size, Clear, ClearType, EnterAlternateScreen,
    LeaveAlternateScreen,
};
use std::io::{self, Write};
use std::time::Duration;

/// A single collapsible entry displayed in the interactive fold inspector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldInspectEntry {
    pub header: String,
    pub detail_lines: Vec<String>,
}

struct InspectorScreenGuard {
    active: bool,
}

impl InspectorScreenGuard {
    fn enter() -> Result<Self, String> {
        enable_raw_mode().map_err(|e| format!("enable raw mode: {e}"))?;
        let mut out = io::stdout();
        let _ = execute!(out, EnterAlternateScreen, EnableMouseCapture, Hide);
        Ok(Self { active: true })
    }
}

impl Drop for InspectorScreenGuard {
    fn drop(&mut self) {
        if self.active {
            let mut out = io::stdout();
            let _ = execute!(out, DisableMouseCapture, Show, LeaveAlternateScreen);
            let _ = disable_raw_mode();
            self.active = false;
        }
    }
}

#[derive(Debug, Clone)]
struct VisualRow {
    entry_idx: usize,
    is_header: bool,
    text: String,
}

fn build_visual_rows(entries: &[FoldInspectEntry], expanded: &[bool]) -> Vec<VisualRow> {
    let mut rows = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        let is_open = expanded.get(idx).copied().unwrap_or(false);
        let arrow = if is_open { "▾" } else { "▸" };
        rows.push(VisualRow {
            entry_idx: idx,
            is_header: true,
            text: format!("{arrow} {}", sanitize_terminal_text(&entry.header)),
        });
        if is_open {
            for line in &entry.detail_lines {
                rows.push(VisualRow {
                    entry_idx: idx,
                    is_header: false,
                    text: format!("    {}", sanitize_terminal_text(line)),
                });
            }
        }
    }
    rows
}

fn truncate_to_cols(s: &str, max_cols: usize) -> String {
    let mut out = String::new();
    let mut cols = 0usize;
    for ch in s.chars() {
        let w = super::state::char_display_width(ch);
        if cols + w > max_cols {
            if max_cols >= 1 && cols < max_cols {
                out.push('…');
            }
            break;
        }
        out.push(ch);
        cols += w;
    }
    out
}

fn draw_inspector(
    out: &mut impl Write,
    title: &str,
    rows: &[VisualRow],
    selected_entry: usize,
    scroll_top: usize,
    term_w: u16,
    term_h: u16,
) {
    let w = (term_w as usize).max(20);
    let h = (term_h as usize).max(6);
    let header_rows = 2usize;
    let footer_rows = 1usize;
    let body_h = h.saturating_sub(header_rows + footer_rows).max(1);

    let _ = execute!(out, MoveTo(0, 0), Clear(ClearType::All));
    let title_line = truncate_to_cols(&format!(" {title} "), w);
    let _ = write!(out, "\x1b[1;36m{title_line}\x1b[0m\r\n");
    let hint_line = truncate_to_cols(
        " Click any item or press Enter/Space to expand/collapse · ↑/↓ scroll · a toggle all · Esc/q/Ctrl+O close",
        w,
    );
    let _ = write!(out, "\x1b[2m{hint_line}\x1b[0m\r\n");

    for offset in 0..body_h {
        let row_idx = scroll_top + offset;
        let Some(vrow) = rows.get(row_idx) else {
            let _ = write!(out, "\r\n");
            continue;
        };
        let clipped = truncate_to_cols(&vrow.text, w.saturating_sub(2));
        if vrow.is_header && vrow.entry_idx == selected_entry {
            let _ = write!(out, "\x1b[7;1m {clipped}\x1b[0m\r\n");
        } else if vrow.is_header {
            let _ = write!(out, "\x1b[33m {clipped}\x1b[0m\r\n");
        } else {
            let _ = write!(out, "\x1b[2m {clipped}\x1b[0m\r\n");
        }
    }

    let status = truncate_to_cols(
        &format!(
            " item {}/{} · rows {}-{}/{}",
            selected_entry + 1,
            rows.iter().filter(|r| r.is_header).count().max(1),
            (scroll_top + 1).min(rows.len().max(1)),
            (scroll_top + body_h).min(rows.len()),
            rows.len()
        ),
        w,
    );
    let _ = write!(out, "\x1b[2m{status}\x1b[0m");
    let _ = out.flush();
}

/// Open an interactive mouse-clickable + keyboard-navigable accordion inspector for collapsed
/// thinking and tool-call items.
pub fn inspect_folds_crossterm(
    title: &str,
    entries: &[FoldInspectEntry],
    cancel: &CancelToken,
) -> Result<(), String> {
    if entries.is_empty() {
        return Ok(());
    }
    let _guard = InspectorScreenGuard::enter()?;
    let mut out = io::stdout();
    let mut expanded = vec![false; entries.len()];
    let mut selected_entry = entries.len().saturating_sub(1);
    let mut scroll_top = 0usize;
    let mut dirty = true;

    loop {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let (term_w, term_h) = size().unwrap_or((100, 30));
        let body_h = (term_h as usize).saturating_sub(3).max(1);
        let rows = build_visual_rows(entries, &expanded);

        if dirty {
            if let Some(sel_row) = rows
                .iter()
                .position(|r| r.is_header && r.entry_idx == selected_entry)
            {
                if sel_row < scroll_top {
                    scroll_top = sel_row;
                } else if sel_row >= scroll_top + body_h {
                    scroll_top = sel_row + 1 - body_h;
                }
            }
            let max_scroll = rows.len().saturating_sub(body_h);
            if scroll_top > max_scroll {
                scroll_top = max_scroll;
            }
            draw_inspector(
                &mut out,
                title,
                &rows,
                selected_entry,
                scroll_top,
                term_w,
                term_h,
            );
            dirty = false;
        }

        let ready = poll(Duration::from_millis(50)).map_err(|e| format!("poll: {e}"))?;
        if !ready {
            continue;
        }
        let ev = read().map_err(|e| format!("read: {e}"))?;
        match ev {
            Event::Key(KeyEvent {
                code,
                modifiers,
                kind,
                ..
            }) => {
                if kind == KeyEventKind::Release {
                    continue;
                }
                let ctrl = modifiers.contains(KeyModifiers::CONTROL);
                match code {
                    KeyCode::Esc | KeyCode::Char('q') => return Ok(()),
                    KeyCode::Char('c') | KeyCode::Char('o') if ctrl => return Ok(()),
                    KeyCode::Up | KeyCode::Char('k') => {
                        selected_entry = selected_entry.saturating_sub(1);
                        dirty = true;
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        if selected_entry + 1 < entries.len() {
                            selected_entry += 1;
                            dirty = true;
                        }
                    }
                    KeyCode::PageUp => {
                        scroll_top = scroll_top.saturating_sub(body_h);
                        dirty = true;
                    }
                    KeyCode::PageDown => {
                        scroll_top = scroll_top.saturating_add(body_h);
                        dirty = true;
                    }
                    KeyCode::Enter | KeyCode::Char(' ') => {
                        if let Some(flag) = expanded.get_mut(selected_entry) {
                            *flag = !*flag;
                            dirty = true;
                        }
                    }
                    KeyCode::Char('a') => {
                        let any_closed = expanded.iter().any(|&v| !v);
                        expanded.fill(any_closed);
                        dirty = true;
                    }
                    _ => {}
                }
            }
            Event::Mouse(MouseEvent { kind, row, .. }) => match kind {
                MouseEventKind::Down(MouseButton::Left) => {
                    let body_row = (row as usize).checked_sub(2);
                    if let Some(offset) = body_row {
                        if offset < body_h {
                            if let Some(vrow) = rows.get(scroll_top + offset) {
                                selected_entry = vrow.entry_idx;
                                if let Some(flag) = expanded.get_mut(vrow.entry_idx) {
                                    *flag = !*flag;
                                }
                                dirty = true;
                            }
                        }
                    }
                }
                MouseEventKind::ScrollUp => {
                    scroll_top = scroll_top.saturating_sub(3);
                    dirty = true;
                }
                MouseEventKind::ScrollDown => {
                    scroll_top = scroll_top.saturating_add(3);
                    dirty = true;
                }
                _ => {}
            },
            Event::Resize(_, _) => {
                dirty = true;
            }
            _ => {}
        }
    }
}
