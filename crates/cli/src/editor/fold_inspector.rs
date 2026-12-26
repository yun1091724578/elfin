//! Interactive clickable (mouse + keyboard) accordion viewer for collapsed thinking and
//! tool-call process items.
//!
//! Enters alternate screen + mouse capture ONLY while the inspector is open and restores the
//! main terminal (leaving native scrollback and drag-to-copy intact) via an RAII guard on exit.

use super::guard::{InspectorScreenGuard, SyncOutputGuard};
use super::text_util::{
    char_display_width, clamp_banner_line, display_width, sanitize_terminal_text,
};
use corin::core::CancelToken;
use crossterm::cursor::MoveTo;
use crossterm::event::{
    poll, read, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent,
    MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{size, Clear, ClearType};
use std::io::{self, Write};
use std::time::Duration;

/// A single collapsible entry displayed in the interactive fold inspector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldInspectEntry {
    pub header: String,
    pub detail_lines: Vec<String>,
}

const MAX_WRAPPED_ROWS_PER_LINE: usize = 32;

#[derive(Clone, Copy)]
struct InspectorLayout {
    w: usize,
    h: usize,
    header_rows: usize,
    body_h: usize,
    body_w: usize,
}
impl InspectorLayout {
    fn new((w, h): (u16, u16)) -> Self {
        let (w, h) = (usize::from(w).max(1), usize::from(h).max(1));
        let header_rows = usize::from(h >= 3) + usize::from(h >= 5);
        let body_h = h - header_rows - usize::from(h >= 2);
        Self {
            w,
            h,
            header_rows,
            body_h,
            body_w: w,
        }
    }
}

#[derive(Debug, Clone)]
struct VisualRow {
    entry_idx: usize,
    detail_idx: Option<usize>,
    text: String,
}
impl VisualRow {
    fn anchor(&self) -> (usize, Option<usize>) {
        (self.entry_idx, self.detail_idx)
    }
}

fn clean_line(line: &str) -> String {
    sanitize_terminal_text(line)
        .replace('\t', "    ")
        .replace('\n', " ")
}

fn wrap_detail(text: &str, width: usize, mut emit: impl FnMut(String)) {
    let w = width.max(1);
    let mut rest = text;
    for n in 0..MAX_WRAPPED_ROWS_PER_LINE {
        let indent = if w < 6 {
            0
        } else if n == 0 || w < 12 {
            4
        } else {
            6
        };
        let room = w - indent;
        let prefix = " ".repeat(indent);
        if n + 1 == MAX_WRAPPED_ROWS_PER_LINE {
            emit(format!("{prefix}{}", clamp_banner_line(rest, room)));
            break;
        }
        let mut cols = 0;
        let mut end = 0;
        for (i, ch) in rest.char_indices() {
            let cw = char_display_width(ch);
            if cols + cw > room {
                break;
            }
            cols += cw;
            end = i + ch.len_utf8();
        }
        if end == 0 && !rest.is_empty() {
            // A two-cell glyph cannot fit even by itself in a one-cell terminal.
            emit("…".into());
            rest = &rest[rest.ceil_char_boundary(1)..];
        } else {
            emit(format!("{prefix}{}", &rest[..end]));
            rest = &rest[end..];
        }
        if rest.is_empty() {
            break;
        }
    }
}

fn build_visual_rows(
    entries: &[FoldInspectEntry],
    expanded: &[bool],
    wrap: bool,
    width: usize,
) -> Vec<VisualRow> {
    let mut rows = Vec::new();
    for (entry_idx, entry) in entries.iter().enumerate() {
        let open = expanded.get(entry_idx).copied().unwrap_or(false);
        let arrow = if open { "▾" } else { "▸" };
        rows.push(VisualRow {
            entry_idx,
            detail_idx: None,
            text: format!("{arrow} {}", clean_line(&entry.header)),
        });
        if open {
            for (i, raw) in entry.detail_lines.iter().enumerate() {
                let text = clean_line(raw);
                let push = |text| {
                    rows.push(VisualRow {
                        entry_idx,
                        detail_idx: Some(i),
                        text,
                    })
                };
                if wrap {
                    wrap_detail(&text, width, push)
                } else {
                    rows.push(VisualRow {
                        entry_idx,
                        detail_idx: Some(i),
                        text: format!("    {text}"),
                    })
                }
            }
        }
    }
    rows
}

fn slice_cols(text: &str, x: usize, w: usize) -> String {
    if w == 0 {
        return String::new();
    }
    let mut start = 0;
    let mut col = 0;
    for (i, c) in text.char_indices() {
        if col >= x {
            break;
        }
        col += char_display_width(c);
        start = i + c.len_utf8();
    }
    let left = usize::from(start > 0 && w > 1);
    let mut out = if left > 0 {
        "…".to_owned()
    } else {
        String::new()
    };
    let rest = &text[start..];
    out.push_str(&clamp_banner_line(rest, w - left));
    out
}

struct Inspector {
    layout: InspectorLayout,
    rows: Vec<VisualRow>,
    expanded: Vec<bool>,
    selected: usize,
    top: usize,
    scroll_x: usize,
    max_scroll_x: usize,
    wrap: bool,
}
impl Inspector {
    fn new(entries: &[FoldInspectEntry], layout: InspectorLayout) -> Self {
        let mut state = Self {
            layout,
            rows: Vec::new(),
            expanded: vec![false; entries.len()],
            selected: entries.len().saturating_sub(1),
            top: 0,
            scroll_x: 0,
            max_scroll_x: 0,
            wrap: true,
        };
        state.rebuild(entries);
        state.snap();
        state
    }

    fn rebuild(&mut self, entries: &[FoldInspectEntry]) {
        let anchor = self.rows.get(self.top).map(VisualRow::anchor);
        let w = self.layout.body_w;
        self.rows = build_visual_rows(entries, &self.expanded, self.wrap, w);
        if let Some(key) = anchor {
            if let Some(idx) = self.rows.iter().position(|r| r.anchor() == key) {
                self.top = idx;
            }
        }
        let longest = if self.wrap {
            0
        } else {
            self.rows
                .iter()
                .map(|r| display_width(&r.text))
                .max()
                .unwrap_or(0)
        };
        self.max_scroll_x = if longest > w {
            longest - w + usize::from(w > 1)
        } else {
            0
        };
        self.scroll_x = self.scroll_x.min(self.max_scroll_x);
        self.clamp_top();
    }
    fn clamp_top(&mut self) {
        self.top = self
            .top
            .min(self.rows.len().saturating_sub(self.layout.body_h));
    }
    fn snap(&mut self) {
        if let Some(idx) = self
            .rows
            .iter()
            .position(|r| r.anchor() == (self.selected, None))
        {
            self.top = self
                .top
                .clamp((idx + 1).saturating_sub(self.layout.body_h), idx);
        }
        self.clamp_top();
    }
    fn toggle(&mut self, entries: &[FoldInspectEntry]) {
        if let Some(flag) = self.expanded.get_mut(self.selected) {
            *flag = !*flag;
        }
        self.rebuild(entries);
        self.snap();
    }
    fn handle(&mut self, ev: Event, entries: &[FoldInspectEntry]) -> bool {
        let page = self.layout.body_h.saturating_sub(1).max(1);
        match ev {
            Event::Key(KeyEvent {
                code,
                modifiers,
                kind,
                ..
            }) if kind != KeyEventKind::Release => {
                let shift = modifiers.contains(KeyModifiers::SHIFT);
                match code {
                    KeyCode::Esc | KeyCode::Char('q') => return false,
                    KeyCode::Char('c' | 'o') if modifiers.contains(KeyModifiers::CONTROL) => {
                        return false
                    }
                    KeyCode::Up if shift => self.top = self.top.saturating_sub(1),
                    KeyCode::Down if shift => self.top = self.top.saturating_add(1),
                    KeyCode::Up | KeyCode::Char('k') => {
                        self.selected = self.selected.saturating_sub(1);
                        self.snap();
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        self.selected = (self.selected + 1).min(entries.len().saturating_sub(1));
                        self.snap();
                    }
                    KeyCode::PageUp => self.top = self.top.saturating_sub(page),
                    KeyCode::PageDown => self.top = self.top.saturating_add(page),
                    KeyCode::Enter | KeyCode::Char(' ') => self.toggle(entries),
                    KeyCode::Char('a') => {
                        let open = self.expanded.iter().any(|&v| !v);
                        self.expanded.fill(open);
                        self.rebuild(entries);
                        self.snap();
                    }
                    KeyCode::Char('w') => {
                        self.wrap = !self.wrap;
                        self.scroll_x = 0;
                        self.rebuild(entries);
                    }
                    KeyCode::Left | KeyCode::Char('h') if !self.wrap => {
                        self.scroll_x = self.scroll_x.saturating_sub(8)
                    }
                    KeyCode::Right | KeyCode::Char('l') if !self.wrap => {
                        self.scroll_x = (self.scroll_x + 8).min(self.max_scroll_x)
                    }
                    KeyCode::Home | KeyCode::Char('0') => self.scroll_x = 0,
                    _ => {}
                }
            }
            Event::Mouse(MouseEvent { kind, row, .. }) => match kind {
                MouseEventKind::ScrollUp => self.top = self.top.saturating_sub(3),
                MouseEventKind::ScrollDown => self.top = self.top.saturating_add(3),
                MouseEventKind::Down(MouseButton::Left) => {
                    if let Some(offset) = usize::from(row)
                        .checked_sub(self.layout.header_rows)
                        .filter(|&n| n < self.layout.body_h)
                    {
                        if let Some(row) = self.rows.get(self.top + offset) {
                            self.selected = row.entry_idx;
                            self.toggle(entries);
                        }
                    }
                }
                _ => {}
            },
            Event::Resize(w, h) => {
                let old = self.layout.w;
                self.layout = InspectorLayout::new((w, h));
                if old != self.layout.w {
                    self.rebuild(entries)
                }
            }
            _ => {}
        }
        self.clamp_top();
        true
    }
}

fn draw_inspector(out: &mut impl Write, title: &str, state: &Inspector) {
    let layout = state.layout;
    let mut sync = SyncOutputGuard::begin(out);
    let out = sync.writer();
    let _ = execute!(out, MoveTo(0, 0), Clear(ClearType::All));
    let mut line = |y: usize, style: &str, text: &str| {
        let _ = execute!(out, MoveTo(0, y as u16));
        let _ = write!(out, "\x1b[{style}m{text}\x1b[0m");
    };
    if layout.header_rows > 0 {
        line(0, "1;36", &clamp_banner_line(&clean_line(title), layout.w));
    }
    if layout.header_rows > 1 {
        line(
            1,
            "2",
            &clamp_banner_line(
                "↑↓ item · Shift+↑↓ line · PgUp/PgDn · Enter toggle · a all · q close",
                layout.w,
            ),
        );
    }
    for (i, row) in state
        .rows
        .iter()
        .skip(state.top)
        .take(layout.body_h)
        .enumerate()
    {
        let style = if row.detail_idx.is_some() {
            "2"
        } else if row.entry_idx == state.selected {
            "7;1"
        } else {
            "33"
        };
        line(
            i + layout.header_rows,
            style,
            &slice_cols(&row.text, state.scroll_x, layout.body_w),
        );
    }
    if layout.h > 1 {
        let mode = if state.wrap {
            "w nowrap"
        } else {
            "w wrap · ←→ scroll · Home reset"
        };
        let status = format!(
            "{mode} · item {}/{} · rows {}-{}/{}",
            state.selected + 1,
            state.expanded.len(),
            state.top + 1,
            (state.top + layout.body_h).min(state.rows.len()),
            state.rows.len()
        );
        line(layout.h - 1, "2", &clamp_banner_line(&status, layout.w));
    }
}

/// Open an interactive mouse-clickable + keyboard-navigable accordion inspector.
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
    let mut state = Inspector::new(entries, InspectorLayout::new(size().unwrap_or((100, 30))));
    draw_inspector(&mut out, title, &state);
    while !cancel.is_cancelled() {
        if !poll(Duration::from_millis(50)).map_err(|e| format!("poll: {e}"))? {
            continue;
        }
        let ev = read().map_err(|e| format!("read: {e}"))?;
        if !state.handle(ev, entries) {
            break;
        }
        draw_inspector(&mut out, title, &state);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narrow_layout_wrap_cap_and_complete_nowrap_anchor() {
        let entries = [FoldInspectEntry {
            header: "step".into(),
            detail_lines: vec![
                format!("{}\tEND", "中".repeat(600)),
                "next".into(),
                "last".into(),
            ],
        }];
        for w in 1..25 {
            let mut st = Inspector::new(&entries, InspectorLayout::new((w, 2)));
            st.toggle(&entries);
            assert_eq!(
                st.rows.iter().filter(|r| r.detail_idx == Some(0)).count(),
                MAX_WRAPPED_ROWS_PER_LINE
            );
            assert!(st.rows.iter().any(|r| r.detail_idx == Some(2)));
            assert!(st.rows[32].text.ends_with('…'));
            for row in &st.rows {
                if row.detail_idx.is_some() {
                    assert!(display_width(&row.text) <= usize::from(w));
                }
            }
            st.top = 10;
            st.handle(Event::Key(KeyEvent::from(KeyCode::Char('w'))), &entries);
            assert_eq!(st.rows[st.top].anchor(), (0, Some(0)));
            assert!(st.rows[1].text.ends_with("    END"));
            st.scroll_x = st.max_scroll_x;
            let last = slice_cols(&st.rows[1].text, st.scroll_x, usize::from(w));
            assert!(
                display_width(&last) <= usize::from(w) && last.ends_with('D'),
                "{w} {last:?}"
            );
        }
    }
    #[test]
    fn scrolling_does_not_snap_until_selection_or_collapse() {
        let entries = [FoldInspectEntry {
            header: "first".into(),
            detail_lines: vec!["x".repeat(300)],
        }];
        let mut st = Inspector::new(&entries, InspectorLayout::new((15, 7)));
        st.toggle(&entries);
        st.handle(Event::Key(KeyEvent::from(KeyCode::PageDown)), &entries);
        assert_eq!(st.top, 3);
        st.handle(
            Event::Key(KeyEvent::new(KeyCode::Up, KeyModifiers::SHIFT)),
            &entries,
        );
        assert_eq!(st.top, 2);
        st.handle(
            Event::Mouse(MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                row: 2,
                column: 0,
                modifiers: KeyModifiers::NONE,
            }),
            &entries,
        );
        assert_eq!((st.top, st.rows.len()), (0, 1));
        for w in 1..10 {
            for x in 0..12 {
                assert!(display_width(&slice_cols("中ab中cd中", x, w)) <= w)
            }
        }
    }
    #[test]
    fn draw_inspector_wraps_in_dec_2026_and_sanitizes_title_escapes_and_bidi() {
        let entries = vec![FoldInspectEntry {
            header: "step \x1b]52;c;YWJj\x07\u{202E}evil".to_string(),
            detail_lines: vec!["detail \x1b[2Jline".to_string()],
        }];
        let mut state = Inspector::new(&entries, InspectorLayout::new((80, 12)));
        state.toggle(&entries);
        let mut buf = Vec::new();
        draw_inspector(
            &mut buf,
            "Trace \x1b]52;c;YWJj\x07\x1b[31m\u{202E}spoof\u{E0041}",
            &state,
        );
        let rendered = String::from_utf8(buf).expect("valid utf8");
        assert!(
            rendered.starts_with("\x1b[?2026h"),
            "draw_inspector must begin with DEC 2026 sync start: {rendered:?}"
        );
        assert!(
            rendered.ends_with("\x1b[?2026l"),
            "draw_inspector must end with DEC 2026 sync end: {rendered:?}"
        );
        assert!(
            !rendered.contains("\x1b]52;"),
            "OSC 52 must be stripped from title/rows: {rendered:?}"
        );
        assert!(
            !rendered.contains('\u{202E}') && !rendered.contains('\u{E0041}'),
            "Bidi override and Unicode Tag chars must be stripped: {rendered:?}"
        );
        assert!(rendered.contains("Trace spoof"), "{rendered:?}");
    }
}
