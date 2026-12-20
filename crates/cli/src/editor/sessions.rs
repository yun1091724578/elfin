//! Filter only the session directory snapshot. Loading a session (and resetting
//! its permissions) remains the service's responsibility after explicit selection.
use super::{
    guard::{InspectorScreenGuard, SyncOutputGuard},
    text_util::{clamp_banner_line, display_width},
};
use crate::{
    session_ux::{SessionBrowser, SessionChoice, SessionSelection},
    ui_text::tr,
};
use corin::core::CancelToken;
use crossterm::{
    cursor::MoveTo,
    event::{poll, read, Event, KeyCode, KeyEventKind, KeyModifiers, MouseEventKind},
    queue,
    terminal::{size, Clear, ClearType},
};
use std::{
    io::{self, Write},
    time::Duration,
};

#[derive(Default)]
struct Picker {
    query: String,
    hits: Vec<usize>,
    cursor: usize,
    recap: Option<(usize, String)>,
}

impl Picker {
    fn filter(&mut self, items: &[SessionChoice]) {
        let query = self.query.trim().to_lowercase();
        self.hits = items
            .iter()
            .enumerate()
            .filter_map(|(i, item)| {
                let matches = query.is_empty()
                    || item.title.to_lowercase().contains(&query)
                    || item.id.to_lowercase().contains(&query);
                matches.then_some(i)
            })
            .collect();
        // An empty result must never turn Enter into a request for a fresh session.
        if query.is_empty() {
            self.hits.push(items.len());
        }
        self.cursor = 0;
    }

    fn shift(&mut self, by: isize) {
        self.cursor = self
            .cursor
            .saturating_add_signed(by)
            .min(self.hits.len().saturating_sub(1));
    }

    fn page(&self, height: usize) -> std::ops::Range<usize> {
        let n = height
            .saturating_sub(if self.recap.is_some() { 14 } else { 10 })
            .clamp(1, 12);
        let from = self
            .cursor
            .saturating_sub(n / 2)
            .min(self.hits.len().saturating_sub(n));
        from..(from + n).min(self.hits.len())
    }

    fn draw(&self, items: &[SessionChoice], out: &mut io::Stdout) -> io::Result<()> {
        let (cols, rows) = size().unwrap_or((80, 24));
        let width = usize::from(cols).saturating_sub(4);
        let h = usize::from(rows);
        let mut sync = SyncOutputGuard::begin(out);
        let out = sync.writer();
        queue!(out, MoveTo(0, 0), Clear(ClearType::All))?;
        let mut row = |y: usize, color: &str, body: &str| -> io::Result<()> {
            if y >= h {
                return Ok(());
            }
            queue!(out, MoveTo(1, y as u16))?;
            write!(
                out,
                "\x1b[{color}m{}\x1b[0m",
                clamp_banner_line(body, width)
            )
        };
        let page = self.page(h);
        let selected = self.hits.get(self.cursor).copied();
        let number = if selected.is_some() {
            self.cursor + 1
        } else {
            0
        };
        row(
            0,
            "1;36",
            &format!(
                "◆ {}   {number} / {}",
                tr("Resume", "继续会话"),
                self.hits.len()
            ),
        )?;
        let query = if self.query.is_empty() {
            tr("Type to search prompt or ID", "输入首条消息或 ID 搜索").to_owned()
        } else {
            let reverse: String = self.query.chars().rev().collect();
            clamp_banner_line(&reverse, width.saturating_sub(4))
                .chars()
                .rev()
                .collect()
        };
        row(2, "1", &format!("› {query}▏"))?;
        if self.hits.is_empty() {
            row(
                4,
                "33",
                tr("No matches · Ctrl+U clear", "没有匹配项 · Ctrl+U 清空搜索"),
            )?;
        }
        for (n, index) in page.clone().enumerate() {
            let item = items.get(self.hits[index]);
            let active = index == self.cursor;
            let prefix = if active { "› " } else { "  " };
            let title = item.map_or(tr("+ New session", "+ 新会话"), |e| e.title.as_str());
            let mark = if item.is_some_and(|e| e.current) {
                "● "
            } else {
                ""
            };
            row(
                4 + n,
                if active { "1;36" } else { "0" },
                &format!("{prefix}{mark}{title}"),
            )?;
        }
        if let Some(item) = selected.and_then(|idx| items.get(idx)).filter(|_| h >= 12) {
            let top = 5 + page.len();
            let here = if item.current {
                tr("Current · ", "当前 · ")
            } else {
                ""
            };
            row(top, "36", &format!("{here}{}", item.meta))?;
            row(top + 1, "90", &item.id)?;
            let recap = self
                .recap
                .as_ref()
                .filter(|(idx, _)| Some(*idx) == selected);
            let lines = if let Some((_, text)) = recap {
                text.lines()
                    .map(super::text_util::sanitize_terminal_text)
                    .collect::<Vec<_>>()
            } else {
                vec![format!(
                    "{}  {}",
                    tr("First prompt", "首条消息"),
                    item.title
                )]
            };
            let mut y = top + 2;
            for line in lines {
                let mut text = line.as_str();
                while !text.is_empty() && y < h.saturating_sub(2) && width > 0 {
                    let part = clamp_banner_line(text, width);
                    if display_width(text) <= width || y + 1 >= h.saturating_sub(2) {
                        row(y, "0", &part)?;
                        y += 1;
                        break;
                    }
                    let head = part.strip_suffix('…').unwrap_or(&part);
                    if head.is_empty() {
                        break;
                    }
                    row(y, "0", head)?;
                    text = &text[head.len()..];
                    y += 1;
                }
            }
        }
        let hint = if width >= 55 {
            tr(
                "↑↓ move  Tab preview  Enter open  Esc back  Ctrl+U clear",
                "↑↓ 选择  Tab 预览  Enter 打开  Esc 返回  Ctrl+U 清空",
            )
        } else {
            tr(
                "↑↓  Tab preview  Enter open  Esc  Ctrl+U",
                "↑↓  Tab 预览  Enter 打开  Esc 返回  Ctrl+U",
            )
        };
        row(h.saturating_sub(1), "90", hint)?;
        out.flush()
    }
}

pub(crate) fn choose_session(
    browser: &SessionBrowser,
    cancel: &CancelToken,
) -> Result<Option<SessionSelection>, String> {
    let _guard = InspectorScreenGuard::enter()?;
    let items = browser.items.as_ref();
    let mut picker = Picker::default();
    if let Some((index, query, body)) = &browser.preview {
        picker.query = query.clone();
        picker.recap = Some((*index, body.clone()));
    }
    picker.filter(items);
    if let Some((index, _)) = &picker.recap {
        picker.cursor = picker.hits.iter().position(|i| i == index).unwrap_or(0);
    }
    let mut out = io::stdout();
    loop {
        picker.draw(items, &mut out).map_err(|e| e.to_string())?;
        while !cancel.is_cancelled()
            && !poll(Duration::from_millis(50)).map_err(|e| e.to_string())?
        {}
        if cancel.is_cancelled() {
            return Ok(None);
        }
        match read().map_err(|e| e.to_string())? {
            Event::Key(k) if matches!(k.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
                let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
                match k.code {
                    KeyCode::Esc => return Ok(None),
                    KeyCode::Char('c') if ctrl => return Ok(None),
                    KeyCode::Tab => {
                        if let Some(&index) =
                            picker.hits.get(picker.cursor).filter(|&&i| i < items.len())
                        {
                            return Ok(Some(SessionSelection::Preview {
                                index,
                                query: picker.query,
                            }));
                        }
                    }
                    KeyCode::Enter => {
                        if let Some(i) = picker.hits.get(picker.cursor) {
                            return Ok(Some(SessionSelection::Open(*i)));
                        }
                    }
                    KeyCode::Up => picker.shift(-1),
                    KeyCode::Down => picker.shift(1),
                    KeyCode::PageUp => picker.shift(-8),
                    KeyCode::PageDown => picker.shift(8),
                    KeyCode::Home => picker.cursor = 0,
                    KeyCode::End => picker.cursor = picker.hits.len().saturating_sub(1),
                    KeyCode::Backspace => {
                        picker.query.pop();
                        picker.filter(items);
                    }
                    KeyCode::Char('u') if ctrl => {
                        picker.query.clear();
                        picker.filter(items);
                    }
                    KeyCode::Char(c) if !ctrl && !c.is_control() && picker.query.len() < 512 => {
                        picker.query.push(c);
                        picker.filter(items);
                    }
                    _ => {}
                }
            }
            Event::Mouse(m) => match m.kind {
                MouseEventKind::ScrollUp => picker.shift(-1),
                MouseEventKind::ScrollDown => picker.shift(1),
                _ => {}
            },
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn search_preserves_original_indices_and_no_results_cannot_create_a_session() {
        let items = (0..100)
            .map(|i| SessionChoice {
                title: format!("任务 {i}"),
                id: format!("Project-{i}"),
                meta: String::new(),
                current: false,
                fallback: String::new(),
            })
            .collect::<Vec<_>>();
        let mut p = Picker::default();
        p.filter(&items);
        p.shift(80);
        assert!(p.page(16).contains(&80));
        assert!(p.page(16).len() <= 6);
        for term in ["project-81", "任务 81"] {
            p.query = term.into();
            p.filter(&items);
            assert_eq!(p.hits, [81]);
        }
        p.query = "不存在".into();
        p.filter(&items);
        p.shift(1);
        assert!(p.hits.get(p.cursor).is_none());
        p.query.clear();
        p.filter(&items);
        assert_eq!(p.hits.last(), Some(&items.len()));
    }
}
