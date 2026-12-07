use cordis::core::CancelToken;
use crossterm::cursor::{MoveToColumn, MoveUp};
use crossterm::event::{
    poll, read, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent,
    KeyEventKind, KeyModifiers,
};
use crossterm::execute;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, size, Clear, ClearType};
use std::collections::VecDeque;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

static RAW_MODE_DEPTH: AtomicUsize = AtomicUsize::new(0);

pub fn is_raw_mode_active() -> bool {
    RAW_MODE_DEPTH.load(Ordering::Acquire) > 0
}

const MAX_HISTORY_ENTRIES: usize = 500;
const MAX_COMPLETIONS: usize = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptOutcome {
    Submit(String),
    CyclePermissionMode,
    Interrupt,
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionItem {
    pub insert: String,
    pub label: String,
}

#[derive(Debug, Clone)]
pub struct EditorState {
    buf: String,
    cursor_byte: usize,
    history: Vec<String>,
    history_idx: Option<usize>,
    draft_before_history: String,
    completions: Vec<CompletionItem>,
    completion_idx: usize,
}

impl EditorState {
    pub fn new(history: Vec<String>) -> Self {
        Self {
            buf: String::new(),
            cursor_byte: 0,
            history,
            history_idx: None,
            draft_before_history: String::new(),
            completions: Vec::new(),
            completion_idx: 0,
        }
    }

    pub fn text(&self) -> &str {
        &self.buf
    }

    pub fn cursor_byte(&self) -> usize {
        self.cursor_byte
    }

    pub fn completions(&self) -> &[CompletionItem] {
        &self.completions
    }

    pub fn completion_idx(&self) -> usize {
        self.completion_idx
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.cursor_byte = 0;
        self.history_idx = None;
        self.draft_before_history.clear();
        self.completions.clear();
        self.completion_idx = 0;
    }

    pub fn insert_char(&mut self, ch: char) {
        self.buf.insert(self.cursor_byte, ch);
        self.cursor_byte += ch.len_utf8();
        self.history_idx = None;
    }

    pub fn insert_str(&mut self, s: &str) {
        let normalized = s.replace("\r\n", "\n").replace('\r', "\n");
        self.buf.insert_str(self.cursor_byte, &normalized);
        self.cursor_byte += normalized.len();
        self.history_idx = None;
    }

    pub fn insert_newline(&mut self) {
        self.insert_char('\n');
    }

    pub fn backspace(&mut self) {
        if self.cursor_byte == 0 {
            return;
        }
        if let Some((prev_idx, _)) = self.buf[..self.cursor_byte].char_indices().next_back() {
            self.buf.drain(prev_idx..self.cursor_byte);
            self.cursor_byte = prev_idx;
            self.history_idx = None;
        }
    }

    pub fn delete_forward(&mut self) {
        if self.cursor_byte >= self.buf.len() {
            return;
        }
        if let Some(ch) = self.buf[self.cursor_byte..].chars().next() {
            self.buf
                .drain(self.cursor_byte..self.cursor_byte + ch.len_utf8());
            self.history_idx = None;
        }
    }

    pub fn delete_word_backward(&mut self) {
        if self.cursor_byte == 0 {
            return;
        }
        let target = self.prev_word_boundary(self.cursor_byte);
        self.buf.drain(target..self.cursor_byte);
        self.cursor_byte = target;
        self.history_idx = None;
    }

    pub fn clear_to_line_start(&mut self) {
        if self.cursor_byte == 0 {
            return;
        }
        let line_start = self.buf[..self.cursor_byte]
            .rfind('\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        if line_start < self.cursor_byte {
            self.buf.drain(line_start..self.cursor_byte);
            self.cursor_byte = line_start;
            self.history_idx = None;
        }
    }

    pub fn kill_to_line_end(&mut self) {
        let line_end = self.buf[self.cursor_byte..]
            .find('\n')
            .map(|i| self.cursor_byte + i)
            .unwrap_or(self.buf.len());
        if line_end > self.cursor_byte {
            self.buf.drain(self.cursor_byte..line_end);
            self.history_idx = None;
        }
    }

    pub fn move_left(&mut self) {
        if self.cursor_byte == 0 {
            return;
        }
        if let Some((prev_idx, _)) = self.buf[..self.cursor_byte].char_indices().next_back() {
            self.cursor_byte = prev_idx;
        }
    }

    pub fn move_right(&mut self) {
        if self.cursor_byte >= self.buf.len() {
            return;
        }
        if let Some(ch) = self.buf[self.cursor_byte..].chars().next() {
            self.cursor_byte += ch.len_utf8();
        }
    }

    pub fn move_line_start(&mut self) {
        self.cursor_byte = self.buf[..self.cursor_byte]
            .rfind('\n')
            .map(|i| i + 1)
            .unwrap_or(0);
    }

    pub fn move_line_end(&mut self) {
        self.cursor_byte = self.buf[self.cursor_byte..]
            .find('\n')
            .map(|i| self.cursor_byte + i)
            .unwrap_or(self.buf.len());
    }

    pub fn move_word_left(&mut self) {
        self.cursor_byte = self.prev_word_boundary(self.cursor_byte);
    }

    pub fn move_word_right(&mut self) {
        self.cursor_byte = self.next_word_boundary(self.cursor_byte);
    }

    fn prev_word_boundary(&self, from: usize) -> usize {
        let mut idx = from;
        while idx > 0 {
            let Some((prev, ch)) = self.buf[..idx].char_indices().next_back() else {
                break;
            };
            if !ch.is_whitespace() {
                break;
            }
            idx = prev;
        }
        while idx > 0 {
            let Some((prev, ch)) = self.buf[..idx].char_indices().next_back() else {
                break;
            };
            if ch.is_whitespace() {
                break;
            }
            idx = prev;
        }
        idx
    }

    fn next_word_boundary(&self, from: usize) -> usize {
        let mut idx = from;
        while idx < self.buf.len() {
            let Some(ch) = self.buf[idx..].chars().next() else {
                break;
            };
            if !ch.is_whitespace() {
                break;
            }
            idx += ch.len_utf8();
        }
        while idx < self.buf.len() {
            let Some(ch) = self.buf[idx..].chars().next() else {
                break;
            };
            if ch.is_whitespace() {
                break;
            }
            idx += ch.len_utf8();
        }
        idx
    }

    pub fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        match self.history_idx {
            None => {
                self.draft_before_history = self.buf.clone();
                let idx = self.history.len() - 1;
                self.history_idx = Some(idx);
                self.buf = self.history[idx].clone();
                self.cursor_byte = self.buf.len();
            }
            Some(0) => {}
            Some(idx) => {
                let next = idx - 1;
                self.history_idx = Some(next);
                self.buf = self.history[next].clone();
                self.cursor_byte = self.buf.len();
            }
        }
    }

    pub fn history_next(&mut self) {
        let Some(idx) = self.history_idx else {
            return;
        };
        if idx + 1 < self.history.len() {
            let next = idx + 1;
            self.history_idx = Some(next);
            self.buf = self.history[next].clone();
            self.cursor_byte = self.buf.len();
        } else {
            self.history_idx = None;
            self.buf = std::mem::take(&mut self.draft_before_history);
            self.cursor_byte = self.buf.len();
        }
    }

    pub fn next_completion(&mut self) {
        if !self.completions.is_empty() {
            self.completion_idx = (self.completion_idx + 1) % self.completions.len();
        }
    }

    pub fn prev_completion(&mut self) {
        if !self.completions.is_empty() {
            self.completion_idx = if self.completion_idx == 0 {
                self.completions.len() - 1
            } else {
                self.completion_idx - 1
            };
        }
    }

    pub fn close_completions(&mut self) {
        self.completions.clear();
        self.completion_idx = 0;
    }

    pub fn update_completions(&mut self, slash_cmds: &[(&str, &str)], workspace_files: &[String]) {
        self.completions.clear();
        self.completion_idx = 0;

        if self.buf.starts_with('/') && !self.buf.contains('\n') && !self.buf.contains(' ') {
            let query = &self.buf[1..];
            let mut scored: Vec<(usize, CompletionItem)> = slash_cmds
                .iter()
                .filter_map(|&(cmd, desc)| {
                    let body = cmd.strip_prefix('/').unwrap_or(cmd);
                    fuzzy_score(query, body).map(|score| {
                        (
                            score,
                            CompletionItem {
                                insert: cmd.to_string(),
                                label: format!("{cmd:<20} {desc}"),
                            },
                        )
                    })
                })
                .collect();
            scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.insert.cmp(&b.1.insert)));
            self.completions = scored
                .into_iter()
                .take(MAX_COMPLETIONS)
                .map(|(_, item)| item)
                .collect();
            return;
        }

        if let Some((start, query)) = active_at_token(&self.buf, self.cursor_byte) {
            let _ = start;
            let mut scored: Vec<(usize, CompletionItem)> = workspace_files
                .iter()
                .filter_map(|path| {
                    fuzzy_score(query, path).map(|score| {
                        (
                            score,
                            CompletionItem {
                                insert: format!("@{path} "),
                                label: path.clone(),
                            },
                        )
                    })
                })
                .collect();
            scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.label.cmp(&b.1.label)));
            self.completions = scored
                .into_iter()
                .take(MAX_COMPLETIONS)
                .map(|(_, item)| item)
                .collect();
        }
    }

    pub fn accept_completion(&mut self) -> bool {
        let Some(item) = self.completions.get(self.completion_idx).cloned() else {
            return false;
        };
        if self.buf.starts_with('/') && !self.buf.contains('\n') && !self.buf.contains(' ') {
            self.buf = item.insert;
            self.cursor_byte = self.buf.len();
            self.close_completions();
            return true;
        }
        if let Some((start, _)) = active_at_token(&self.buf, self.cursor_byte) {
            self.buf
                .replace_range(start..self.cursor_byte, &item.insert);
            self.cursor_byte = start + item.insert.len();
            self.close_completions();
            return true;
        }
        false
    }
}

fn active_at_token(buf: &str, cursor_byte: usize) -> Option<(usize, &str)> {
    let before = &buf[..cursor_byte];
    let token_start = before
        .char_indices()
        .rev()
        .find(|&(_, c)| c.is_whitespace())
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(0);
    let token = &before[token_start..];
    token.strip_prefix('@').map(|q| (token_start, q))
}

fn fuzzy_score(query: &str, candidate: &str) -> Option<usize> {
    if query.is_empty() {
        return Some(100);
    }
    let q = query.to_ascii_lowercase();
    let c = candidate.to_ascii_lowercase();
    if c.starts_with(&q) {
        return Some(10_000usize.saturating_sub(c.len()));
    }
    if let Some(pos) = c.find(&q) {
        return Some(5_000usize.saturating_sub(pos * 10 + c.len()));
    }
    let mut q_chars = q.chars().peekable();
    for (idx, ch) in c.char_indices() {
        if q_chars.peek() == Some(&ch) {
            q_chars.next();
            if q_chars.peek().is_none() {
                return Some(1_000usize.saturating_sub(idx));
            }
        }
    }
    None
}

pub fn default_history_path() -> PathBuf {
    if let Some(home) = std::env::var_os("USERPROFILE")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("HOME").filter(|v| !v.is_empty()))
    {
        return PathBuf::from(home).join(".elfin").join("history");
    }
    PathBuf::from(".elfin").join("history")
}

pub fn load_history_sync(path: &Path) -> Vec<String> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut items: Vec<String> = raw
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            if trimmed.starts_with('"') {
                serde_json::from_str::<String>(trimmed).ok()
            } else {
                Some(trimmed.to_string())
            }
        })
        .collect();
    if items.len() > MAX_HISTORY_ENTRIES {
        let drop_n = items.len() - MAX_HISTORY_ENTRIES;
        items.drain(..drop_n);
    }
    items
}

pub fn should_record_history(entry: &str) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut parts = trimmed.split_whitespace();
    let Some(cmd) = parts.next() else {
        return false;
    };
    let Some(sub) = parts.next() else {
        return true;
    };
    let cmd_lower = cmd.to_ascii_lowercase();
    let sub_lower = sub.to_ascii_lowercase();
    !(matches!(cmd_lower.as_str(), "/settings" | "/config")
        && matches!(sub_lower.as_str(), "api_key" | "apikey" | "key"))
}

pub fn append_history_sync(path: &Path, entry: &str) {
    if !should_record_history(entry) {
        return;
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(encoded) = serde_json::to_string(entry.trim()) {
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(file, "{encoded}");
        }
    }
}

pub fn scan_workspace_files_sync(root: &Path, max_files: usize) -> Vec<String> {
    let mut files = Vec::new();
    let mut queue = VecDeque::new();
    queue.push_back(root.to_path_buf());
    while let Some(dir) = queue.pop_front() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<(PathBuf, std::fs::FileType)> = entries
            .filter_map(|e| {
                let entry = e.ok()?;
                let ft = entry.file_type().ok()?;
                Some((entry.path(), ft))
            })
            .collect();
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (path, ft) in children {
            if ft.is_symlink() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if ft.is_dir() {
                if matches!(
                    name,
                    ".git"
                        | "target"
                        | "node_modules"
                        | "__pycache__"
                        | ".venv"
                        | ".pytest_cache"
                        | "dist"
                        | "build"
                ) {
                    continue;
                }
                queue.push_back(path);
            } else if let Ok(rel) = path.strip_prefix(root) {
                let norm = rel.to_string_lossy().replace('\\', "/");
                files.push(norm);
                if files.len() >= max_files {
                    return files;
                }
            }
        }
    }
    files
}

fn is_wide_char(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x1100..=0x115F
            | 0x2E80..=0x303E
            | 0x3041..=0x33FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xA960..=0xA97C
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6B
            | 0xFF01..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1FAFF
            | 0x20000..=0x3FFFD
    )
}

pub fn display_width(s: &str) -> usize {
    s.chars().map(|c| if is_wide_char(c) { 2 } else { 1 }).sum()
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

pub fn mask_sensitive_input(text: &str, cursor_byte: usize) -> (String, usize) {
    let clamped_cursor = cursor_byte.min(text.len());
    let first_line_end = text.find('\n').unwrap_or(text.len());
    let first_line = &text[..first_line_end];

    let mut pos = first_line
        .find(|c: char| !matches!(c, ' ' | '\t'))
        .unwrap_or(first_line.len());
    let after_lead = &first_line[pos..];
    let cmd_len = after_lead.find([' ', '\t']).unwrap_or(after_lead.len());
    let cmd = &after_lead[..cmd_len];
    if !(cmd.eq_ignore_ascii_case("/settings") || cmd.eq_ignore_ascii_case("/config")) {
        return (text.to_string(), clamped_cursor);
    }
    pos += cmd_len;

    let ws1_len = first_line[pos..]
        .find(|c: char| !matches!(c, ' ' | '\t'))
        .unwrap_or(first_line.len() - pos);
    if ws1_len == 0 {
        return (text.to_string(), clamped_cursor);
    }
    pos += ws1_len;

    let sub_len = first_line[pos..]
        .find([' ', '\t'])
        .unwrap_or(first_line.len() - pos);
    let sub = &first_line[pos..pos + sub_len];
    if !(sub.eq_ignore_ascii_case("api_key")
        || sub.eq_ignore_ascii_case("apikey")
        || sub.eq_ignore_ascii_case("key"))
    {
        return (text.to_string(), clamped_cursor);
    }
    pos += sub_len;

    let ws2_len = first_line[pos..]
        .find(|c: char| !matches!(c, ' ' | '\t'))
        .unwrap_or(first_line.len() - pos);
    if ws2_len == 0 {
        return (text.to_string(), clamped_cursor);
    }
    let secret_start = pos + ws2_len;
    if secret_start >= text.len() || text[secret_start..].starts_with("${") {
        return (text.to_string(), clamped_cursor);
    }

    let mut out = String::with_capacity(text.len());
    let mut masked_cursor = None;
    for (idx, ch) in text.char_indices() {
        if idx == clamped_cursor {
            masked_cursor = Some(out.len());
        }
        if idx >= secret_start && ch != '\n' {
            out.push('*');
        } else {
            out.push(ch);
        }
    }
    let final_cursor = masked_cursor.unwrap_or(out.len());
    (out, final_cursor)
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

#[allow(clippy::too_many_arguments)]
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

/// Strip ANSI/C1 control sequences and bare CR from untrusted terminal text.
pub fn sanitize_terminal_text(input: &str) -> String {
    let needs_sanitize = input.chars().any(|c| {
        c == '\x1b' || c == '\r' || c == '\x7f' || (c.is_control() && !matches!(c, '\n' | '\t'))
    });
    if !needs_sanitize {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
                out.push('\n');
            }
            continue;
        }
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for esc in chars.by_ref() {
                        if ('\x40'..='\x7e').contains(&esc) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    chars.next();
                    while let Some(osc) = chars.next() {
                        if osc == '\x07' || osc == '\u{9c}' {
                            break;
                        }
                        if osc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if c == '\u{9b}' {
            for esc in chars.by_ref() {
                if ('\x40'..='\x7e').contains(&esc) {
                    break;
                }
            }
            continue;
        }
        if matches!(c, '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}') {
            while let Some(osc) = chars.next() {
                if osc == '\x07' || osc == '\u{9c}' {
                    break;
                }
                if osc == '\x1b' && chars.peek() == Some(&'\\') {
                    chars.next();
                    break;
                }
            }
            continue;
        }
        if (c.is_control() && !matches!(c, '\n' | '\t')) || c == '\x7f' {
            continue;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_terminal_text_strips_ansi_csi_and_osc_sequences() {
        let dirty = "hello \x1b[2J\x1b]52;c;YWJj\x07\x1b]0;evil\x1b\\世界\x07!";
        assert_eq!(sanitize_terminal_text(dirty), "hello 世界!");
        assert_eq!(sanitize_terminal_text("clean\ttext\n"), "clean\ttext\n");

        // 8-bit C1 CSI/OSC + bare CR spoofing must also be stripped without C0 bytes.
        let c1_and_cr = "safe\u{9b}2J\u{9d}52;c;YWJj\u{9c}\rspoof\r\nok";
        assert_eq!(sanitize_terminal_text(c1_and_cr), "safespoof\nok");
    }

    #[test]
    fn editor_state_supports_cjk_multiline_word_delete_and_history_draft() {
        let mut st = EditorState::new(vec!["first cmd".to_string(), "second cmd".to_string()]);
        st.insert_str("你好");
        st.insert_newline();
        st.insert_str("hello world");
        assert_eq!(st.text(), "你好\nhello world");

        st.delete_word_backward();
        assert_eq!(st.text(), "你好\nhello ");

        st.history_prev();
        assert_eq!(st.text(), "second cmd");
        st.history_prev();
        assert_eq!(st.text(), "first cmd");
        st.history_next();
        assert_eq!(st.text(), "second cmd");
        st.history_next();
        assert_eq!(st.text(), "你好\nhello ");

        st.clear();
        st.insert_char('a');
        st.insert_char('b');
        st.move_left();
        st.backspace();
        assert_eq!(st.text(), "b");
    }

    #[test]
    fn editor_state_fuzzy_completes_slash_commands_and_at_files() {
        let cmds = &[
            ("/help", "Show help"),
            ("/settings", "Open settings"),
            ("/exit", "Exit"),
        ];
        let files = vec![
            "crates/cli/src/service.rs".to_string(),
            "README.md".to_string(),
        ];

        let mut st = EditorState::new(Vec::new());
        st.insert_str("/set");
        st.update_completions(cmds, &files);
        assert_eq!(st.completions().len(), 1);
        assert!(st.accept_completion());
        assert_eq!(st.text(), "/settings");

        st.clear();
        st.insert_str("inspect @serv");
        st.update_completions(cmds, &files);
        assert_eq!(st.completions().len(), 1);
        assert!(st.accept_completion());
        assert_eq!(st.text(), "inspect @crates/cli/src/service.rs ");
    }

    #[test]
    fn history_skips_secret_api_key_commands() {
        assert!(!should_record_history("/settings api_key sk-secret"));
        assert!(!should_record_history("/settings   api_key sk-secret"));
        assert!(!should_record_history("/config  KEY sk-secret"));
        assert!(should_record_history("/settings model deepseek-flash"));
        assert!(should_record_history("summarize repo"));
    }

    #[test]
    fn active_at_token_handles_multibyte_unicode_whitespace_without_panic() {
        let mut st = EditorState::new(Vec::new());
        st.insert_str("看看\u{3000}@serv");
        let files = vec!["crates/cli/src/service.rs".to_string()];
        st.update_completions(&[], &files);
        assert_eq!(st.completions().len(), 1);
        assert!(st.accept_completion());
        assert_eq!(st.text(), "看看\u{3000}@crates/cli/src/service.rs ");
        assert_eq!(
            active_at_token("hi\u{00a0}@foo", "hi\u{00a0}@foo".len()),
            Some((4, "foo"))
        );
    }

    #[test]
    fn mask_sensitive_input_masks_api_key_commands_and_preserves_env_placeholders() {
        let (masked, cur) = mask_sensitive_input("/settings api_key sk-secret-1234", 32);
        assert_eq!(masked, "/settings api_key **************");
        assert_eq!(cur, 32);

        let (masked_cfg, cur_cfg) = mask_sensitive_input("  /CONFIG key abc", 15);
        assert_eq!(masked_cfg, "  /CONFIG key ***");
        assert_eq!(cur_cfg, 15);

        let (env_kept, _) = mask_sensitive_input("/settings api_key ${DEEPSEEK_API_KEY}", 25);
        assert_eq!(env_kept, "/settings api_key ${DEEPSEEK_API_KEY}");

        let (other, _) = mask_sensitive_input("/settings model gpt-4o", 10);
        assert_eq!(other, "/settings model gpt-4o");

        let (plain, _) = mask_sensitive_input("hello world", 5);
        assert_eq!(plain, "hello world");
    }
}
