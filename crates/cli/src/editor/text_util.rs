//! History filtering/persistence, workspace file discovery, Unicode display width,
//! sensitive-command masking, and terminal escape sanitization helpers.

use corin::core::sync::Mutex;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;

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
    let scrubbed = elfin_ir::redact_secrets_in_text(entry.trim());
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = elfin_fs::create_private_dir_all(parent);
    }
    if let Ok(encoded) = serde_json::to_string(&scrubbed) {
        if let Ok(mut file) = elfin_fs::open_private_append(path) {
            let _ = writeln!(file, "{encoded}");
        }
    }
}

pub fn scan_workspace_files_sync(root: &Path, max_files: usize) -> Vec<String> {
    scan_workspace_files_cancellable(root, max_files, &corin::core::CancelToken::new())
}

pub fn scan_workspace_files_cancellable(
    root: &Path,
    max_files: usize,
    cancel: &corin::core::CancelToken,
) -> Vec<String> {
    scan_workspace_files_with_deny_cancellable(root, max_files, &[], cancel)
}
pub(crate) fn scan_workspace_files_with_deny_cancellable(
    root: &Path,
    max_files: usize,
    deny: &[String],
    cancel: &corin::core::CancelToken,
) -> Vec<String> {
    elfin_tools::list_workspace_files_cancellable(
        root,
        max_files,
        &[
            ".git",
            "target",
            "node_modules",
            "__pycache__",
            ".venv",
            ".pytest_cache",
            "dist",
            "build",
        ],
        deny,
        cancel,
    )
}

#[derive(Default, Debug)]
struct WorkspaceFileIndexInner {
    scan_epoch: u64,
    published_generation: u64,
    files: Arc<Vec<String>>,
}
#[derive(Clone, Default, Debug)]
pub struct WorkspaceFileIndex(Arc<Mutex<WorkspaceFileIndexInner>>);
impl WorkspaceFileIndex {
    pub fn begin_scan(&self) -> u64 {
        let mut st = self.0.lock();
        st.scan_epoch = st.scan_epoch.wrapping_add(1);
        st.scan_epoch
    }
    pub fn publish_if_current(&self, epoch: u64, files: Vec<String>) -> bool {
        let mut st = self.0.lock();
        if epoch != st.scan_epoch || *st.files == files {
            return false;
        }
        st.files = Arc::new(files);
        st.published_generation = st.published_generation.wrapping_add(1);
        true
    }
    pub fn snapshot(&self) -> (u64, Arc<Vec<String>>) {
        let st = self.0.lock();
        (st.published_generation, st.files.clone())
    }
    pub fn generation(&self) -> u64 {
        self.0.lock().published_generation
    }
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

fn is_dangerous_unicode_format(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x061C              // Arabic Letter Mark
            | 0x200E..=0x200F // LRM, RLM
            | 0x202A..=0x202E // Bidi embeddings & overrides (Trojan Source)
            | 0x2066..=0x2069 // Bidi isolates
            | 0xE0000..=0xE007F // Unicode Tag characters
    )
}

pub fn char_display_width(c: char) -> usize {
    if c.is_control() || is_dangerous_unicode_format(c) {
        0
    } else if is_wide_char(c) {
        2
    } else {
        1
    }
}

pub fn display_width(s: &str) -> usize {
    s.chars().map(char_display_width).sum()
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

pub fn sanitize_terminal_text(input: &str) -> String {
    sanitize_terminal_text_cow(input).into_owned()
}

pub(crate) fn sanitize_terminal_text_cow(input: &str) -> std::borrow::Cow<'_, str> {
    let needs_sanitize = input.chars().any(|c| {
        c == '\x1b'
            || c == '\r'
            || c == '\x7f'
            || is_dangerous_unicode_format(c)
            || (c.is_control() && !matches!(c, '\n' | '\t'))
    });
    if !needs_sanitize {
        return std::borrow::Cow::Borrowed(input);
    }

    let mut out = String::with_capacity(input.len());
    visit_sanitized(input, |_, ch| out.push(ch));
    std::borrow::Cow::Owned(out)
}

/// Report the original byte index as well as the visible character.
pub(super) fn visit_sanitized(input: &str, mut emit: impl FnMut(usize, char)) {
    let mut chars = input.char_indices().peekable();
    while let Some((idx, c)) = chars.next() {
        if c == '\r' {
            if chars.peek().map(|(_, c)| c) == Some(&'\n') {
                chars.next();
                emit(idx + 1, '\n');
            }
            continue;
        }
        if c == '\x1b' {
            match chars.peek().map(|&(_, c)| c) {
                Some('[') => {
                    chars.next();
                    for (_, esc) in chars.by_ref() {
                        if ('\x40'..='\x7e').contains(&esc) {
                            break;
                        }
                    }
                }
                Some(']') | Some('P') | Some('_') | Some('^') | Some('X') => {
                    chars.next();
                    while let Some((_, osc)) = chars.next() {
                        if osc == '\x07' || osc == '\u{9c}' {
                            break;
                        }
                        if osc == '\x1b' && chars.peek().map(|(_, c)| c) == Some(&'\\') {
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
            for (_, esc) in chars.by_ref() {
                if ('\x40'..='\x7e').contains(&esc) {
                    break;
                }
            }
            continue;
        }
        if matches!(c, '\u{90}' | '\u{98}' | '\u{9d}' | '\u{9e}' | '\u{9f}') {
            while let Some((_, osc)) = chars.next() {
                if osc == '\x07' || osc == '\u{9c}' {
                    break;
                }
                if osc == '\x1b' && chars.peek().map(|(_, c)| c) == Some(&'\\') {
                    chars.next();
                    break;
                }
            }
            continue;
        }
        if (c.is_control() && !matches!(c, '\n' | '\t'))
            || c == '\x7f'
            || is_dangerous_unicode_format(c)
        {
            continue;
        }
        emit(idx, c);
    }
}

/// Clamp a banner text line to at most `max_cols` display cells, appending `…` if truncated.
pub fn clamp_banner_line(s: &str, max_cols: usize) -> String {
    if max_cols == 0 {
        return String::new();
    }
    if display_width(s) <= max_cols {
        return s.to_string();
    }
    let budget = max_cols.saturating_sub(1);
    let mut out = String::new();
    let mut cols = 0usize;
    for ch in s.chars() {
        let w = char_display_width(ch);
        if cols + w > budget {
            break;
        }
        out.push(ch);
        cols += w;
    }
    out.push('…');
    out
}

/// Format an open horizontal section divider of exact display width `width` without orphaned box
/// corners (`┌`/`└`/`╭`).
///
/// - Without a non-empty label (or when `width < 8`): returns `"─".repeat(width)`.
/// - With a label: returns `"── {label} ───..."` clamped and padded to exact `width` cells.
pub fn format_section_rule(label: Option<&str>, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let clean = label
        .map(|raw| sanitize_terminal_text(raw).replace(['\r', '\n', '\t'], " "))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let Some(clean) = clean else {
        return "─".repeat(width);
    };
    if width < 8 {
        return "─".repeat(width);
    }
    let label_budget = width.saturating_sub(6);
    let clamped = clamp_banner_line(&clean, label_budget);
    let tail_len = width.saturating_sub(4 + display_width(&clamped));
    format!("── {clamped} {}", "─".repeat(tail_len))
}
