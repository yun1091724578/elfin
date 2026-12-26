//! Collapsible turn-trace items (`thinking` and `tool call` process steps) for `elfin-cli`.
//!
//! By default, model thinking and tool-call steps render as compact single-line collapsed
//! summaries (`▸ [#N] ...`), failed shell tools can retain bounded diagnostics, and model intermediate
//! and final conclusions render in full. Users can click items inside the interactive fold
//! inspector (`Ctrl+O` / `/expand`) or run `/expand <id>` to inspect a thinking block or tool
//! invocation details on demand.

use crate::config::ResolvedUiMode;
use crate::editor::sanitize_terminal_text;
use corin::core::sync::Mutex;
use std::collections::VecDeque;

/// Maximum number of collapsible trace items retained in memory per interactive session.
pub const MAX_FOLD_ITEMS: usize = 200;

pub const MAX_TOOL_ERROR_EXCERPT_BYTES: usize = 6 * 1024;

pub use crate::tool_display::allows_error_excerpt;

pub fn format_tool_error_excerpt(raw: &str, max_bytes: usize) -> Option<String> {
    if max_bytes == 0 {
        return None;
    }
    let clean = elfin_ir::redact_secrets_in_text(&sanitize_terminal_text(
        &elfin_ir::redact_secrets_in_text(raw),
    ));
    let clean = clean.trim();
    if clean.is_empty() {
        return None;
    }
    const RESERVE: usize = 80;
    if clean.len() <= max_bytes || max_bytes <= RESERVE {
        return Some(clean[..clean.floor_char_boundary(max_bytes)].into());
    }
    let budget = max_bytes - RESERVE;
    let head = clean.floor_char_boundary(budget / 3);
    let tail = clean.ceil_char_boundary(clean.len() - (budget - budget / 3));
    let mut excerpt = format!(
        "{}\n… [diagnostic excerpt truncated: omitted {} bytes] …\n{}",
        &clean[..head],
        tail - head,
        &clean[tail..]
    );
    excerpt.truncate(excerpt.floor_char_boundary(max_bytes));
    Some(excerpt)
}

/// Maximum bytes of pretty-printed tool arguments retained for on-demand expansion.
pub const MAX_TOOL_ARGS_DETAIL_BYTES: usize = 4096;

/// Maximum bytes retained per stored thinking block in memory (`200 * 64 KiB <= 12.8 MiB`).
pub const MAX_THINKING_DETAIL_BYTES: usize = 64 * 1024;

/// Optional structured outcome details attached to a folded tool call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolCallDetails {
    pub outcome_summary: Option<String>,
    pub error_preview: Option<String>,
    pub error_excerpt: Option<String>,
    pub diff_lines: Vec<String>,
}

/// Kind of collapsible process step recorded during a turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoldKind {
    Thinking {
        total_chars: usize,
        duration_ms: Option<u64>,
        truncated: bool,
    },
    ToolCall {
        name: String,
        call_id: String,
        args_preview: String,
        is_error: bool,
        outcome_summary: Option<String>,
        error_preview: Option<String>,
        error_excerpt: Option<String>,
        diff_lines: Vec<String>,
    },
}

/// A single collapsible item stored for on-demand expansion.
///
/// Only failed shell and process tools can retain an output excerpt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldItem {
    pub id: usize,
    pub kind: FoldKind,
    pub body: String,
}

impl FoldItem {
    /// Short single-line summary used both inline and as the clickable header row in the
    /// interactive fold inspector.
    pub fn header_summary(&self) -> String {
        match &self.kind {
            FoldKind::Thinking {
                total_chars,
                duration_ms,
                ..
            } => {
                let chars = format_thinking_chars(*total_chars);
                match duration_ms.filter(|&ms| ms >= 500) {
                    Some(ms) => format!(
                        "[#{}] thinking ({chars} · {})",
                        self.id,
                        crate::tool_display::format_duration_human(ms)
                    ),
                    None => format!("[#{}] thinking ({chars})", self.id),
                }
            }
            FoldKind::ToolCall {
                name,
                args_preview,
                is_error,
                ..
            } => {
                let clean_name = sanitize_terminal_text(name);
                let suffix = if args_preview.is_empty() {
                    String::new()
                } else {
                    format!(" {}", sanitize_terminal_text(args_preview))
                };
                let status = if *is_error { "✗" } else { "✓" };
                format!("[#{}] tool: {clean_name}{suffix} {status}", self.id)
            }
        }
    }

    /// Lines shown when the user expands this item.
    pub fn detail_lines(&self) -> Vec<String> {
        match &self.kind {
            FoldKind::Thinking { .. } => {
                let clean = sanitize_terminal_text(&self.body);
                let trimmed = clean.trim();
                if trimmed.is_empty() {
                    vec!["(empty thinking)".to_string()]
                } else {
                    trimmed.lines().map(ToString::to_string).collect()
                }
            }
            FoldKind::ToolCall {
                name,
                call_id,
                is_error,
                outcome_summary,
                error_excerpt,
                diff_lines,
                ..
            } => {
                let clean_name = sanitize_terminal_text(name);
                let clean_id = sanitize_terminal_text(call_id);
                let status = if *is_error { "error" } else { "ok" };
                let mut lines = vec![format!("tool: {clean_name} ({clean_id}) [{status}]")];
                if let Some(summary) = outcome_summary {
                    let clean_sum = sanitize_terminal_text(summary);
                    if !clean_sum.trim().is_empty() {
                        lines.push(format!("result: {clean_sum}"));
                    }
                }
                let clean_args = sanitize_terminal_text(&self.body);
                let trimmed = clean_args.trim();
                if !trimmed.is_empty() {
                    lines.push("args:".to_string());
                    for line in trimmed.lines() {
                        lines.push(format!("  {line}"));
                    }
                }
                if let Some(excerpt) = error_excerpt {
                    lines.push("error output:".into());
                    lines.extend(excerpt.lines().map(|line| format!("  {line}")));
                }
                if !diff_lines.is_empty() {
                    lines.push("diff:".to_string());
                    for d in diff_lines {
                        lines.push(format!("  {}", sanitize_terminal_text(d)));
                    }
                }
                lines
            }
        }
    }
}

struct FoldStoreInner {
    next_id: usize,
    items: VecDeque<FoldItem>,
}

/// Thread-safe bounded ring of collapsible thinking and tool-call items for the active session.
pub struct FoldStore {
    inner: Mutex<FoldStoreInner>,
}

impl Default for FoldStore {
    fn default() -> Self {
        Self::new()
    }
}

impl FoldStore {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(FoldStoreInner {
                next_id: 1,
                items: VecDeque::new(),
            }),
        }
    }

    pub fn push_thinking(&self, text: String) -> FoldItem {
        self.push_thinking_with_metrics(text, None)
    }

    pub fn push_thinking_with_metrics(
        &self,
        mut text: String,
        duration_ms: Option<u64>,
    ) -> FoldItem {
        let total_chars = text.chars().count();
        let truncated = text.len() > MAX_THINKING_DETAIL_BYTES;
        if truncated {
            let mut end = MAX_THINKING_DETAIL_BYTES;
            while end > 0 && !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
            text.push_str("\n… [thinking truncated]");
        }
        self.push_item(
            FoldKind::Thinking {
                total_chars,
                duration_ms,
                truncated,
            },
            text,
        )
    }

    pub fn push_tool_call(
        &self,
        name: &str,
        call_id: &str,
        args_preview: &str,
        args_pretty: String,
        is_error: bool,
    ) -> FoldItem {
        self.push_tool_call_with_details(
            name,
            call_id,
            args_preview,
            args_pretty,
            is_error,
            ToolCallDetails::default(),
        )
    }

    pub fn push_tool_call_with_details(
        &self,
        name: &str,
        call_id: &str,
        args_preview: &str,
        args_pretty: String,
        is_error: bool,
        details: ToolCallDetails,
    ) -> FoldItem {
        self.push_item(
            FoldKind::ToolCall {
                name: name.to_string(),
                call_id: call_id.to_string(),
                args_preview: args_preview.to_string(),
                is_error,
                outcome_summary: details.outcome_summary,
                error_preview: details.error_preview.filter(|_| is_error),
                error_excerpt: details
                    .error_excerpt
                    .filter(|_| is_error && allows_error_excerpt(name))
                    .and_then(|raw| format_tool_error_excerpt(&raw, MAX_TOOL_ERROR_EXCERPT_BYTES)),
                diff_lines: details.diff_lines,
            },
            truncate_utf8(&args_pretty, MAX_TOOL_ARGS_DETAIL_BYTES),
        )
    }

    fn push_item(&self, kind: FoldKind, body: String) -> FoldItem {
        let mut guard = self.inner.lock();
        let id = guard.next_id;
        guard.next_id = guard.next_id.saturating_add(1);
        let item = FoldItem { id, kind, body };
        if guard.items.len() >= MAX_FOLD_ITEMS {
            guard.items.pop_front();
        }
        guard.items.push_back(item.clone());
        item
    }

    pub fn snapshot(&self) -> Vec<FoldItem> {
        self.inner.lock().items.iter().cloned().collect()
    }

    pub fn get(&self, id: usize) -> Option<FoldItem> {
        self.inner
            .lock()
            .items
            .iter()
            .find(|item| item.id == id)
            .cloned()
    }

    pub fn clear(&self) {
        let mut guard = self.inner.lock();
        guard.items.clear();
        guard.next_id = 1;
    }
}

/// Format a compact single-line collapsed indicator emitted inline during a turn.
pub fn format_collapsed_line<F>(item: &FoldItem, mode: ResolvedUiMode, style: F) -> String
where
    F: Fn(&str, &str) -> String,
{
    format_collapsed_line_with_width(
        item,
        mode,
        crossterm::terminal::size().map_or(80, |(w, _)| usize::from(w)),
        style,
    )
}
fn failure_body(
    head: &str,
    preview: &str,
    summary: Option<&str>,
    error: &str,
    budget: usize,
) -> String {
    use crate::editor::{clamp_banner_line, display_width};
    let rem = budget.saturating_sub(display_width(head));
    let min = (rem / 2).max(16).min(rem).min(display_width(error));
    let cap = rem.saturating_sub(min + 2);
    let state = summary.unwrap_or_default();
    let cmd = preview
        .strip_suffix(state)
        .and_then(|s| s.strip_suffix(" · "))
        .or_else(|| {
            preview
                .strip_prefix(state)
                .and_then(|s| s.strip_prefix(" · "))
        })
        .unwrap_or(if preview == state { "" } else { preview });
    let cmd = cmd.strip_prefix("command=").unwrap_or(cmd);
    // Reserve enough room to show the executable instead of just the field label.
    let cmd_min = if cmd.is_empty() {
        0
    } else {
        3 + display_width(cmd).min(7)
    };
    let state_cap = cap.saturating_sub(cmd_min);
    // Background summaries can put a long command in parentheses *before*
    // the exit status. Preserve that status before shortening the duration.
    let state = if display_width(state) > state_cap {
        let status = state
            .rsplit_once(" exited(")
            .and_then(|(_, rest)| rest.split_once(')'))
            .map(|(code, _)| format!("exited({code})"));
        status.unwrap_or_else(|| {
            state
                .split_once(" (")
                .map_or(state, |(short, _)| short)
                .to_owned()
        })
    } else {
        state.to_owned()
    };
    let state = if display_width(&state) > state_cap {
        // Prefer the numeric exit code to a clipped tool name on narrow terminals.
        if let Some((_, code)) = state.split_once(" exit=") {
            let code = code.split_whitespace().next().unwrap_or_default();
            if cap >= 5 + code.len() {
                format!("exit={code}")
            } else {
                code.to_owned()
            }
        } else {
            state
        }
    } else {
        state
    };
    let state = clamp_banner_line(&state, cap);
    let cmd = clamp_banner_line(
        cmd,
        cap.saturating_sub(display_width(&state) + if state.is_empty() { 0 } else { 3 }),
    );
    let context = match (cmd.is_empty(), state.is_empty()) {
        (true, true) => String::new(),
        (false, true) => format!("{cmd}: "),
        (true, false) => format!("{state}: "),
        (false, false) => format!("{cmd} · {state}: "),
    };
    clamp_banner_line(
        &format!(
            "{head}{context}{}",
            crate::tool_display::sanitize_line(error)
        ),
        budget,
    )
}

pub fn format_collapsed_line_with_width<F>(
    item: &FoldItem,
    mode: ResolvedUiMode,
    cols: usize,
    style: F,
) -> String
where
    F: Fn(&str, &str) -> String,
{
    match (&item.kind, mode) {
        (FoldKind::Thinking { .. }, ResolvedUiMode::Tui) => {
            let summary = item.header_summary();
            style("2;3", &format!("  ▸ {summary}\n"))
        }
        (FoldKind::Thinking { .. }, _) => {
            let summary = item.header_summary();
            format!("  ▸ {summary}\n")
        }
        (
            FoldKind::ToolCall {
                name,
                args_preview,
                is_error,
                outcome_summary,
                error_preview,
                ..
            },
            ResolvedUiMode::Tui,
        ) => {
            let (color, mark) = if *is_error {
                ("31", "×")
            } else {
                ("32", "✓")
            };
            let clean = crate::tool_display::sanitize_line(name);
            let label = crate::ui_text::action(&clean);
            let preview = crate::tool_display::sanitize_line(args_preview);
            let preview = preview.strip_prefix("path=").unwrap_or(&preview);
            let head = format!("{label}  #{}  ", item.id);
            let budget = cols.saturating_sub(5);
            let body = if let Some(error) = error_preview.as_deref().filter(|_| *is_error) {
                failure_body(&head, preview, outcome_summary.as_deref(), error, budget)
            } else {
                crate::editor::clamp_banner_line(&format!("{head}{preview}"), budget)
            };
            format!(
                "  {} {}\n",
                style(color, mark),
                style(if *is_error { "31" } else { "90" }, &body)
            )
        }
        (
            FoldKind::ToolCall {
                name,
                args_preview,
                is_error,
                ..
            },
            _,
        ) => {
            let clean_name = sanitize_terminal_text(name);
            let tag = if *is_error { "[tool err]" } else { "[tool ok]" };
            let mut suffix = if args_preview.is_empty() {
                String::new()
            } else {
                format!(" {}", sanitize_terminal_text(args_preview))
            };
            if let FoldKind::ToolCall {
                error_preview: Some(error),
                ..
            } = &item.kind
            {
                suffix.push_str(if suffix.is_empty() { " " } else { ": " });
                suffix.push_str(&crate::tool_display::sanitize_line(error));
            }
            format!("  ▸ [#{}] {tag} {clean_name}{suffix}\n", item.id)
        }
    }
}

/// Format an expanded block for inline display (e.g., `/expand <id>`).
pub fn format_expanded_block<F>(item: &FoldItem, mode: ResolvedUiMode, style: F) -> String
where
    F: Fn(&str, &str) -> String,
{
    let header = format!("  ▾ {}\n", item.header_summary());
    let mut out = match mode {
        ResolvedUiMode::Tui => style("1;36", &header),
        _ => header,
    };
    for line in item.detail_lines() {
        let row = format!("    {line}\n");
        match mode {
            ResolvedUiMode::Tui => out.push_str(&style("2", &row)),
            _ => out.push_str(&row),
        }
    }
    out
}

pub fn format_pretty_args(args: &serde_json::Value) -> String {
    match args {
        serde_json::Value::Null => String::new(),
        serde_json::Value::Object(map) if map.is_empty() => String::new(),
        other => serde_json::to_string_pretty(other).unwrap_or_default(),
    }
}

fn format_thinking_chars(total_chars: usize) -> String {
    if total_chars >= 10_000 {
        format!("{:.1}k chars", total_chars as f64 / 1_000.0)
    } else {
        format!("{total_chars} chars")
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narrow_failure_shows_executable_and_exit_code_before_duration() {
        let error = "error[E0308]: expected String, found usize · 类型不匹配";
        for cols in [40, 60, 80, 120] {
            let body = failure_body(
                "Shell  #123  ",
                "command=cargo test -p 中文示例 --locked · shell exit=101 (1.2s)",
                Some("shell exit=101 (1.2s)"),
                error,
                cols - 5,
            );
            assert!(
                body.contains("101") && body.contains("error[E0308]"),
                "{body}"
            );
            if cols >= 60 {
                assert!(body.contains("cargo"), "{body}");
            }
            assert!(crate::editor::display_width(&body) <= cols - 5);
        }
    }
    #[test]
    fn excerpt_limits_and_display_budget() {
        let raw = "首".repeat(3000) + "\x1b[31m尾";
        for n in [0, 1, 3, 79, 80, 81, 100, 6144] {
            let text = format_tool_error_excerpt(&raw, n).unwrap_or_default();
            assert!(text.len() <= n && !text.contains('\x1b'));
            if n > 82 {
                assert!(text.contains("omitted") && text.ends_with('尾'));
            }
        }
        for (name, failed, allowed) in [
            ("read_file", true, false),
            ("shell", false, false),
            ("proc_start", true, true),
            ("proc_poll", true, true),
            ("shell", true, true),
        ] {
            let mut item = FoldStore::new().push_tool_call_with_details(
                name,
                "id",
                &"长命令".repeat(40),
                String::new(),
                failed,
                ToolCallDetails {
                    outcome_summary: Some("shell exit=101 (1.2s)".into()),
                    error_preview: Some("fatal: 错误".into()),
                    error_excerpt: Some(raw.clone()),
                    ..Default::default()
                },
            );
            assert_eq!(
                item.detail_lines().join("\n").contains("error output:"),
                allowed
            );
            item.id = 123;
            for w in [10, 40, 60, 80, 120] {
                let line =
                    format_collapsed_line_with_width(&item, ResolvedUiMode::Tui, w, |_, s| {
                        s.into()
                    });
                assert!(crate::editor::display_width(line.trim_end()) <= w);
                if failed && w >= 40 {
                    assert!(line.contains("fatal:"), "{line}");
                }
            }
        }
    }
    #[test]
    fn fold_store_records_thinking_and_tool_calls_without_tool_outputs() {
        let store = FoldStore::new();
        let t = store.push_thinking("step 1\nstep 2".to_string());
        assert_eq!(t.id, 1);
        assert!(t.header_summary().contains("[#1] thinking"));
        assert_eq!(t.detail_lines(), vec!["step 1", "step 2"]);

        let tc = store.push_tool_call(
            "read_file",
            "call_1",
            "path=src/lib.rs",
            format_pretty_args(&serde_json::json!({ "path": "src/lib.rs" })),
            false,
        );
        assert_eq!(tc.id, 2);
        let collapsed = format_collapsed_line(&tc, ResolvedUiMode::Tui, |_, s| s.to_string());
        let label = crate::ui_text::tr("Read", "读取");
        assert_eq!(collapsed, format!("  ✓ {label}  #2  src/lib.rs\n"));

        let expanded = format_expanded_block(&tc, ResolvedUiMode::Cli, |_, s| s.to_string());
        assert!(expanded.contains("tool: read_file (call_1) [ok]"));
        assert!(expanded.contains("\"path\": \"src/lib.rs\""));
    }

    #[test]
    fn push_thinking_truncates_safely_on_utf8_boundary() {
        let store = FoldStore::new();
        let big = "界".repeat(MAX_THINKING_DETAIL_BYTES);
        let item = store.push_thinking_with_metrics(big, Some(144_000));
        assert!(item.body.ends_with("\n… [thinking truncated]"));
        assert!(item.body.len() <= MAX_THINKING_DETAIL_BYTES + 64);
        // Header must report the real untruncated character count (65.5k) and elapsed duration.
        let summary = item.header_summary();
        assert!(summary.contains("65.5k chars"), "{summary}");
        assert!(summary.contains("2m24s"), "{summary}");
        // Collapsed TUI line must not repeat per-row Ctrl+O / /expand suffix noise.
        let collapsed = format_collapsed_line(&item, ResolvedUiMode::Tui, |_, s| s.to_string());
        assert!(!collapsed.contains("[Ctrl+O"), "{collapsed}");
    }
}
