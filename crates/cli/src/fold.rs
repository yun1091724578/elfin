//! Collapsible turn-trace items (`thinking` and `tool call` process steps) for `elfin-cli`.
//!
//! By default, model thinking and tool-call steps render as compact single-line collapsed
//! summaries (`▸ [#N] ...`), tool execution results are never rendered, and model intermediate
//! and final conclusions render in full. Users can click items inside the interactive fold
//! inspector (`Ctrl+O` / `/expand`) or run `/expand <id>` to inspect a thinking block or tool
//! invocation details on demand.

use crate::config::ResolvedUiMode;
use crate::editor::sanitize_terminal_text;
use corin::core::sync::Mutex;
use std::collections::VecDeque;

/// Maximum number of collapsible trace items retained in memory per interactive session.
pub const MAX_FOLD_ITEMS: usize = 200;

/// Maximum bytes of pretty-printed tool arguments retained for on-demand expansion.
pub const MAX_TOOL_ARGS_DETAIL_BYTES: usize = 4096;

/// Maximum bytes retained per stored thinking block in memory (`200 * 64 KiB <= 12.8 MiB`).
pub const MAX_THINKING_DETAIL_BYTES: usize = 64 * 1024;

/// Optional structured outcome details attached to a folded tool call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolCallDetails {
    pub outcome_summary: Option<String>,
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
        diff_lines: Vec<String>,
    },
}

/// A single collapsible item stored for on-demand expansion.
///
/// Tool execution outputs/results are intentionally excluded — only thinking text and
/// tool-call invocation details (name, call ID, arguments, status) are stored.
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

    /// Lines shown when the user expands this item (never includes tool execution output).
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
            let cols = crossterm::terminal::size().map_or(80, |(w, _)| usize::from(w));
            let body = crate::editor::clamp_banner_line(
                &format!("{label}  #{id}  {preview}", id = item.id),
                cols.saturating_sub(5),
            );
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
            let suffix = if args_preview.is_empty() {
                String::new()
            } else {
                format!(" {}", sanitize_terminal_text(args_preview))
            };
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
