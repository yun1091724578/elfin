//! Cross-turn status telemetry and consecutive read-only tool burst-collapsing state.

use crate::status_line::{SpeedSnapshot, StatusLineSnapshot};
use std::collections::HashSet;

/// Session-scoped telemetry retained on `Renderer` so the sticky status bar stays accurate both
/// during streaming turns and while idle at the prompt.
#[derive(Debug, Default)]
pub(super) struct SessionTelemetry {
    pub(super) model: String,
    pub(super) reasoning_label: String,
    pub(super) context_window: Option<u32>,
    pub(super) access_label: String,
    pub(super) perm_label: String,
    pub(super) last_prompt_tokens: u64,
    pub(super) total_in: u64,
    pub(super) total_cache_read: u64,
    pub(super) total_cost_usd: f64,
    pub(super) last_ttft_ms: Option<u64>,
    pub(super) last_tps: Option<f64>,
    pub(super) running_bg_procs: HashSet<String>,
}

impl SessionTelemetry {
    pub(super) fn reset_session(&mut self) {
        self.last_prompt_tokens = 0;
        self.total_in = 0;
        self.total_cache_read = 0;
        self.total_cost_usd = 0.0;
        self.last_ttft_ms = None;
        self.last_tps = None;
        self.running_bg_procs.clear();
    }

    pub(super) fn snapshot(&self, speed_override: Option<SpeedSnapshot>) -> StatusLineSnapshot {
        let speed = speed_override.unwrap_or(SpeedSnapshot {
            waiting_ms: None,
            ttft_ms: self.last_ttft_ms,
            tps: self.last_tps,
            estimated: false,
        });
        StatusLineSnapshot {
            model: self.model.clone(),
            reasoning_label: self.reasoning_label.clone(),
            speed,
            last_prompt_tokens: self.last_prompt_tokens,
            context_window: self.context_window,
            total_in: self.total_in,
            total_cache_read: self.total_cache_read,
            total_cost_usd: self.total_cost_usd,
            running_bg: self.running_bg_procs.len(),
            access_label: self.access_label.clone(),
            perm_label: self.perm_label.clone(),
        }
    }

    pub(super) fn apply_bg_metadata(&mut self, metadata: Option<&serde_json::Value>) {
        if let Some(elfin_ir::ToolResultDetails::BackgroundProcess {
            proc_id, running, ..
        }) = elfin_ir::ToolResultDetails::from_metadata(metadata)
        {
            if running {
                self.running_bg_procs.insert(proc_id);
            } else {
                self.running_bg_procs.remove(&proc_id);
            }
        }
    }

    pub(super) fn apply_run_usage(&mut self, usage: &elfin_ir::Usage) {
        self.total_in = self.total_in.saturating_add(usage.input);
        self.total_cache_read = self.total_cache_read.saturating_add(usage.cache_read);
        if let Some(cost) = usage.cost.as_ref() {
            if cost.total.is_finite() && cost.total > 0.0 {
                self.total_cost_usd += cost.total;
            }
        }
    }
}

/// Tracks a contiguous run of successful read-only exploration tool calls so TUI mode can
/// collapse them into a single summary line while keeping every individual item in `FoldStore`.
#[derive(Debug, Clone)]
pub(super) struct ReadOnlyBurst {
    pub(super) start_id: usize,
    pub(super) end_id: usize,
    pub(super) reads: u32,
    pub(super) searches: u32,
    pub(super) lists: u32,
    pub(super) latest: String,
    pub(super) prev_single_row: bool,
}

impl ReadOnlyBurst {
    pub(super) fn is_collapsible_tool(name: &str) -> bool {
        matches!(name, "read_file" | "search_files" | "list_dir")
    }

    pub(super) fn new(item_id: usize, tool_name: &str, latest: String) -> Self {
        let mut b = Self {
            start_id: item_id,
            end_id: item_id,
            reads: 0,
            searches: 0,
            lists: 0,
            latest,
            prev_single_row: false,
        };
        b.record(item_id, tool_name, None);
        b
    }

    pub(super) fn record(&mut self, item_id: usize, tool_name: &str, latest: Option<String>) {
        self.end_id = item_id;
        match tool_name {
            "read_file" => self.reads = self.reads.saturating_add(1),
            "search_files" => self.searches = self.searches.saturating_add(1),
            "list_dir" => self.lists = self.lists.saturating_add(1),
            _ => {}
        }
        if let Some(l) = latest {
            self.latest = l;
        }
    }

    pub(super) fn count(&self) -> u32 {
        self.reads
            .saturating_add(self.searches)
            .saturating_add(self.lists)
    }

    pub(super) fn format_summary(&self) -> String {
        let mut parts = Vec::with_capacity(3);
        if self.reads > 0 {
            parts.push(format!("{} read", self.reads));
        }
        if self.searches > 0 {
            parts.push(format!("{} search", self.searches));
        }
        if self.lists > 0 {
            parts.push(format!("{} list", self.lists));
        }
        let latest_part = if self.latest.is_empty() {
            String::new()
        } else {
            format!(" · latest: {}", self.latest)
        };
        format!(
            "  ▸ [#{}–#{}] explored: {}{latest_part} ✓\n",
            self.start_id,
            self.end_id,
            parts.join(", ")
        )
    }
}

/// Helper inputs for building a single TUI `LiveFrame` without inflating `render.rs`.
pub(super) struct LiveFrameDraft<'a> {
    pub(super) term_w_u16: u16,
    pub(super) max_cols: usize,
    pub(super) pending_line: &'a str,
    pub(super) printed_text: bool,
    pub(super) current_thinking_chars: usize,
    pub(super) show_thinking: bool,
    pub(super) progress_line: Option<String>,
    pub(super) tail_lines: Option<Vec<String>>,
    pub(super) status_text: String,
    pub(super) color_enabled: bool,
}

fn style_code(color_enabled: bool, code: &str, text: &str) -> String {
    if color_enabled {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub(super) fn build_turn_live_frame(d: LiveFrameDraft<'_>) -> Option<crate::editor::LiveFrame> {
    let mut lines = Vec::new();
    if !d.pending_line.is_empty() {
        let clean =
            crate::markdown::sanitize_terminal_text(d.pending_line).replace(['\r', '\n'], " ");
        let label = if d.printed_text {
            clean
        } else {
            format!("assistant › {clean}")
        };
        let clipped = crate::tool_display::clamp_banner_line(&label, d.max_cols);
        lines.push(crate::editor::FrameLine::new(
            style_code(d.color_enabled, "2", &clipped),
            1,
        ));
    } else if !d.printed_text {
        if d.current_thinking_chars > 0 && !d.show_thinking {
            let text = crate::tool_display::clamp_banner_line(
                &format!("  ▸ thinking... ({} chars)", d.current_thinking_chars),
                d.max_cols,
            );
            lines.push(crate::editor::FrameLine::new(
                style_code(d.color_enabled, "2;3", &text),
                1,
            ));
        } else if let Some(progress_line) = d.progress_line {
            let text =
                crate::tool_display::clamp_banner_line(&format!("  … {progress_line}"), d.max_cols);
            lines.push(crate::editor::FrameLine::new(
                style_code(d.color_enabled, "2;33", &text),
                1,
            ));
            if let Some(tail) = d.tail_lines {
                for row in tail {
                    lines.push(crate::editor::FrameLine::new(
                        style_code(d.color_enabled, "2", &format!("    │ {row}")),
                        1,
                    ));
                }
            }
        }
    }
    if lines.is_empty() {
        return None;
    }
    lines.push(crate::editor::FrameLine::new(
        style_code(d.color_enabled, "2;36", &d.status_text),
        1,
    ));
    Some(crate::editor::LiveFrame {
        lines,
        cursor_row_from_top: 0,
        cursor_col: 0,
        hide_cursor: true,
        term_w: d.term_w_u16,
    })
}

/// Compose the collapsed preview string and failure flag for a finished tool call.
pub(super) fn compose_tool_preview(
    result: &elfin_ir::ToolResultMessage,
    metadata: Option<&serde_json::Value>,
    raw_args_preview: String,
) -> (String, Option<String>, bool) {
    let outcome_summary = crate::tool_display::summarize_tool_metadata(metadata);
    let is_failed = result.is_error || crate::tool_display::is_nonzero_bg_outcome(metadata);
    let mut args_preview = match (result.tool_name.as_str(), outcome_summary.as_deref()) {
        ("proc_start", Some(state)) if !raw_args_preview.is_empty() && !state.contains("(`") => {
            format!("{state} · {raw_args_preview}")
        }
        ("proc_start" | "proc_poll" | "proc_kill", Some(state)) => state.to_owned(),
        (_, Some(state)) if !state.is_empty() => {
            if raw_args_preview.is_empty() {
                state.to_owned()
            } else if matches!(result.tool_name.as_str(), "shell") {
                format!("{raw_args_preview} · {state}")
            } else {
                raw_args_preview
            }
        }
        _ => raw_args_preview,
    };
    if result.is_error {
        let err_preview = crate::tool_display::format_error_preview_line(result);
        if !err_preview.is_empty() {
            if args_preview.is_empty() {
                args_preview = err_preview;
            } else {
                args_preview = format!("{args_preview}: {err_preview}");
            }
        }
    }
    (args_preview, outcome_summary, is_failed)
}

/// Extract a concise target hint (e.g. `src/render.rs`) for the collapsed read-only burst line.
pub(super) fn burst_target_label(args_preview: &str) -> String {
    let trimmed = args_preview
        .strip_prefix("path=")
        .or_else(|| args_preview.strip_prefix("pattern="))
        .or_else(|| args_preview.strip_prefix("glob="))
        .unwrap_or(args_preview)
        .trim();
    crate::tool_display::clamp_banner_line(&crate::tool_display::sanitize_line(trimmed), 40)
}
