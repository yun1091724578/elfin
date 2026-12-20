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
    compact: super::review::Exploration,
    pub(super) reads: u32,
    pub(super) searches: u32,
    pub(super) lists: u32,
    pub(super) latest: String,
    pub(super) prev_single_row: bool,
}

impl ReadOnlyBurst {
    pub(super) fn is_collapsible_tool(name: &str) -> bool {
        super::review::is_exploration(name)
    }

    pub(super) fn new(item_id: usize, tool_name: &str, latest: String) -> Self {
        let mut b = Self {
            start_id: item_id,
            end_id: item_id,
            compact: Default::default(),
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
        self.compact.push(
            tool_name,
            &format!("path={}", latest.as_ref().unwrap_or(&self.latest)),
        );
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
        if crate::ui_text::chinese() || crossterm::terminal::size().is_ok_and(|(w, _)| w < 74) {
            if let Some(line) = self.compact.clone().take_line() {
                return line;
            }
        }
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
    pub(super) thinking_elapsed_ms: Option<u64>,
    pub(super) show_thinking: bool,
    pub(super) progress_line: Option<String>,
    pub(super) tail_lines: Option<Vec<String>>,
    pub(super) steer: Option<crate::editor::LiveSteerSnapshot>,
    pub(super) always_show_status: bool,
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
            format!("Elfin › {clean}")
        };
        let clipped = crate::tool_display::clamp_banner_line(&label, d.max_cols);
        lines.push(crate::editor::FrameLine::new(
            style_code(d.color_enabled, "2", &clipped),
            1,
        ));
    } else if !d.printed_text {
        if d.current_thinking_chars > 0 && !d.show_thinking {
            let chars = if d.current_thinking_chars >= 10_000 {
                format!("{:.1}k chars", d.current_thinking_chars as f64 / 1_000.0)
            } else {
                format!("{} chars", d.current_thinking_chars)
            };
            let dur_suffix = d
                .thinking_elapsed_ms
                .filter(|&ms| ms >= 500)
                .map(|ms| format!(" · {}", crate::tool_display::format_duration_human(ms)))
                .unwrap_or_default();
            let text = crate::tool_display::clamp_banner_line(
                &format!("  ▸ thinking... ({chars}{dur_suffix})"),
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

    let active_steer = d.steer.as_ref().filter(|s| s.active);
    if lines.is_empty() && active_steer.is_none() && !d.always_show_status {
        return None;
    }

    let mut cursor_row_from_top = 0u16;
    let mut cursor_col = 0u16;
    let mut hide_cursor = true;

    if let Some(steer) = active_steer {
        let term_w = usize::from(d.term_w_u16).max(20);
        let rule = "─".repeat(d.max_cols.min(term_w));
        lines.push(crate::editor::FrameLine::new(
            style_code(d.color_enabled, "2", &rule),
            1,
        ));

        let composer_start_row: u16 = lines
            .iter()
            .fold(0u16, |acc, line| acc.saturating_add(line.rows));
        let prefix_plain = if steer.queued_steers > 0 {
            format!("steer[{}] › ", steer.queued_steers)
        } else {
            "steer › ".to_string()
        };
        let prefix_cols = crate::editor::display_width(&prefix_plain);
        let styled_prefix = style_code(d.color_enabled, "1;36", &prefix_plain);

        if steer.text.is_empty() {
            let avail = d.max_cols.saturating_sub(prefix_cols);
            let placeholder = if avail >= 38 {
                "Type to steer · Enter send · Esc stop"
            } else if avail >= 18 {
                "Type to steer..."
            } else {
                ""
            };
            let rendered = if placeholder.is_empty() {
                styled_prefix
            } else {
                format!(
                    "{styled_prefix}{}",
                    style_code(
                        d.color_enabled,
                        "2",
                        &crate::tool_display::clamp_banner_line(placeholder, avail)
                    )
                )
            };
            lines.push(crate::editor::FrameLine::new(rendered, 1));
            cursor_row_from_top = composer_start_row;
            cursor_col = prefix_cols.min(term_w.saturating_sub(1)) as u16;
            hide_cursor = false;
        } else {
            let clean_text = crate::markdown::sanitize_terminal_text(&steer.text)
                .replace(['\r', '\n', '\t'], " ");
            let clamped_cursor = floor_char_boundary(&steer.text, steer.cursor_byte);
            let clean_before =
                crate::markdown::sanitize_terminal_text(&steer.text[..clamped_cursor])
                    .replace(['\r', '\n', '\t'], " ");
            // Cap visual height of the docked composer to at most 4 wrapped rows so an accidental
            // large paste can never overflow the terminal viewport and corrupt LiveRegion clears.
            let max_composer_cols = term_w.saturating_mul(4).saturating_sub(prefix_cols + 4);
            let (visible_text, visible_before) =
                window_composer_text(&clean_text, clean_before.len(), max_composer_cols.max(16));
            let (total_rows, _) =
                crate::editor::measure_wrapped_line(prefix_cols, &visible_text, term_w);
            let (cur_rows, cur_c) =
                crate::editor::measure_wrapped_line(prefix_cols, &visible_before, term_w);
            lines.push(crate::editor::FrameLine::new(
                format!("{styled_prefix}{visible_text}"),
                total_rows,
            ));
            cursor_row_from_top = composer_start_row.saturating_add(cur_rows.saturating_sub(1));
            cursor_col = cur_c;
            hide_cursor = false;
        }
    }

    lines.push(crate::editor::FrameLine::new(
        style_code(d.color_enabled, "2;36", &d.status_text),
        1,
    ));
    Some(crate::editor::LiveFrame {
        lines,
        cursor_row_from_top,
        cursor_col,
        hide_cursor,
        term_w: d.term_w_u16,
    })
}

/// Compose the collapsed preview string and failure flag for a finished tool call.
pub(super) fn compose_tool_preview(
    result: &elfin_ir::ToolResultMessage,
    metadata: Option<&serde_json::Value>,
    raw_args_preview: String,
    max_cols: usize,
) -> (String, Option<String>, bool) {
    let outcome_summary = crate::tool_display::summarize_tool_metadata(metadata);
    let is_failed = result.is_error || crate::tool_display::is_nonzero_bg_outcome(metadata);
    let path_budget = max_cols.saturating_sub(32).clamp(40, 120);
    let mut args_preview = match (result.tool_name.as_str(), outcome_summary.as_deref()) {
        ("proc_start", Some(state)) if !raw_args_preview.is_empty() && !state.contains("(`") => {
            format!("{state} · {raw_args_preview}")
        }
        ("proc_start" | "proc_poll" | "proc_kill", Some(state)) => state.to_owned(),
        ("shell", Some(state)) if !state.is_empty() => {
            if raw_args_preview.is_empty() {
                state.to_owned()
            } else {
                format!("{raw_args_preview} · {state}")
            }
        }
        ("search_files", Some(state)) if !state.is_empty() => {
            let compact_state = compact_summary_path(state, path_budget);
            let has_query = raw_args_preview.starts_with("query=")
                || raw_args_preview.starts_with("glob=")
                || raw_args_preview.starts_with("pattern=")
                || raw_args_preview.starts_with("test_symbols=");
            if has_query {
                format!("{raw_args_preview} · {compact_state}")
            } else {
                compact_state
            }
        }
        (_, Some(state)) if !state.is_empty() => compact_summary_path(state, path_budget),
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

/// Shorten long leading paths inside structured tool summaries (`path/to/file.ts (L1-80/200)`)
/// using middle truncation so the filename and trailing `(L...)` / `(2 hunk(s), ...)` stay intact.
fn compact_summary_path(summary: &str, max_cols: usize) -> String {
    if crate::editor::display_width(summary) <= max_cols {
        return summary.to_string();
    }
    if let Some(paren_idx) = summary.find(" (") {
        let head = &summary[..paren_idx];
        let suffix = &summary[paren_idx..];
        let suffix_w = crate::editor::display_width(suffix);
        if (head.contains('/') || head.contains('\\')) && max_cols > suffix_w + 12 {
            let shortened = crate::tool_display::middle_truncate_path(head, max_cols - suffix_w);
            return format!("{shortened}{suffix}");
        }
    }
    if let Some(in_idx) = summary.find(" in ") {
        let head = &summary[..in_idx + 4];
        let rest = &summary[in_idx + 4..];
        let head_w = crate::editor::display_width(head);
        if !rest.contains(", ")
            && (rest.contains('/') || rest.contains('\\'))
            && max_cols > head_w + 12
        {
            let shortened = crate::tool_display::middle_truncate_path(rest, max_cols - head_w);
            return format!("{head}{shortened}");
        }
    }
    if !summary.contains(", ") && (summary.contains('/') || summary.contains('\\')) {
        crate::tool_display::middle_truncate_path(summary, max_cols)
    } else {
        crate::tool_display::clamp_banner_line(summary, max_cols)
    }
}

fn floor_char_boundary(s: &str, byte_idx: usize) -> usize {
    let mut idx = byte_idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Keep the docked live steer composer strictly within `max_cols` display cells by returning a
/// cursor-centered UTF-8 window (with `…` markers) whenever the draft exceeds the height budget.
fn window_composer_text(text: &str, cursor_byte: usize, max_cols: usize) -> (String, String) {
    let safe_cursor = floor_char_boundary(text, cursor_byte);
    if crate::editor::display_width(text) <= max_cols {
        return (text.to_string(), text[..safe_cursor].to_string());
    }
    let chars: Vec<(usize, char, usize)> = text
        .char_indices()
        .map(|(idx, ch)| (idx, ch, crate::editor::char_display_width(ch).max(1)))
        .collect();
    let cur_idx = chars
        .iter()
        .position(|(idx, _, _)| *idx >= safe_cursor)
        .unwrap_or(chars.len());
    let inner_budget = max_cols.saturating_sub(2).max(8);
    let mut start = cur_idx;
    let mut end = cur_idx;
    let mut used = 0usize;
    loop {
        let mut grew = false;
        if start > 0 && used + chars[start - 1].2 <= inner_budget {
            start -= 1;
            used += chars[start].2;
            grew = true;
        }
        if end < chars.len() && used + chars[end].2 <= inner_budget {
            used += chars[end].2;
            end += 1;
            grew = true;
        }
        if !grew {
            break;
        }
    }
    let start_byte = chars.get(start).map_or(text.len(), |c| c.0);
    let end_byte = chars.get(end).map_or(text.len(), |c| c.0);
    let cur_byte = chars
        .get(cur_idx)
        .map_or(text.len(), |c| c.0)
        .clamp(start_byte, end_byte);
    let mut vis = String::new();
    let mut before = String::new();
    if start > 0 {
        vis.push('…');
        before.push('…');
    }
    vis.push_str(&text[start_byte..end_byte]);
    before.push_str(&text[start_byte..cur_byte]);
    if end < chars.len() {
        vis.push('…');
    }
    (vis, before)
}

/// Extract a concise target hint (e.g. `observability/…/feature-history.test.ts`) for the
/// collapsed read-only burst line while preserving filenames via middle truncation.
pub(super) fn burst_target_label(args_preview: &str) -> String {
    let clean = crate::tool_display::sanitize_line(args_preview);
    let trimmed = clean
        .strip_prefix("path=")
        .or_else(|| clean.strip_prefix("query="))
        .or_else(|| clean.strip_prefix("pattern="))
        .or_else(|| clean.strip_prefix("glob="))
        .unwrap_or(&clean)
        .trim();
    // Strip trailing ` · ...` or ` (L...)` details for the ultra-compact burst target label.
    let primary = trimmed
        .split(" · ")
        .next()
        .unwrap_or(trimmed)
        .split(" (")
        .next()
        .unwrap_or(trimmed)
        .trim();
    if primary.contains('/') || primary.contains('\\') {
        crate::tool_display::middle_truncate_path(primary, 48)
    } else {
        crate::tool_display::clamp_banner_line(primary, 48)
    }
}
