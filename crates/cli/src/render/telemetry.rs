//! Cross-turn status telemetry and TUI live-frame composition.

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
    pub(super) fn speed(
        &self,
        now: std::time::Instant,
        waiting: Option<std::time::Instant>,
        streaming: bool,
        ttft: Option<std::time::Duration>,
        first: Option<std::time::Instant>,
        bytes: usize,
    ) -> SpeedSnapshot {
        if let Some(wait_start) = waiting {
            if !streaming {
                return SpeedSnapshot {
                    waiting_ms: Some(now.saturating_duration_since(wait_start).as_millis() as u64),
                    ttft_ms: self.last_ttft_ms,
                    tps: self.last_tps,
                    estimated: false,
                };
            }
        }
        if streaming {
            let ttft_ms = ttft.map(|d| d.as_millis() as u64);
            let tps = first.and_then(|start| {
                let secs = now.saturating_duration_since(start).as_secs_f64();
                (secs >= 0.2 && bytes > 0).then(|| (bytes as f64 / 4.0) / secs)
            });
            return SpeedSnapshot {
                waiting_ms: None,
                ttft_ms,
                tps,
                estimated: true,
            };
        }

        SpeedSnapshot {
            waiting_ms: None,
            ttft_ms: ttft.map(|d| d.as_millis() as u64).or(self.last_ttft_ms),
            tps: self.last_tps,
            estimated: false,
        }
    }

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

/// Helper inputs for building a single TUI `LiveFrame` without inflating `render.rs`.
pub(super) struct LiveFrameDraft<'a> {
    pub(super) term_w_u16: u16,
    pub(super) term_h_u16: u16,
    pub(super) truncation: crate::editor::SteerTruncationState,
    pub(super) max_cols: usize,
    pub(super) phase_lines: Vec<crate::editor::FrameLine>,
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

fn wrap_pending_preview_lines(label: &str, max_cols: usize, max_rows: usize) -> Vec<String> {
    use crate::editor::{char_display_width, display_width};
    use std::collections::VecDeque;
    if max_rows == 0 || max_cols == 0 {
        return Vec::new();
    }
    let mut rows = VecDeque::with_capacity(max_rows);
    let mut overflowed = false;
    let mut width = 0;
    let mut row = String::new();
    for ch in label.chars() {
        let w = char_display_width(ch);
        if w > max_cols {
            continue;
        }
        if width + w > max_cols {
            rows.push_back(std::mem::take(&mut row));
            if rows.len() == max_rows {
                row = rows.pop_front().unwrap_or_default();
                row.clear();
                overflowed = true;
            }
            width = 0;
        }
        row.push(ch);
        width += w;
    }
    if !row.is_empty() {
        rows.push_back(row);
    }
    if overflowed && max_cols >= 2 {
        if let Some(first) = rows.front_mut() {
            let mut used = display_width(first);
            let mut start = 0;
            for ch in first.chars() {
                if used < max_cols {
                    break;
                }
                start += ch.len_utf8();
                used = used.saturating_sub(char_display_width(ch));
            }
            first.replace_range(..start, "…");
        }
    }
    rows.into()
}

fn composer_rule(state: crate::editor::SteerTruncationState, width: usize) -> String {
    use crate::editor::{display_width, format_section_rule, SteerTruncationState::*};
    use crate::ui_text::tr;
    let label = match state {
        Normal => return format_section_rule(None, width),
        Truncated { dropped_bytes } => {
            let size = crate::tool_display::format_bytes_human(dropped_bytes).replace(' ', "");
            if width >= 56 {
                tr(
                    &format!("truncated -{size} · Enter confirm · Esc clear"),
                    &format!("已截断 -{size} · 回车确认 · Esc 清空"),
                )
                .to_owned()
            } else if width >= 30 {
                tr(
                    &format!("truncated -{size} · Enter×2"),
                    &format!("已截断 -{size} · 回车两次"),
                )
                .to_owned()
            } else {
                tr("truncated!", "已截断！").into()
            }
        }
        Confirming { dropped_bytes } => {
            let size = crate::tool_display::format_bytes_human(dropped_bytes).replace(' ', "");
            if width >= 56 {
                tr(
                    &format!("incomplete (-{size}) · press Enter again to send"),
                    &format!("内容不完整 (-{size}) · 再按回车发送"),
                )
                .to_owned()
            } else if width >= 30 {
                tr("incomplete · Enter to send", "内容不完整 · 回车发送").into()
            } else {
                tr("Enter to send", "回车发送").into()
            }
        }
    };
    if display_width(&label) + 6 <= width {
        format_section_rule(Some(&label), width)
    } else {
        crate::editor::clamp_banner_line(&label, width)
    }
}

pub(super) fn build_turn_live_frame(mut d: LiveFrameDraft<'_>) -> Option<crate::editor::LiveFrame> {
    use crate::editor::{clamp_banner_line, FrameLine};
    if d.term_w_u16 < 4 || d.term_h_u16 < 2 {
        return None;
    }
    d.max_cols = usize::from(d.term_w_u16) - 1;
    let max_frame_rows = usize::from(d.term_h_u16) - 1;
    let active_steer = d.steer.as_ref().filter(|s| s.active);
    let composer_cap = if active_steer.is_some() {
        5.min(max_frame_rows - 1)
    } else {
        0
    };
    let rem = max_frame_rows - 1 - composer_cap;
    let mut lines = Vec::new();
    if !d.pending_line.is_empty() {
        if rem > 0 {
            let clean = crate::markdown::sanitize_terminal_text(d.pending_line)
                .replace(['\r', '\n', '\t'], " ");
            let label = if d.printed_text {
                clean
            } else {
                format!("Elfin › {clean}")
            };
            for row in wrap_pending_preview_lines(&label, d.max_cols, rem.min(3)) {
                lines.push(FrameLine::new(style_code(d.color_enabled, "2", &row), 1));
            }
        }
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
            let text = crate::tool_display::clamp_banner_line(
                &format!("  … {progress_line}").replace(['\t', '\r', '\n'], " "),
                d.max_cols,
            );
            lines.push(crate::editor::FrameLine::new(
                style_code(d.color_enabled, "2;33", &text),
                1,
            ));
            if let Some(tail) = d.tail_lines {
                for row in tail {
                    lines.push(crate::editor::FrameLine::new(
                        style_code(
                            d.color_enabled,
                            "2",
                            &clamp_banner_line(
                                &format!("    │ {row}").replace(['\t', '\r', '\n'], " "),
                                d.max_cols,
                            ),
                        ),
                        1,
                    ));
                }
            }
        }
    }

    lines.truncate(rem);
    if d.pending_line.is_empty() && !d.printed_text {
        let phase_cap = rem.saturating_sub(lines.len());
        let phase = d
            .phase_lines
            .into_iter()
            .filter(|line| line.rows == 1)
            .take(phase_cap)
            .map(|line| {
                if line.text.contains(['\r', '\n', '\t']) {
                    FrameLine::new(
                        clamp_banner_line(
                            &crate::tool_display::sanitize_line(&line.text),
                            d.max_cols,
                        ),
                        1,
                    )
                } else {
                    line
                }
            });
        lines.splice(..0, phase);
    }
    if lines.is_empty()
        && active_steer.is_none()
        && !d.always_show_status
        && d.pending_line.is_empty()
    {
        return None;
    }
    let mut cursor_row_from_top = 0;
    let mut cursor_col = 0;
    let mut hide_cursor = true;
    if let Some(steer) = active_steer.filter(|_| composer_cap > 0) {
        let rule = composer_rule(d.truncation, d.max_cols);
        lines.push(FrameLine::new(style_code(d.color_enabled, "2", &rule), 1));
        if composer_cap > 1 {
            let prefix = if steer.queued_steers > 0 {
                format!("steer[{}] › ", steer.queued_steers)
            } else {
                "steer › ".into()
            };
            let prefix = clamp_banner_line(&prefix, d.max_cols.saturating_sub(2));
            let prefix_cols = crate::editor::display_width(&prefix);
            let styled = style_code(d.color_enabled, "1;36", &prefix);
            let avail = d.max_cols - prefix_cols;
            cursor_row_from_top = lines.len() as u16;
            hide_cursor = false;
            if steer.text.is_empty() {
                let hint = if avail >= 38 {
                    "Type to steer · Enter send · Esc stop"
                } else if avail >= 18 {
                    "Type to steer..."
                } else {
                    ""
                };
                lines.push(FrameLine::new(
                    format!("{styled}{}", style_code(d.color_enabled, "2", hint)),
                    1,
                ));
                cursor_col = prefix_cols as u16;
            } else {
                // One spare column per row absorbs wide characters straddling a wrap.
                let width = usize::from(d.term_w_u16);
                let cap = d.max_cols * (composer_cap - 1) - prefix_cols;
                let (visible, before) = window_composer_text(&steer.text, steer.cursor_byte, cap);
                let visible = crate::tool_display::sanitize_line(&visible);
                let before = crate::tool_display::sanitize_line(&before);
                let (rows, _) = crate::editor::measure_wrapped_line(prefix_cols, &visible, width);
                let (cur_rows, col) =
                    crate::editor::measure_wrapped_line(prefix_cols, &before, width);
                lines.push(FrameLine::new(format!("{styled}{visible}"), rows));
                cursor_row_from_top += cur_rows - 1;
                cursor_col = col;
            }
        }
    }
    let status = clamp_banner_line(
        &crate::tool_display::sanitize_line(&d.status_text),
        d.max_cols,
    );
    lines.push(FrameLine::new(
        style_code(d.color_enabled, "2;36", &status),
        1,
    ));
    let frame = crate::editor::LiveFrame {
        lines,
        cursor_row_from_top,
        cursor_col,
        hide_cursor,
        term_w: d.term_w_u16,
    };
    debug_assert!(usize::from(frame.total_rows()) <= max_frame_rows);
    (usize::from(frame.total_rows()) <= max_frame_rows).then_some(frame)
}

/// Compose the collapsed preview string and failure flag for a finished tool call.
pub(super) fn compose_tool_preview(
    result: &elfin_ir::ToolResultMessage,
    metadata: Option<&serde_json::Value>,
    raw_args_preview: String,
    max_cols: usize,
) -> (String, Option<String>, Option<String>, bool) {
    let outcome_summary = crate::tool_display::summarize_tool_metadata(metadata)
        .map(|s| elfin_ir::redact_secrets_in_text(&crate::tool_display::sanitize_line(&s)));
    let is_failed = result.is_error || crate::tool_display::is_nonzero_bg_outcome(metadata);
    let path_budget = max_cols.saturating_sub(32).clamp(40, 120);
    let args_preview = match (result.tool_name.as_str(), outcome_summary.as_deref()) {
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
    let error_preview = is_failed
        .then(|| crate::tool_display::format_error_preview_line(result))
        .filter(|s| !s.is_empty());
    (args_preview, outcome_summary, error_preview, is_failed)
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
    let cur = floor_char_boundary(text, cursor_byte);
    let (mut start, mut end) = (cur, cur);
    let mut used = 0;
    let budget = if text.len() <= max_cols.saturating_mul(4)
        && crate::editor::display_width(text) <= max_cols
    {
        return (text.into(), text[..cur].into());
    } else {
        max_cols.saturating_sub(2)
    };
    loop {
        let old = (start, end);
        if let Some(c) = text[..start].chars().next_back() {
            let w = crate::editor::char_display_width(c).max(1);
            if used + w <= budget {
                start -= c.len_utf8();
                used += w;
            }
        }
        if let Some(c) = text[end..].chars().next() {
            let w = crate::editor::char_display_width(c).max(1);
            if used + w <= budget {
                end += c.len_utf8();
                used += w;
            }
        }
        if old == (start, end) {
            break;
        }
    }
    let mut visible = String::new();
    if start > 0 && max_cols > 0 {
        visible.push('…');
    }
    visible.push_str(&text[start..cur]);
    let before = visible.clone();
    visible.push_str(&text[cur..end]);
    if end < text.len() && used + usize::from(start > 0) < max_cols {
        visible.push('…');
    }
    (visible, before)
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

#[cfg(test)]
mod frame_tests {
    use super::*;
    use crate::editor::{display_width, LiveSteerSnapshot, SteerTruncationState::*};
    #[test]
    fn tail_wrap_and_local_composer_window() {
        assert!(wrap_pending_preview_lines("abc", 4, 0).is_empty());
        assert_eq!(wrap_pending_preview_lines("中a", 1, 2), ["a"]);
        let rows = wrap_pending_preview_lines(&("中文".repeat(1000) + "末尾"), 11, 3);
        assert_eq!(rows.len(), 3);
        assert!(rows[0].starts_with('…') && rows[2].ends_with("末尾"));
        assert!(rows.iter().all(|r| display_width(r) <= 11));
        let text = "中".repeat(21000);
        for i in [0, 1, 30001, text.len()] {
            let (visible, before) = window_composer_text(&text, i, 51);
            assert!(display_width(&visible) <= 51 && visible.starts_with(&before));
        }
    }
    #[test]
    fn composer_warnings_fit_and_distinguish_confirmation() {
        for width in [14usize, 20, 30, 40, 56, 80, 120] {
            let clipped = composer_rule(
                Truncated {
                    dropped_bytes: 1024,
                },
                width,
            );
            let confirm = composer_rule(
                Confirming {
                    dropped_bytes: 1024,
                },
                width,
            );
            assert_ne!(clipped, confirm);
            assert!(display_width(&clipped) <= width && display_width(&confirm) <= width);
            assert!(confirm.contains("Enter") || confirm.contains("回车"));
        }
    }
    #[test]
    fn actual_term_dimensions_bound_docked_rows() {
        for w in [3u16, 4, 12, 40, 80, 120] {
            for h in [1u16, 2, 3, 5, 6, 7, 8, 12, 24] {
                for pending in ["中文段落\t\r\n".repeat(100), String::new()] {
                    for truncation in [
                        Normal,
                        Truncated {
                            dropped_bytes: 1234,
                        },
                        Confirming {
                            dropped_bytes: 1234,
                        },
                    ] {
                        let frame = build_turn_live_frame(LiveFrameDraft {
                            term_w_u16: w,
                            term_h_u16: h,
                            max_cols: usize::from(w),
                            truncation,
                            phase_lines: vec![],
                            pending_line: &pending,
                            printed_text: false,
                            current_thinking_chars: 0,
                            thinking_elapsed_ms: None,
                            show_thinking: false,
                            progress_line: Some("load".repeat(40)),
                            tail_lines: Some(vec!["任务".repeat(60); 5]),
                            steer: Some(LiveSteerSnapshot {
                                text: "中a".repeat(500),
                                cursor_byte: 505,
                                queued_steers: 3,
                                active: true,
                            }),
                            always_show_status: true,
                            status_text: "状态".repeat(40),
                            color_enabled: false,
                        });
                        if w < 4 || h < 2 {
                            assert!(frame.is_none());
                            continue;
                        }
                        let frame = frame.unwrap();
                        assert!(
                            frame.total_rows() < h
                                && frame.cursor_row_from_top < frame.total_rows()
                        );
                        for line in &frame.lines {
                            assert!(!line.text.contains(['\r', '\n', '\t']));
                            if line.rows == 1 {
                                assert!(
                                    display_width(&line.text) < usize::from(w),
                                    "{:?}",
                                    line.text
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
