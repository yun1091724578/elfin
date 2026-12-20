//! Unified per-phase intermediate process state machine for main-screen TUI mode.
//!
//! Instead of eagerly committing edit previews, thinking lines, and tool summaries directly to
//! append-only stdout scrollback (and patching clutter with fragile raw `\x1b[1A` cursor-up
//! overwrites), `TurnRenderer` feeds all successful intermediate steps between assistant replies
//! into a single `ProcessPhase`:
//!
//! 1. **While active**: `ProcessPhase::render_live_lines` projects a height- and width-bounded
//!    live preview (latest edit diff preview + recent completed steps) into the bottom
//!    `LiveRegion`, so users see full real-time progress without polluting scrollback.
//! 2. **On boundary commit** (assistant reply starts, tool fails, steer/system notice interrupts,
//!    or the run ends): `LiveRegion` clears cleanly and `ProcessPhase::take_committed_summary`
//!    emits exactly **one** compact summary line referencing the exact `FoldStore` (`#start–#end`,
//!    `Ctrl+O` / `/expand`) and `Review` (`/diff N`) handles.
//!
//! Pure state machine: zero I/O, zero locks, and no implicit terminal-size queries so callers
//! supply a single consistent `(max_rows, max_cols)` snapshot per frame.

use super::review::EditPreview;
use crate::editor::{display_width, FrameLine};
use crate::markdown::sanitize_terminal_text;
use crate::tool_display::{clamp_banner_line, format_duration_human};
use crate::ui_text::{chinese, tr};
use std::collections::VecDeque;

const MAX_RECENT_STEPS: usize = 6;
const MAX_EDIT_PREVIEW_BODY_LINES: usize = 4;

/// Structured record of a completed non-failed tool call fed into [`ProcessPhase`].
pub(super) struct PhaseToolRecord<'a> {
    pub(super) fold_id: usize,
    pub(super) tool_name: &'a str,
    pub(super) args_preview: &'a str,
    pub(super) single_line_summary: String,
    pub(super) live_label: String,
    pub(super) edit_preview: Option<EditPreview>,
    pub(super) running_poll_pid: Option<String>,
}

#[derive(Debug, Clone)]
struct RecentStep {
    ansi_code: &'static str,
    text: String,
    is_edit: bool,
    poll_pid: Option<String>,
}

/// Single-owner accumulator for all successful intermediate steps between committed replies.
#[derive(Debug, Default)]
pub(super) struct ProcessPhase {
    first_fold_id: Option<usize>,
    last_fold_id: Option<usize>,
    step_count: u32,
    thinking_count: u32,
    thinking_chars: usize,
    thinking_duration_ms: u64,
    reads: u32,
    searches: u32,
    lists: u32,
    latest_ro_target: String,
    ro_compact: super::review::Exploration,
    edits: u32,
    first_edit_index: Option<usize>,
    last_edit_index: Option<usize>,
    latest_edit_target: String,
    commands: u32,
    polls: u32,
    active_poll: Option<(String, u32)>,
    other_tools: u32,
    recent_steps: VecDeque<RecentStep>,
    latest_edit_preview: Option<EditPreview>,
    /// Preserves the exact formatted line when a phase consists of a single non-edit step
    /// (e.g. a lone thinking block or lone command) so degeneracy is lossless.
    single_item_line: Option<String>,
}

impl ProcessPhase {
    pub(super) fn is_empty(&self) -> bool {
        self.step_count == 0
    }

    /// Record a completed collapsed thinking block (already stored in `FoldStore`).
    pub(super) fn record_thinking(
        &mut self,
        fold_id: usize,
        chars: usize,
        duration_ms: Option<u64>,
        single_line: String,
        live_label: String,
    ) {
        self.note_fold_id(fold_id);
        self.step_count = self.step_count.saturating_add(1);
        self.thinking_count = self.thinking_count.saturating_add(1);
        self.thinking_chars = self.thinking_chars.saturating_add(chars);
        if let Some(ms) = duration_ms {
            self.thinking_duration_ms = self.thinking_duration_ms.saturating_add(ms);
        }
        self.active_poll = None;
        if self.step_count == 1 {
            self.single_item_line = Some(single_line);
        } else {
            self.single_item_line = None;
        }
        self.push_recent(RecentStep {
            ansi_code: "2;3",
            text: live_label,
            is_edit: false,
            poll_pid: None,
        });
    }

    /// Record a completed successful tool call (already stored in `FoldStore` and `Review`).
    pub(super) fn record_tool(&mut self, rec: PhaseToolRecord<'_>) {
        self.note_fold_id(rec.fold_id);
        self.step_count = self.step_count.saturating_add(1);

        let mut live_label = rec.live_label;
        let mut coalesced_poll = false;
        let mut poll_pid_tag = None;

        if let Some(edit) = rec.edit_preview {
            self.edits = self.edits.saturating_add(1);
            if let Some(idx) = edit.edit_index {
                if self.first_edit_index.is_none() {
                    self.first_edit_index = Some(idx);
                }
                self.last_edit_index = Some(idx);
            }
            self.latest_edit_target = edit.paths.clone();
            self.active_poll = None;
            self.single_item_line = None;
            let heading = format_edit_heading(&edit);
            self.latest_edit_preview = Some(edit);
            self.push_recent(RecentStep {
                ansi_code: "1;36",
                text: heading,
                is_edit: true,
                poll_pid: None,
            });
            return;
        }

        if super::review::is_exploration(rec.tool_name) {
            let target = super::telemetry::burst_target_label(rec.args_preview);
            self.ro_compact
                .push(rec.tool_name, &format!("path={target}"));
            match rec.tool_name {
                "read_file" => self.reads = self.reads.saturating_add(1),
                "search_files" => self.searches = self.searches.saturating_add(1),
                "list_dir" => self.lists = self.lists.saturating_add(1),
                _ => {}
            }
            if !target.is_empty() {
                self.latest_ro_target = target;
            }
            self.active_poll = None;
        } else if rec.tool_name == "proc_poll" {
            self.polls = self.polls.saturating_add(1);
            if let Some(pid) = rec.running_poll_pid {
                let count = match self.active_poll.as_ref() {
                    Some((prev_pid, c)) if prev_pid == &pid => {
                        coalesced_poll = true;
                        c.saturating_add(1)
                    }
                    _ => 1,
                };
                self.active_poll = Some((pid.clone(), count));
                poll_pid_tag = Some(pid);
                if count >= 2 {
                    live_label = format!("{live_label} · poll #{count}");
                }
            } else {
                self.active_poll = None;
            }
        } else if matches!(rec.tool_name, "shell" | "proc_start" | "proc_kill") {
            self.commands = self.commands.saturating_add(1);
            self.active_poll = None;
        } else {
            self.other_tools = self.other_tools.saturating_add(1);
            self.active_poll = None;
        }

        if self.step_count == 1 {
            self.single_item_line = Some(rec.single_line_summary);
        } else {
            self.single_item_line = None;
        }

        if coalesced_poll {
            if let Some(last) = self.recent_steps.back_mut() {
                if last.poll_pid.as_deref() == poll_pid_tag.as_deref() {
                    last.text = live_label;
                    return;
                }
            }
        }
        self.push_recent(RecentStep {
            ansi_code: "2",
            text: live_label,
            is_edit: false,
            poll_pid: poll_pid_tag,
        });
    }

    /// Project the active phase into at most `max_rows` single-row [`FrameLine`]s for `LiveRegion`.
    ///
    /// Every emitted line satisfies `line.rows == 1` and visible width `<= max_cols`, guaranteeing
    /// that terminal auto-wrap can never inflate physical row height or desync `LiveRegion` clears.
    pub(super) fn render_live_lines(
        &self,
        max_rows: usize,
        max_cols: usize,
        color_enabled: bool,
    ) -> Vec<FrameLine> {
        if self.is_empty() || max_rows == 0 || max_cols < 8 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(max_rows);

        // When the latest step is a confirmed file edit and there is enough height, surface its
        // live diff preview right inside `LiveRegion` so the user still sees edits in real time
        // before they collapse on reply.
        if let Some(edit) = self
            .latest_edit_preview
            .as_ref()
            .filter(|_| max_rows >= 3 && self.recent_steps.back().is_some_and(|s| s.is_edit))
        {
            if self.step_count > 1 && max_rows >= 4 {
                let header = clamp_banner_line(&self.format_live_header(), max_cols);
                out.push(FrameLine::new(style_code(color_enabled, "2", &header), 1));
            }
            let heading =
                clamp_banner_line(&format!("    {}", format_edit_heading(edit)), max_cols);
            out.push(FrameLine::new(
                style_code(color_enabled, "1;36", &heading),
                1,
            ));

            let remaining = max_rows.saturating_sub(out.len());
            let body_budget = remaining.min(MAX_EDIT_PREVIEW_BODY_LINES);
            let has_more_hint =
                edit.edit_index.is_some() && edit.lines.len() > body_budget && remaining >= 2;
            let body_cap = if has_more_hint {
                body_budget.saturating_sub(1)
            } else {
                body_budget
            };
            for row in edit.lines.iter().take(body_cap) {
                let code = if row.starts_with('+') {
                    "32"
                } else if row.starts_with('-') {
                    "31"
                } else {
                    "90"
                };
                let clean = sanitize_terminal_text(row).replace(['\r', '\n'], " ");
                let clipped = clamp_banner_line(&format!("    {clean}"), max_cols);
                out.push(FrameLine::new(style_code(color_enabled, code, &clipped), 1));
            }
            if let Some(idx) = edit.edit_index {
                if edit.lines.len() > body_cap && out.len() < max_rows {
                    let hint = clamp_banner_line(&format!("    …  /diff {idx}"), max_cols);
                    out.push(FrameLine::new(style_code(color_enabled, "90", &hint), 1));
                }
            }
            return out;
        }

        // Otherwise show a compact summary header (when steps exceed budget or include edits) plus
        // the tail of recent completed steps within `max_rows`.
        let show_header = (self.step_count as usize > max_rows
            || (self.edits > 0 && self.step_count > 1))
            && max_rows >= 2;
        if show_header {
            let header = clamp_banner_line(&self.format_live_header(), max_cols);
            out.push(FrameLine::new(style_code(color_enabled, "2", &header), 1));
        }
        let step_budget = max_rows.saturating_sub(out.len());
        let skip = self.recent_steps.len().saturating_sub(step_budget);
        for step in self.recent_steps.iter().skip(skip) {
            let clean = sanitize_terminal_text(&step.text).replace(['\r', '\n'], " ");
            let clipped = clamp_banner_line(&format!("  {clean}"), max_cols);
            out.push(FrameLine::new(
                style_code(color_enabled, step.ansi_code, &clipped),
                1,
            ));
        }
        out
    }

    /// Consume and reset the active phase, returning its **single-line** committed scrollback
    /// summary (trailing `\n` included), or `None` if the phase was empty.
    pub(super) fn take_committed_summary(
        &mut self,
        max_cols: usize,
        style: &dyn Fn(&str, &str) -> String,
    ) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let phase = std::mem::take(self);
        Some(phase.format_committed_summary(max_cols, style))
    }

    fn note_fold_id(&mut self, id: usize) {
        if self.first_fold_id.is_none() {
            self.first_fold_id = Some(id);
        }
        self.last_fold_id = Some(id);
    }

    fn push_recent(&mut self, step: RecentStep) {
        if self.recent_steps.len() >= MAX_RECENT_STEPS {
            self.recent_steps.pop_front();
        }
        self.recent_steps.push_back(step);
    }

    fn is_read_only_only(&self) -> bool {
        self.edits == 0
            && self.commands == 0
            && self.polls == 0
            && self.other_tools == 0
            && self.thinking_count == 0
            && (self.reads + self.searches + self.lists) > 0
    }

    fn format_fold_range(&self) -> String {
        match (self.first_fold_id, self.last_fold_id) {
            (Some(a), Some(b)) if a == b => format!("[#{a}]"),
            (Some(a), Some(b)) => format!("[#{a}–#{b}]"),
            _ => String::new(),
        }
    }

    fn format_diff_ref(&self) -> Option<String> {
        match (self.first_edit_index, self.last_edit_index) {
            (Some(a), Some(b)) if a == b => Some(format!("/diff {a}")),
            (Some(a), Some(b)) => Some(format!("/diff {a}–{b}")),
            _ => None,
        }
    }

    fn format_category_parts(&self) -> Vec<String> {
        let mut parts = Vec::with_capacity(6);
        if self.edits > 0 {
            let diff_suffix = self
                .format_diff_ref()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default();
            let single_target = if self.edits == 1
                && self.commands == 0
                && self.polls == 0
                && self.other_tools == 0
                && self.reads + self.searches + self.lists == 0
                && !self.latest_edit_target.is_empty()
            {
                format!(" {}", self.latest_edit_target)
            } else {
                String::new()
            };
            if chinese() {
                parts.push(format!("修改 {}{single_target}{diff_suffix}", self.edits));
            } else {
                let noun = if self.edits == 1 { "edit" } else { "edits" };
                parts.push(format!("{} {noun}{single_target}{diff_suffix}", self.edits));
            }
        }
        let ro_total = self
            .reads
            .saturating_add(self.searches)
            .saturating_add(self.lists);
        if ro_total > 0 {
            if chinese() {
                parts.push(format!("查阅 {ro_total}"));
            } else {
                parts.push(format!("explored {ro_total}"));
            }
        }
        if self.commands > 0 {
            if chinese() {
                parts.push(format!("命令 {}", self.commands));
            } else {
                let noun = if self.commands == 1 { "cmd" } else { "cmds" };
                parts.push(format!("{} {noun}", self.commands));
            }
        }
        if self.polls > 0 {
            if chinese() {
                parts.push(format!("轮询 {}", self.polls));
            } else {
                let noun = if self.polls == 1 { "poll" } else { "polls" };
                parts.push(format!("{} {noun}", self.polls));
            }
        }
        if self.other_tools > 0 {
            if chinese() {
                parts.push(format!("工具 {}", self.other_tools));
            } else {
                let noun = if self.other_tools == 1 {
                    "tool"
                } else {
                    "tools"
                };
                parts.push(format!("{} {noun}", self.other_tools));
            }
        }
        if self.thinking_count > 0 {
            let dur = if self.thinking_duration_ms >= 500 {
                format!(" ({})", format_duration_human(self.thinking_duration_ms))
            } else {
                String::new()
            };
            if chinese() {
                parts.push(format!("思考 {}{dur}", self.thinking_count));
            } else {
                parts.push(format!("{} thinking{dur}", self.thinking_count));
            }
        }
        parts
    }

    fn format_live_header(&self) -> String {
        let parts = self.format_category_parts().join(" · ");
        let range = self.format_fold_range();
        if range.is_empty() {
            format!("  ▸ {parts}")
        } else {
            format!("  ▸ {range} {parts}")
        }
    }

    fn format_committed_summary(
        mut self,
        max_cols: usize,
        style: &dyn Fn(&str, &str) -> String,
    ) -> String {
        // Degenerate single non-edit step (e.g. a lone thinking block or single command): keep
        // its canonical 1-line representation verbatim so single-step behavior is lossless.
        if self.step_count == 1 && self.edits == 0 {
            if let Some(single) = self.single_item_line.take() {
                return single;
            }
        }

        // Pure read-only exploration burst (2+ calls): preserve the familiar compact format.
        if self.is_read_only_only() {
            if chinese() || max_cols < 73 {
                if let Some(line) = self.ro_compact.take_line_with_width(max_cols) {
                    return style("2;33", &line);
                }
            }
            let mut ro_parts = Vec::with_capacity(3);
            if self.reads > 0 {
                ro_parts.push(format!("{} read", self.reads));
            }
            if self.searches > 0 {
                ro_parts.push(format!("{} search", self.searches));
            }
            if self.lists > 0 {
                ro_parts.push(format!("{} list", self.lists));
            }
            let latest_part = if self.latest_ro_target.is_empty() {
                String::new()
            } else {
                format!(" · latest: {}", self.latest_ro_target)
            };
            let range = self.format_fold_range();
            let plain = format!(
                "  ▸ {range} explored: {}{latest_part} ✓",
                ro_parts.join(", ")
            );
            let clipped = clamp_banner_line(&plain, max_cols);
            return style("2;33", &format!("{clipped}\n"));
        }

        // General / mixed phase (or any phase with file edits): collapse into 1 compact line.
        let range = self.format_fold_range();
        let summary_body = self.format_category_parts().join(" · ");
        let mut line = if range.is_empty() {
            format!("  ▸ {summary_body}")
        } else {
            format!("  ▸ {range} {summary_body}")
        };
        let hint = tr("  ·  Ctrl+O", "  ·  Ctrl+O");
        if display_width(&line) + display_width(hint) <= max_cols {
            line.push_str(hint);
        }
        let clipped = clamp_banner_line(&line, max_cols);
        style("2", &format!("{clipped}\n"))
    }
}

fn format_edit_heading(edit: &EditPreview) -> String {
    match edit.edit_index {
        Some(idx) => format!("{idx}  {}  ·  {}", edit.paths, edit.label),
        None => format!("{}  ·  {}", edit.paths, edit.label),
    }
}

fn style_code(color_enabled: bool, code: &str, text: &str) -> String {
    if color_enabled {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(_: &str, s: &str) -> String {
        s.to_string()
    }

    #[test]
    fn mixed_phase_commits_single_line_with_diff_range_and_resets_cleanly() {
        let mut phase = ProcessPhase::default();
        phase.record_tool(PhaseToolRecord {
            fold_id: 10,
            tool_name: "write_file",
            args_preview: "a.rs",
            single_line_summary: "  ✓ write #10\n".into(),
            live_label: "✓ write #10 a.rs".into(),
            edit_preview: Some(EditPreview {
                edit_index: Some(2),
                paths: "a.rs".into(),
                label: "Created 10 B".into(),
                lines: vec!["+fn a() {}".into()],
            }),
            running_poll_pid: None,
        });
        phase.record_thinking(
            11,
            240,
            Some(1200),
            "  ▸ [#11] thinking (240 chars · 1.2s)\n".into(),
            "▸ [#11] thinking (240 chars · 1.2s)".into(),
        );
        phase.record_tool(PhaseToolRecord {
            fold_id: 12,
            tool_name: "edit_file",
            args_preview: "b.rs",
            single_line_summary: "  ✓ edit #12\n".into(),
            live_label: "✓ edit #12 b.rs".into(),
            edit_preview: Some(EditPreview {
                edit_index: Some(3),
                paths: "b.rs".into(),
                label: "Edited 1 -> 2 lines".into(),
                lines: vec!["-old".into(), "+new".into()],
            }),
            running_poll_pid: None,
        });

        let summary = phase.take_committed_summary(100, &plain).expect("summary");
        assert_eq!(summary.lines().count(), 1, "must be 1 line: {summary:?}");
        assert!(summary.contains("[#10–#12]"), "{summary}");
        assert!(summary.contains("/diff 2–3"), "{summary}");
        assert!(summary.contains("Ctrl+O"), "{summary}");
        assert!(phase.is_empty());
        assert!(phase.take_committed_summary(100, &plain).is_none());
    }

    #[test]
    fn single_thinking_degenerates_losslessly_and_single_edit_still_collapses_to_one_line() {
        let mut p1 = ProcessPhase::default();
        p1.record_thinking(
            5,
            19,
            None,
            "  ▸ [#5] thinking (19 chars)\n".into(),
            "▸ [#5] thinking (19 chars)".into(),
        );
        assert_eq!(
            p1.take_committed_summary(100, &plain).as_deref(),
            Some("  ▸ [#5] thinking (19 chars)\n")
        );

        let mut p2 = ProcessPhase::default();
        p2.record_tool(PhaseToolRecord {
            fold_id: 6,
            tool_name: "write_file",
            args_preview: "docs/theorem-63.md",
            single_line_summary: "  ✓ write #6\n".into(),
            live_label: "✓ write #6 docs/theorem-63.md".into(),
            edit_preview: Some(EditPreview {
                edit_index: Some(1),
                paths: "docs/theorem-63.md".into(),
                label: "Created 3192 B".into(),
                lines: vec![
                    "+a".into(),
                    "+b".into(),
                    "+c".into(),
                    "+d".into(),
                    "+e".into(),
                ],
            }),
            running_poll_pid: None,
        });
        let s2 = p2.take_committed_summary(100, &plain).expect("summary");
        assert_eq!(s2.lines().count(), 1, "{s2:?}");
        assert!(
            s2.contains("docs/theorem-63.md") && s2.contains("/diff 1"),
            "{s2}"
        );
    }
}
