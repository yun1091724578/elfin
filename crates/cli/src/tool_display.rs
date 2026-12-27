//! Typed CLI/TUI display adapter for tool execution outcomes.
//!
//! Renders concise summaries and bounded colored diff previews directly from Tier-0
//! [`elfin_ir::ToolResultDetails`] carried on `AgentEvent::ToolCallFinished::metadata`,
//! avoiding brittle regex parsing of human-readable tool output text.

use crate::config::ResolvedUiMode;
use elfin_ir::{ToolResultDetails, ToolResultMessage, UserContent};
use serde_json::Value;

const MAX_DISPLAY_DIFF_LINES: usize = 12;
const MAX_DISPLAY_PATCH_PATHS: usize = 4;

/// Format millisecond durations compactly for human reading (`42ms`, `4.2s`, `1m35s`, `1h02m`).
pub fn format_duration_human(ms: u64) -> String {
    if ms < 1_000 {
        return format!("{ms}ms");
    }
    if ms < 60_000 {
        return format!("{:.1}s", ms as f64 / 1_000.0);
    }
    let total_secs = (ms + 500) / 1_000;
    if total_secs < 3_600 {
        return format!("{}m{:02}s", total_secs / 60, total_secs % 60);
    }
    format!("{}h{:02}m", total_secs / 3_600, (total_secs % 3_600) / 60)
}

/// Format byte counts compactly (`219 B`, `4.2 KiB`, `1.3 MiB`).
pub fn format_bytes_human(bytes: usize) -> String {
    if bytes < 1_024 {
        format!("{bytes} B")
    } else if bytes < 1_024 * 1_024 {
        format!("{:.1} KiB", bytes as f64 / 1_024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / (1_024.0 * 1_024.0))
    }
}

/// Return `true` if `BackgroundProcess` metadata indicates a failed, killed, or disk-capped exit.
pub fn is_nonzero_bg_outcome(metadata: Option<&Value>) -> bool {
    matches!(
        ToolResultDetails::from_metadata(metadata),
        Some(ToolResultDetails::BackgroundProcess {
            running: false,
            killed,
            disk_cap_exceeded,
            exit_code,
            ..
        }) if disk_cap_exceeded || killed || exit_code.is_some_and(|c| c != 0)
    )
}

/// Extract `(proc_id, running)` from typed `BackgroundProcess` metadata.
pub fn background_proc_id(metadata: Option<&Value>) -> Option<(String, bool)> {
    match ToolResultDetails::from_metadata(metadata) {
        Some(ToolResultDetails::BackgroundProcess {
            proc_id, running, ..
        }) => Some((proc_id, running)),
        _ => None,
    }
}

/// Summarize typed `ToolResultDetails` metadata into a concise single-line string.
pub fn summarize_tool_metadata(metadata: Option<&Value>) -> Option<String> {
    let details = ToolResultDetails::from_metadata(metadata)?;
    let summary = format_details_summary(&details);
    (!summary.is_empty()).then_some(summary)
}

/// Extract bounded edit diff lines from typed `ToolResultDetails::EditFile` metadata.
pub fn extract_edit_diff_lines(metadata: Option<&Value>) -> Vec<String> {
    match ToolResultDetails::from_metadata(metadata) {
        Some(ToolResultDetails::EditFile { diff_lines, .. }) => diff_lines,
        _ => Vec::new(),
    }
}

/// Format bounded colored diff preview lines for TUI/CLI display.
pub fn format_diff_preview<F>(mode: ResolvedUiMode, diff_lines: &[String], style_fn: F) -> String
where
    F: Fn(&str, &str) -> String,
{
    let mut out = String::new();
    append_diff_preview(&mut out, mode, diff_lines, &style_fn);
    out
}

pub use crate::editor::clamp_banner_line;

/// Truncate a workspace path from the middle so the trailing filename (basename) stays visible
/// within `max_cols` display cells (e.g. `observability/…/feature-history.test.ts`).
pub fn middle_truncate_path(path: &str, max_cols: usize) -> String {
    if crate::editor::display_width(path) <= max_cols {
        return path.to_string();
    }
    if max_cols <= 3 {
        return clamp_banner_line(path, max_cols);
    }
    let Some(sep_idx) = path.rfind(['/', '\\']) else {
        return clamp_banner_line(path, max_cols);
    };
    let tail = &path[sep_idx + 1..];
    if tail.is_empty() {
        return clamp_banner_line(path, max_cols);
    }
    let sep = &path[sep_idx..=sep_idx];
    let tail_w = crate::editor::display_width(tail);
    // Need at least `…/` + tail to keep the basename intact.
    if tail_w + 2 > max_cols {
        // Keep the end of the filename if the basename itself exceeds `max_cols`.
        let budget = max_cols.saturating_sub(1);
        let mut kept: Vec<char> = Vec::new();
        let mut cols = 0usize;
        for ch in tail.chars().rev() {
            let w = crate::editor::char_display_width(ch);
            if cols + w > budget {
                break;
            }
            kept.push(ch);
            cols += w;
        }
        kept.reverse();
        return format!("…{}", kept.into_iter().collect::<String>());
    }
    let prefix_budget = max_cols.saturating_sub(tail_w + 3); // `{prefix}{sep}…{sep}{tail}`
    if prefix_budget == 0 {
        return format!("…{sep}{tail}");
    }
    let head_src = &path[..sep_idx];
    let mut head = String::new();
    let mut cols = 0usize;
    for ch in head_src.chars() {
        let w = crate::editor::char_display_width(ch);
        if cols + w > prefix_budget {
            break;
        }
        head.push(ch);
        cols += w;
    }
    let head = head.trim_end_matches(['/', '\\']);
    if head.is_empty() {
        format!("…{sep}{tail}")
    } else {
        format!("{head}{sep}…{sep}{tail}")
    }
}

/// Format a finished tool call for Plain or TUI terminal output.
///
/// `style_fn` applies ANSI SGR styling when `color` is enabled (e.g. `Renderer::style`).
pub fn format_tool_finished<F>(
    mode: ResolvedUiMode,
    result: &ToolResultMessage,
    metadata: Option<&Value>,
    style_fn: F,
) -> String
where
    F: Fn(&str, &str) -> String,
{
    let details = ToolResultDetails::from_metadata(metadata);
    let status = match &details {
        Some(ToolResultDetails::ContextRequired | ToolResultDetails::BudgetRejected) => "skipped",
        _ if result.is_error => "err",
        _ => "ok",
    };
    let clean_name = sanitize_line(&result.tool_name);
    let clean_id = sanitize_line(&result.tool_call_id);

    let detail_summary = details
        .as_ref()
        .map(format_details_summary)
        .filter(|s| !s.is_empty());

    let suffix = if result.is_error {
        let preview = format_error_preview(result);
        match (detail_summary, preview.is_empty()) {
            (Some(summary), false) => format!(" — {summary}: {preview}"),
            (Some(summary), true) => format!(" — {summary}"),
            (None, false) => format!(": {preview}"),
            (None, true) => String::new(),
        }
    } else if let Some(summary) = detail_summary {
        format!(" — {summary}")
    } else {
        String::new()
    };

    let mut out = match mode {
        ResolvedUiMode::Tui => {
            let (code, mark) = match status {
                "err" => ("31", "×"),
                "skipped" => ("33", "·"),
                _ => ("32", "✓"),
            };
            style_fn(
                code,
                &format!("  {mark} tool {status}: {clean_name} ({clean_id}){suffix}\n"),
            )
        }
        _ => format!("  [tool {status}] {clean_name} ({clean_id}){suffix}\n"),
    };

    if !result.is_error {
        if let Some(ToolResultDetails::EditFile { diff_lines, .. }) = details.as_ref() {
            append_diff_preview(&mut out, mode, diff_lines, &style_fn);
        }
    }

    out
}

fn format_details_summary(details: &ToolResultDetails) -> String {
    match details {
        ToolResultDetails::ContextRequired => "context required".to_owned(),
        ToolResultDetails::BudgetRejected => "batch exceeds budget".to_owned(),
        ToolResultDetails::InvalidArguments => String::new(),
        ToolResultDetails::ReadFile {
            path,
            offset,
            lines_returned,
            total_lines,
            truncated,
            outline,
            streamed,
            ..
        } => {
            let p = sanitize_line(path);
            let mut tags = Vec::new();
            if *outline {
                tags.push("outline".to_string());
            } else if *lines_returned > 0 {
                let end = offset.saturating_add(*lines_returned).saturating_sub(1);
                match total_lines {
                    Some(total) => tags.push(format!("L{offset}-{end}/{total}")),
                    None => tags.push(format!("L{offset}-{end}")),
                }
            } else if let Some(total) = total_lines {
                tags.push(format!("{total} lines"));
            }
            if *streamed {
                tags.push("streamed".to_string());
            }
            if *truncated {
                tags.push("truncated".to_string());
            }
            if tags.is_empty() {
                p
            } else {
                format!("{p} ({})", tags.join(", "))
            }
        }
        ToolResultDetails::ListDir {
            path,
            entries_returned,
            truncated,
        } => {
            let p = sanitize_line(path);
            let trunc = if *truncated { ", truncated" } else { "" };
            format!("{p} ({entries_returned} entries{trunc})")
        }
        ToolResultDetails::SearchFiles {
            path,
            hits,
            truncated,
        } => {
            let p = sanitize_line(path);
            let trunc = if *truncated { ", truncated" } else { "" };
            format!("{hits} hit(s) in {p}{trunc}")
        }
        ToolResultDetails::EditFile {
            path,
            hunks_applied,
            created,
            overwrote,
            old_lines,
            new_lines,
            ..
        } => {
            let p = sanitize_line(path);
            if *created {
                format!("created {p} ({new_lines} lines)")
            } else if *overwrote {
                format!("overwrote {p} ({old_lines} -> {new_lines} lines)")
            } else {
                format!("{p} ({hunks_applied} hunk(s), {old_lines} -> {new_lines} lines)")
            }
        }
        ToolResultDetails::WriteFile {
            path,
            created,
            bytes,
            lines,
        } => {
            let p = sanitize_line(path);
            let verb = if *created { "created" } else { "updated" };
            match lines {
                Some(n) => format!("{verb} {p} ({bytes}B, {n} lines)"),
                None => format!("{verb} {p} ({bytes}B)"),
            }
        }
        ToolResultDetails::DeleteFile {
            path,
            deleted_symlink,
        } => {
            let p = sanitize_line(path);
            if *deleted_symlink {
                format!("{p} (symlink)")
            } else {
                p
            }
        }
        ToolResultDetails::ApplyPatch {
            files_added,
            files_updated,
            files_deleted,
            total_hunks,
            affected_paths,
        } => {
            let mut summary =
                format!("+{files_added} ~{files_updated} -{files_deleted} ({total_hunks} hunk(s))");
            if !affected_paths.is_empty() {
                let shown: Vec<String> = affected_paths
                    .iter()
                    .take(MAX_DISPLAY_PATCH_PATHS)
                    .map(|p| sanitize_line(p))
                    .collect();
                let extra = affected_paths.len().saturating_sub(shown.len());
                if extra > 0 {
                    summary.push_str(&format!(" [{}, +{extra} more]", shown.join(", ")));
                } else {
                    summary.push_str(&format!(" [{}]", shown.join(", ")));
                }
            }
            summary
        }
        ToolResultDetails::Shell {
            shell_program,
            test_signal,
            exit_code,
            timed_out,
            timeout_ms,
            duration_ms,
            ..
        } => {
            if *timed_out {
                let dur = format_duration_human(*duration_ms);
                match timeout_ms {
                    Some(ms) => format!("timed out after {} ({dur})", format_duration_human(*ms)),
                    None => format!("timed out ({dur})"),
                }
            } else {
                let scope = if shell_program.as_deref() == Some("direct") {
                    "process"
                } else {
                    "shell"
                };
                let dur = format_duration_human(*duration_ms);
                match exit_code {
                    Some(code) => {
                        let note = match test_signal {
                            Some(elfin_ir::TestOutputSignal::FailureSummary) => {
                                " [failure summary in output]"
                            }
                            Some(elfin_ir::TestOutputSignal::NoTests) => " [no tests reported]",
                            Some(elfin_ir::TestOutputSignal::TestsReported) | None => "",
                        };
                        format!("{scope} exit={code} ({dur}){note}")
                    }
                    None => dur,
                }
            }
        }
        ToolResultDetails::BackgroundProcess {
            proc_id,
            running,
            killed,
            exit_code,
            duration_ms,
            command_preview,
            stdout_bytes,
            stderr_bytes,
            disk_cap_exceeded,
            ..
        } => {
            let pid = sanitize_line(proc_id);
            let label = command_preview
                .as_deref()
                .map(sanitize_line)
                .filter(|s| !s.is_empty())
                .map(|c| format!("{pid} (`{c}`)"))
                .unwrap_or(pid);
            let state = if *disk_cap_exceeded {
                "killed (disk cap)".to_string()
            } else if *killed {
                "killed".to_string()
            } else if *running {
                "running".to_string()
            } else if let Some(code) = exit_code {
                format!("exited({code})")
            } else {
                "stopped".to_string()
            };
            let mut summary = match duration_ms {
                Some(ms) => format!("{label} {state} ({})", format_duration_human(*ms)),
                None => format!("{label} {state}"),
            };
            if stdout_bytes.is_some() || stderr_bytes.is_some() {
                let bytes = stdout_bytes
                    .unwrap_or(0)
                    .saturating_add(stderr_bytes.unwrap_or(0));
                if bytes == 0 {
                    summary.push_str(" · no new output");
                } else {
                    summary.push_str(&format!(" · +{}", format_bytes_human(bytes)));
                }
            }
            summary
        }
        ToolResultDetails::ReadArtifact {
            artifact_id,
            found,
            offset_bytes,
            total_bytes,
            truncated,
        } => {
            let id = sanitize_line(artifact_id);
            if !*found {
                format!("{id} (not found)")
            } else {
                let trunc = if *truncated { ", truncated" } else { "" };
                format!("{id} (offset={offset_bytes}/{total_bytes}B{trunc})")
            }
        }
        ToolResultDetails::WebSearch {
            provider,
            query,
            hits,
            filtered_out,
            truncated,
            ..
        } => {
            let p = sanitize_line(provider);
            let q = sanitize_line(query);
            let mut tags = Vec::new();
            if *filtered_out > 0 {
                tags.push(format!("{filtered_out} filtered"));
            }
            if *truncated {
                tags.push("truncated".to_string());
            }
            if tags.is_empty() {
                format!("{hits} hit(s) via {p} for \"{q}\"")
            } else {
                format!("{hits} hit(s) via {p} for \"{q}\" ({})", tags.join(", "))
            }
        }
        ToolResultDetails::WebFetch {
            final_url,
            status,
            content_type,
            bytes,
            truncated,
            cache_hit,
            redirect_to,
            ..
        } => {
            if let Some(redir) = redirect_to.as_deref() {
                format!("redirect -> {} (HTTP {status})", sanitize_line(redir))
            } else {
                let url = sanitize_line(final_url);
                let ct = sanitize_line(content_type);
                let mut tags = vec![format!("HTTP {status}"), ct, format!("{bytes}B")];
                if *cache_hit {
                    tags.push("cached".to_string());
                }
                if *truncated {
                    tags.push("truncated".to_string());
                }
                format!("{url} ({})", tags.join(", "))
            }
        }
        ToolResultDetails::SkillLoaded {
            skill_id,
            body_bytes,
            resource_count,
            truncated,
            ..
        } => {
            let id = sanitize_line(skill_id);
            let mut tags = vec![format!("{body_bytes}B")];
            if *resource_count > 0 {
                tags.push(format!("{resource_count} resource(s)"));
            }
            if *truncated {
                tags.push("truncated".to_string());
            }
            format!("loaded skill {id} ({})", tags.join(", "))
        }
        ToolResultDetails::SkillResourceRead {
            skill_id,
            relative_path,
            bytes,
            truncated,
            ..
        } => {
            let id = sanitize_line(skill_id);
            let path = sanitize_line(relative_path);
            let suffix = if *truncated { ", truncated" } else { "" };
            format!("{id}:{path} ({bytes}B{suffix})")
        }
        ToolResultDetails::SkillSearch {
            query,
            hits,
            total_available,
        } => {
            format!(
                "{hits}/{total_available} skill(s) for \"{}\"",
                sanitize_line(query)
            )
        }
    }
}

fn push_styled_diff_line<F>(out: &mut String, mode: ResolvedUiMode, raw: &str, style_fn: &F)
where
    F: Fn(&str, &str) -> String,
{
    let clean = sanitize_line(raw);
    let line = format!("    {clean}\n");
    if mode == ResolvedUiMode::Tui {
        let styled = if clean.starts_with('+') {
            style_fn("32", &line)
        } else if clean.starts_with('-') {
            style_fn("31", &line)
        } else {
            style_fn("2", &line)
        };
        out.push_str(&styled);
    } else {
        out.push_str(&line);
    }
}

fn push_diff_note<F>(out: &mut String, mode: ResolvedUiMode, note: &str, style_fn: &F)
where
    F: Fn(&str, &str) -> String,
{
    if mode == ResolvedUiMode::Tui {
        out.push_str(&style_fn("2", note));
    } else {
        out.push_str(note);
    }
}

fn append_diff_preview<F>(
    out: &mut String,
    mode: ResolvedUiMode,
    diff_lines: &[String],
    style_fn: &F,
) where
    F: Fn(&str, &str) -> String,
{
    if diff_lines.is_empty() {
        return;
    }
    if diff_lines.len() <= MAX_DISPLAY_DIFF_LINES {
        for raw in diff_lines {
            push_styled_diff_line(out, mode, raw, style_fn);
        }
        return;
    }

    // When a large replacement starts with >= MAX_DISPLAY_DIFF_LINES removals, split the preview
    // budget evenly between leading removals and the first additions so `+` lines remain visible.
    let head_has_add = diff_lines[..MAX_DISPLAY_DIFF_LINES]
        .iter()
        .any(|l| l.starts_with('+'));
    let first_add_idx = diff_lines.iter().position(|l| l.starts_with('+'));

    if !head_has_add {
        if let Some(add_start) = first_add_idx {
            let del_budget = MAX_DISPLAY_DIFF_LINES / 2;
            let del_shown = add_start.min(del_budget);
            for raw in &diff_lines[..del_shown] {
                push_styled_diff_line(out, mode, raw, style_fn);
            }
            let skipped_before_add = add_start.saturating_sub(del_shown);
            if skipped_before_add > 0 {
                push_diff_note(
                    out,
                    mode,
                    &format!("    ... ({skipped_before_add} more removed/context line(s))\n"),
                    style_fn,
                );
            }
            let add_budget = MAX_DISPLAY_DIFF_LINES.saturating_sub(del_shown);
            let add_end = (add_start + add_budget).min(diff_lines.len());
            for raw in &diff_lines[add_start..add_end] {
                push_styled_diff_line(out, mode, raw, style_fn);
            }
            let trailing_omitted = diff_lines.len().saturating_sub(add_end);
            if trailing_omitted > 0 {
                push_diff_note(
                    out,
                    mode,
                    &format!("    ... ({trailing_omitted} more diff line(s))\n"),
                    style_fn,
                );
            }
            return;
        }
    }

    let shown = diff_lines.len().min(MAX_DISPLAY_DIFF_LINES);
    for raw in &diff_lines[..shown] {
        push_styled_diff_line(out, mode, raw, style_fn);
    }
    if diff_lines.len() > shown {
        let omitted = diff_lines.len() - shown;
        push_diff_note(
            out,
            mode,
            &format!("    ... ({omitted} more diff line(s))\n"),
            style_fn,
        );
    }
}

pub(crate) fn format_error_preview_line(result: &ToolResultMessage) -> String {
    format_error_preview(result)
}

pub(crate) fn result_text(result: &ToolResultMessage) -> String {
    result
        .content
        .iter()
        .filter_map(|c| match c {
            UserContent::Text { text } if !text.trim().is_empty() => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}
fn error_signal(line: &str) -> bool {
    let line = line.to_ascii_lowercase();
    if [
        "fail:",
        "panic",
        "exception",
        "traceback",
        "denied",
        "not found",
        "cannot ",
        "fatal:",
        "enoent",
        "eacces",
        "undefined",
    ]
    .iter()
    .any(|word| line.contains(word))
    {
        return true;
    }
    ["error", "failed"].iter().any(|word| {
        line.match_indices(word).any(|(i, _)| {
            let prev = line[..i].split_whitespace().next_back();
            let after = line[i + word.len()..].trim_start_matches('s').trim_start();
            let zero = after.strip_prefix(':').is_some_and(|v| {
                v.trim_start().split(|c: char| !c.is_ascii_digit()).next() == Some("0")
            });
            prev != Some("0") && !zero
        })
    })
}
fn diagnostic_line(raw: &str) -> &str {
    let mut stream = 0;
    let mut first = [None; 3];
    let mut signal = [None; 3];
    let mut count = 0;
    let mut segmented = false;
    for line in raw.lines().map(str::trim).filter(|s| !s.is_empty()) {
        if line.ends_with("---")
            && (line.starts_with("--- stderr") || line.starts_with("--- stdout"))
        {
            stream = if line.starts_with("--- stderr") { 1 } else { 2 };
            count = 0;
            segmented = true;
            continue;
        }
        if count >= 40
            || signal[stream].is_some()
            || line
                .chars()
                .all(|c| matches!(c, '-' | '=' | '─' | '*' | ' '))
            || matches!(line, "(no output captured)" | "(no new output)")
            || [
                "exit_code:",
                "exit_scope:",
                "cwd:",
                "duration_ms:",
                "shell:",
                "proc_id=",
                "[hint:",
                "[truncated",
                "[more unread output",
                "[stdout total=",
                "[stderr total=",
                "[test output",
                "[continue with ",
            ]
            .iter()
            .any(|p| line.starts_with(p))
        {
            continue;
        }
        count += 1;
        first[stream].get_or_insert(line);
        if error_signal(line) {
            signal[stream] = Some(line);
        }
    }
    let selected = if segmented {
        signal[1].or(first[1]).or(signal[2]).or(first[2])
    } else {
        signal[0].or(first[0])
    };
    let mut lines = raw.lines().map(str::trim).filter(|s| !s.is_empty());
    selected
        .or_else(|| {
            lines
                .clone()
                .find(|s| !s.starts_with("exit_code:") && !s.starts_with("exit_scope:"))
        })
        .or_else(|| lines.next())
        .unwrap_or_default()
}
fn format_error_preview(result: &ToolResultMessage) -> String {
    let raw = result_text(result);
    let line = if allows_error_excerpt(&result.tool_name) {
        diagnostic_line(&raw)
    } else {
        raw.lines()
            .map(str::trim)
            .find(|s| !s.is_empty())
            .unwrap_or_default()
    };
    let clean = elfin_ir::redact_secrets_in_text(&sanitize_line(line));
    let mut chars = clean.chars();
    let mut preview: String = chars.by_ref().take(160).collect();
    if chars.next().is_some() {
        preview.pop();
        preview.push('…');
    }
    preview
}

/// Strip ANSI escape sequences (CSI + OSC) via the canonical Tier-0 `editor::sanitize_terminal_text`
/// implementation and collapse newlines/tabs into single spaces for one-line terminal rendering.
pub(crate) fn sanitize_line(s: &str) -> String {
    let clean = crate::editor::sanitize_terminal_text(s);
    if !clean.contains(['\n', '\t']) {
        return clean;
    }
    clean
        .chars()
        .map(|c| match c {
            '\n' | '\t' => ' ',
            other => other,
        })
        .collect()
}

pub fn allows_error_excerpt(name: &str) -> bool {
    matches!(name, "shell" | "proc_start" | "proc_poll")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_diagnostics_prefer_stderr_and_ignore_zero_statistics() {
        let mut result = mk_result(
            "proc_poll",
            true,
            "exit_code: 2\n--- stdout ---\nfatal: wrong stream",
        );
        result.content.push(UserContent::text("--- stderr [old] ---\n---\nbuilding\n0 errors\n0 failed\nfailed: 0\nerror: real failure"));
        assert_eq!(format_error_preview(&result), "error: real failure");
        assert_eq!(
            diagnostic_line("exit_scope: cmd\n(no output captured)\nbody"),
            "body"
        );
        assert_eq!(diagnostic_line("10 errors\nfailed: 2"), "10 errors");
        assert_eq!(
            diagnostic_line(&("info\n".repeat(40) + "fatal: late")),
            "info"
        );
        let more = format!(
            "--- stderr ---\n{}--- stderr [history] ---\nfatal: second",
            "info\n".repeat(41)
        );
        assert_eq!(diagnostic_line(&more), "fatal: second");
        assert!(!error_signal("0 errors, 0 failed; failed: 0"));
        assert!(error_signal("10 errors, 0 failed"));
        assert!(error_signal("0 failed; ENOENT"));
        result.tool_name = "read_file".into();
        assert_eq!(format_error_preview(&result), "exit_code: 2");
    }
    fn mk_result(name: &str, is_error: bool, text: &str) -> ToolResultMessage {
        ToolResultMessage {
            check: None,
            error_kind: None,
            tool_call_id: "tc1".to_string(),
            tool_name: name.to_string(),
            content: vec![UserContent::text(text)],
            context_blocks: Vec::new(),
            skill: None,
            file_reads: Vec::new(),
            is_error,
            timestamp: 1,
        }
    }

    #[test]
    fn renders_typed_edit_file_with_colored_diff_preview_in_tui() {
        let details = ToolResultDetails::EditFile {
            path: "src/lib.rs".to_string(),
            hunks_applied: 1,
            created: false,
            overwrote: false,
            old_lines: 10,
            new_lines: 11,
            diff_lines: vec!["-let a = 1;".to_string(), "+let a = 2;".to_string()],
        };
        let meta = details.to_value();
        let rendered = format_tool_finished(
            ResolvedUiMode::Tui,
            &mk_result("edit_file", false, "ignored prose"),
            Some(&meta),
            |code, text| format!("<{code}>{text}</{code}>"),
        );
        assert!(
            rendered.contains("src/lib.rs (1 hunk(s), 10 -> 11 lines)"),
            "{rendered}"
        );
        assert!(
            rendered.contains("<31>    -let a = 1;\n</31>"),
            "{rendered}"
        );
        assert!(
            rendered.contains("<32>    +let a = 2;\n</32>"),
            "{rendered}"
        );
    }

    #[test]
    fn renders_apply_patch_search_shell_and_falls_back_cleanly_for_custom_metadata() {
        let patch_meta = ToolResultDetails::ApplyPatch {
            files_added: 1,
            files_updated: 2,
            files_deleted: 0,
            total_hunks: 3,
            affected_paths: vec![
                "a.rs".into(),
                "b.rs".into(),
                "c.rs".into(),
                "d.rs".into(),
                "e.rs".into(),
            ],
        }
        .to_value();
        let patch_out = format_tool_finished(
            ResolvedUiMode::Cli,
            &mk_result("apply_patch", false, ""),
            Some(&patch_meta),
            |_, s| s.to_string(),
        );
        assert!(
            patch_out.contains("+1 ~2 -0 (3 hunk(s)) [a.rs, b.rs, c.rs, d.rs, +1 more]"),
            "{patch_out}"
        );

        let shell_meta = ToolResultDetails::Shell {
            exit_code: Some(1),
            timed_out: false,
            timeout_ms: None,
            duration_ms: 42,
            cwd: Some(".".into()),
            shell_program: Some("pwsh".into()),
            test_signal: None,
            truncated: false,
        }
        .to_value();
        let shell_out = format_tool_finished(
            ResolvedUiMode::Cli,
            &mk_result("shell", true, "command failed"),
            Some(&shell_meta),
            |_, s| s.to_string(),
        );
        assert!(
            shell_out.contains("[tool err] shell (tc1) — shell exit=1 (42ms): command failed"),
            "{shell_out}"
        );

        let custom_meta = serde_json::json!({ "custom_field": 99 });
        let custom_out = format_tool_finished(
            ResolvedUiMode::Cli,
            &mk_result("my_mcp_tool", false, "ok"),
            Some(&custom_meta),
            |_, s| s.to_string(),
        );
        assert_eq!(custom_out, "  [tool ok] my_mcp_tool (tc1)\n");

        // OSC clipboard/title escape sequences in paths or diff lines must be stripped completely.
        let hostile_meta = ToolResultDetails::EditFile {
            path: "a\x1b]52;c;YWJj\x07b\x1b]0;evil\x1b\\.rs".to_string(),
            hunks_applied: 1,
            created: false,
            overwrote: false,
            old_lines: 1,
            new_lines: 1,
            diff_lines: vec!["+\x1b]52;c;evil\x07ok".to_string()],
        }
        .to_value();
        let safe_out = format_tool_finished(
            ResolvedUiMode::Cli,
            &mk_result("edit_file", false, ""),
            Some(&hostile_meta),
            |_, s| s.to_string(),
        );
        assert!(!safe_out.contains("52;c;"), "{safe_out}");
        assert!(!safe_out.contains("evil"), "{safe_out}");
        assert!(safe_out.contains("ab.rs"), "{safe_out}");
        assert!(safe_out.contains("+ok"), "{safe_out}");
    }

    #[test]
    fn formats_durations_bytes_and_detects_nonzero_bg_outcomes() {
        assert_eq!(format_duration_human(42), "42ms");
        assert_eq!(format_duration_human(4_200), "4.2s");
        assert_eq!(format_duration_human(95_000), "1m35s");
        assert_eq!(format_duration_human(3_720_000), "1h02m");

        assert_eq!(format_bytes_human(219), "219 B");
        assert_eq!(format_bytes_human(2_048), "2.0 KiB");
        assert_eq!(format_bytes_human(2 * 1024 * 1024), "2.0 MiB");

        let mk_bg = |running: bool, exit_code: Option<i32>, killed: bool, disk_cap: bool| {
            ToolResultDetails::BackgroundProcess {
                proc_id: "proc_9".into(),
                running,
                killed,
                was_running: None,
                exit_code,
                duration_ms: Some(95_000),
                cwd: None,
                shell_program: None,
                command_preview: Some("cargo test".into()),
                stdout_bytes: Some(219),
                stderr_bytes: Some(0),
                has_more_output: false,
                truncated: false,
                disk_cap_exceeded: disk_cap,
                test_signal: None,
                promoted_from_shell: false,
            }
            .to_value()
        };
        assert!(!is_nonzero_bg_outcome(Some(&mk_bg(
            true, None, false, false
        ))));
        assert!(!is_nonzero_bg_outcome(Some(&mk_bg(
            false,
            Some(0),
            false,
            false
        ))));
        assert!(is_nonzero_bg_outcome(Some(&mk_bg(
            false,
            Some(2),
            false,
            false
        ))));
        assert!(is_nonzero_bg_outcome(Some(&mk_bg(
            false, None, true, false
        ))));
        assert!(is_nonzero_bg_outcome(Some(&mk_bg(
            false,
            Some(0),
            false,
            true
        ))));
        assert_eq!(
            summarize_tool_metadata(Some(&mk_bg(false, Some(2), false, false))).as_deref(),
            Some("proc_9 (`cargo test`) exited(2) (1m35s) · +219 B")
        );
    }

    #[test]
    fn middle_truncate_path_preserves_basename_and_balanced_diff_shows_additions() {
        let long = "observability/tests/unit/diagnostics/feature-history.test.ts";
        let truncated = middle_truncate_path(long, 40);
        assert!(
            crate::editor::display_width(&truncated) <= 40,
            "{truncated}"
        );
        assert!(
            truncated.ends_with("feature-history.test.ts"),
            "basename must stay visible: {truncated}"
        );
        assert!(truncated.contains('…'), "{truncated}");

        let mut diff_lines: Vec<String> = (1..=20).map(|i| format!("-old line {i}")).collect();
        diff_lines.extend((1..=15).map(|i| format!("+new line {i}")));
        let preview = format_diff_preview(ResolvedUiMode::Tui, &diff_lines, |c, s| {
            format!("<{c}>{s}</{c}>")
        });
        assert!(preview.contains("-old line 1"), "{preview}");
        assert!(
            preview.contains("+new line 1"),
            "large deletion must not crowd out green additions: {preview}"
        );
        assert!(
            preview.contains("more removed/context line(s)"),
            "{preview}"
        );
        assert!(preview.contains("more diff line(s)"), "{preview}");
    }
}
