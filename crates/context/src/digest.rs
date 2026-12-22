//! Deterministic fallback prefix digest and head+tail summary transcript rendering.

use crate::config::{ceil_char_boundary, floor_char_boundary};
use crate::file_ops::strip_file_tracking_tags;
use crate::skill_ops::strip_active_skills_tags;
use elfin_ir::{ContentBlock, Message, UserContent};

/// Returns `true` when `msg` is a synthetic harness preamble message (such as the frozen Turn-0
/// `<available_skills>` catalog or a `[SessionStart hook]` notice) rather than a real user goal.
pub(crate) fn is_synthetic_harness_preamble(msg: &Message) -> bool {
    let Message::User {
        content, synthetic, ..
    } = msg
    else {
        return false;
    };
    if !*synthetic {
        return false;
    }
    let Some(first_text) = content.iter().find_map(|c| match c {
        UserContent::Text { text } => Some(text.trim_start()),
        UserContent::Image(_) => None,
    }) else {
        return false;
    };
    first_text.starts_with("<available_skills>") || first_text.starts_with("[SessionStart hook")
}

const SUMMARY_TOOL_RESULT_HEAD_BYTES: usize = 300;
const SUMMARY_TOOL_RESULT_TAIL_BYTES: usize = 900;
const SUMMARY_TOOL_CALL_ARGS_BYTES: usize = 160;
const SUMMARY_TOOL_CALLS_MAX_BYTES: usize = 1_600;

/// Deterministic structured digest prioritizing initial goals (head) + most recent exchanges (tail)
/// so the most relevant recent context is preserved when no LLM summarizer is attached or when
/// summarization degrades.
pub(crate) fn deterministic_prefix_digest(prefix: &[Message]) -> String {
    let mut entries: Vec<String> = Vec::new();
    let mut tool_counts: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    for msg in prefix {
        match msg {
            Message::User {
                content, synthetic, ..
            } => {
                if is_synthetic_harness_preamble(msg) {
                    // Never let harness boilerplate (`<available_skills>` / `[SessionStart hook]`)
                    // consume `head_count` slots and evict the user's real initial goal.
                    continue;
                }
                let text = content
                    .iter()
                    .filter_map(|c| match c {
                        UserContent::Text { text } => Some(text.as_str()),
                        UserContent::Image(_) => None,
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                let trimmed = text.trim();
                let is_prior_cp = *synthetic && trimmed.starts_with("<context_summary");
                let cleaned_owned;
                let (body, limit) = if is_prior_cp {
                    // Strip outer `<context_summary ...>...</context_summary>`, any attached
                    // checkpoint overlay sections, `<read-files>` / `<modified-files>`, and
                    // `<active-skills>` so deterministic fallback never re-nests wrappers or
                    // truncates mid-tag.
                    let unwrapped = unwrap_context_summary_tag(trimmed);
                    let no_files = strip_file_tracking_tags(unwrapped);
                    cleaned_owned = strip_active_skills_tags(&no_files);
                    (cleaned_owned.trim(), 2_048)
                } else {
                    (trimmed, 160)
                };
                let snippet = utf8_prefix(body, limit).replace('\n', " ");
                if !snippet.is_empty() {
                    if is_prior_cp {
                        entries.push(snippet);
                    } else {
                        entries.push(format!("- user: {snippet}"));
                    }
                }
            }
            Message::Assistant(asst) => {
                let text = asst.text();
                let snippet = utf8_prefix(text.trim(), 140).replace('\n', " ");
                if !snippet.is_empty() {
                    entries.push(format!("- assistant: {snippet}"));
                }
            }
            Message::ToolResult(tr) => {
                *tool_counts.entry(tr.tool_name.as_str()).or_insert(0) += 1;
            }
        }
    }

    const MAX_LINES: usize = 12;
    let mut lines = if entries.len() <= MAX_LINES {
        entries
    } else {
        let head_count = 2;
        let tail_count = MAX_LINES - head_count;
        let omitted = entries.len() - MAX_LINES;
        let mut combined = Vec::with_capacity(MAX_LINES + 1);
        combined.extend(entries[..head_count].iter().cloned());
        combined.push(format!("- [... {omitted} earlier message(s) omitted ...]"));
        combined.extend(entries[entries.len() - tail_count..].iter().cloned());
        combined
    };

    if !tool_counts.is_empty() {
        let summary: Vec<String> = tool_counts
            .into_iter()
            .map(|(name, count)| format!("{name}×{count}"))
            .collect();
        lines.push(format!("- earlier tools executed: {}", summary.join(", ")));
    }
    if lines.is_empty() {
        format!("Compacted {} earlier message(s).", prefix.len())
    } else {
        lines.join("\n")
    }
}

fn unwrap_context_summary_tag(s: &str) -> &str {
    let after_open = s.find('>').map(|idx| &s[idx + 1..]).unwrap_or(s);
    // Use `find("</context_summary>")` rather than `strip_suffix` so any post-compaction
    // `CheckpointOverlay` appended after `</context_summary>` is cleanly excluded as well.
    let inner = match after_open.find("</context_summary>") {
        Some(end) => &after_open[..end],
        None => after_open,
    };
    inner.trim()
}

fn utf8_prefix(s: &str, max_bytes: usize) -> &str {
    &s[..floor_char_boundary(s, max_bytes)]
}

pub(crate) fn utf8_head_tail(s: &str, head_bytes: usize, tail_bytes: usize) -> String {
    if s.len() <= head_bytes.saturating_add(tail_bytes) {
        return s.to_string();
    }
    let head_end = floor_char_boundary(s, head_bytes);
    let tail_start = ceil_char_boundary(s, s.len().saturating_sub(tail_bytes));
    if head_end >= tail_start {
        return s.to_string();
    }
    let omitted = tail_start - head_end;
    format!(
        "{} [... {omitted}B omitted ...] {}",
        &s[..head_end],
        &s[tail_start..]
    )
}

fn format_tool_calls_for_summary(tool_calls: &[String], max_bytes: usize) -> String {
    let mut out = String::new();
    for (idx, call) in tool_calls.iter().enumerate() {
        let sep = if idx == 0 { "" } else { ", " };
        let needed = sep.len() + call.len();
        if !out.is_empty() && out.len() + needed > max_bytes {
            let remaining = tool_calls.len() - idx;
            out.push_str(&format!(", ... (+{remaining} more)"));
            break;
        }
        out.push_str(sep);
        out.push_str(call);
    }
    out
}

fn render_single_message_for_summary(msg: &Message) -> Option<String> {
    match msg {
        Message::User {
            content, synthetic, ..
        } => {
            if is_synthetic_harness_preamble(msg) {
                return Some("USER [harness preamble omitted]\n".to_string());
            }
            let text = content
                .iter()
                .filter_map(|c| match c {
                    UserContent::Text { text } => Some(text.as_str()),
                    UserContent::Image(_) => None,
                })
                .collect::<Vec<_>>()
                .join(" ");
            let limit = if *synthetic && text.trim_start().starts_with("<context_summary") {
                8_192
            } else {
                1_200
            };
            Some(format!("USER: {}\n", utf8_prefix(&text, limit)))
        }
        Message::Assistant(asst) => {
            let text = asst.text();
            let tool_calls: Vec<String> = asst
                .content
                .iter()
                .filter_map(|b| match b {
                    ContentBlock::ToolCall {
                        name,
                        raw_arguments,
                        arguments,
                        ..
                    } => {
                        let args_str = if !raw_arguments.is_empty() {
                            raw_arguments.as_str().to_string()
                        } else {
                            arguments.to_string()
                        };
                        Some(format!(
                            "{name}({})",
                            utf8_prefix(&args_str, SUMMARY_TOOL_CALL_ARGS_BYTES)
                        ))
                    }
                    _ => None,
                })
                .collect();
            match (text.is_empty(), tool_calls.is_empty()) {
                (true, true) => None,
                (false, true) => Some(format!("ASSISTANT: {}\n", utf8_prefix(&text, 600))),
                (true, false) => Some(format!(
                    "ASSISTANT [calls: {}]\n",
                    format_tool_calls_for_summary(&tool_calls, SUMMARY_TOOL_CALLS_MAX_BYTES)
                )),
                (false, false) => Some(format!(
                    "ASSISTANT: {} [calls: {}]\n",
                    utf8_prefix(&text, 450),
                    format_tool_calls_for_summary(&tool_calls, SUMMARY_TOOL_CALLS_MAX_BYTES)
                )),
            }
        }
        Message::ToolResult(tr) => {
            let text = tr
                .content
                .iter()
                .filter_map(|c| match c {
                    UserContent::Text { text } => Some(text.as_str()),
                    UserContent::Image(_) => None,
                })
                .collect::<Vec<_>>()
                .join(" ");
            let err_tag = if tr.is_error { " [ERROR]" } else { "" };
            Some(format!(
                "TOOL({}){err_tag}: {}\n",
                tr.tool_name,
                utf8_head_tail(
                    &text,
                    SUMMARY_TOOL_RESULT_HEAD_BYTES,
                    SUMMARY_TOOL_RESULT_TAIL_BYTES
                )
            ))
        }
    }
}

/// Render messages for LLM summarization using a head (20%) + tail (80%) byte budget so BOTH
/// initial user goals / prior summary AND the most recent conversation history are preserved.
pub(crate) fn render_messages_for_summary(messages: &[Message], max_bytes: usize) -> String {
    let rendered: Vec<String> = messages
        .iter()
        .filter_map(render_single_message_for_summary)
        .collect();
    let total_bytes: usize = rendered.iter().map(String::len).sum();
    if total_bytes <= max_bytes {
        return rendered.concat();
    }

    let head_budget = max_bytes / 5;
    let tail_budget = max_bytes.saturating_sub(head_budget);

    let mut head_parts = Vec::new();
    let mut head_used = 0usize;
    let mut head_end = 0usize;
    for (idx, line) in rendered.iter().enumerate() {
        if head_used + line.len() > head_budget && !head_parts.is_empty() {
            break;
        }
        head_used += line.len();
        head_parts.push(line.as_str());
        head_end = idx + 1;
    }

    let mut tail_parts = Vec::new();
    let mut tail_used = 0usize;
    for line in rendered[head_end..].iter().rev() {
        if tail_used + line.len() > tail_budget && !tail_parts.is_empty() {
            break;
        }
        tail_used += line.len();
        tail_parts.push(line.as_str());
    }
    tail_parts.reverse();

    let omitted = rendered
        .len()
        .saturating_sub(head_parts.len() + tail_parts.len());
    let mut out = String::with_capacity(max_bytes + 64);
    for p in head_parts {
        out.push_str(p);
    }
    if omitted > 0 {
        out.push_str(&format!("[... {omitted} middle message(s) omitted ...]\n"));
    }
    for p in tail_parts {
        out.push_str(p);
    }
    out
}
