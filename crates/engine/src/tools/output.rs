//! Tool output sanitization, secret redaction, streaming delta redaction, head+tail truncation,
//! metadata capping, and deterministic per-turn water-filling output budget enforcement.

use crate::config::{ceil_char_boundary, floor_char_boundary};
use elfin_ir::{ToolExecutionOutput, ToolResultMessage, UserContent};
use serde_json::Value;

pub(crate) const MAX_TOOL_METADATA_BYTES: usize = 64 * 1024;
const STREAM_REDACT_OVERLAP_BYTES: usize = 128;
const STREAM_REDACT_MAX_BUFFER_BYTES: usize = 4096;

/// Only trusted non-shell built-ins may attach typed `context_blocks`.
fn is_trusted_context_block_tool(tool_name: &str, annotations: &elfin_ir::ToolAnnotations) -> bool {
    annotations.source.as_deref() == Some("builtin")
        && tool_name != "shell"
        && !tool_name.starts_with("proc_")
}

/// `read_file` uses high-confidence redaction (safe for source code); all other tools use aggressive.
pub(crate) fn redact_text_for_tool(tool_name: &str, text: &str) -> String {
    if tool_name == "read_file" {
        elfin_ir::redact_high_confidence_secrets(text)
    } else {
        elfin_ir::redact_secrets_in_text(text)
    }
}

/// Single redaction & trust-boundary choke point run BEFORE `ToolPolicy::after_tool`.
pub(crate) fn sanitize_tool_output(
    tool_name: &str,
    annotations: &elfin_ir::ToolAnnotations,
    output: &mut ToolExecutionOutput,
) {
    if !is_trusted_context_block_tool(tool_name, annotations) {
        output.context_blocks.clear();
    }
    redact_tool_output(tool_name, output);
}

pub(crate) fn after_tool(
    tool_name: &str,
    mut output: ToolExecutionOutput,
    max_output_bytes: usize,
    max_image_bytes: usize,
) -> ToolExecutionOutput {
    redact_tool_output(tool_name, &mut output);
    finalize_tool_output(output, max_output_bytes, max_image_bytes)
}

pub(crate) fn finalize_tool_output(
    mut output: ToolExecutionOutput,
    max_output_bytes: usize,
    max_image_bytes: usize,
) -> ToolExecutionOutput {
    truncate_tool_output_with_limits(&mut output, max_output_bytes, max_image_bytes);
    cap_tool_metadata_bytes(&mut output.metadata, MAX_TOOL_METADATA_BYTES);
    output
}

fn redact_tool_output(tool_name: &str, output: &mut ToolExecutionOutput) {
    for item in &mut output.content {
        if let UserContent::Text { text } = item {
            let redacted = redact_text_for_tool(tool_name, text);
            if redacted != *text {
                *text = redacted;
            }
        }
    }
    if let Some(meta) = output.metadata.as_mut() {
        redact_json_strings(meta);
    }
}

/// Rolling-overlap streaming delta redactor (~128B tail, bounded at 4 KiB) catching secrets
/// split across chunk boundaries before emission.
pub(crate) struct StreamingDeltaRedactor {
    tool_name: String,
    pending: String,
}

impl StreamingDeltaRedactor {
    pub(crate) fn new(tool_name: impl Into<String>) -> Self {
        Self {
            tool_name: tool_name.into(),
            pending: String::new(),
        }
    }

    pub(crate) fn push(&mut self, chunk: &str) -> Option<String> {
        if chunk.is_empty() {
            return None;
        }
        self.pending.push_str(chunk);
        if self.pending.len() <= STREAM_REDACT_OVERLAP_BYTES {
            return None;
        }
        let target = floor_char_boundary(
            &self.pending,
            self.pending.len() - STREAM_REDACT_OVERLAP_BYTES,
        );
        let mut split = if let Some(nl) = self.pending[..target].rfind('\n') {
            nl + 1
        } else if self.pending.len() >= STREAM_REDACT_MAX_BUFFER_BYTES {
            target
        } else {
            return None;
        };
        if self.pending.len() < STREAM_REDACT_MAX_BUFFER_BYTES {
            let candidate = &self.pending[..split];
            if let Some(begin) = candidate.rfind("-----BEGIN ") {
                if !candidate.rfind("-----END ").is_some_and(|end| end > begin) {
                    split = begin;
                }
            }
        }
        if split == 0 {
            return None;
        }
        let emit_raw: String = self.pending.drain(..split).collect();
        Some(redact_text_for_tool(&self.tool_name, &emit_raw))
    }

    pub(crate) fn flush(&mut self) -> Option<String> {
        (!self.pending.is_empty()).then(|| {
            let remaining = std::mem::take(&mut self.pending);
            redact_text_for_tool(&self.tool_name, &remaining)
        })
    }
}

fn redact_json_strings(val: &mut Value) {
    match val {
        Value::String(s) => {
            let redacted = elfin_ir::redact_secrets_in_text(s);
            if redacted != *s {
                *s = redacted;
            }
        }
        Value::Array(arr) => arr.iter_mut().for_each(redact_json_strings),
        Value::Object(map) => map.values_mut().for_each(redact_json_strings),
        _ => {}
    }
}

fn cap_tool_metadata_bytes(metadata: &mut Option<serde_json::Value>, max_bytes: usize) {
    let Some(val) = metadata.as_ref() else {
        return;
    };
    let encoded_len = serde_json::to_vec(val).map(|b| b.len()).unwrap_or(0);
    if encoded_len > max_bytes {
        *metadata = Some(serde_json::json!({
            "truncated": true,
            "reason": "metadata_exceeded_limit",
            "original_bytes": encoded_len,
            "max_bytes": max_bytes,
        }));
    }
}

/// Truncate total UTF-8 text bytes across `output.content` to at most `max_bytes` using a
/// head+tail strategy (40% head / 60% tail, preserving valid UTF-8 character boundaries and
/// keeping trailing errors/stack traces visible).
#[cfg(test)]
pub(crate) fn truncate_tool_output(output: &mut ToolExecutionOutput, max_bytes: usize) {
    truncate_content_and_context_blocks(
        &mut output.content,
        &mut output.context_blocks,
        max_bytes,
        None,
    );
}

pub(crate) fn truncate_tool_output_with_limits(
    output: &mut ToolExecutionOutput,
    max_text_bytes: usize,
    max_image_bytes: usize,
) {
    truncate_content_and_context_blocks(
        &mut output.content,
        &mut output.context_blocks,
        max_text_bytes,
        Some(max_image_bytes),
    );
}

/// Deterministically enforce a turn-level total text byte cap across all `ToolResultMessage`s
/// in model call order via water-filling: small tool outputs stay untouched while oversized
/// outputs are trimmed with head+tail UTF-8 safe truncation, preserving whole typed
/// `context_blocks` cleanly without string-prefix checks.
pub(crate) fn enforce_turn_tool_output_budget(
    results: &mut [ToolResultMessage],
    max_turn_bytes: usize,
) {
    if results.is_empty() {
        return;
    }
    let sizes: Vec<usize> = results
        .iter()
        .map(ToolResultMessage::total_text_bytes)
        .collect();
    let total: usize = sizes.iter().copied().fold(0usize, usize::saturating_add);
    if total <= max_turn_bytes {
        return;
    }

    let mut remaining_budget = max_turn_bytes;
    let mut active: Vec<usize> = (0..results.len()).collect();
    let mut over_indices: Vec<usize> = Vec::new();
    let mut final_share = 0usize;
    let mut final_rem = 0usize;

    while !active.is_empty() {
        let fair_share = remaining_budget / active.len();
        let mut next_active = Vec::with_capacity(active.len());
        let mut consumed_by_small = 0usize;
        for idx in &active {
            if sizes[*idx] <= fair_share {
                consumed_by_small = consumed_by_small.saturating_add(sizes[*idx]);
            } else {
                next_active.push(*idx);
            }
        }
        if next_active.len() == active.len() {
            final_share = fair_share;
            final_rem = remaining_budget % active.len();
            over_indices = next_active;
            break;
        }
        remaining_budget = remaining_budget.saturating_sub(consumed_by_small);
        active = next_active;
    }

    for (pos, idx) in over_indices.into_iter().enumerate() {
        let cap = final_share.saturating_add(usize::from(pos < final_rem));
        let tr = &mut results[idx];
        truncate_content_and_context_blocks(&mut tr.content, &mut tr.context_blocks, cap, None);
    }
}

fn total_text_bytes(content: &[UserContent]) -> usize {
    content
        .iter()
        .map(|c| match c {
            UserContent::Text { text } => text.len(),
            UserContent::Image(_) => 0,
        })
        .fold(0usize, usize::saturating_add)
}

pub(crate) fn truncate_content_and_context_blocks(
    content: &mut Vec<UserContent>,
    context_blocks: &mut Vec<String>,
    max_text_bytes: usize,
    max_image_bytes: Option<usize>,
) {
    if let Some(img_cap) = max_image_bytes {
        let mut used_img = 0usize;
        let mut checked = Vec::with_capacity(content.len());
        for item in content.drain(..) {
            match item {
                UserContent::Image(img) => {
                    let sz = img.data.len();
                    if used_img.saturating_add(sz) <= img_cap {
                        used_img = used_img.saturating_add(sz);
                        checked.push(UserContent::Image(img));
                    } else {
                        checked.push(UserContent::text(format!(
                            "[image omitted: {sz} bytes exceeds max_tool_image_bytes ({img_cap})]"
                        )));
                    }
                }
                other => checked.push(other),
            }
        }
        *content = checked;
    }

    let content_text_bytes = total_text_bytes(content);
    let ctx_bytes: usize = context_blocks
        .iter()
        .map(String::len)
        .fold(0usize, usize::saturating_add);
    if content_text_bytes.saturating_add(ctx_bytes) <= max_text_bytes {
        return;
    }

    // Preserve intact whole guidance pages from typed `context_blocks` at both the per-call and
    // turn boundaries. An omitted overflow page remains discoverable on the next request.
    let mut remaining_budget = max_text_bytes;
    let mut omitted_page = false;
    if !context_blocks.is_empty() {
        let mut kept_blocks = Vec::with_capacity(context_blocks.len());
        for block in context_blocks.drain(..) {
            if !omitted_page && block.len().saturating_add(192) <= remaining_budget {
                remaining_budget -= block.len();
                kept_blocks.push(block);
            } else {
                omitted_page = true;
            }
        }
        *context_blocks = kept_blocks;
    }
    if omitted_page {
        content.push(UserContent::text(
            "\n[Partial guidance. Request remaining pages with a separate file call.]",
        ));
    }
    let text_bytes = total_text_bytes(content);
    if text_bytes <= remaining_budget {
        return;
    }
    let mut all_text = String::with_capacity(text_bytes);
    let mut kept_images = Vec::new();
    for item in content.drain(..) {
        match item {
            UserContent::Text { text } => all_text.push_str(&text),
            UserContent::Image(img) => kept_images.push(UserContent::Image(img)),
        }
    }

    // Reserve budget for the truncation notice so total output stays within `remaining_budget`.
    let max_notice_bytes = format!("[truncated: {text_bytes} bytes omitted]").len();
    let content_budget = remaining_budget.saturating_sub(max_notice_bytes.saturating_add(2));
    // Head+Tail split (40% head / 60% tail) keeps command preamble AND trailing errors/stack traces.
    let head_budget = (content_budget / 5).saturating_mul(2);
    let tail_budget = content_budget.saturating_sub(head_budget);
    let head_end = floor_char_boundary(&all_text, head_budget);
    let raw_tail_start = all_text.len().saturating_sub(tail_budget).max(head_end);
    let tail_start = ceil_char_boundary(&all_text, raw_tail_start);
    let kept_bytes = head_end.saturating_add(all_text.len().saturating_sub(tail_start));
    let omitted = text_bytes.saturating_sub(kept_bytes);
    let notice = format!("[truncated: {omitted} bytes omitted]");

    let mut truncated_text = match (head_end > 0, tail_start < all_text.len()) {
        (true, true) => format!(
            "{}\n{notice}\n{}",
            &all_text[..head_end],
            &all_text[tail_start..]
        ),
        (true, false) => format!("{}\n{notice}", &all_text[..head_end]),
        (false, true) => format!("{notice}\n{}", &all_text[tail_start..]),
        (false, false) => notice,
    };
    if truncated_text.len() > remaining_budget {
        let cut = floor_char_boundary(&truncated_text, remaining_budget);
        truncated_text.truncate(cut);
    }

    content.push(UserContent::Text {
        text: truncated_text,
    });
    content.extend(kept_images);
}
