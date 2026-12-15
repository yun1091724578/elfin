//! Deterministic tool-output pruning (`microCompact`), safe exchange cuts, head+tail summary
//! rendering, and extreme-overflow block shrinking.

use crate::config::{ceil_char_boundary, floor_char_boundary};
use crate::estimate::{
    assistant_len_and_tokens_with_options, estimate_text_tokens,
    estimate_user_content_tokens_with_options, message_len_and_tokens_with_options,
    tool_result_len_and_tokens, user_content_bytes, EstimateOptions, HistoryScan,
    MESSAGE_FRAMING_TOKENS,
};
use elfin_ir::{
    AssistantMessage, CompactionCheckpoint, ContentBlock, Message, ToolResultMessage, UserContent,
};

/// Default preview byte budget for folded `ToolResult` markers at compaction level 0/1.
/// Shared by `build_working_and_scan` and `prune_old_tool_results` so frozen KV-Cache prefixes
/// remain byte-identical across turns.
pub(crate) const DEFAULT_PRUNE_PREVIEW_BYTES: usize = 320;
/// Compact preview byte budget at high overflow escalation (`compaction_level >= 2`).
pub(crate) const COMPACT_PRUNE_PREVIEW_BYTES: usize = 128;
/// Minimum serialized argument byte size before an old `ToolCall` inside `..pruned_until` has
/// oversized string fields (such as `write_file.content` or `apply_patch.patch`) compacted.
const FOLDED_TOOL_CALL_ARGS_MIN_BYTES: usize = 2_048;
/// Minimum individual JSON string field byte length eligible for old `ToolCall` field folding.
const FOLDED_TOOL_CALL_FIELD_MIN_BYTES: usize = 512;
const PRUNED_ARG_PREFIX: &str = "[pruned old arg (";

pub(crate) fn format_checkpoint_message(cp: &CompactionCheckpoint) -> Message {
    Message::synthetic_user_text(
        format!(
            "<context_summary compacted_messages=\"{}\">\n{}\n</context_summary>",
            cp.covered_until, cp.summary
        ),
        cp.created_at_ms,
    )
}

/// Build the working message slice from `authoritative_messages[base_offset..]` in a single pass,
/// folding any eligible `ToolResult` inside `base_offset..existing_pruned_until` on the fly so
/// already-pruned multi-KB payloads are never cloned, while accumulating [`HistoryScan`] totals.
pub(crate) fn build_working_and_scan(
    authoritative_messages: &[Message],
    valid_summary_cp: Option<&CompactionCheckpoint>,
    base_offset: usize,
    existing_pruned_until: usize,
    min_fold_bytes: usize,
    emit_artifact_pointers: bool,
    estimate_opts: EstimateOptions,
) -> (Vec<Message>, HistoryScan) {
    let tail = &authoritative_messages[base_offset..];
    let has_cp = valid_summary_cp.is_some();
    let mut working = Vec::with_capacity(usize::from(has_cp) + tail.len());
    let mut scan = HistoryScan::default();

    if let Some(cp) = valid_summary_cp {
        let cp_msg = format_checkpoint_message(cp);
        let (bytes, tokens) = message_len_and_tokens_with_options(&cp_msg, estimate_opts);
        scan.bytes = scan.bytes.saturating_add(bytes);
        scan.tokens = scan.tokens.saturating_add(tokens);
        working.push(cp_msg);
    }

    let fold_count = existing_pruned_until
        .saturating_sub(base_offset)
        .min(tail.len());
    for (idx, msg) in tail.iter().enumerate() {
        let out_msg = if idx < fold_count {
            clone_with_fold(
                msg,
                min_fold_bytes,
                DEFAULT_PRUNE_PREVIEW_BYTES,
                emit_artifact_pointers,
            )
        } else {
            msg.clone()
        };
        let (bytes, tokens) = message_len_and_tokens_with_options(&out_msg, estimate_opts);
        scan.bytes = scan.bytes.saturating_add(bytes);
        scan.tokens = scan.tokens.saturating_add(tokens);
        if matches!(out_msg, Message::ToolResult(_)) {
            scan.tool_results += 1;
        }
        working.push(out_msg);
    }

    (working, scan)
}

/// Raw tool-result payload captured when Stage 1 folds a `ToolResult` with artifact pointers
/// enabled, so `DefaultContextPolicy` can best-effort persist it to `session@1::put_artifact`.
pub(crate) struct FoldedArtifact {
    pub(crate) message_idx: usize,
    pub(crate) tool_name: String,
    pub(crate) content: String,
}

/// Result of [`prune_old_tool_results`]: the highest folded working index plus any newly folded
/// artifact payloads to externalize.
pub(crate) struct PruneOutcome {
    pub(crate) last_folded_idx: usize,
    pub(crate) artifacts: Vec<FoldedArtifact>,
}

fn find_fold_cutoff_index(
    messages: &[Message],
    total_tool_results: usize,
    keep_recent: usize,
) -> Option<usize> {
    if total_tool_results <= keep_recent {
        return None;
    }
    let fold_count = total_tool_results - keep_recent;
    let mut seen = 0usize;
    for (idx, msg) in messages.iter().enumerate() {
        if matches!(msg, Message::ToolResult(_)) {
            seen += 1;
            if seen == fold_count {
                return Some(idx);
            }
        }
    }
    None
}

/// Dry-run estimate of net tokens that [`prune_old_tool_results`] would reclaim without mutating
/// `messages` (including old `ToolResult` payloads, old unsigned `Thinking` blocks, and oversized
/// old `ToolCall` arguments inside the foldable prefix). Used by Stage 1 hysteresis to avoid
/// advancing `pruned_until` (and breaking provider KV-Cache) for tiny per-turn savings.
pub(crate) fn estimate_prunable_token_savings(
    messages: &[Message],
    total_tool_results: usize,
    keep_recent: usize,
    min_fold_bytes: usize,
    preview_bytes: usize,
    emit_artifact_pointers: bool,
    estimate_opts: EstimateOptions,
) -> usize {
    let Some(cutoff_idx) = find_fold_cutoff_index(messages, total_tool_results, keep_recent) else {
        return 0;
    };
    let mut saved_tokens = 0usize;
    for msg in &messages[..=cutoff_idx] {
        match msg {
            Message::ToolResult(tr) => {
                if let Some((folded, _)) = try_fold_tool_result_content(
                    tr,
                    min_fold_bytes,
                    preview_bytes,
                    emit_artifact_pointers,
                    false,
                ) {
                    let (_, before) = tool_result_len_and_tokens(tr, estimate_opts);
                    let context_block_tokens = tr
                        .context_blocks
                        .iter()
                        .map(|b| estimate_text_tokens(b))
                        .fold(0usize, usize::saturating_add);
                    let after = MESSAGE_FRAMING_TOKENS
                        .saturating_add(estimate_text_tokens(&tr.tool_name))
                        .saturating_add(estimate_user_content_tokens_with_options(
                            &folded,
                            estimate_opts,
                        ))
                        .saturating_add(context_block_tokens);
                    saved_tokens = saved_tokens.saturating_add(before.saturating_sub(after));
                }
            }
            Message::Assistant(asst) if assistant_has_foldable_payload(asst) => {
                let (_, before) = message_len_and_tokens_with_options(msg, estimate_opts);
                let mut cloned = asst.clone();
                if fold_old_assistant_in_place(&mut cloned) {
                    let (_, after) = message_len_and_tokens_with_options(
                        &Message::Assistant(cloned),
                        estimate_opts,
                    );
                    saved_tokens = saved_tokens.saturating_add(before.saturating_sub(after));
                }
            }
            _ => {}
        }
    }
    saved_tokens
}

pub(crate) fn prune_old_tool_results(
    messages: &mut [Message],
    totals: &mut HistoryScan,
    keep_recent: usize,
    min_fold_bytes: usize,
    preview_bytes: usize,
    emit_artifact_pointers: bool,
    estimate_opts: EstimateOptions,
) -> Option<PruneOutcome> {
    let cutoff_idx = find_fold_cutoff_index(messages, totals.tool_results, keep_recent)?;
    let mut last_folded: Option<usize> = None;
    let mut artifacts = Vec::new();
    for (idx, msg) in messages[..=cutoff_idx].iter_mut().enumerate() {
        match msg {
            Message::ToolResult(tr) => {
                let (before_bytes, before_tokens) = tool_result_len_and_tokens(tr, estimate_opts);
                if let Some(maybe_art) = fold_tool_result_with_artifact(
                    tr,
                    min_fold_bytes,
                    preview_bytes,
                    emit_artifact_pointers,
                ) {
                    if let Some(mut art) = maybe_art {
                        art.message_idx = idx;
                        artifacts.push(art);
                    }
                    let (after_bytes, after_tokens) = tool_result_len_and_tokens(tr, estimate_opts);
                    totals.bytes = totals
                        .bytes
                        .saturating_sub(before_bytes)
                        .saturating_add(after_bytes);
                    totals.tokens = totals
                        .tokens
                        .saturating_sub(before_tokens)
                        .saturating_add(after_tokens);
                    last_folded = Some(idx);
                }
            }
            Message::Assistant(asst) if assistant_has_foldable_payload(asst) => {
                let (before_bytes, before_tokens) =
                    assistant_len_and_tokens_with_options(asst, estimate_opts);
                if fold_old_assistant_in_place(asst) {
                    let (after_bytes, after_tokens) =
                        assistant_len_and_tokens_with_options(asst, estimate_opts);
                    totals.bytes = totals
                        .bytes
                        .saturating_sub(before_bytes)
                        .saturating_add(after_bytes);
                    totals.tokens = totals
                        .tokens
                        .saturating_sub(before_tokens)
                        .saturating_add(after_tokens);
                    last_folded = Some(idx);
                }
            }
            _ => {}
        }
    }
    last_folded.map(|last_folded_idx| PruneOutcome {
        last_folded_idx,
        artifacts,
    })
}

/// Compute folded `ToolResult` content if `tr` exceeds `min_fold_bytes` and is not already folded.
/// When `capture_artifact` is true and `emit_artifact_pointers` is true, also returns the raw
/// text payload so the caller can persist it to `session@1::put_artifact`.
fn try_fold_tool_result_content(
    tr: &ToolResultMessage,
    min_fold_bytes: usize,
    preview_bytes: usize,
    emit_artifact_pointers: bool,
    capture_artifact: bool,
) -> Option<(Vec<UserContent>, Option<FoldedArtifact>)> {
    if tr.content.is_empty() {
        return None;
    }
    let orig_bytes = user_content_bytes(&tr.content);
    if orig_bytes < min_fold_bytes {
        return None;
    }
    if let [UserContent::Text { text }] = &tr.content[..] {
        if text.starts_with("[pruned old tool_result for ") {
            return None;
        }
        let artifact_id = (emit_artifact_pointers
            && !text.is_empty()
            && text.len() <= elfin_ir::MAX_ARTIFACT_BYTES)
            .then(|| elfin_ir::compute_artifact_id(tr.tool_name.as_str(), text));
        let marker = pruned_marker(
            tr.tool_name.as_str(),
            tr.is_error,
            orig_bytes,
            0,
            text,
            preview_bytes,
            artifact_id.as_deref(),
        );
        let captured = (capture_artifact && artifact_id.is_some()).then(|| FoldedArtifact {
            message_idx: 0,
            tool_name: tr.tool_name.clone(),
            content: text.clone(),
        });
        return Some((vec![UserContent::text(marker)], captured));
    }
    let mut text_buf = String::new();
    let mut image_count = 0usize;
    for item in &tr.content {
        match item {
            UserContent::Text { text } => {
                if !text_buf.is_empty() {
                    text_buf.push('\n');
                }
                text_buf.push_str(text);
            }
            UserContent::Image(_) => image_count += 1,
        }
    }
    let artifact_id = (emit_artifact_pointers
        && !text_buf.is_empty()
        && text_buf.len() <= elfin_ir::MAX_ARTIFACT_BYTES)
        .then(|| elfin_ir::compute_artifact_id(tr.tool_name.as_str(), text_buf.as_str()));
    let marker = pruned_marker(
        tr.tool_name.as_str(),
        tr.is_error,
        orig_bytes,
        image_count,
        text_buf.as_str(),
        preview_bytes,
        artifact_id.as_deref(),
    );
    let captured = (capture_artifact && artifact_id.is_some()).then(|| FoldedArtifact {
        message_idx: 0,
        tool_name: tr.tool_name.clone(),
        content: text_buf,
    });
    Some((vec![UserContent::text(marker)], captured))
}

fn is_preserved_tool_call_key(key: &str) -> bool {
    matches!(
        key,
        "path" | "file_path" | "target_file" | "cwd" | "artifact_id"
    )
}

fn has_foldable_json_strings(val: &serde_json::Value, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    match val {
        serde_json::Value::String(s) => {
            s.len() > FOLDED_TOOL_CALL_FIELD_MIN_BYTES && !s.starts_with(PRUNED_ARG_PREFIX)
        }
        serde_json::Value::Array(items) => items
            .iter()
            .any(|item| has_foldable_json_strings(item, depth + 1)),
        serde_json::Value::Object(map) => map.iter().any(|(k, v)| {
            !is_preserved_tool_call_key(k) && has_foldable_json_strings(v, depth + 1)
        }),
        _ => false,
    }
}

fn assistant_has_foldable_payload(asst: &AssistantMessage) -> bool {
    asst.content.iter().any(|block| match block {
        ContentBlock::Thinking {
            thinking,
            signature: None,
            ..
        } => !thinking.is_empty(),
        ContentBlock::ToolCall {
            raw_arguments,
            arguments,
            ..
        } => {
            let exceeds = if !raw_arguments.is_empty() {
                raw_arguments.len() > FOLDED_TOOL_CALL_ARGS_MIN_BYTES
            } else {
                serde_json::to_string(arguments)
                    .is_ok_and(|s| s.len() > FOLDED_TOOL_CALL_ARGS_MIN_BYTES)
            };
            exceeds && has_foldable_json_strings(arguments, 0)
        }
        _ => false,
    })
}

fn fold_large_json_strings(val: &mut serde_json::Value, depth: usize) -> bool {
    if depth > 8 {
        return false;
    }
    match val {
        serde_json::Value::String(s) => {
            if s.len() <= FOLDED_TOOL_CALL_FIELD_MIN_BYTES || s.starts_with(PRUNED_ARG_PREFIX) {
                return false;
            }
            let orig_bytes = s.len();
            let preview = utf8_head_tail(s.trim(), 80, 80).replace(['\r', '\n'], " ");
            *s = format!("{PRUNED_ARG_PREFIX}{orig_bytes}B): {preview}]");
            true
        }
        serde_json::Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= fold_large_json_strings(item, depth + 1);
            }
            changed
        }
        serde_json::Value::Object(map) => {
            let mut changed = false;
            for (k, v) in map.iter_mut() {
                // Keep identifying path/artifact keys untouched; fold oversized content, patch,
                // stdin, or giant inline shell script payloads (> 512B).
                if is_preserved_tool_call_key(k) {
                    continue;
                }
                changed |= fold_large_json_strings(v, depth + 1);
            }
            changed
        }
        _ => false,
    }
}

/// Deterministically fold old assistant payloads inside the frozen `..pruned_until` prefix:
/// - Clears unsigned `Thinking` text (`signature: None`) so single-user long-horizon runs stop
///   replaying 100k+ tokens of stale chain-of-thought (while providers like DeepSeek still emit
///   compliant `"reasoning_content": ""` on tool-call turns and Anthropic signed `Thinking` /
///   `RedactedThinking` blocks stay 100% untouched);
/// - Compacts oversized string fields inside old `ToolCall` arguments (`> 2 KiB`, e.g. giant
///   `write_file`/`apply_patch` bodies or inline scripts) while preserving identifying keys
///   (`path`, `cwd`, `artifact_id`) and re-serializing deterministically with
///   [`elfin_ir::canonical_json_string`].
///
/// 100% idempotent and deterministic so `build_working_and_scan` reproduces byte-identical
/// KV-Cache prefixes on subsequent turns.
fn fold_old_assistant_in_place(asst: &mut AssistantMessage) -> bool {
    let mut modified = false;
    for block in &mut asst.content {
        match block {
            ContentBlock::Thinking {
                thinking,
                signature: None,
                ..
            } if !thinking.is_empty() => {
                thinking.clear();
                modified = true;
            }
            ContentBlock::ToolCall {
                arguments,
                raw_arguments,
                ..
            } => {
                let args_len = if !raw_arguments.is_empty() {
                    raw_arguments.len()
                } else {
                    serde_json::to_string(arguments).map_or(0, |s| s.len())
                };
                if args_len > FOLDED_TOOL_CALL_ARGS_MIN_BYTES
                    && fold_large_json_strings(arguments, 0)
                {
                    *raw_arguments = elfin_ir::canonical_json_string(arguments);
                    modified = true;
                }
            }
            _ => {}
        }
    }
    modified
}

/// Clone `msg`, folding eligible oversized `ToolResult` payloads and old unsigned `Thinking` /
/// giant `ToolCall` payloads on the fly so callers never allocate throwaway multi-KB copies and
/// frozen `..pruned_until` prefixes remain byte-identical across turns.
pub(crate) fn clone_with_fold(
    msg: &Message,
    min_fold_bytes: usize,
    preview_bytes: usize,
    emit_artifact_pointers: bool,
) -> Message {
    match msg {
        Message::ToolResult(tr) => {
            if let Some((folded, _)) = try_fold_tool_result_content(
                tr,
                min_fold_bytes,
                preview_bytes,
                emit_artifact_pointers,
                false,
            ) {
                return Message::ToolResult(
                    ToolResultMessage::new(
                        tr.tool_call_id.clone(),
                        tr.tool_name.clone(),
                        folded,
                        tr.is_error,
                        tr.timestamp,
                    )
                    .with_context_blocks(tr.context_blocks.clone()),
                );
            }
            msg.clone()
        }
        Message::Assistant(asst) if assistant_has_foldable_payload(asst) => {
            let mut cloned = asst.clone();
            let _ = fold_old_assistant_in_place(&mut cloned);
            Message::Assistant(cloned)
        }
        _ => msg.clone(),
    }
}

/// Folds an oversized `ToolResult` payload into the exact `[pruned old tool_result ...]` marker.
/// Returns `Some(maybe_artifact)` when the content was mutated so callers can refresh running size
/// totals and optionally persist newly folded payloads to `session@1::put_artifact`.
pub(crate) fn fold_tool_result_with_artifact(
    tr: &mut ToolResultMessage,
    min_fold_bytes: usize,
    preview_bytes: usize,
    emit_artifact_pointers: bool,
) -> Option<Option<FoldedArtifact>> {
    if let Some((folded, art)) = try_fold_tool_result_content(
        tr,
        min_fold_bytes,
        preview_bytes,
        emit_artifact_pointers,
        emit_artifact_pointers,
    ) {
        tr.content = folded;
        Some(art)
    } else {
        None
    }
}

fn is_tail_heavy_tool(tool_name: &str) -> bool {
    let lower = tool_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "shell" | "proc_poll" | "proc_start" | "bash" | "exec" | "run_command"
    ) || lower.ends_with("_shell")
        || lower.ends_with("_exec")
}

fn format_prune_preview(tool_name: &str, text: &str, preview_bytes: usize) -> String {
    let trimmed = text.trim();
    if trimmed.len() <= preview_bytes {
        return trimmed.replace(['\r', '\n'], " ");
    }
    // Execution outputs (`shell`, `proc_poll`) put boilerplate headers at the top and test
    // verdicts / exit codes / tracebacks at the bottom -> weight 75% to tail, 25% to head.
    // File/search tools carry headers/paths at top and final lines at bottom -> 50% / 50%.
    let (head_bytes, tail_bytes) = if is_tail_heavy_tool(tool_name) {
        let head = (preview_bytes / 4).max(24);
        (head, preview_bytes.saturating_sub(head))
    } else {
        let head = (preview_bytes / 2).max(24);
        (head, preview_bytes.saturating_sub(head))
    };
    utf8_head_tail(trimmed, head_bytes, tail_bytes).replace(['\r', '\n'], " ")
}

fn pruned_marker(
    tool_name: &str,
    is_error: bool,
    orig_bytes: usize,
    image_count: usize,
    text: &str,
    preview_bytes: usize,
    artifact_id: Option<&str>,
) -> String {
    let tool_cap = if is_tail_heavy_tool(tool_name) {
        preview_bytes
    } else {
        preview_bytes.min(160)
    };
    let effective_preview = tool_cap.min((orig_bytes / 3).max(64));
    let preview = format_prune_preview(tool_name, text, effective_preview);
    let img_note = if image_count > 0 {
        format!(", {image_count} image(s) omitted")
    } else {
        String::new()
    };
    let status = if is_error { "error" } else { "ok" };
    match artifact_id {
        Some(id) => format!(
            "[pruned old tool_result for `{tool_name}` ({status}, {orig_bytes} bytes{img_note}) -> artifact: {id}; preview: {preview}]"
        ),
        None => format!(
            "[pruned old tool_result for `{tool_name}` ({status}, {orig_bytes} bytes{img_note}): {preview}]"
        ),
    }
}

/// Partition `messages` into indivisible atomic exchange groups so compaction NEVER splits an
/// `Assistant(ToolCall)` from its immediately following `ToolResult` messages.
pub(crate) fn find_safe_compaction_cut(
    messages: &[Message],
    keep_recent_messages: usize,
    allow_short_cut: bool,
    min_cut: usize,
) -> Option<usize> {
    if !allow_short_cut && messages.len() <= keep_recent_messages {
        return None;
    }
    let mut group_starts: Vec<usize> = Vec::new();
    let mut i = 0usize;
    while i < messages.len() {
        group_starts.push(i);
        match &messages[i] {
            Message::Assistant(_) => {
                i += 1;
                while i < messages.len() && matches!(messages[i], Message::ToolResult(_)) {
                    i += 1;
                }
            }
            _ => {
                i += 1;
            }
        }
    }
    if group_starts.len() <= 1 {
        return None;
    }

    let target_start = messages.len().saturating_sub(keep_recent_messages);
    let candidate = group_starts
        .iter()
        .copied()
        .filter(|&s| s >= min_cut && s <= target_start)
        .max()
        .or_else(|| {
            if allow_short_cut {
                group_starts.iter().copied().find(|&s| s >= min_cut)
            } else {
                None
            }
        });
    candidate.filter(|&cut| cut >= min_cut && cut < messages.len())
}

/// Deterministic structured digest prioritizing initial goals (head) + most recent exchanges (tail)
/// so the most relevant recent context is preserved when no LLM summarizer is attached.
pub(crate) fn deterministic_prefix_digest(prefix: &[Message]) -> String {
    let mut entries: Vec<String> = Vec::new();
    let mut tool_counts: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    for msg in prefix {
        match msg {
            Message::User {
                content, synthetic, ..
            } => {
                let text = content
                    .iter()
                    .filter_map(|c| match c {
                        UserContent::Text { text } => Some(text.as_str()),
                        UserContent::Image(_) => None,
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                let trimmed = text.trim();
                let limit = if *synthetic && trimmed.starts_with("<context_summary") {
                    4_096
                } else {
                    160
                };
                let snippet = utf8_prefix(trimmed, limit).replace('\n', " ");
                if !snippet.is_empty() {
                    entries.push(format!("- user: {snippet}"));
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

const SUMMARY_TOOL_RESULT_HEAD_BYTES: usize = 300;
const SUMMARY_TOOL_RESULT_TAIL_BYTES: usize = 900;
const SUMMARY_TOOL_CALL_ARGS_BYTES: usize = 160;
const SUMMARY_TOOL_CALLS_MAX_BYTES: usize = 1_600;

fn utf8_head_tail(s: &str, head_bytes: usize, tail_bytes: usize) -> String {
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

const OVERFLOW_COMPACT_NOTICE: &str = "\n[... compacted due to context overflow ...]";

fn truncate_text_for_overflow(text: &mut String, max_block_bytes: usize) {
    if text.len() <= max_block_bytes {
        return;
    }
    let keep = max_block_bytes.saturating_sub(OVERFLOW_COMPACT_NOTICE.len());
    if keep > 0 {
        let prefix = utf8_prefix(text, keep).to_string();
        let candidate = format!("{prefix}{OVERFLOW_COMPACT_NOTICE}");
        if candidate.len() < text.len() {
            *text = candidate;
            return;
        }
    }
    text.truncate(floor_char_boundary(text, max_block_bytes));
}

pub(crate) fn shrink_extreme_messages(messages: &mut [Message], max_block_bytes: usize) {
    let drop_images = max_block_bytes <= 512;
    for msg in messages {
        match msg {
            Message::User { content, .. } => {
                for item in content {
                    match item {
                        UserContent::Text { text } => {
                            truncate_text_for_overflow(text, max_block_bytes);
                        }
                        UserContent::Image(_) if drop_images => {
                            *item = UserContent::text("[image omitted due to context overflow]");
                        }
                        UserContent::Image(_) => {}
                    }
                }
            }
            Message::ToolResult(tr) => {
                if fold_tool_result_with_artifact(tr, (max_block_bytes / 4).max(32), 128, false)
                    .is_none()
                {
                    for item in &mut tr.content {
                        if let UserContent::Text { text } = item {
                            truncate_text_for_overflow(text, max_block_bytes);
                        }
                    }
                }
                if drop_images {
                    for item in &mut tr.content {
                        if matches!(item, UserContent::Image(_)) {
                            *item = UserContent::text("[image omitted due to context overflow]");
                        }
                    }
                }
                for block in &mut tr.context_blocks {
                    truncate_text_for_overflow(block, max_block_bytes);
                }
            }
            Message::Assistant(asst) => {
                let has_tool_call = asst
                    .content
                    .iter()
                    .any(|b| matches!(b, ContentBlock::ToolCall { .. }));
                asst.content.retain_mut(|block| match block {
                    ContentBlock::Text { text, .. } => {
                        truncate_text_for_overflow(text, max_block_bytes);
                        true
                    }
                    ContentBlock::Thinking {
                        thinking,
                        signature,
                        ..
                    } if thinking
                        .len()
                        .saturating_add(signature.as_deref().map_or(0, str::len))
                        > max_block_bytes =>
                    {
                        if signature.is_some() {
                            // Never drop signed thinking when paired with ToolCall(s):
                            // Anthropic rejects tool_use turns missing their preceding
                            // thinking/redacted_thinking block with HTTP 400.
                            has_tool_call
                        } else {
                            truncate_text_for_overflow(thinking, max_block_bytes);
                            true
                        }
                    }
                    ContentBlock::RedactedThinking { data }
                        if drop_images && data.len() > max_block_bytes =>
                    {
                        // Preserve redacted_thinking on tool_use turns for the same Anthropic
                        // wire invariant as signed thinking above.
                        has_tool_call
                    }
                    ContentBlock::ToolCall {
                        arguments,
                        raw_arguments,
                        ..
                    } => {
                        let stub = r#"{"_compacted":"omitted due to context overflow"}"#;
                        let args_len = if !raw_arguments.is_empty() {
                            raw_arguments.len()
                        } else {
                            serde_json::to_string(arguments).map_or(0, |s| s.len())
                        };
                        if args_len > max_block_bytes && stub.len() < args_len {
                            *arguments =
                                serde_json::json!({"_compacted": "omitted due to context overflow"});
                            *raw_arguments = stub.to_string();
                        }
                        true
                    }
                    _ => true,
                });
                if asst.content.is_empty() {
                    asst.content.push(ContentBlock::Text {
                        text: "[omitted oversized assistant content]".to_string(),
                        phase: None,
                        item_id: None,
                        is_refusal: false,
                    });
                }
            }
        }
    }
}

fn utf8_prefix(s: &str, max_bytes: usize) -> &str {
    &s[..floor_char_boundary(s, max_bytes)]
}
