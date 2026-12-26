//! Deterministic tool-output pruning (`microCompact`), safe exchange cuts, head+tail summary
//! rendering, and extreme-overflow block shrinking.

use crate::config::floor_char_boundary;
use crate::digest::utf8_head_tail;
use crate::estimate::{
    assistant_len_and_tokens_with_options, estimate_text_tokens,
    estimate_user_content_tokens_with_options, message_len_and_tokens_with_options,
    tool_result_len_and_tokens, user_content_bytes, EstimateOptions, HistoryScan,
    MESSAGE_FRAMING_TOKENS,
};
use crate::skill_ops::{protected_skill_fold_indices, short_sha_prefix, MAX_PRESERVED_SKILL_BYTES};
use elfin_ir::{
    AssistantMessage, CheckpointOverlay, CompactionCheckpoint, ContentBlock, Message,
    ToolResultMessage, UserContent,
};

/// Default generous head+tail preview budget for folded `ToolResult` markers at normal pressure
/// (`compaction_level < 2` with default 8 KiB `min_fold_bytes`), preventing post-prune amnesia and
/// repeated file re-reads while still reclaiming large multi-tens-of-KB tool outputs.
pub(crate) const DEFAULT_PRUNE_PREVIEW_BYTES: usize = 3_072;
/// Compact preview byte budget at high overflow escalation (`compaction_level >= 2`).
pub(crate) const COMPACT_PRUNE_PREVIEW_BYTES: usize = 128;

/// Deterministic preview byte budget derived from `(min_fold_bytes, compaction_level)` so both
/// `build_working_and_scan` (frozen prefix replay) and `prune_old_tool_results` always produce
/// byte-identical markers for any given `folded_min_bytes` watermark.
pub(crate) fn effective_prune_preview_bytes(min_fold_bytes: usize, compaction_level: u32) -> usize {
    if compaction_level >= 2 {
        COMPACT_PRUNE_PREVIEW_BYTES
    } else if min_fold_bytes < 1_024 {
        320
    } else {
        ((min_fold_bytes * 3) / 8).clamp(320, DEFAULT_PRUNE_PREVIEW_BYTES)
    }
}
/// Minimum serialized argument byte size before an old `ToolCall` inside `..pruned_until` has
/// oversized string fields (such as `write_file.content` or `apply_patch.patch`) compacted.
const FOLDED_TOOL_CALL_ARGS_MIN_BYTES: usize = 2_048;
/// Minimum individual JSON string field byte length eligible for old `ToolCall` field folding.
const FOLDED_TOOL_CALL_FIELD_MIN_BYTES: usize = 512;
const PRUNED_ARG_PREFIX: &str = "[pruned old arg (";
const DETOXED_TOOL_CALL_RAW_ARGS: &str = "{\"_invalid_args_omitted\":true}";

pub(crate) fn is_schema_or_arg_error_result(tr: &ToolResultMessage) -> bool {
    tr.is_invalid_arguments_error()
}

pub(crate) fn collect_schema_error_call_ids(
    messages: &[Message],
) -> std::collections::HashSet<String> {
    let mut ids = std::collections::HashSet::new();
    for msg in messages {
        if let Message::ToolResult(tr) = msg {
            if is_schema_or_arg_error_result(tr) {
                ids.insert(tr.tool_call_id.clone());
            }
        }
    }
    ids
}

/// Return the start index in `messages` of the newest completed user turn (the second-to-last
/// real non-synthetic `Message::User`), so `BOUNDARY` compaction folds only turns strictly before
/// the newest completed turn while keeping the newest completed turn verbatim.
pub(crate) fn find_newest_completed_turn_start(messages: &[Message]) -> Option<usize> {
    let mut real_users = messages.iter().enumerate().filter_map(|(idx, m)| {
        matches!(
            m,
            Message::User {
                synthetic: false,
                ..
            }
        )
        .then_some(idx)
    });
    let mut prev: Option<usize> = None;
    let mut last: Option<usize> = None;
    for idx in &mut real_users {
        prev = last;
        last = Some(idx);
    }
    prev
}

pub(crate) fn format_checkpoint_message(cp: &CompactionCheckpoint) -> Message {
    format_checkpoint_message_with_overlay(cp, None)
}

pub(crate) fn format_checkpoint_message_with_overlay(
    cp: &CompactionCheckpoint,
    overlay: Option<&CheckpointOverlay>,
) -> Message {
    let mut msg = Message::synthetic_user_text(
        format!(
            "<context_summary compacted_messages=\"{}\">\n{}\n</context_summary>",
            cp.covered_until, cp.summary
        ),
        cp.created_at_ms,
    );
    if let Some(ov) = overlay {
        if !ov.text.trim().is_empty() {
            if let Message::User { content, .. } = &mut msg {
                content.push(UserContent::text(format!("\n\n{}", ov.text)));
            }
        }
    }
    msg
}

/// Options controlling frozen-prefix working-slice construction.
#[derive(Debug, Clone, Copy)]
pub(crate) struct WorkingScanOptions<'a> {
    pub(crate) base_offset: usize,
    pub(crate) existing_pruned_until: usize,
    pub(crate) min_fold_bytes: usize,
    pub(crate) emit_artifact_pointers: bool,
    pub(crate) preserve_active_skills: bool,
    pub(crate) checkpoint_overlay: Option<&'a CheckpointOverlay>,
    /// Optional pre-computed protected indices (relative to `base_offset`) from the full frozen
    /// `[base_offset..existing_pruned_until]` range when reconstructing a sub-slice (`live_prefix`).
    pub(crate) protected_override: Option<&'a std::collections::HashSet<usize>>,
    pub(crate) estimate_opts: EstimateOptions,
}

/// Build the working message slice from `authoritative_messages[base_offset..]` in a single pass,
/// folding any eligible `ToolResult` inside `base_offset..existing_pruned_until` on the fly so
/// already-pruned multi-KB payloads are never cloned, while accumulating [`HistoryScan`] totals.
pub(crate) fn build_working_and_scan(
    authoritative_messages: &[Message],
    valid_summary_cp: Option<&CompactionCheckpoint>,
    opts: WorkingScanOptions<'_>,
) -> (Vec<Message>, HistoryScan) {
    let tail = &authoritative_messages[opts.base_offset..];
    let has_cp = valid_summary_cp.is_some();
    let mut working = Vec::with_capacity(usize::from(has_cp) + tail.len());
    let mut scan = HistoryScan::default();

    if let Some(cp) = valid_summary_cp {
        let cp_msg = format_checkpoint_message_with_overlay(cp, opts.checkpoint_overlay);
        let (bytes, tokens) = message_len_and_tokens_with_options(&cp_msg, opts.estimate_opts);
        scan.bytes = scan.bytes.saturating_add(bytes);
        scan.tokens = scan.tokens.saturating_add(tokens);
        working.push(cp_msg);
    }

    let fold_count = opts
        .existing_pruned_until
        .saturating_sub(opts.base_offset)
        .min(tail.len());
    let frozen_preview_bytes = effective_prune_preview_bytes(opts.min_fold_bytes, 0);
    let schema_error_ids = if fold_count > 0 {
        collect_schema_error_call_ids(&tail[..fold_count])
    } else {
        std::collections::HashSet::new()
    };
    let last_real_user_in_tail = opts
        .estimate_opts
        .omit_prior_turn_reasoning
        .then(|| {
            tail.iter().rposition(|m| {
                matches!(
                    m,
                    Message::User {
                        synthetic: false,
                        ..
                    }
                )
            })
        })
        .flatten();
    let owned_protected;
    let protected_skills: &std::collections::HashSet<usize> = match opts.protected_override {
        Some(override_set) => override_set,
        None => {
            owned_protected = if opts.preserve_active_skills && fold_count > 0 {
                protected_skill_fold_indices(&tail[..fold_count], MAX_PRESERVED_SKILL_BYTES)
            } else {
                std::collections::HashSet::new()
            };
            &owned_protected
        }
    };
    for (idx, msg) in tail.iter().enumerate() {
        let out_msg = if idx < fold_count && !protected_skills.contains(&idx) {
            clone_with_fold(
                msg,
                opts.min_fold_bytes,
                frozen_preview_bytes,
                opts.emit_artifact_pointers,
                opts.preserve_active_skills,
                &schema_error_ids,
            )
        } else {
            msg.clone()
        };
        let msg_opts = if last_real_user_in_tail.is_some_and(|u| idx < u) {
            EstimateOptions {
                strip_reasoning: true,
                ..opts.estimate_opts
            }
        } else {
            opts.estimate_opts
        };
        let (bytes, tokens) = message_len_and_tokens_with_options(&out_msg, msg_opts);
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

/// Result of [`prune_old_tool_results`]: the inclusive scanned `cutoff_idx` (pinned as
/// `pruned_until = cutoff_idx + 1` so `build_working_and_scan` replays `protected_skill_fold_indices`
/// over the exact same slice without ever resurrecting folded duplicates) plus newly folded artifacts.
pub(crate) struct PruneOutcome {
    pub(crate) cutoff_idx: usize,
    pub(crate) artifacts: Vec<FoldedArtifact>,
}

fn find_fold_cutoff_index(
    messages: &[Message],
    total_tool_results: usize,
    keep_recent: usize,
    retain_tokens: usize,
    estimate_opts: EstimateOptions,
) -> Option<usize> {
    if total_tool_results <= keep_recent {
        return None;
    }
    let fold_count = total_tool_results - keep_recent;
    let mut seen = 0usize;
    let mut count_cutoff = None;
    for (idx, msg) in messages.iter().enumerate() {
        if matches!(msg, Message::ToolResult(_)) {
            seen += 1;
            if seen == fold_count {
                count_cutoff = Some(idx);
                break;
            }
        }
    }
    let count_cutoff = count_cutoff?;
    if retain_tokens == 0 {
        return Some(count_cutoff);
    }
    // Also protect a trailing `retain_tokens` verbatim window so recent context is never folded
    // solely because the model executed > `keep_recent` tiny tool calls.
    let mut tail_tokens = 0usize;
    let mut keep_from = messages.len();
    for (idx, msg) in messages.iter().enumerate().rev() {
        let (_, toks) = message_len_and_tokens_with_options(msg, estimate_opts);
        tail_tokens = tail_tokens.saturating_add(toks);
        keep_from = idx;
        if tail_tokens >= retain_tokens {
            break;
        }
    }
    if keep_from == 0 {
        return None;
    }
    Some(count_cutoff.min(keep_from - 1))
}

/// Bundled parameters governing deterministic tool-result & old-turn folding.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PruneOptions {
    pub(crate) keep_recent: usize,
    pub(crate) retain_tokens: usize,
    pub(crate) min_fold_bytes: usize,
    pub(crate) preview_bytes: usize,
    pub(crate) emit_artifact_pointers: bool,
    pub(crate) preserve_active_skills: bool,
    pub(crate) compaction_level: u32,
    pub(crate) estimate_opts: EstimateOptions,
}

/// Dry-run estimate of net tokens that [`prune_old_tool_results`] would reclaim without mutating
/// `messages` (including old `ToolResult` payloads, old unsigned `Thinking` blocks, and oversized
/// old `ToolCall` arguments inside the foldable prefix). Used by Stage 1 hysteresis to avoid
/// advancing `pruned_until` (and breaking provider KV-Cache) for tiny per-turn savings.
pub(crate) fn estimate_prunable_token_savings(
    messages: &[Message],
    total_tool_results: usize,
    opts: PruneOptions,
) -> usize {
    let Some(cutoff_idx) = find_fold_cutoff_index(
        messages,
        total_tool_results,
        opts.keep_recent,
        opts.retain_tokens,
        opts.estimate_opts,
    ) else {
        return 0;
    };
    let protected_skills = if opts.preserve_active_skills && opts.compaction_level < 2 {
        protected_skill_fold_indices(&messages[..=cutoff_idx], MAX_PRESERVED_SKILL_BYTES)
    } else {
        std::collections::HashSet::new()
    };
    let schema_error_ids = collect_schema_error_call_ids(&messages[..=cutoff_idx]);
    let mut saved_tokens = 0usize;
    for (idx, msg) in messages[..=cutoff_idx].iter().enumerate() {
        match msg {
            Message::ToolResult(tr) => {
                if protected_skills.contains(&idx) {
                    continue;
                }
                if let Some((folded, _)) = try_fold_tool_result_content(
                    tr,
                    opts.min_fold_bytes,
                    opts.preview_bytes,
                    opts.emit_artifact_pointers,
                    false,
                    opts.preserve_active_skills,
                ) {
                    let (_, before) = tool_result_len_and_tokens(tr, opts.estimate_opts);
                    let context_block_tokens = tr
                        .context_blocks
                        .iter()
                        .map(|b| estimate_text_tokens(b))
                        .fold(0usize, usize::saturating_add);
                    let after = MESSAGE_FRAMING_TOKENS
                        .saturating_add(estimate_text_tokens(&tr.tool_name))
                        .saturating_add(estimate_user_content_tokens_with_options(
                            &folded,
                            opts.estimate_opts,
                        ))
                        .saturating_add(context_block_tokens);
                    saved_tokens = saved_tokens.saturating_add(before.saturating_sub(after));
                }
            }
            Message::Assistant(asst) if assistant_has_foldable_payload(asst, &schema_error_ids) => {
                let (_, before) = message_len_and_tokens_with_options(msg, opts.estimate_opts);
                let mut cloned = asst.clone();
                if fold_old_assistant_in_place(&mut cloned, &schema_error_ids) {
                    let (_, after) = message_len_and_tokens_with_options(
                        &Message::Assistant(cloned),
                        opts.estimate_opts,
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
    opts: PruneOptions,
) -> Option<PruneOutcome> {
    let cutoff_idx = find_fold_cutoff_index(
        messages,
        totals.tool_results,
        opts.keep_recent,
        opts.retain_tokens,
        opts.estimate_opts,
    )?;
    let protected_skills = if opts.preserve_active_skills && opts.compaction_level < 2 {
        protected_skill_fold_indices(&messages[..=cutoff_idx], MAX_PRESERVED_SKILL_BYTES)
    } else {
        std::collections::HashSet::new()
    };
    let schema_error_ids = collect_schema_error_call_ids(&messages[..=cutoff_idx]);
    let mut last_folded: Option<usize> = None;
    let mut artifacts = Vec::new();
    for (idx, msg) in messages[..=cutoff_idx].iter_mut().enumerate() {
        match msg {
            Message::ToolResult(tr) => {
                if protected_skills.contains(&idx) {
                    continue;
                }
                let (before_bytes, before_tokens) =
                    tool_result_len_and_tokens(tr, opts.estimate_opts);
                if let Some(maybe_art) = fold_tool_result_with_artifact(
                    tr,
                    opts.min_fold_bytes,
                    opts.preview_bytes,
                    opts.emit_artifact_pointers,
                    opts.preserve_active_skills,
                ) {
                    if let Some(mut art) = maybe_art {
                        art.message_idx = idx;
                        artifacts.push(art);
                    }
                    let (after_bytes, after_tokens) =
                        tool_result_len_and_tokens(tr, opts.estimate_opts);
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
            Message::Assistant(asst) if assistant_has_foldable_payload(asst, &schema_error_ids) => {
                let (before_bytes, before_tokens) =
                    assistant_len_and_tokens_with_options(asst, opts.estimate_opts);
                if fold_old_assistant_in_place(asst, &schema_error_ids) {
                    let (after_bytes, after_tokens) =
                        assistant_len_and_tokens_with_options(asst, opts.estimate_opts);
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
    last_folded.map(|_| PruneOutcome {
        cutoff_idx,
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
    skill_aware_stub: bool,
) -> Option<(Vec<UserContent>, Option<FoldedArtifact>)> {
    if tr.content.is_empty() {
        return None;
    }
    let orig_bytes = user_content_bytes(&tr.content);
    if orig_bytes < min_fold_bytes {
        return None;
    }
    let already_folded = matches!(
        tr.content.first(),
        Some(UserContent::Text { text })
            if text.starts_with("[pruned old tool_result for ")
                || text.starts_with("[folded skill \"")
    );
    if already_folded {
        return None;
    }
    if skill_aware_stub {
        if let Some(receipt) = tr.skill.as_ref() {
            let short_sha = short_sha_prefix(&receipt.content_sha256);
            let stub = format!(
                "[folded skill \"{}\" ({}, sha256={short_sha}, {orig_bytes}B): call skill(action=\"load\", name=\"{}\") if you still need its full instructions]",
                receipt.name, receipt.skill_id, receipt.skill_id
            );
            return Some((vec![UserContent::text(stub)], None));
        }
    }
    if let [UserContent::Text { text }] = &tr.content[..] {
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

fn assistant_has_foldable_payload(
    asst: &AssistantMessage,
    schema_error_ids: &std::collections::HashSet<String>,
) -> bool {
    asst.content.iter().any(|block| match block {
        ContentBlock::Thinking {
            thinking,
            signature: None,
            ..
        } => !thinking.is_empty(),
        ContentBlock::ToolCall {
            id,
            raw_arguments,
            arguments,
            parse_error,
            ..
        } => {
            if (parse_error.is_some() || schema_error_ids.contains(id.as_str()))
                && raw_arguments != DETOXED_TOOL_CALL_RAW_ARGS
            {
                return true;
            }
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
fn fold_old_assistant_in_place(
    asst: &mut AssistantMessage,
    schema_error_ids: &std::collections::HashSet<String>,
) -> bool {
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
                id,
                arguments,
                raw_arguments,
                parse_error,
                ..
            } => {
                if (parse_error.is_some() || schema_error_ids.contains(id.as_str()))
                    && raw_arguments != DETOXED_TOOL_CALL_RAW_ARGS
                {
                    *arguments = serde_json::json!({ "_invalid_args_omitted": true });
                    *raw_arguments = DETOXED_TOOL_CALL_RAW_ARGS.to_string();
                    *parse_error = None;
                    modified = true;
                    continue;
                }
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
/// giant or poisoned schema-error `ToolCall` payloads on the fly so callers never allocate
/// throwaway multi-KB copies and frozen `..pruned_until` prefixes remain byte-identical across turns.
pub(crate) fn clone_with_fold(
    msg: &Message,
    min_fold_bytes: usize,
    preview_bytes: usize,
    emit_artifact_pointers: bool,
    skill_aware_stub: bool,
    schema_error_ids: &std::collections::HashSet<String>,
) -> Message {
    match msg {
        Message::ToolResult(tr) => {
            if let Some((folded, _)) = try_fold_tool_result_content(
                tr,
                min_fold_bytes,
                preview_bytes,
                emit_artifact_pointers,
                false,
                skill_aware_stub,
            ) {
                let mut cloned = ToolResultMessage::new(
                    tr.tool_call_id.clone(),
                    tr.tool_name.clone(),
                    folded,
                    tr.is_error,
                    tr.timestamp,
                )
                .with_context_blocks(tr.context_blocks.clone());
                cloned.check = tr.check;
                cloned.skill = tr.skill.clone();
                return Message::ToolResult(cloned);
            }
            msg.clone()
        }
        Message::Assistant(asst) if assistant_has_foldable_payload(asst, schema_error_ids) => {
            let mut cloned = asst.clone();
            let _ = fold_old_assistant_in_place(&mut cloned, schema_error_ids);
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
    skill_aware_stub: bool,
) -> Option<Option<FoldedArtifact>> {
    if let Some((folded, art)) = try_fold_tool_result_content(
        tr,
        min_fold_bytes,
        preview_bytes,
        emit_artifact_pointers,
        emit_artifact_pointers,
        skill_aware_stub,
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
    let tool_cap = if is_tail_heavy_tool(tool_name) || preview_bytes > 320 {
        preview_bytes
    } else {
        preview_bytes.min(160)
    };
    let effective_preview = tool_cap.min((orig_bytes / 2).max(64));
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
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn find_safe_compaction_cut(
    messages: &[Message],
    keep_recent_messages: usize,
    allow_short_cut: bool,
    min_cut: usize,
) -> Option<usize> {
    find_safe_compaction_cut_with_budget(
        messages,
        keep_recent_messages,
        0,
        allow_short_cut,
        min_cut,
        EstimateOptions::default(),
    )
}

/// Token-budgeted atomic exchange cut finder: preserves both at least `keep_recent_messages` AND
/// approximately `retain_tokens` verbatim at the tail while snapping strictly to balanced group
/// boundaries (`Assistant(ToolCall)` + its `ToolResult`s stay together).
pub(crate) fn find_safe_compaction_cut_with_budget(
    messages: &[Message],
    keep_recent_messages: usize,
    retain_tokens: usize,
    allow_short_cut: bool,
    min_cut: usize,
    estimate_opts: EstimateOptions,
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

    let count_target = messages.len().saturating_sub(keep_recent_messages);
    let budget_target = if retain_tokens > 0 {
        let mut acc = 0usize;
        let mut keep_from = messages.len();
        for (idx, msg) in messages.iter().enumerate().rev() {
            let (_, toks) = message_len_and_tokens_with_options(msg, estimate_opts);
            acc = acc.saturating_add(toks);
            keep_from = idx;
            if acc >= retain_tokens {
                break;
            }
        }
        keep_from
    } else {
        count_target
    };
    let target_start = count_target.min(budget_target);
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

pub(crate) use crate::digest::{deterministic_prefix_digest, render_messages_for_summary};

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

pub(crate) fn latest_real_user(messages: &[Message]) -> Option<usize> {
    messages.iter().rposition(|m| {
        matches!(
            m,
            Message::User {
                synthetic: false,
                ..
            }
        )
    })
}

pub(crate) fn shrink_extreme_messages(messages: &mut [Message], max_block_bytes: usize) {
    let drop_images = max_block_bytes <= 512;
    let protected = latest_real_user(messages);
    for (index, msg) in messages.iter_mut().enumerate() {
        match msg {
            Message::User { content, .. } => {
                for item in content {
                    match item {
                        UserContent::Text { text } => {
                            if Some(index) != protected {
                                truncate_text_for_overflow(text, max_block_bytes);
                            }
                        }
                        UserContent::Image(_) if drop_images => {
                            *item = UserContent::text("[image omitted due to context overflow]");
                        }
                        UserContent::Image(_) => {}
                    }
                }
            }
            Message::ToolResult(tr) => {
                if fold_tool_result_with_artifact(
                    tr,
                    (max_block_bytes / 4).max(32),
                    128,
                    false,
                    false,
                )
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
