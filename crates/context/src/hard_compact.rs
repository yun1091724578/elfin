//! Stage 2/3 hard compaction (Cache-Safe LLM/deterministic summarization, cumulative file-ops
//! tracking, strict shrink verification, and extreme overflow shrink) separated from Stage 0/1
//! synchronous projection so checkpoint folding and overflow recovery stay modular and KV-cache
//! aligned with `build_working_and_scan`.

use crate::artifacts::{persist_folded_artifacts_best_effort, strip_failed_artifact_pointers};
use crate::config::ContextPolicyConfig;
use crate::error::ContextResult;
use crate::estimate::{
    calibrate_token_count, measure_messages_with_options, message_len_and_tokens_with_options,
    message_timestamp, EstimateOptions, HistoryScan,
};
use crate::file_ops::{append_file_tracking_sections, TrackedFileOps};
use crate::prune::{
    clone_with_fold, collect_schema_error_call_ids, deterministic_prefix_digest,
    effective_prune_preview_bytes, format_checkpoint_message, prune_old_tool_results,
    shrink_extreme_messages, FoldedArtifact, PruneOptions,
};
use crate::skill_ops::{
    append_active_skills_section, protected_skill_fold_indices, MAX_PRESERVED_SKILL_BYTES,
};
use crate::summarizer::{ContextSummarizer, SummarizeRequest};
use corin::core::{CancelToken, Ctx};
use elfin_ir::{
    CompactionCheckpoint, CompactionDecision, CompactionStage, CompactionThresholds,
    ContextWireProfile, Message, SkillLoadReceipt, ToolDefinition, Usage,
};

/// Minimum replaced-prefix size before enforcing the strict-shrink gate (`cp_tokens < prefix_tokens`).
/// Prevents anti-shrinking checkpoints on real conversations while keeping tiny synthetic unit-test
/// fixtures with mock summarizers predictable.
const STRICT_SHRINK_MIN_PREFIX_TOKENS: usize = 1_024;

pub(crate) struct HardCompactPlan {
    /// Exact pre-Stage-1 live prefix (`[optional <context_summary>, ..cut_idx]`) matching what the
    /// preceding turn sent on the wire so Cache-Safe Fork preserves provider KV-cache alignment and
    /// summarizes unpruned tool outputs.
    pub(crate) live_prefix: Vec<Message>,
    /// Retry-only summary of a completed exchange after the first user message.
    pub(crate) exchange_only: bool,
    pub(crate) auth_tail: Vec<Message>,
    pub(crate) new_covered_until: usize,
    pub(crate) existing_pruned_until: usize,
    pub(crate) new_pruned_until: usize,
    pub(crate) prior_frozen_fold_min_bytes: usize,
    pub(crate) frozen_fold_min_bytes: usize,
    pub(crate) prior_preserved_skills_frozen: bool,
    /// Protected skill indices inside `auth_tail[..untouched_fold_count]` pre-computed from the
    /// full `[base_offset..existing_pruned_until]` range so strict-shrink fallback matches Stage 0
    /// byte-for-byte without splitting deduplication or budgets across `new_covered_until`.
    pub(crate) prior_protected_tail: std::collections::HashSet<usize>,
    pub(crate) orig_bytes: usize,
    pub(crate) tokens_before: usize,
    pub(crate) orig_heuristic_tokens: usize,
    pub(crate) overhead_tokens: usize,
    pub(crate) hard_tokens: usize,
    pub(crate) thresholds: CompactionThresholds,
    pub(crate) compaction_level: u32,
    pub(crate) pending_artifacts: Vec<FoldedArtifact>,
    pub(crate) estimate_opts: EstimateOptions,
    pub(crate) file_ops: TrackedFileOps,
    pub(crate) active_skills: Vec<SkillLoadReceipt>,
}

pub(crate) struct HardCompactEnv<'a> {
    pub(crate) session_id: &'a str,
    pub(crate) run_id: &'a str,
    pub(crate) model_alias: Option<&'a str>,
    pub(crate) model_max_output_tokens: Option<u32>,
    pub(crate) model_reasoning: bool,
    pub(crate) summarizer_model: Option<&'a str>,
    pub(crate) live_system_prompt: Option<&'a str>,
    pub(crate) live_tools: &'a [ToolDefinition],
    pub(crate) live_wire_profile: Option<&'a ContextWireProfile>,
    pub(crate) ctx: &'a Ctx,
    pub(crate) cancel: &'a CancelToken,
    pub(crate) emit_artifact_pointers: bool,
    pub(crate) preserve_checkpoint: bool,
}

pub(crate) async fn finish_hard_compact(
    cfg: &ContextPolicyConfig,
    summarizer: Option<&dyn ContextSummarizer>,
    plan: HardCompactPlan,
    env: HardCompactEnv<'_>,
) -> ContextResult<(
    Vec<Message>,
    Option<CompactionCheckpoint>,
    CompactionDecision,
    Option<Usage>,
)> {
    let HardCompactPlan {
        live_prefix,
        exchange_only,
        auth_tail,
        new_covered_until,
        existing_pruned_until,
        new_pruned_until,
        prior_frozen_fold_min_bytes,
        frozen_fold_min_bytes,
        prior_preserved_skills_frozen,
        prior_protected_tail,
        orig_bytes,
        tokens_before,
        orig_heuristic_tokens,
        overhead_tokens,
        hard_tokens,
        thresholds,
        compaction_level,
        mut pending_artifacts,
        estimate_opts,
        file_ops,
        active_skills,
    } = plan;
    let prefix = live_prefix.as_slice();
    let prefix_tokens = measure_messages_with_options(prefix, estimate_opts).tokens;
    let (raw_summary, summarizer_usage, mut summarizer_degraded) = match summarizer {
        Some(_) if env.cancel.is_cancelled() => {
            return Err(crate::error::ContextError::cancelled(
                "compaction summarizer cancelled",
            ));
        }
        Some(s) => {
            match s
                .summarize_with_usage(SummarizeRequest {
                    session_id: env.session_id,
                    run_id: env.run_id,
                    model_alias: env.model_alias,
                    model_max_output_tokens: env.model_max_output_tokens,
                    model_reasoning: env.model_reasoning,
                    summarizer_model: env.summarizer_model,
                    live_system_prompt: env.live_system_prompt,
                    live_tools: env.live_tools,
                    compaction_level,
                    strip_images: estimate_opts.strip_images,
                    strip_reasoning: estimate_opts.strip_reasoning,
                    live_wire_profile: env.live_wire_profile,
                    messages: prefix,
                    ctx: env.ctx,
                    cancel: env.cancel,
                })
                .await
            {
                Ok(out) if !out.text.trim().is_empty() => (out.text, out.usage, false),
                Ok(out) => (deterministic_prefix_digest(prefix), out.usage, true),
                Err(e) if e.kind == crate::error::ContextErrorKind::Cancelled => return Err(e),
                Err(e) => (deterministic_prefix_digest(prefix), e.usage, true),
            }
        }
        None => (deterministic_prefix_digest(prefix), None, false),
    };
    // None means no summary was attempted. For a controlled call preserve the
    // empty subtotal of an unmetered attempt; Engine treats it as unknown.
    let summarizer_usage = if summarizer.is_some()
        && env
            .live_wire_profile
            .is_some_and(|p| p.single_summary_request)
    {
        Some(summarizer_usage.unwrap_or_default())
    } else {
        summarizer_usage
    };
    let summary_with_files = append_file_tracking_sections(&raw_summary, &file_ops);
    let summary_text = if cfg.preserve_active_skills {
        append_active_skills_section(&summary_with_files, &active_skills)
    } else {
        summary_with_files
    };
    if exchange_only {
        let mut messages = auth_tail;
        messages.push(Message::synthetic_user_text(
            format!("<tool_exchange_summary>\n{summary_text}\n</tool_exchange_summary>"),
            0,
        ));
        let mut measured = measure_messages_with_options(&messages, estimate_opts);
        if measured.bytes >= orig_bytes {
            messages.pop();
            messages.extend(live_prefix);
            shrink_extreme_messages(
                &mut messages,
                initial_overflow_step_budget(compaction_level),
            );
            measured = measure_messages_with_options(&messages, estimate_opts);
        }
        let heuristic = measured.tokens.saturating_add(overhead_tokens);
        return Ok((
            messages,
            None,
            CompactionDecision {
                stage: if measured.bytes < orig_bytes {
                    CompactionStage::OverflowShrink
                } else {
                    CompactionStage::None
                },
                cut_at: None,
                tokens_before,
                tokens_after: calibrate_token_count(
                    heuristic,
                    orig_heuristic_tokens,
                    tokens_before,
                ),
                heuristic_tokens_after: heuristic,
                compaction_level,
                summarizer_degraded,
                thresholds: Some(thresholds),
                boundary_deferred: false,
            },
            summarizer_usage,
        ));
    }
    let summary_ts = auth_tail.first().map(message_timestamp).unwrap_or(0);
    // Preserve Stage 1's folding watermark AND effective min_fold_bytes (128B on overflow,
    // window-scaled on tiny <8K windows, pinned threshold when already pruned) so overflow tail
    // pruning never silently reverts to 8 KiB.
    let mut effective_pruned_until = new_pruned_until.max(new_covered_until);
    let tail_fold_min_bytes = frozen_fold_min_bytes;
    let tail_preview_bytes = effective_prune_preview_bytes(tail_fold_min_bytes, 0);
    let tail_preserve_skills = cfg.preserve_active_skills && compaction_level < 2;
    let mut new_cp = CompactionCheckpoint {
        covered_until: new_covered_until,
        pruned_until: effective_pruned_until,
        summary: summary_text,
        created_at_ms: summary_ts,
        folded_min_bytes: (effective_pruned_until > new_covered_until)
            .then_some(tail_fold_min_bytes),
        preserved_skills_frozen: (effective_pruned_until > new_covered_until)
            .then_some(tail_preserve_skills),
    };
    let mut cp_msg = format_checkpoint_message(&new_cp);
    let (mut cp_bytes, mut cp_tokens) = message_len_and_tokens_with_options(&cp_msg, estimate_opts);

    // Strict shrink guard: on real-sized prefixes, never commit a summary checkpoint that is as
    // large as (or larger than) the prefix it replaces; first try deterministic digest fallback,
    // then re-check strict shrinkage so repeated compactions can never grow prompt tokens.
    if prefix_tokens >= STRICT_SHRINK_MIN_PREFIX_TOKENS && cp_tokens >= prefix_tokens {
        let fallback_with_files =
            append_file_tracking_sections(&deterministic_prefix_digest(prefix), &file_ops);
        let fallback_summary = if cfg.preserve_active_skills {
            append_active_skills_section(&fallback_with_files, &active_skills)
        } else {
            fallback_with_files
        };
        let candidate_cp = CompactionCheckpoint {
            summary: fallback_summary,
            ..new_cp.clone()
        };
        let candidate_msg = format_checkpoint_message(&candidate_cp);
        let (cand_bytes, cand_tokens) =
            message_len_and_tokens_with_options(&candidate_msg, estimate_opts);
        if cand_tokens < cp_tokens {
            new_cp = candidate_cp;
            cp_msg = candidate_msg;
            cp_bytes = cand_bytes;
            cp_tokens = cand_tokens;
            summarizer_degraded = true;
        }
    }
    let failed_strict_shrink =
        prefix_tokens >= STRICT_SHRINK_MIN_PREFIX_TOKENS && cp_tokens >= prefix_tokens;
    if failed_strict_shrink && (compaction_level == 0 || env.preserve_checkpoint) {
        // Reconstruct the exact untouched Stage-0 projection so neither tokens nor KV cache
        // regress, while still returning `summarizer_usage` so all billed spend is accounted for.
        let untouched_fold_count = existing_pruned_until
            .saturating_sub(new_covered_until)
            .min(auth_tail.len());
        let untouched_preview = effective_prune_preview_bytes(prior_frozen_fold_min_bytes, 0);
        let untouched_schema_err_ids = if untouched_fold_count > 0 {
            collect_schema_error_call_ids(&auth_tail[..untouched_fold_count])
        } else {
            std::collections::HashSet::new()
        };
        let mut untouched = live_prefix;
        untouched.reserve(auth_tail.len());
        for (idx, msg) in auth_tail.into_iter().enumerate() {
            if idx < untouched_fold_count && !prior_protected_tail.contains(&idx) {
                untouched.push(clone_with_fold(
                    &msg,
                    prior_frozen_fold_min_bytes,
                    untouched_preview,
                    env.emit_artifact_pointers,
                    prior_preserved_skills_frozen,
                    &untouched_schema_err_ids,
                ));
            } else {
                untouched.push(msg);
            }
        }
        return Ok((
            untouched,
            None,
            CompactionDecision {
                stage: CompactionStage::None,
                cut_at: None,
                tokens_before,
                tokens_after: tokens_before,
                heuristic_tokens_after: orig_heuristic_tokens,
                compaction_level,
                summarizer_degraded: true,
                thresholds: Some(thresholds),
                boundary_deferred: false,
            },
            summarizer_usage,
        ));
    }

    let fold_count = effective_pruned_until
        .saturating_sub(new_covered_until)
        .min(auth_tail.len());
    let mut compacted = Vec::with_capacity(1 + auth_tail.len());
    compacted.push(cp_msg);
    let mut tail_scan = HistoryScan::default();
    let tail_protected = if tail_preserve_skills && fold_count > 0 {
        protected_skill_fold_indices(&auth_tail[..fold_count], MAX_PRESERVED_SKILL_BYTES)
    } else {
        std::collections::HashSet::new()
    };
    let tail_schema_err_ids = if fold_count > 0 {
        collect_schema_error_call_ids(&auth_tail[..fold_count])
    } else {
        std::collections::HashSet::new()
    };
    for (idx, msg) in auth_tail.into_iter().enumerate() {
        let out_msg = if idx < fold_count && !tail_protected.contains(&idx) {
            clone_with_fold(
                &msg,
                tail_fold_min_bytes,
                tail_preview_bytes,
                env.emit_artifact_pointers,
                tail_preserve_skills,
                &tail_schema_err_ids,
            )
        } else {
            msg
        };
        let (bytes, tokens) = message_len_and_tokens_with_options(&out_msg, estimate_opts);
        tail_scan.bytes = tail_scan.bytes.saturating_add(bytes);
        tail_scan.tokens = tail_scan.tokens.saturating_add(tokens);
        if matches!(out_msg, Message::ToolResult(_)) {
            tail_scan.tool_results += 1;
        }
        compacted.push(out_msg);
    }
    let mut compacted_bytes = cp_bytes.saturating_add(tail_scan.bytes);
    let mut compacted_heuristic_tokens = cp_tokens
        .saturating_add(tail_scan.tokens)
        .saturating_add(overhead_tokens);
    let mut compacted_tokens = calibrate_token_count(
        compacted_heuristic_tokens,
        orig_heuristic_tokens,
        tokens_before,
    );
    let mut persist_cp = Some(new_cp);
    if compacted_tokens > hard_tokens || compacted_bytes >= orig_bytes {
        let tail_keep_recent = if compaction_level >= 2 { 0 } else { 1 };
        if let Some(pruned) = prune_old_tool_results(
            &mut compacted[1..],
            &mut tail_scan,
            PruneOptions {
                keep_recent: tail_keep_recent,
                retain_tokens: 0,
                min_fold_bytes: tail_fold_min_bytes,
                preview_bytes: tail_preview_bytes,
                emit_artifact_pointers: env.emit_artifact_pointers,
                preserve_active_skills: cfg.preserve_active_skills,
                compaction_level,
                estimate_opts,
            },
        ) {
            pending_artifacts.extend(pruned.artifacts.into_iter().map(|mut art| {
                art.message_idx = new_covered_until.saturating_add(art.message_idx);
                art
            }));
            let candidate_until = new_covered_until.saturating_add(pruned.cutoff_idx + 1);
            effective_pruned_until = effective_pruned_until.max(candidate_until);
            if let Some(cp) = persist_cp.as_mut() {
                cp.pruned_until = effective_pruned_until;
                cp.folded_min_bytes = Some(tail_fold_min_bytes);
                cp.preserved_skills_frozen = Some(tail_preserve_skills);
                compacted[0] = format_checkpoint_message(cp);
            }
            let (cp_bytes_after, cp_tokens_after) =
                message_len_and_tokens_with_options(&compacted[0], estimate_opts);
            compacted_bytes = cp_bytes_after.saturating_add(tail_scan.bytes);
            compacted_heuristic_tokens = cp_tokens_after
                .saturating_add(tail_scan.tokens)
                .saturating_add(overhead_tokens);
            compacted_tokens = calibrate_token_count(
                compacted_heuristic_tokens,
                orig_heuristic_tokens,
                tokens_before,
            );
        }
    }
    let mut stage = CompactionStage::HardCompact;
    let mut cut_at = Some(new_covered_until);
    if compaction_level >= 1
        && !env.preserve_checkpoint
        && (compacted_bytes >= orig_bytes || failed_strict_shrink)
    {
        persist_cp = None;
        let mut step_budget = initial_overflow_step_budget(compaction_level);
        loop {
            shrink_extreme_messages(&mut compacted[1..], step_budget);
            let mut after_scan = measure_messages_with_options(&compacted, estimate_opts);
            if after_scan.bytes >= orig_bytes {
                shrink_extreme_messages(&mut compacted[..1], step_budget);
                after_scan = measure_messages_with_options(&compacted, estimate_opts);
            }
            let after_heuristic = after_scan.tokens.saturating_add(overhead_tokens);
            let after_tokens =
                calibrate_token_count(after_heuristic, orig_heuristic_tokens, tokens_before);
            let made_byte_progress = after_scan.bytes < orig_bytes;
            let made_token_progress = after_tokens < tokens_before;
            if (made_byte_progress && made_token_progress)
                || (step_budget <= 128 && (made_byte_progress || made_token_progress))
            {
                stage = CompactionStage::OverflowShrink;
                cut_at = None;
                compacted_heuristic_tokens = after_heuristic;
                compacted_tokens = after_tokens;
                break;
            }
            if step_budget <= 128 {
                stage = CompactionStage::None;
                cut_at = None;
                compacted_heuristic_tokens = after_heuristic;
                compacted_tokens = after_tokens;
                break;
            }
            step_budget = (step_budget / 2).max(128);
        }
    }
    // Only spill artifacts for messages that remain folded inside the projected tail.
    pending_artifacts.retain(|art| {
        art.message_idx >= new_covered_until && art.message_idx < effective_pruned_until
    });
    let failed = persist_folded_artifacts_best_effort(
        env.ctx,
        env.cancel,
        env.session_id,
        pending_artifacts,
    )
    .await;
    if !failed.ids.is_empty() {
        strip_failed_artifact_pointers(&mut compacted, &failed.ids);
        if let Some(earliest_failed) = failed.earliest_authoritative_idx {
            if let Some(cp) = persist_cp.as_mut() {
                cp.pruned_until = cp.pruned_until.min(earliest_failed).max(cp.covered_until);
            }
        }
    }
    Ok((
        compacted,
        persist_cp,
        CompactionDecision {
            stage,
            cut_at,
            tokens_before,
            tokens_after: compacted_tokens,
            heuristic_tokens_after: compacted_heuristic_tokens,
            compaction_level,
            summarizer_degraded,
            thresholds: Some(thresholds),
            boundary_deferred: false,
        },
        summarizer_usage,
    ))
}

pub(crate) fn initial_overflow_step_budget(compaction_level: u32) -> usize {
    match compaction_level {
        1 => 1024,
        2 => 512,
        3 => 256,
        _ => 128,
    }
}
