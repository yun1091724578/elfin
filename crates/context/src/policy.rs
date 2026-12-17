//! Core [`ContextPolicy`] projection pipeline: KV-cache-friendly [`CompactionCheckpoint`]
//! prefix freezing, deterministic `microCompact`, head+tail summarization, and overflow recovery.

use crate::artifacts::{persist_folded_artifacts_best_effort, strip_failed_artifact_pointers};
use crate::config::{effective_budgets, ContextPolicyConfig};
use crate::error::ContextResult;
use crate::estimate::{
    estimate_text_tokens, measure_messages_with_options, resolve_calibrated_tokens, tools_tokens,
    CalibrationInput, EstimateOptions,
};
use crate::file_ops::collect_file_ops;
use crate::hard_compact::{
    finish_hard_compact, initial_overflow_step_budget, HardCompactEnv, HardCompactPlan,
};
use crate::prune::{
    build_working_and_scan, effective_prune_preview_bytes, estimate_prunable_token_savings,
    find_safe_compaction_cut_with_budget, prune_old_tool_results, shrink_extreme_messages,
    FoldedArtifact, PruneOptions,
};

/// Once Stage 1 `MicroPrune` has folded at least this many tool results since `base_offset` AND
/// the post-prune context STILL exceeds `soft_tokens`, escalate to Stage 2 `HardCompact` so a
/// long-horizon session synthesizes a 6-section `<context_summary>` instead of flying blind on
/// dozens of lobotomized tool stubs while burning KV-cache below `hard_tokens`.
const HARD_COMPACT_PRUNED_TR_ESCALATION: usize = 24;
pub use crate::summarizer::{
    ContextSummarizer, ProviderContextSummarizer, SummarizeRequest, SummaryOutput,
    DEFAULT_INCREMENTAL_MERGE_PROMPT, DEFAULT_SUMMARY_PROMPT,
};
use corin::core::{BoxFuture, CancelToken, Ctx};
use elfin_ir::{
    CompactionCheckpoint, CompactionDecision, CompactionStage, Context, ContextPrepareRequest,
    ContextWireProfile, Message, ToolChoice, ToolDefinition, UsageCheckpoint, SESSION_SERVICE_KEY,
};
use std::sync::Arc;

pub use elfin_contracts::context::ContextView;
pub use elfin_ir::ContextPrepareResponse as PreparedContext;

/// Decision trait controlling how authoritative session history is projected into the per-turn
/// [`Context`] and how `ContextLengthExceeded` overflows are recovered.
pub trait ContextPolicy: Send + Sync {
    fn prepare_context(&self, view: ContextView<'_>) -> BoxFuture<ContextResult<PreparedContext>>;

    fn on_context_overflow(
        &self,
        view: ContextView<'_>,
        attempt: u32,
    ) -> BoxFuture<ContextResult<Option<PreparedContext>>> {
        let _ = (view, attempt);
        Box::pin(async { Ok(None) })
    }

    /// Explicit compaction (e.g. `/compact`): forces checkpoint compaction and preserves the
    /// generated checkpoint rather than discarding it into destructive ephemeral `OverflowShrink`.
    fn compact_context(
        &self,
        view: ContextView<'_>,
    ) -> BoxFuture<ContextResult<Option<PreparedContext>>> {
        self.on_context_overflow(view, 1)
    }
}

/// Production two-stage KV-cache-friendly context policy.
#[derive(Clone, Default)]
pub struct DefaultContextPolicy {
    config: ContextPolicyConfig,
    summarizer: Option<Arc<dyn ContextSummarizer>>,
}

impl DefaultContextPolicy {
    pub fn new(config: ContextPolicyConfig) -> Self {
        Self {
            config,
            summarizer: None,
        }
    }

    pub fn with_summarizer(mut self, summarizer: Arc<dyn ContextSummarizer>) -> Self {
        self.summarizer = Some(summarizer);
        self
    }

    pub fn config(&self) -> &ContextPolicyConfig {
        &self.config
    }

    fn finish_projection(
        &self,
        sync_res: SyncProjectionOutcome,
        envelope: ProjectionEnvelope,
        ctx: &Ctx,
        cancel: &CancelToken,
        emit_artifact_pointers: bool,
    ) -> BoxFuture<ContextResult<PreparedContext>> {
        match sync_res {
            SyncProjectionOutcome::Ready(projection) => {
                let (projected, new_checkpoint, decision, artifacts, prior_pruned_until) =
                    match projection {
                        SyncProjected::Verbatim(decision) => {
                            (envelope.verbatim_messages, None, decision, Vec::new(), 0)
                        }
                        SyncProjected::Owned(msgs, cp, decision, arts, prior_pruned) => {
                            (msgs, cp, decision, arts, prior_pruned)
                        }
                    };
                let prepared = PreparedContext {
                    context: Context {
                        system_prompt: envelope.system_prompt,
                        messages: projected,
                        tools: envelope.tools,
                        tool_choice: envelope.tool_choice,
                    },
                    new_checkpoint,
                    decision,
                    summarizer_usage: None,
                };
                if artifacts.is_empty() {
                    Box::pin(std::future::ready(Ok(prepared)))
                } else {
                    let ctx = ctx.clone();
                    let cancel = cancel.clone();
                    let session_id = envelope.session_id;
                    Box::pin(async move {
                        let mut prepared = prepared;
                        let failed = persist_folded_artifacts_best_effort(
                            &ctx,
                            &cancel,
                            &session_id,
                            artifacts,
                        )
                        .await;
                        if !failed.ids.is_empty() {
                            strip_failed_artifact_pointers(
                                &mut prepared.context.messages,
                                &failed.ids,
                            );
                            if let Some(earliest_failed) = failed.earliest_authoritative_idx {
                                if let Some(cp) = prepared.new_checkpoint.as_mut() {
                                    cp.pruned_until = cp.pruned_until.min(earliest_failed);
                                    if cp.pruned_until <= prior_pruned_until {
                                        prepared.new_checkpoint = None;
                                    }
                                }
                            }
                        }
                        Ok(prepared)
                    })
                }
            }
            SyncProjectionOutcome::NeedsHardCompact(plan) => {
                let cfg = self.config.clone();
                let summarizer = self.summarizer.clone();
                let ctx = ctx.clone();
                let cancel = cancel.clone();
                Box::pin(async move {
                    let (projected, new_checkpoint, decision, summarizer_usage) =
                        finish_hard_compact(
                            &cfg,
                            summarizer.as_deref(),
                            *plan,
                            HardCompactEnv {
                                session_id: &envelope.session_id,
                                run_id: &envelope.run_id,
                                model_alias: envelope.model_alias.as_deref(),
                                model_max_output_tokens: envelope.model_max_output_tokens,
                                model_reasoning: envelope.model_reasoning,
                                summarizer_model: envelope.summarizer_model.as_deref(),
                                live_system_prompt: envelope.system_prompt.as_deref(),
                                live_tools: &envelope.tools,
                                live_wire_profile: envelope.live_wire_profile.as_ref(),
                                ctx: &ctx,
                                cancel: &cancel,
                                emit_artifact_pointers,
                                preserve_checkpoint: envelope.preserve_checkpoint,
                            },
                        )
                        .await?;
                    Ok(PreparedContext {
                        context: Context {
                            system_prompt: envelope.system_prompt,
                            messages: projected,
                            tools: envelope.tools,
                            tool_choice: envelope.tool_choice,
                        },
                        new_checkpoint,
                        decision,
                        summarizer_usage,
                    })
                })
            }
        }
    }

    fn run_projection(
        &self,
        view: ContextView<'_>,
        compaction_level: u32,
        preserve_checkpoint: bool,
    ) -> BoxFuture<ContextResult<PreparedContext>> {
        let emit_artifact_pointers = view.ctx.get(SESSION_SERVICE_KEY).is_some();
        let estimate_opts = EstimateOptions {
            strip_images: view.strip_images,
            strip_reasoning: view.strip_reasoning,
        };
        let sync_res = sync_project_stage0_and_1(
            &self.config,
            SyncProjectInput {
                system_prompt: view.system_prompt,
                authoritative_messages: view.messages,
                checkpoint: view.compaction_checkpoint,
                tools: view.tools,
                compaction_level,
                model_context_window: view.model_context_window,
                model_max_output_tokens: view.model_max_output_tokens,
                usage_checkpoint: view.usage_checkpoint,
                model_alias: view.model_alias,
                emit_artifact_pointers,
                preserve_checkpoint,
                estimate_opts,
            },
        );
        let verbatim_messages = if matches!(
            sync_res,
            SyncProjectionOutcome::Ready(SyncProjected::Verbatim(_))
        ) {
            view.messages.to_vec()
        } else {
            Vec::new()
        };
        self.finish_projection(
            sync_res,
            ProjectionEnvelope {
                session_id: view.session_id.to_string(),
                run_id: view.run_id.to_string(),
                model_alias: view.model_alias.map(str::to_string),
                model_max_output_tokens: view.model_max_output_tokens,
                model_reasoning: view.model_reasoning,
                summarizer_model: view.summarizer_model.map(str::to_string),
                system_prompt: view.system_prompt.map(str::to_string),
                tools: view.tools.to_vec(),
                tool_choice: view.tool_choice.cloned(),
                live_wire_profile: view.live_wire_profile.cloned(),
                verbatim_messages,
                preserve_checkpoint,
            },
            view.ctx,
            view.cancel,
            emit_artifact_pointers,
        )
    }

    /// Owned-request fast path for [`crate::ContextService`]: moves `req.messages` and
    /// `req.tools` directly without cloning when Verbatim or Stage 0/1 resolves synchronously.
    pub(crate) fn prepare_owned(
        &self,
        req: ContextPrepareRequest,
        compaction_level: u32,
        plugin_ctx: &Ctx,
        cancel: &CancelToken,
    ) -> BoxFuture<ContextResult<PreparedContext>> {
        self.prepare_owned_with_mode(req, compaction_level, false, plugin_ctx, cancel)
    }

    fn prepare_owned_with_mode(
        &self,
        req: ContextPrepareRequest,
        compaction_level: u32,
        preserve_checkpoint: bool,
        plugin_ctx: &Ctx,
        cancel: &CancelToken,
    ) -> BoxFuture<ContextResult<PreparedContext>> {
        let emit_artifact_pointers = plugin_ctx.get(SESSION_SERVICE_KEY).is_some();
        let estimate_opts = EstimateOptions {
            strip_images: req.strip_images,
            strip_reasoning: req.strip_reasoning,
        };
        let sync_res = sync_project_stage0_and_1(
            &self.config,
            SyncProjectInput {
                system_prompt: req.system_prompt.as_deref(),
                authoritative_messages: &req.messages,
                checkpoint: req.compaction_checkpoint.as_ref(),
                tools: &req.tools,
                compaction_level,
                model_context_window: req.model_context_window,
                model_max_output_tokens: req.model_max_output_tokens,
                usage_checkpoint: req.usage_checkpoint.as_ref(),
                model_alias: req.model_alias.as_deref(),
                emit_artifact_pointers,
                preserve_checkpoint,
                estimate_opts,
            },
        );
        self.finish_projection(
            sync_res,
            ProjectionEnvelope {
                session_id: req.session_id,
                run_id: req.run_id,
                model_alias: req.model_alias,
                model_max_output_tokens: req.model_max_output_tokens,
                model_reasoning: req.model_reasoning,
                summarizer_model: req.summarizer_model,
                system_prompt: req.system_prompt,
                tools: req.tools,
                tool_choice: req.tool_choice,
                live_wire_profile: req.live_wire_profile,
                verbatim_messages: req.messages,
                preserve_checkpoint,
            },
            plugin_ctx,
            cancel,
            emit_artifact_pointers,
        )
    }

    pub(crate) fn on_overflow_owned(
        &self,
        req: ContextPrepareRequest,
        attempt: u32,
        plugin_ctx: &Ctx,
        cancel: &CancelToken,
    ) -> BoxFuture<ContextResult<Option<PreparedContext>>> {
        if attempt > self.config.max_overflow_retries {
            return Box::pin(std::future::ready(Ok(None)));
        }
        let escalated = req.compaction_level.saturating_add(attempt);
        let fut = self.prepare_owned_with_mode(req, escalated, false, plugin_ctx, cancel);
        Box::pin(async move {
            let prepared = fut.await?;
            if prepared.decision.stage == CompactionStage::None && prepared.new_checkpoint.is_none()
            {
                return Ok(None);
            }
            Ok(Some(prepared))
        })
    }

    pub(crate) fn compact_owned(
        &self,
        req: ContextPrepareRequest,
        plugin_ctx: &Ctx,
        cancel: &CancelToken,
    ) -> BoxFuture<ContextResult<Option<PreparedContext>>> {
        let level = req.compaction_level.max(1);
        let fut = self.prepare_owned_with_mode(req, level, true, plugin_ctx, cancel);
        Box::pin(async move { fut.await.map(Some) })
    }
}

impl ContextPolicy for DefaultContextPolicy {
    fn prepare_context(&self, view: ContextView<'_>) -> BoxFuture<ContextResult<PreparedContext>> {
        let level = view.compaction_level;
        self.run_projection(view, level, false)
    }

    fn on_context_overflow(
        &self,
        view: ContextView<'_>,
        attempt: u32,
    ) -> BoxFuture<ContextResult<Option<PreparedContext>>> {
        if attempt > self.config.max_overflow_retries {
            return Box::pin(async { Ok(None) });
        }
        let escalated = view.compaction_level.saturating_add(attempt);
        let fut = self.run_projection(view, escalated, false);
        Box::pin(async move {
            let prepared = fut.await?;
            if prepared.decision.stage == CompactionStage::None && prepared.new_checkpoint.is_none()
            {
                return Ok(None);
            }
            Ok(Some(prepared))
        })
    }

    fn compact_context(
        &self,
        view: ContextView<'_>,
    ) -> BoxFuture<ContextResult<Option<PreparedContext>>> {
        let level = view.compaction_level.max(1);
        let fut = self.run_projection(view, level, true);
        Box::pin(async move { fut.await.map(Some) })
    }
}

struct ProjectionEnvelope {
    session_id: String,
    run_id: String,
    model_alias: Option<String>,
    model_max_output_tokens: Option<u32>,
    model_reasoning: bool,
    summarizer_model: Option<String>,
    system_prompt: Option<String>,
    tools: Vec<ToolDefinition>,
    tool_choice: Option<ToolChoice>,
    live_wire_profile: Option<ContextWireProfile>,
    verbatim_messages: Vec<Message>,
    preserve_checkpoint: bool,
}

struct SyncProjectInput<'a> {
    system_prompt: Option<&'a str>,
    authoritative_messages: &'a [Message],
    checkpoint: Option<&'a CompactionCheckpoint>,
    tools: &'a [ToolDefinition],
    compaction_level: u32,
    model_context_window: Option<u32>,
    model_max_output_tokens: Option<u32>,
    usage_checkpoint: Option<&'a UsageCheckpoint>,
    model_alias: Option<&'a str>,
    emit_artifact_pointers: bool,
    preserve_checkpoint: bool,
    estimate_opts: EstimateOptions,
}

enum SyncProjected {
    Verbatim(CompactionDecision),
    Owned(
        Vec<Message>,
        Option<CompactionCheckpoint>,
        CompactionDecision,
        Vec<FoldedArtifact>,
        usize,
    ),
}

enum SyncProjectionOutcome {
    Ready(SyncProjected),
    NeedsHardCompact(Box<HardCompactPlan>),
}

fn sync_project_stage0_and_1(
    cfg: &ContextPolicyConfig,
    input: SyncProjectInput<'_>,
) -> SyncProjectionOutcome {
    let SyncProjectInput {
        system_prompt,
        authoritative_messages,
        checkpoint,
        tools,
        compaction_level,
        model_context_window,
        model_max_output_tokens,
        usage_checkpoint,
        model_alias,
        emit_artifact_pointers,
        preserve_checkpoint,
        estimate_opts,
    } = input;

    // 0. Build the working view starting from any valid persisted summary checkpoint so earlier
    //    history stays frozen byte-for-byte without recomputing summaries on every turn.
    let valid_summary_cp = checkpoint.filter(|cp| {
        cp.covered_until > 0
            && cp.covered_until <= authoritative_messages.len()
            && !matches!(
                authoritative_messages.get(cp.covered_until),
                Some(Message::ToolResult(_))
            )
    });
    let base_offset = valid_summary_cp.map_or(0, |cp| cp.covered_until);
    let has_cp_prefix = valid_summary_cp.is_some();
    let existing_pruned_until = checkpoint
        .filter(|cp| cp.pruned_until <= authoritative_messages.len())
        .map_or(0, |cp| cp.pruned_until)
        .max(base_offset);
    let budgets = effective_budgets(cfg, model_context_window, model_max_output_tokens);
    let soft_tokens = budgets.trigger_tokens;
    let satisfied_tokens = budgets.satisfied_tokens;
    let hard_tokens = budgets.hard_tokens;
    let default_min_fold_bytes = budgets.min_fold_bytes;
    // Pin the folding threshold used for already-pruned prefixes so hot-reloading
    // `folded_result_min_bytes` never silently rewrites frozen prefixes and breaks KV-cache.
    let frozen_fold_min_bytes = checkpoint
        .and_then(|cp| cp.folded_min_bytes)
        .filter(|&b| b > 0)
        .unwrap_or(default_min_fold_bytes);
    let retain_tokens = if compaction_level == 0 {
        budgets.retain_tokens
    } else if compaction_level == 1 {
        budgets.retain_tokens / 2
    } else {
        0
    };
    let overhead_tokens = system_prompt
        .map_or(0, estimate_text_tokens)
        .saturating_add(tools_tokens(tools));

    let precomputed =
        if compaction_level == 0 && !has_cp_prefix && existing_pruned_until <= base_offset {
            let measured = measure_messages_with_options(authoritative_messages, estimate_opts);
            let heuristic_total = measured.tokens.saturating_add(overhead_tokens);
            let calibrated = resolve_calibrated_tokens(&CalibrationInput {
                heuristic_total,
                usage_checkpoint,
                covered_until: base_offset,
                pruned_until: existing_pruned_until,
                compaction_level,
                model_alias,
                system_prompt,
                tools,
                authoritative_messages,
                estimate_opts,
            });
            if calibrated <= soft_tokens {
                return SyncProjectionOutcome::Ready(SyncProjected::Verbatim(CompactionDecision {
                    stage: CompactionStage::None,
                    cut_at: None,
                    tokens_before: calibrated,
                    tokens_after: calibrated,
                    heuristic_tokens_after: heuristic_total,
                    compaction_level,
                    summarizer_degraded: false,
                }));
            }
            Some((measured, calibrated))
        } else {
            None
        };

    let (mut working, mut current, tokens_before) = match precomputed {
        Some((measured, calibrated)) => (authoritative_messages.to_vec(), measured, calibrated),
        None => {
            let (working, measured) = build_working_and_scan(
                authoritative_messages,
                valid_summary_cp,
                base_offset,
                existing_pruned_until,
                frozen_fold_min_bytes,
                emit_artifact_pointers,
                estimate_opts,
            );
            let calibrated = resolve_calibrated_tokens(&CalibrationInput {
                heuristic_total: measured.tokens.saturating_add(overhead_tokens),
                usage_checkpoint,
                covered_until: base_offset,
                pruned_until: existing_pruned_until,
                compaction_level,
                model_alias,
                system_prompt,
                tools,
                authoritative_messages,
                estimate_opts,
            });
            (working, measured, calibrated)
        }
    };

    let orig_bytes = current.bytes;
    let initial_heuristic = current.tokens.saturating_add(overhead_tokens);
    let calibrate_tokens = |raw_tokens: usize| -> usize {
        if initial_heuristic > 0 && tokens_before != initial_heuristic {
            let scaled = (raw_tokens as u128).saturating_mul(tokens_before as u128)
                / (initial_heuristic as u128);
            usize::try_from(scaled).unwrap_or(usize::MAX)
        } else {
            raw_tokens
        }
    };
    if compaction_level == 0 && tokens_before <= soft_tokens {
        return SyncProjectionOutcome::Ready(SyncProjected::Owned(
            working,
            None,
            CompactionDecision {
                stage: CompactionStage::None,
                cut_at: None,
                tokens_before,
                tokens_after: tokens_before,
                heuristic_tokens_after: initial_heuristic,
                compaction_level,
                summarizer_degraded: false,
            },
            Vec::new(),
            existing_pruned_until,
        ));
    }

    // Stage 1: Deterministic pruning (`microCompact`) of older ToolResults, preserving 1:1 pairing.
    let tr_count = current.tool_results;
    let keep_recent_tr = match compaction_level {
        0 => cfg.keep_recent_tool_results,
        1 => usize::from(tr_count > 1),
        _ => 0,
    };
    let min_fold_bytes = if compaction_level >= 1 {
        default_min_fold_bytes.min(128)
    } else if existing_pruned_until > base_offset {
        frozen_fold_min_bytes
    } else {
        default_min_fold_bytes
    };
    let preview_bytes = effective_prune_preview_bytes(min_fold_bytes, compaction_level);
    let mut new_pruned_until = existing_pruned_until;
    let mut did_prune = false;
    let mut pending_artifacts = Vec::new();

    // Hysteresis / batch-advance gate: once a pruned prefix is already established and we are
    // still safely below `hard_tokens`, defer advancing `pruned_until` until accumulated foldable
    // payloads yield meaningful savings (>= 10% of `soft_tokens`, capped at 16k tokens). This
    // prevents per-turn prefix rewrites that thrash provider KV-Cache near `soft_tokens`
    // (especially on reasoning models producing 2k-3k thinking tokens per turn).
    let should_run_soft_prune = if compaction_level == 0
        && existing_pruned_until > base_offset
        && tokens_before <= hard_tokens
    {
        let min_reclaim_tokens = (soft_tokens / 10).clamp(1, 16_000);
        let reclaimable = estimate_prunable_token_savings(
            &working,
            tr_count,
            PruneOptions {
                keep_recent: keep_recent_tr,
                retain_tokens,
                min_fold_bytes,
                preview_bytes,
                emit_artifact_pointers,
                estimate_opts,
            },
        );
        reclaimable >= min_reclaim_tokens
    } else {
        true
    };

    let apply_prune = |pruned: crate::prune::PruneOutcome,
                       did_prune: &mut bool,
                       pending_artifacts: &mut Vec<FoldedArtifact>,
                       new_pruned_until: &mut usize| {
        *did_prune = true;
        pending_artifacts.extend(pruned.artifacts.into_iter().map(|mut art| {
            art.message_idx = base_offset + art.message_idx - usize::from(has_cp_prefix);
            art
        }));
        let candidate_until = base_offset + pruned.last_folded_idx + 1 - usize::from(has_cp_prefix);
        *new_pruned_until =
            (*new_pruned_until).max(candidate_until.min(authoritative_messages.len()));
    };

    if should_run_soft_prune {
        if let Some(pruned) = prune_old_tool_results(
            &mut working,
            &mut current,
            PruneOptions {
                keep_recent: keep_recent_tr,
                retain_tokens,
                min_fold_bytes,
                preview_bytes,
                emit_artifact_pointers,
                estimate_opts,
            },
        ) {
            apply_prune(
                pruned,
                &mut did_prune,
                &mut pending_artifacts,
                &mut new_pruned_until,
            );
        }
    }

    let make_prune_ready = |working: Vec<Message>,
                            did_prune: bool,
                            target_pruned_until: usize,
                            tokens_after: usize,
                            heuristic_tokens_after: usize,
                            pending_artifacts: Vec<FoldedArtifact>| {
        let cp =
            (compaction_level == 0 && target_pruned_until > existing_pruned_until).then(|| {
                CompactionCheckpoint {
                    covered_until: base_offset,
                    pruned_until: target_pruned_until,
                    summary: valid_summary_cp.map_or_else(String::new, |cp| cp.summary.clone()),
                    created_at_ms: valid_summary_cp.map_or(0, |cp| cp.created_at_ms),
                    folded_min_bytes: Some(min_fold_bytes),
                }
            });
        let stage = if did_prune {
            CompactionStage::MicroPrune
        } else {
            CompactionStage::None
        };
        SyncProjectionOutcome::Ready(SyncProjected::Owned(
            working,
            cp,
            CompactionDecision {
                stage,
                cut_at: did_prune.then_some(target_pruned_until),
                tokens_before,
                tokens_after,
                heuristic_tokens_after,
                compaction_level,
                summarizer_degraded: false,
            },
            pending_artifacts,
            existing_pruned_until,
        ))
    };

    let needs_working_memory_summary = |est_tokens: usize, pruned_until: usize| -> bool {
        est_tokens > soft_tokens
            && authoritative_messages[base_offset..pruned_until.min(authoritative_messages.len())]
                .iter()
                .filter(|m| matches!(m, Message::ToolResult(_)))
                .count()
                >= HARD_COMPACT_PRUNED_TR_ESCALATION
    };

    let prune_satisfied = |est_after: usize, pruned_any: bool| -> bool {
        if est_after <= satisfied_tokens {
            return true;
        }
        // When pruning reclaimed substantial pressure (>= 20% of hard_tokens) and restored at
        // least 10% free runway below hard_tokens (e.g. when a single newest verbatim tool result
        // alone approaches `satisfied_tokens`), accept Stage 1 without burning an LLM summary call.
        pruned_any
            && est_after <= hard_tokens
            && hard_tokens.saturating_sub(est_after) >= (hard_tokens / 10).max(1)
            && tokens_before.saturating_sub(est_after) >= (hard_tokens / 5).max(1)
    };

    let heuristic_after_prune = current.tokens.saturating_add(overhead_tokens);
    let est_after_prune = calibrate_tokens(heuristic_after_prune);
    let escalate_to_summary = needs_working_memory_summary(est_after_prune, new_pruned_until);
    if compaction_level == 0 && prune_satisfied(est_after_prune, did_prune) && !escalate_to_summary
    {
        return make_prune_ready(
            working,
            did_prune,
            new_pruned_until,
            est_after_prune,
            heuristic_after_prune,
            pending_artifacts,
        );
    }

    // Only attempt Stage 1 pass-2 (`keep_recent = 1`) when trying to satisfy pressure WITHOUT
    // escalating to Stage 2 working-memory summary; `retain_tokens` stays enforced so recent
    // verbatim tail context is still protected while older massive outputs outside `retain_tokens`
    // (when total_tool_results <= keep_recent_tr) can fold cleanly for free.
    if compaction_level == 0 && !escalate_to_summary && tr_count > 1 && keep_recent_tr > 1 {
        if let Some(pruned) = prune_old_tool_results(
            &mut working,
            &mut current,
            PruneOptions {
                keep_recent: 1,
                retain_tokens,
                min_fold_bytes,
                preview_bytes,
                emit_artifact_pointers,
                estimate_opts,
            },
        ) {
            apply_prune(
                pruned,
                &mut did_prune,
                &mut pending_artifacts,
                &mut new_pruned_until,
            );
        }
        let heuristic_after_aggressive = current.tokens.saturating_add(overhead_tokens);
        let est_after_aggressive_prune = calibrate_tokens(heuristic_after_aggressive);
        if prune_satisfied(est_after_aggressive_prune, did_prune)
            && !needs_working_memory_summary(est_after_aggressive_prune, new_pruned_until)
        {
            return make_prune_ready(
                working,
                did_prune,
                new_pruned_until,
                est_after_aggressive_prune,
                heuristic_after_aggressive,
                pending_artifacts,
            );
        }
    }

    // Stage 2: Hard compaction advancing the persisted checkpoint at a safe atomic exchange
    // boundary (never splitting Assistant(ToolCall) from ToolResult).
    let keep_tail = match compaction_level {
        0 => cfg.keep_recent_messages.max(2),
        1 => (cfg.keep_recent_messages / 2).max(2),
        _ => 1,
    };
    let min_cut = if has_cp_prefix { 2 } else { 1 };
    let allow_short_cut =
        compaction_level >= 1 || est_after_prune > satisfied_tokens || escalate_to_summary;
    if let Some(cut_idx) = find_safe_compaction_cut_with_budget(
        &working,
        keep_tail,
        retain_tokens,
        allow_short_cut,
        min_cut,
        estimate_opts,
    ) {
        let new_covered_until = if has_cp_prefix {
            base_offset.saturating_add(cut_idx - 1)
        } else {
            cut_idx
        };
        // Reconstruct the exact unmutated Stage-0 prefix when Stage 1 folded `working` in-place
        // before escalating to Stage 2 so Cache-Safe Fork sends byte-identical prefix messages to
        // the preceding live turn (maximizing provider KV-cache hit rate and summary fidelity).
        let live_prefix = if did_prune {
            build_working_and_scan(
                &authoritative_messages[..new_covered_until],
                valid_summary_cp,
                base_offset,
                existing_pruned_until.min(new_covered_until),
                frozen_fold_min_bytes,
                emit_artifact_pointers,
                estimate_opts,
            )
            .0
        } else {
            working[..cut_idx].to_vec()
        };
        let auth_tail = authoritative_messages[new_covered_until..].to_vec();
        let file_ops = collect_file_ops(&authoritative_messages[..new_covered_until]);
        return SyncProjectionOutcome::NeedsHardCompact(Box::new(HardCompactPlan {
            live_prefix,
            auth_tail,
            new_covered_until,
            existing_pruned_until,
            new_pruned_until,
            prior_frozen_fold_min_bytes: frozen_fold_min_bytes,
            frozen_fold_min_bytes: min_fold_bytes,
            orig_bytes,
            tokens_before,
            orig_heuristic_tokens: initial_heuristic,
            overhead_tokens,
            hard_tokens,
            compaction_level,
            pending_artifacts,
            estimate_opts,
            file_ops,
        }));
    }

    // Stage 3 (extreme fallback on overflow when a single huge exchange didn't shrink):
    // aggressively trim oversized blocks with progressive step-down so retries strictly shrink.
    let cur_bytes = current.bytes;
    let mut stage = if did_prune {
        CompactionStage::MicroPrune
    } else {
        CompactionStage::None
    };
    let mut cut_at = did_prune.then_some(new_pruned_until);
    if compaction_level >= 1 && !preserve_checkpoint && cur_bytes >= orig_bytes {
        let mut step_budget = initial_overflow_step_budget(compaction_level);
        let before_bytes = cur_bytes;
        let before_tokens = current.tokens;
        loop {
            shrink_extreme_messages(&mut working, step_budget);
            let after_scan = measure_messages_with_options(&working, estimate_opts);
            if after_scan.bytes < before_bytes || after_scan.tokens < before_tokens {
                stage = CompactionStage::OverflowShrink;
                cut_at = None;
                break;
            }
            if step_budget <= 128 {
                // Zero progress even at the most aggressive extreme-overflow budget (e.g.
                // indivisible signed Thinking + ToolCall turn required by Anthropic): leave
                // stage unchanged so overflow retry stops instead of burning futile retries.
                break;
            }
            step_budget = (step_budget / 2).max(128);
        }
    }
    let tokens_after = measure_messages_with_options(&working, estimate_opts)
        .tokens
        .saturating_add(overhead_tokens);
    SyncProjectionOutcome::Ready(SyncProjected::Owned(
        working,
        None,
        CompactionDecision {
            stage,
            cut_at,
            tokens_before,
            tokens_after,
            heuristic_tokens_after: tokens_after,
            compaction_level,
            summarizer_degraded: false,
        },
        pending_artifacts,
        existing_pruned_until,
    ))
}
