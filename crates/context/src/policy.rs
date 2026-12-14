//! Core [`ContextPolicy`] projection pipeline: KV-cache-friendly [`CompactionCheckpoint`]
//! prefix freezing, deterministic `microCompact`, head+tail summarization, and overflow recovery.

use crate::config::{effective_token_thresholds, ContextPolicyConfig};
use crate::error::ContextResult;
use crate::estimate::{
    estimate_text_tokens, measure_messages, message_len_and_tokens, message_timestamp,
    resolve_calibrated_tokens, tools_tokens, CalibrationInput, HistoryScan,
};
use crate::prune::{
    clone_with_fold, deterministic_prefix_digest, estimate_prunable_token_savings,
    find_safe_compaction_cut, prune_old_tool_results, shrink_extreme_messages, FoldedArtifact,
};
pub use crate::summarizer::{
    ContextSummarizer, ProviderContextSummarizer, SummarizeRequest, SummaryOutput,
    DEFAULT_INCREMENTAL_MERGE_PROMPT, DEFAULT_SUMMARY_PROMPT,
};
use corin::core::{BoxFuture, CallOptions, CancelToken, Ctx};
use elfin_ir::{
    CompactionCheckpoint, CompactionDecision, CompactionStage, Context, ContextPrepareRequest,
    Message, SessionPutArtifactRequest, ToolChoice, ToolDefinition, Usage, UsageCheckpoint,
    SESSION_SERVICE_KEY,
};
use std::sync::Arc;

/// Result of projecting authoritative session history into a wire [`Context`].
#[derive(Debug, Clone)]
pub struct PreparedContext {
    pub context: Context,
    /// Present when hard compaction or micro-compaction advanced the frozen boundary; the engine
    /// stages and persists this checkpoint so subsequent turns and resumed sessions preserve
    /// byte-identical KV prompt-cache prefixes without re-summarizing on every turn.
    pub new_checkpoint: Option<CompactionCheckpoint>,
    pub decision: CompactionDecision,
    /// Optional token/USD usage billed by an LLM compaction summarizer during this projection.
    pub summarizer_usage: Option<Usage>,
}

/// Immutable input snapshot handed to [`ContextPolicy`] before each `provider@1` turn.
pub struct ContextView<'a> {
    pub session_id: &'a str,
    pub run_id: &'a str,
    pub turn: u32,
    pub model_alias: Option<&'a str>,
    pub model_context_window: Option<u32>,
    pub model_max_output_tokens: Option<u32>,
    pub system_prompt: Option<&'a str>,
    pub messages: &'a [Message],
    pub compaction_checkpoint: Option<&'a CompactionCheckpoint>,
    pub tools: &'a [ToolDefinition],
    pub tool_choice: Option<&'a ToolChoice>,
    pub compaction_level: u32,
    pub usage_checkpoint: Option<&'a UsageCheckpoint>,
    pub ctx: &'a Ctx,
    pub cancel: &'a CancelToken,
}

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
                model_reasoning: false,
                summarizer_model: None,
                system_prompt: view.system_prompt.map(str::to_string),
                tools: view.tools.to_vec(),
                tool_choice: view.tool_choice.cloned(),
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
        Box::pin(async move { fut.await.map(Some) })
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
        Box::pin(async move { fut.await.map(Some) })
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

fn format_checkpoint_message(cp: &CompactionCheckpoint) -> Message {
    Message::synthetic_user_text(
        format!(
            "<context_summary compacted_messages=\"{}\">\n{}\n</context_summary>",
            cp.covered_until, cp.summary
        ),
        cp.created_at_ms,
    )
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

struct HardCompactPlan {
    working: Vec<Message>,
    auth_tail: Vec<Message>,
    cut_idx: usize,
    new_covered_until: usize,
    new_pruned_until: usize,
    frozen_fold_min_bytes: usize,
    orig_bytes: usize,
    tokens_before: usize,
    overhead_tokens: usize,
    hard_tokens: usize,
    compaction_level: u32,
    pending_artifacts: Vec<FoldedArtifact>,
}

enum SyncProjectionOutcome {
    Ready(SyncProjected),
    NeedsHardCompact(Box<HardCompactPlan>),
}

struct FailedArtifacts {
    ids: Vec<String>,
    earliest_authoritative_idx: Option<usize>,
}

/// Persist newly folded artifacts to `session@1::put_artifact`, returning the deterministic
/// `artifact_id`s and earliest authoritative message index of any entries that failed to persist
/// so callers can strip dangling pointers and preserve retry opportunities on transient I/O errors.
async fn persist_folded_artifacts_best_effort(
    ctx: &Ctx,
    cancel: &CancelToken,
    session_id: &str,
    artifacts: Vec<FoldedArtifact>,
) -> FailedArtifacts {
    if artifacts.is_empty() {
        return FailedArtifacts {
            ids: Vec::new(),
            earliest_authoritative_idx: None,
        };
    }
    if cancel.is_cancelled() || ctx.get(SESSION_SERVICE_KEY).is_none() {
        let earliest = artifacts.iter().map(|a| a.message_idx).min();
        return FailedArtifacts {
            ids: artifacts
                .iter()
                .map(|a| elfin_ir::compute_artifact_id(&a.tool_name, &a.content))
                .collect(),
            earliest_authoritative_idx: earliest,
        };
    }
    let client = elfin_contracts::SessionContractClient::new(ctx);
    let mut ids = Vec::new();
    let mut earliest: Option<usize> = None;
    for art in artifacts {
        let expected_id = elfin_ir::compute_artifact_id(&art.tool_name, &art.content);
        if cancel.is_cancelled() {
            ids.push(expected_id);
            earliest = Some(earliest.map_or(art.message_idx, |cur| cur.min(art.message_idx)));
            continue;
        }
        let res = client
            .clone()
            .with_options(CallOptions::new().with_cancel(cancel.clone()))
            .put_artifact(SessionPutArtifactRequest {
                session_id: session_id.to_string(),
                tool_name: art.tool_name,
                content: art.content,
            })
            .await;
        if res.is_err() {
            ids.push(expected_id);
            earliest = Some(earliest.map_or(art.message_idx, |cur| cur.min(art.message_idx)));
        }
    }
    FailedArtifacts {
        ids,
        earliest_authoritative_idx: earliest,
    }
}

fn strip_failed_artifact_pointers(messages: &mut [Message], failed_ids: &[String]) {
    if failed_ids.is_empty() {
        return;
    }
    for msg in messages {
        if let Message::ToolResult(tr) = msg {
            for item in &mut tr.content {
                if let elfin_ir::UserContent::Text { text } = item {
                    for id in failed_ids {
                        let needle = format!(") -> artifact: {id}; preview: ");
                        if text.contains(&needle) {
                            *text = text.replacen(&needle, "): ", 1);
                        }
                    }
                }
            }
        }
    }
}

/// Build the working message slice from `authoritative_messages[base_offset..]` in a single pass,
/// folding any eligible `ToolResult` inside `base_offset..existing_pruned_until` on the fly so
/// already-pruned multi-KB payloads are never cloned, while accumulating [`HistoryScan`] totals.
fn build_working_and_scan(
    authoritative_messages: &[Message],
    valid_summary_cp: Option<&CompactionCheckpoint>,
    base_offset: usize,
    existing_pruned_until: usize,
    min_fold_bytes: usize,
    emit_artifact_pointers: bool,
) -> (Vec<Message>, HistoryScan) {
    let tail = &authoritative_messages[base_offset..];
    let has_cp = valid_summary_cp.is_some();
    let mut working = Vec::with_capacity(usize::from(has_cp) + tail.len());
    let mut scan = HistoryScan::default();

    if let Some(cp) = valid_summary_cp {
        let cp_msg = format_checkpoint_message(cp);
        let (bytes, tokens) = message_len_and_tokens(&cp_msg);
        scan.bytes = scan.bytes.saturating_add(bytes);
        scan.tokens = scan.tokens.saturating_add(tokens);
        working.push(cp_msg);
    }

    let fold_count = existing_pruned_until
        .saturating_sub(base_offset)
        .min(tail.len());
    for (idx, msg) in tail.iter().enumerate() {
        let out_msg = if idx < fold_count {
            clone_with_fold(msg, min_fold_bytes, 160, emit_artifact_pointers)
        } else {
            msg.clone()
        };
        let (bytes, tokens) = message_len_and_tokens(&out_msg);
        scan.bytes = scan.bytes.saturating_add(bytes);
        scan.tokens = scan.tokens.saturating_add(tokens);
        if matches!(out_msg, Message::ToolResult(_)) {
            scan.tool_results += 1;
        }
        working.push(out_msg);
    }

    (working, scan)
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
    // Pin the folding threshold used for already-pruned prefixes so hot-reloading
    // `folded_result_min_bytes` never silently rewrites frozen prefixes and breaks KV-cache.
    let frozen_fold_min_bytes = checkpoint
        .and_then(|cp| cp.folded_min_bytes)
        .unwrap_or(cfg.folded_result_min_bytes);

    let (soft_tokens, hard_tokens) =
        effective_token_thresholds(cfg, model_context_window, model_max_output_tokens);
    let overhead_tokens = system_prompt
        .map_or(0, estimate_text_tokens)
        .saturating_add(tools_tokens(tools));

    let precomputed =
        if compaction_level == 0 && !has_cp_prefix && existing_pruned_until <= base_offset {
            let measured = measure_messages(authoritative_messages);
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
            });
            if calibrated <= soft_tokens {
                return SyncProjectionOutcome::Ready(SyncProjected::Verbatim(CompactionDecision {
                    stage: CompactionStage::None,
                    cut_at: None,
                    tokens_before: calibrated,
                    tokens_after: calibrated,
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
        cfg.folded_result_min_bytes.min(128)
    } else if existing_pruned_until > base_offset {
        frozen_fold_min_bytes
    } else {
        cfg.folded_result_min_bytes
    };
    let preview_bytes = if compaction_level >= 2 { 64 } else { 160 };
    let mut new_pruned_until = existing_pruned_until;
    let mut did_prune = false;
    let mut pending_artifacts = Vec::new();

    // Hysteresis / batch-advance gate: once a pruned prefix is already established and we are
    // still safely below `hard_tokens`, defer advancing `pruned_until` until accumulated foldable
    // tool outputs yield meaningful savings (>= 10% of `soft_tokens`, capped at 6k tokens). This
    // prevents per-turn 1-message prefix rewrites that thrash provider KV-Cache near `soft_tokens`.
    let should_run_soft_prune = if compaction_level == 0
        && existing_pruned_until > base_offset
        && tokens_before <= hard_tokens
    {
        let min_reclaim_tokens = (soft_tokens / 10).clamp(1, 6_000);
        let reclaimable = estimate_prunable_token_savings(
            &working,
            tr_count,
            keep_recent_tr,
            min_fold_bytes,
            preview_bytes,
            emit_artifact_pointers,
        );
        reclaimable >= min_reclaim_tokens
    } else {
        true
    };

    let mut record_prune = |pruned: crate::prune::PruneOutcome| {
        did_prune = true;
        pending_artifacts.extend(pruned.artifacts.into_iter().map(|mut art| {
            art.message_idx = base_offset + art.message_idx - usize::from(has_cp_prefix);
            art
        }));
        let candidate_until = base_offset + pruned.last_folded_idx + 1 - usize::from(has_cp_prefix);
        new_pruned_until = new_pruned_until.max(candidate_until.min(authoritative_messages.len()));
    };

    if should_run_soft_prune {
        if let Some(pruned) = prune_old_tool_results(
            &mut working,
            &mut current,
            keep_recent_tr,
            min_fold_bytes,
            preview_bytes,
            emit_artifact_pointers,
        ) {
            record_prune(pruned);
        }
    }

    let maybe_build_prune_cp = |target_pruned_until: usize| -> Option<CompactionCheckpoint> {
        if compaction_level == 0 && target_pruned_until > existing_pruned_until {
            Some(CompactionCheckpoint {
                covered_until: base_offset,
                pruned_until: target_pruned_until,
                summary: valid_summary_cp.map_or_else(String::new, |cp| cp.summary.clone()),
                created_at_ms: valid_summary_cp.map_or(0, |cp| cp.created_at_ms),
                folded_min_bytes: Some(min_fold_bytes),
            })
        } else {
            None
        }
    };

    let est_after_prune = calibrate_tokens(current.tokens.saturating_add(overhead_tokens));
    if compaction_level == 0 && est_after_prune <= hard_tokens {
        return SyncProjectionOutcome::Ready(SyncProjected::Owned(
            working,
            maybe_build_prune_cp(new_pruned_until),
            CompactionDecision {
                stage: if did_prune {
                    CompactionStage::MicroPrune
                } else {
                    CompactionStage::None
                },
                cut_at: did_prune.then_some(new_pruned_until),
                tokens_before,
                tokens_after: est_after_prune,
                compaction_level,
                summarizer_degraded: false,
            },
            pending_artifacts,
            existing_pruned_until,
        ));
    }

    if compaction_level == 0 && tr_count > 1 && keep_recent_tr > 1 {
        if let Some(pruned) = prune_old_tool_results(
            &mut working,
            &mut current,
            1,
            min_fold_bytes,
            preview_bytes,
            emit_artifact_pointers,
        ) {
            record_prune(pruned);
        }
        let est_after_aggressive_prune =
            calibrate_tokens(current.tokens.saturating_add(overhead_tokens));
        if est_after_aggressive_prune <= hard_tokens {
            return SyncProjectionOutcome::Ready(SyncProjected::Owned(
                working,
                maybe_build_prune_cp(new_pruned_until),
                CompactionDecision {
                    stage: if did_prune {
                        CompactionStage::MicroPrune
                    } else {
                        CompactionStage::None
                    },
                    cut_at: did_prune.then_some(new_pruned_until),
                    tokens_before,
                    tokens_after: est_after_aggressive_prune,
                    compaction_level,
                    summarizer_degraded: false,
                },
                pending_artifacts,
                existing_pruned_until,
            ));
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
    let allow_short_cut = compaction_level >= 1 || est_after_prune > hard_tokens;
    if let Some(cut_idx) = find_safe_compaction_cut(&working, keep_tail, allow_short_cut, min_cut) {
        let new_covered_until = if has_cp_prefix {
            base_offset.saturating_add(cut_idx - 1)
        } else {
            cut_idx
        };
        let auth_tail = authoritative_messages[new_covered_until..].to_vec();
        return SyncProjectionOutcome::NeedsHardCompact(Box::new(HardCompactPlan {
            working,
            auth_tail,
            cut_idx,
            new_covered_until,
            new_pruned_until,
            frozen_fold_min_bytes: min_fold_bytes,
            orig_bytes,
            tokens_before,
            overhead_tokens,
            hard_tokens,
            compaction_level,
            pending_artifacts,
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
        let step_budget = match compaction_level {
            1 => 1024,
            2 => 512,
            3 => 256,
            _ => 128,
        };
        shrink_extreme_messages(&mut working, step_budget);
        stage = CompactionStage::OverflowShrink;
        cut_at = None;
    }
    let tokens_after = measure_messages(&working)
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
            compaction_level,
            summarizer_degraded: false,
        },
        pending_artifacts,
        existing_pruned_until,
    ))
}

struct HardCompactEnv<'a> {
    session_id: &'a str,
    run_id: &'a str,
    model_alias: Option<&'a str>,
    model_max_output_tokens: Option<u32>,
    model_reasoning: bool,
    summarizer_model: Option<&'a str>,
    ctx: &'a Ctx,
    cancel: &'a CancelToken,
    emit_artifact_pointers: bool,
    preserve_checkpoint: bool,
}

async fn finish_hard_compact(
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
        working,
        auth_tail,
        cut_idx,
        new_covered_until,
        new_pruned_until,
        frozen_fold_min_bytes,
        orig_bytes,
        tokens_before,
        overhead_tokens,
        hard_tokens,
        compaction_level,
        mut pending_artifacts,
    } = plan;
    let prefix = &working[..cut_idx];
    let (summary_text, summarizer_usage, summarizer_degraded) = match summarizer {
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
                    messages: prefix,
                    ctx: env.ctx,
                    cancel: env.cancel,
                })
                .await
            {
                Ok(out) if !out.text.trim().is_empty() => (out.text, out.usage, false),
                Err(e) if e.kind == crate::error::ContextErrorKind::Cancelled => return Err(e),
                _ => (deterministic_prefix_digest(prefix), None, true),
            }
        }
        None => (deterministic_prefix_digest(prefix), None, false),
    };
    let summary_ts = working.get(cut_idx).map(message_timestamp).unwrap_or(0);
    // Preserve Stage 1's folding watermark across both normal compaction and overflow recovery so
    // oversized tail tool results never rebound to raw text on `compaction_level >= 1`.
    let mut effective_pruned_until = new_pruned_until.max(new_covered_until);
    let tail_fold_min_bytes = if effective_pruned_until > new_covered_until {
        frozen_fold_min_bytes
    } else {
        cfg.folded_result_min_bytes
    };
    let new_cp = CompactionCheckpoint {
        covered_until: new_covered_until,
        pruned_until: effective_pruned_until,
        summary: summary_text,
        created_at_ms: summary_ts,
        folded_min_bytes: (effective_pruned_until > new_covered_until)
            .then_some(tail_fold_min_bytes),
    };
    let fold_count = effective_pruned_until
        .saturating_sub(new_covered_until)
        .min(auth_tail.len());
    let mut compacted = Vec::with_capacity(1 + auth_tail.len());
    let cp_msg = format_checkpoint_message(&new_cp);
    let (cp_bytes, cp_tokens) = message_len_and_tokens(&cp_msg);
    compacted.push(cp_msg);
    let mut tail_scan = HistoryScan::default();
    for (idx, msg) in auth_tail.into_iter().enumerate() {
        let out_msg = if idx < fold_count {
            clone_with_fold(&msg, tail_fold_min_bytes, 160, env.emit_artifact_pointers)
        } else {
            msg
        };
        let (bytes, tokens) = message_len_and_tokens(&out_msg);
        tail_scan.bytes = tail_scan.bytes.saturating_add(bytes);
        tail_scan.tokens = tail_scan.tokens.saturating_add(tokens);
        if matches!(out_msg, Message::ToolResult(_)) {
            tail_scan.tool_results += 1;
        }
        compacted.push(out_msg);
    }
    let mut compacted_bytes = cp_bytes.saturating_add(tail_scan.bytes);
    let mut compacted_tokens = cp_tokens
        .saturating_add(tail_scan.tokens)
        .saturating_add(overhead_tokens);
    let mut persist_cp = Some(new_cp);
    if compacted_tokens > hard_tokens || compacted_bytes >= orig_bytes {
        let tail_keep_recent = if compaction_level >= 2 { 0 } else { 1 };
        if let Some(pruned) = prune_old_tool_results(
            &mut compacted[1..],
            &mut tail_scan,
            tail_keep_recent,
            tail_fold_min_bytes,
            160,
            env.emit_artifact_pointers,
        ) {
            pending_artifacts.extend(pruned.artifacts.into_iter().map(|mut art| {
                art.message_idx = new_covered_until.saturating_add(art.message_idx);
                art
            }));
            let candidate_until = new_covered_until.saturating_add(pruned.last_folded_idx + 1);
            effective_pruned_until = effective_pruned_until.max(candidate_until);
            if let Some(cp) = persist_cp.as_mut() {
                cp.pruned_until = effective_pruned_until;
                cp.folded_min_bytes = Some(tail_fold_min_bytes);
                compacted[0] = format_checkpoint_message(cp);
            }
            let (cp_bytes_after, cp_tokens_after) = message_len_and_tokens(&compacted[0]);
            compacted_bytes = cp_bytes_after.saturating_add(tail_scan.bytes);
            compacted_tokens = cp_tokens_after
                .saturating_add(tail_scan.tokens)
                .saturating_add(overhead_tokens);
        }
    }
    if compaction_level >= 1 && !env.preserve_checkpoint && compacted_bytes >= orig_bytes {
        persist_cp = None;
        let step_budget = match compaction_level {
            1 => 1024,
            2 => 512,
            3 => 256,
            _ => 128,
        };
        shrink_extreme_messages(&mut compacted[1..], step_budget);
        if measure_messages(&compacted).bytes >= orig_bytes {
            shrink_extreme_messages(&mut compacted[..1], step_budget);
        }
        compacted_tokens = measure_messages(&compacted)
            .tokens
            .saturating_add(overhead_tokens);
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
            stage: CompactionStage::HardCompact,
            cut_at: Some(new_covered_until),
            tokens_before,
            tokens_after: compacted_tokens,
            compaction_level,
            summarizer_degraded,
        },
        summarizer_usage,
    ))
}
