//! Core [`ContextPolicy`] projection pipeline: KV-cache-friendly [`CompactionCheckpoint`]
//! prefix freezing, deterministic `microCompact`, head+tail summarization, and overflow recovery.

use crate::config::{effective_token_thresholds, ContextPolicyConfig, DEFAULT_MAX_SUMMARY_TOKENS};
use crate::error::{ContextError, ContextResult};
use crate::estimate::{
    estimate_text_tokens, measure_messages, message_timestamp, resolve_calibrated_tokens,
    tools_tokens, CalibrationInput, SUMMARY_RENDER_MAX_BYTES,
};
use crate::prune::{
    apply_pruned_watermark, deterministic_prefix_digest, find_safe_compaction_cut,
    prune_old_tool_results, render_messages_for_summary, shrink_extreme_messages,
};
use corin::core::{BoxFuture, CallOptions, CancelToken, Ctx};
use elfin_ir::{
    CompactionCheckpoint, CompactionDecision, CompactionStage, Context, Message, ModelRef,
    ProviderCallRequest, ToolChoice, ToolDefinition, Usage, UsageCheckpoint, WireStreamOptions,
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

/// Request handed to a [`ContextSummarizer`] when condensing older history prefix messages.
pub struct SummarizeRequest<'a> {
    pub session_id: &'a str,
    pub run_id: &'a str,
    pub model_alias: Option<&'a str>,
    pub messages: &'a [Message],
    pub ctx: &'a Ctx,
    pub cancel: &'a CancelToken,
}

/// Output returned by [`ContextSummarizer::summarize_with_usage`].
#[derive(Debug, Clone)]
pub struct SummaryOutput {
    pub text: String,
    pub usage: Option<Usage>,
}

/// Pluggable summarizer used by [`DefaultContextPolicy`] during hard context compaction.
pub trait ContextSummarizer: Send + Sync {
    fn summarize(&self, req: SummarizeRequest<'_>) -> BoxFuture<ContextResult<String>>;

    /// Summarize older history prefix and optionally report upstream token/USD [`Usage`].
    fn summarize_with_usage(
        &self,
        req: SummarizeRequest<'_>,
    ) -> BoxFuture<ContextResult<SummaryOutput>> {
        let fut = self.summarize(req);
        Box::pin(async move {
            let text = fut.await?;
            Ok(SummaryOutput { text, usage: None })
        })
    }
}

/// Built-in summarizer delegating compaction summary generation to Corin `"provider@1::complete"`.
#[derive(Debug, Clone)]
pub struct ProviderContextSummarizer {
    pub model_alias: Option<String>,
    pub max_summary_tokens: Option<u32>,
}

impl Default for ProviderContextSummarizer {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ProviderContextSummarizer {
    pub fn new(model_alias: Option<String>) -> Self {
        Self {
            model_alias,
            max_summary_tokens: Some(DEFAULT_MAX_SUMMARY_TOKENS),
        }
    }

    pub fn with_max_summary_tokens(mut self, max_summary_tokens: Option<u32>) -> Self {
        self.max_summary_tokens = max_summary_tokens;
        self
    }
}

impl ContextSummarizer for ProviderContextSummarizer {
    fn summarize(&self, req: SummarizeRequest<'_>) -> BoxFuture<ContextResult<String>> {
        let fut = self.summarize_with_usage(req);
        Box::pin(async move { Ok(fut.await?.text) })
    }

    fn summarize_with_usage(
        &self,
        req: SummarizeRequest<'_>,
    ) -> BoxFuture<ContextResult<SummaryOutput>> {
        let ctx = req.ctx.clone();
        let cancel = req.cancel.clone();
        let model = self
            .model_alias
            .clone()
            .or_else(|| req.model_alias.map(str::to_string))
            .map(ModelRef::Alias);
        let digest_input = render_messages_for_summary(req.messages, SUMMARY_RENDER_MAX_BYTES);
        let max_tokens = self.max_summary_tokens;

        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(ContextError::cancelled("compaction summarizer cancelled"));
            }
            let call_req = ProviderCallRequest {
                model,
                context: Context {
                    system_prompt: Some(
                        "Summarize the earlier agent conversation concisely for continuation. Preserve initial user goals, key file paths, decisions, completed tool effects, most recent context, and unresolved errors. Do not invent facts."
                            .to_string(),
                    ),
                    messages: vec![Message::user_text(digest_input)],
                    tools: Vec::new(),
                    tool_choice: None,
                },
                options: WireStreamOptions {
                    max_tokens,
                    ..WireStreamOptions::default()
                },
            };
            let msg = elfin_contracts::ProviderContractClient::new(&ctx)
                .with_options(CallOptions::new().with_cancel(cancel))
                .complete(call_req)
                .await
                .map_err(|e| {
                    ContextError::summarize_failed(format!(
                        "compaction summarizer call failed: {e}"
                    ))
                })?;
            let text = msg.text();
            if text.trim().is_empty() {
                return Err(ContextError::summarize_failed(
                    "compaction summarizer returned empty summary",
                ));
            }
            Ok(SummaryOutput {
                text,
                usage: Some(msg.usage),
            })
        })
    }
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

    fn run_projection(
        &self,
        view: ContextView<'_>,
        compaction_level: u32,
    ) -> BoxFuture<ContextResult<PreparedContext>> {
        let cfg = self.config.clone();
        let summarizer = self.summarizer.clone();
        let system_prompt = view.system_prompt.map(str::to_string);
        let messages = view.messages.to_vec();
        let checkpoint = view.compaction_checkpoint.cloned();
        let tools = view.tools.to_vec();
        let tool_choice = view.tool_choice.cloned();
        let session_id = view.session_id.to_string();
        let run_id = view.run_id.to_string();
        let model_alias = view.model_alias.map(str::to_string);
        let model_context_window = view.model_context_window;
        let model_max_output_tokens = view.model_max_output_tokens;
        let usage_checkpoint = view.usage_checkpoint.cloned();
        let ctx = view.ctx.clone();
        let cancel = view.cancel.clone();

        Box::pin(async move {
            let projection = project_messages(
                &cfg,
                summarizer.as_deref(),
                ProjectMessagesInput {
                    system_prompt: system_prompt.as_deref(),
                    authoritative_messages: &messages,
                    checkpoint: checkpoint.as_ref(),
                    tools: &tools,
                    compaction_level,
                    model_context_window,
                    model_max_output_tokens,
                    usage_checkpoint: usage_checkpoint.as_ref(),
                    session_id: &session_id,
                    run_id: &run_id,
                    model_alias: model_alias.as_deref(),
                },
                &ctx,
                &cancel,
            )
            .await?;
            let (projected, new_checkpoint, decision, summarizer_usage) = match projection {
                ProjectedMessages::Verbatim(decision) => (messages, None, decision, None),
                ProjectedMessages::Owned(msgs, cp, decision, usage) => (msgs, cp, decision, usage),
            };
            Ok(PreparedContext {
                context: Context {
                    system_prompt,
                    messages: projected,
                    tools,
                    tool_choice,
                },
                new_checkpoint,
                decision,
                summarizer_usage,
            })
        })
    }
}

impl ContextPolicy for DefaultContextPolicy {
    fn prepare_context(&self, view: ContextView<'_>) -> BoxFuture<ContextResult<PreparedContext>> {
        let level = view.compaction_level;
        self.run_projection(view, level)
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
        let fut = self.run_projection(view, escalated);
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

struct ProjectMessagesInput<'a> {
    system_prompt: Option<&'a str>,
    authoritative_messages: &'a [Message],
    checkpoint: Option<&'a CompactionCheckpoint>,
    tools: &'a [ToolDefinition],
    compaction_level: u32,
    model_context_window: Option<u32>,
    model_max_output_tokens: Option<u32>,
    usage_checkpoint: Option<&'a UsageCheckpoint>,
    session_id: &'a str,
    run_id: &'a str,
    model_alias: Option<&'a str>,
}

async fn project_messages(
    cfg: &ContextPolicyConfig,
    summarizer: Option<&dyn ContextSummarizer>,
    input: ProjectMessagesInput<'_>,
    ctx: &Ctx,
    cancel: &CancelToken,
) -> ContextResult<ProjectedMessages> {
    let ProjectMessagesInput {
        system_prompt,
        authoritative_messages,
        checkpoint,
        tools,
        compaction_level,
        model_context_window,
        model_max_output_tokens,
        usage_checkpoint,
        session_id,
        run_id,
        model_alias,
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
                return Ok(ProjectedMessages::Verbatim(CompactionDecision {
                    stage: CompactionStage::None,
                    cut_at: None,
                    tokens_before: calibrated,
                    tokens_after: calibrated,
                    compaction_level,
                }));
            }
            Some((measured, calibrated))
        } else {
            None
        };

    let mut working: Vec<Message> = match valid_summary_cp {
        Some(cp) => {
            let tail = &authoritative_messages[cp.covered_until..];
            let mut v = Vec::with_capacity(1 + tail.len());
            v.push(format_checkpoint_message(cp));
            v.extend_from_slice(tail);
            v
        }
        None => authoritative_messages.to_vec(),
    };

    if existing_pruned_until > base_offset {
        let count = existing_pruned_until - base_offset;
        let start_working = usize::from(has_cp_prefix);
        apply_pruned_watermark(
            &mut working[start_working..],
            count,
            cfg.folded_result_min_bytes,
        );
    }

    let (mut current, tokens_before) = match precomputed {
        Some(pair) => pair,
        None => {
            let measured = measure_messages(&working);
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
            (measured, calibrated)
        }
    };
    let orig_bytes = current.bytes;
    if compaction_level == 0 && tokens_before <= soft_tokens {
        return Ok(ProjectedMessages::Owned(
            working,
            None,
            CompactionDecision {
                stage: CompactionStage::None,
                cut_at: None,
                tokens_before,
                tokens_after: tokens_before,
                compaction_level,
            },
            None,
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
    } else {
        cfg.folded_result_min_bytes
    };
    let preview_bytes = if compaction_level >= 2 { 64 } else { 160 };
    let mut new_pruned_until = existing_pruned_until;
    let mut did_prune = false;
    if let Some(pruned) = prune_old_tool_results(
        &mut working,
        &mut current,
        keep_recent_tr,
        min_fold_bytes,
        preview_bytes,
    ) {
        did_prune = true;
        let candidate_until = base_offset + pruned.last_folded_idx + 1 - usize::from(has_cp_prefix);
        new_pruned_until = new_pruned_until.max(candidate_until.min(authoritative_messages.len()));
    }

    let maybe_build_prune_cp = |target_pruned_until: usize| -> Option<CompactionCheckpoint> {
        if compaction_level == 0 && target_pruned_until > existing_pruned_until {
            Some(CompactionCheckpoint {
                covered_until: base_offset,
                pruned_until: target_pruned_until,
                summary: valid_summary_cp.map_or_else(String::new, |cp| cp.summary.clone()),
                created_at_ms: valid_summary_cp.map_or(0, |cp| cp.created_at_ms),
            })
        } else {
            None
        }
    };

    let est_after_prune = current.tokens.saturating_add(overhead_tokens);
    if compaction_level == 0 && est_after_prune <= hard_tokens {
        return Ok(ProjectedMessages::Owned(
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
            },
            None,
        ));
    }

    if compaction_level == 0 && tr_count > 1 && keep_recent_tr > 1 {
        if let Some(pruned) =
            prune_old_tool_results(&mut working, &mut current, 1, min_fold_bytes, preview_bytes)
        {
            did_prune = true;
            let candidate_until =
                base_offset + pruned.last_folded_idx + 1 - usize::from(has_cp_prefix);
            new_pruned_until =
                new_pruned_until.max(candidate_until.min(authoritative_messages.len()));
        }
        let est_after_aggressive_prune = current.tokens.saturating_add(overhead_tokens);
        if est_after_aggressive_prune <= hard_tokens {
            return Ok(ProjectedMessages::Owned(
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
                },
                None,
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
        let prefix = &working[..cut_idx];
        let (summary_text, summarizer_usage) = match summarizer {
            Some(s) if !cancel.is_cancelled() => {
                match s
                    .summarize_with_usage(SummarizeRequest {
                        session_id,
                        run_id,
                        model_alias,
                        messages: prefix,
                        ctx,
                        cancel,
                    })
                    .await
                {
                    Ok(out) if !out.text.trim().is_empty() => (out.text, out.usage),
                    Err(e) if e.kind == crate::error::ContextErrorKind::Cancelled => return Err(e),
                    _ => (deterministic_prefix_digest(prefix), None),
                }
            }
            _ => (deterministic_prefix_digest(prefix), None),
        };
        let summary_ts = working.get(cut_idx).map(message_timestamp).unwrap_or(0);
        let new_covered_until = if has_cp_prefix {
            base_offset.saturating_add(cut_idx - 1)
        } else {
            cut_idx
        };
        let mut effective_pruned_until = if compaction_level == 0 {
            new_pruned_until.max(new_covered_until)
        } else {
            existing_pruned_until.max(new_covered_until)
        };
        let new_cp = CompactionCheckpoint {
            covered_until: new_covered_until,
            pruned_until: effective_pruned_until,
            summary: summary_text,
            created_at_ms: summary_ts,
        };
        let auth_tail = &authoritative_messages[new_covered_until..];
        let mut compacted = Vec::with_capacity(1 + auth_tail.len());
        compacted.push(format_checkpoint_message(&new_cp));
        compacted.extend_from_slice(auth_tail);
        apply_pruned_watermark(
            &mut compacted[1..],
            effective_pruned_until.saturating_sub(new_covered_until),
            cfg.folded_result_min_bytes,
        );
        let mut tail_scan = measure_messages(&compacted[1..]);
        let cp_scan = measure_messages(&compacted[..1]);
        let compacted_bytes = cp_scan.bytes.saturating_add(tail_scan.bytes);
        let mut compacted_tokens = cp_scan
            .tokens
            .saturating_add(tail_scan.tokens)
            .saturating_add(overhead_tokens);
        let mut persist_cp = Some(new_cp);
        if compaction_level == 0
            && (compacted_tokens > hard_tokens || compacted_bytes >= orig_bytes)
        {
            if let Some(pruned) = prune_old_tool_results(
                &mut compacted[1..],
                &mut tail_scan,
                1,
                cfg.folded_result_min_bytes,
                160,
            ) {
                let candidate_until = new_covered_until.saturating_add(pruned.last_folded_idx + 1);
                effective_pruned_until = effective_pruned_until.max(candidate_until);
                if let Some(cp) = persist_cp.as_mut() {
                    cp.pruned_until = effective_pruned_until;
                    compacted[0] = format_checkpoint_message(cp);
                }
                let cp_scan_after = measure_messages(&compacted[..1]);
                compacted_tokens = cp_scan_after
                    .tokens
                    .saturating_add(tail_scan.tokens)
                    .saturating_add(overhead_tokens);
            }
        } else if compaction_level >= 1 && compacted_bytes >= orig_bytes {
            persist_cp = None;
            compacted.truncate(1);
            compacted.extend_from_slice(&working[cut_idx..]);
            compacted_tokens = measure_messages(&compacted)
                .tokens
                .saturating_add(overhead_tokens);
        }
        return Ok(ProjectedMessages::Owned(
            compacted,
            persist_cp,
            CompactionDecision {
                stage: CompactionStage::HardCompact,
                cut_at: Some(new_covered_until),
                tokens_before,
                tokens_after: compacted_tokens,
                compaction_level,
            },
            summarizer_usage,
        ));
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
    if compaction_level >= 1 && cur_bytes >= orig_bytes {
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
    Ok(ProjectedMessages::Owned(
        working,
        None,
        CompactionDecision {
            stage,
            cut_at,
            tokens_before,
            tokens_after,
            compaction_level,
        },
        None,
    ))
}

enum ProjectedMessages {
    Verbatim(CompactionDecision),
    Owned(
        Vec<Message>,
        Option<CompactionCheckpoint>,
        CompactionDecision,
        Option<Usage>,
    ),
}
