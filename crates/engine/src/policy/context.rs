//! In-process [`ContextPolicy`] with KV-cache-friendly persistent [`CompactionCheckpoint`]s,
//! model-window-aware token budgets, language/image-aware token estimation, deterministic
//! tool-output pruning (`microCompact`), head+tail summarization, and bounded
//! `ContextLengthExceeded` overflow recovery.

use crate::config::PROVIDER_SERVICE_KEY;
use crate::error::{EngineError, EngineResult};
use cordis::core::{BoxFuture, CallOptions, CancelToken, Ctx};
use cordis_agent_ir::{
    AssistantMessage, CompactionCheckpoint, ContentBlock, Context, Message, ModelRef,
    ProviderCallRequest, ToolChoice, ToolDefinition, ToolResultMessage, UserContent,
    WireStreamOptions,
};
use std::sync::Arc;

pub const DEFAULT_SOFT_PRUNE_TOKENS: usize = 48_000;
pub const DEFAULT_HARD_COMPACT_TOKENS: usize = 80_000;
pub const DEFAULT_KEEP_RECENT_TOOL_RESULTS: usize = 6;
pub const DEFAULT_KEEP_RECENT_MESSAGES: usize = 8;
pub const DEFAULT_FOLDED_RESULT_MIN_BYTES: usize = 512;
pub const DEFAULT_MAX_OVERFLOW_RETRIES: u32 = 2;

/// Fixed conservative token cost per attached image (instead of dividing raw base64 bytes by 4,
/// which falsely turned a single 500 KiB screenshot into ~125k tokens).
const IMAGE_TOKEN_ESTIMATE: usize = 1_600;
/// Maximum input budget rendered for LLM summarization (head 20% + tail 80% preserving recent
/// turns and errors rather than dropping the tail).
const SUMMARY_RENDER_MAX_BYTES: usize = 24_000;
const SOFT_WINDOW_PERCENT: usize = 55;
const HARD_WINDOW_PERCENT: usize = 78;
const DEFAULT_RESERVED_OUTPUT_TOKENS: usize = 8_192;

/// Result of projecting authoritative session history into a wire [`Context`].
#[derive(Debug, Clone)]
pub struct PreparedContext {
    pub context: Context,
    /// Present when hard compaction advanced the frozen summary boundary; the engine stages and
    /// persists this checkpoint so subsequent turns and resumed sessions preserve byte-identical
    /// KV prompt-cache prefixes without re-summarizing on every turn.
    pub new_checkpoint: Option<CompactionCheckpoint>,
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
    /// Cumulative compaction escalation level for this run (`0` = normal; `>= 1` = escalated after
    /// `ProviderErrorKind::ContextLengthExceeded` when no new checkpoint could be advanced).
    pub compaction_level: u32,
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

/// Pluggable summarizer used by [`DefaultContextPolicy`] during hard context compaction.
pub trait ContextSummarizer: Send + Sync {
    fn summarize(&self, req: SummarizeRequest<'_>) -> BoxFuture<EngineResult<String>>;
}

/// Built-in summarizer delegating compaction summary generation to Cordis `"provider@1::complete"`
/// (100% Tier-2 decoupled, respecting cooperative cancellation).
#[derive(Debug, Clone, Default)]
pub struct ProviderContextSummarizer {
    /// Optional dedicated cheaper/faster model alias for compaction summaries; falls back to the
    /// active run's model alias when `None`.
    pub model_alias: Option<String>,
    pub max_summary_tokens: Option<u32>,
}

impl ProviderContextSummarizer {
    pub fn new(model_alias: Option<String>) -> Self {
        Self {
            model_alias,
            max_summary_tokens: Some(1024),
        }
    }
}

impl ContextSummarizer for ProviderContextSummarizer {
    fn summarize(&self, req: SummarizeRequest<'_>) -> BoxFuture<EngineResult<String>> {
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
            let req_val = serde_json::to_value(&call_req).map_err(|e| {
                EngineError::protocol(format!("failed to serialize compaction request: {e}"))
            })?;
            let raw = ctx
                .call_iface_with(
                    PROVIDER_SERVICE_KEY,
                    1,
                    "complete",
                    req_val,
                    CallOptions::new().with_cancel(cancel),
                )
                .await
                .map_err(|e| {
                    EngineError::protocol(format!("compaction summarizer call failed: {e}"))
                })?;
            let msg: AssistantMessage = serde_json::from_value(raw).map_err(|e| {
                EngineError::protocol(format!(
                    "compaction summarizer returned invalid AssistantMessage: {e}"
                ))
            })?;
            let text = msg.text();
            if text.trim().is_empty() {
                return Err(EngineError::protocol(
                    "compaction summarizer returned empty summary",
                ));
            }
            Ok(text)
        })
    }
}

/// Decision trait controlling how authoritative session history is projected into the per-turn
/// [`Context`] sent to `provider@1` and how `ContextLengthExceeded` overflows are recovered.
pub trait ContextPolicy: Send + Sync {
    /// Build the [`PreparedContext`] for an upcoming provider turn.
    fn prepare_context(&self, view: ContextView<'_>) -> BoxFuture<EngineResult<PreparedContext>>;

    /// Invoked when `provider@1` rejects an uncommitted turn with `ContextLengthExceeded`.
    /// Returns `Ok(Some(compacted))` to retry the turn with a strictly smaller context, or
    /// `Ok(None)` to stop retrying and surface the error.
    fn on_context_overflow(
        &self,
        view: ContextView<'_>,
        attempt: u32,
    ) -> BoxFuture<EngineResult<Option<PreparedContext>>> {
        let _ = (view, attempt);
        Box::pin(async { Ok(None) })
    }
}

/// Configuration knobs for [`DefaultContextPolicy`].
#[derive(Debug, Clone)]
pub struct ContextPolicyConfig {
    /// Estimated token threshold above which deterministic pruning folds older tool results
    /// while leaving recent tool results and all non-tool messages intact. Automatically scaled
    /// down when the active model reports a smaller `context_window`.
    pub soft_prune_tokens: usize,
    /// Estimated token threshold above which older atomic conversation exchanges are condensed
    /// into a persisted [`CompactionCheckpoint`] freezing the `<context_summary>` prefix.
    pub hard_compact_tokens: usize,
    /// Number of most-recent `Message::ToolResult` messages preserved verbatim during soft pruning.
    pub keep_recent_tool_results: usize,
    /// Minimum number of trailing messages preserved verbatim during hard compaction.
    pub keep_recent_messages: usize,
    /// Minimum text byte length for an old `ToolResult` to be folded during pruning.
    pub folded_result_min_bytes: usize,
    /// Maximum automatic compaction retry attempts on `ProviderErrorKind::ContextLengthExceeded`.
    pub max_overflow_retries: u32,
}

impl Default for ContextPolicyConfig {
    fn default() -> Self {
        Self {
            soft_prune_tokens: DEFAULT_SOFT_PRUNE_TOKENS,
            hard_compact_tokens: DEFAULT_HARD_COMPACT_TOKENS,
            keep_recent_tool_results: DEFAULT_KEEP_RECENT_TOOL_RESULTS,
            keep_recent_messages: DEFAULT_KEEP_RECENT_MESSAGES,
            folded_result_min_bytes: DEFAULT_FOLDED_RESULT_MIN_BYTES,
            max_overflow_retries: DEFAULT_MAX_OVERFLOW_RETRIES,
        }
    }
}

/// Production-ready two-stage KV-cache-friendly context policy:
/// 1. Projects from any persisted [`CompactionCheckpoint`] (`<context_summary>` + tail messages);
///    below `effective_soft` (and `compaction_level == 0`), performs ZERO mutation so prefixes stay
///    byte-identical across consecutive turns and resumed sessions;
/// 2. Above `effective_soft`: deterministic `microCompact` folds old `ToolResult` payloads while
///    preserving 1:1 `Assistant(ToolCall) -> ToolResult` pairing;
/// 3. Above `effective_hard` or on `ContextLengthExceeded`: advances a new persisted
///    [`CompactionCheckpoint`] at a safe atomic exchange boundary using head+tail summary input
///    (preserving initial goals and most recent context).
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
    ) -> BoxFuture<EngineResult<PreparedContext>> {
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
        let ctx = view.ctx.clone();
        let cancel = view.cancel.clone();

        Box::pin(async move {
            let projection = project_messages(
                &cfg,
                summarizer.as_deref(),
                system_prompt.as_deref(),
                &messages,
                checkpoint.as_ref(),
                &tools,
                compaction_level,
                model_context_window,
                model_max_output_tokens,
                &session_id,
                &run_id,
                model_alias.as_deref(),
                &ctx,
                &cancel,
            )
            .await;
            let (projected, new_checkpoint) = match projection {
                ProjectedMessages::Verbatim => (messages, None),
                ProjectedMessages::Owned(msgs, cp) => (msgs, cp),
            };
            Ok(PreparedContext {
                context: Context {
                    system_prompt,
                    messages: projected,
                    tools,
                    tool_choice,
                },
                new_checkpoint,
            })
        })
    }
}

impl ContextPolicy for DefaultContextPolicy {
    fn prepare_context(&self, view: ContextView<'_>) -> BoxFuture<EngineResult<PreparedContext>> {
        let level = view.compaction_level;
        self.run_projection(view, level)
    }

    fn on_context_overflow(
        &self,
        view: ContextView<'_>,
        attempt: u32,
    ) -> BoxFuture<EngineResult<Option<PreparedContext>>> {
        if attempt > self.config.max_overflow_retries {
            return Box::pin(async { Ok(None) });
        }
        let escalated = view.compaction_level.saturating_add(attempt);
        let fut = self.run_projection(view, escalated);
        Box::pin(async move { fut.await.map(Some) })
    }
}

/// Resolve effective `(soft_prune_tokens, hard_compact_tokens)` taking the active model's
/// `context_window` and `max_output_tokens` into account while respecting explicit smaller caller
/// overrides.
pub(crate) fn effective_token_thresholds(
    cfg: &ContextPolicyConfig,
    model_context_window: Option<u32>,
    model_max_output_tokens: Option<u32>,
) -> (usize, usize) {
    let Some(win) = model_context_window.filter(|&w| w > 0) else {
        return (cfg.soft_prune_tokens, cfg.hard_compact_tokens);
    };
    let win_usize = win as usize;
    let reserved_out = model_max_output_tokens
        .map_or(DEFAULT_RESERVED_OUTPUT_TOKENS, |m| m as usize)
        .min(win_usize / 2);
    let usable = win_usize.saturating_sub(reserved_out).max(1024);
    let soft_from_window = (usable * SOFT_WINDOW_PERCENT) / 100;
    let hard_from_window = ((usable * HARD_WINDOW_PERCENT) / 100).max(soft_from_window + 1);

    let soft = if cfg.soft_prune_tokens == DEFAULT_SOFT_PRUNE_TOKENS {
        soft_from_window
    } else {
        cfg.soft_prune_tokens.min(soft_from_window)
    };
    let hard = if cfg.hard_compact_tokens == DEFAULT_HARD_COMPACT_TOKENS {
        hard_from_window
    } else {
        cfg.hard_compact_tokens.min(hard_from_window)
    };
    (soft, hard.max(soft))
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

#[allow(clippy::too_many_arguments)]
async fn project_messages(
    cfg: &ContextPolicyConfig,
    summarizer: Option<&dyn ContextSummarizer>,
    system_prompt: Option<&str>,
    authoritative_messages: &[Message],
    checkpoint: Option<&CompactionCheckpoint>,
    tools: &[ToolDefinition],
    compaction_level: u32,
    model_context_window: Option<u32>,
    model_max_output_tokens: Option<u32>,
    session_id: &str,
    run_id: &str,
    model_alias: Option<&str>,
    ctx: &Ctx,
    cancel: &CancelToken,
) -> ProjectedMessages {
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

    // Zero-copy fast path: when there is no summary or microCompact watermark to apply and
    // compaction_level == 0, check if the authoritative history already fits under `soft_tokens`.
    // Only scan `authoritative_messages` here when that fast path is actually eligible, avoiding a
    // duplicate scan on steady-state turns that already have `existing_pruned_until > base_offset`.
    if compaction_level == 0 && !has_cp_prefix && existing_pruned_until <= base_offset {
        let mut tokens = overhead_tokens;
        for msg in authoritative_messages {
            tokens = tokens.saturating_add(estimate_message_tokens(msg));
        }
        if tokens <= soft_tokens {
            return ProjectedMessages::Verbatim;
        }
    }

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

    // Apply any already-pinned microCompact watermark deterministically so previously folded
    // prefixes remain identical without advancing a per-turn sliding window.
    if existing_pruned_until > base_offset {
        let end_working =
            (existing_pruned_until - base_offset + usize::from(has_cp_prefix)).min(working.len());
        let start_working = usize::from(has_cp_prefix);
        for msg in &mut working[start_working..end_working] {
            if let Message::ToolResult(tr) = msg {
                let _ = fold_tool_result(tr, cfg.folded_result_min_bytes, 160);
            }
        }
    }

    let mut current = measure_messages(&working);
    let orig_bytes = current.bytes;
    if compaction_level == 0 && current.tokens.saturating_add(overhead_tokens) <= soft_tokens {
        return ProjectedMessages::Owned(working, None);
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
    if let Some(pruned) = prune_old_tool_results(
        &mut working,
        &mut current,
        keep_recent_tr,
        min_fold_bytes,
        preview_bytes,
    ) {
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
        return ProjectedMessages::Owned(working, maybe_build_prune_cp(new_pruned_until));
    }

    // If still over `hard_tokens` with only a few huge tool results (e.g. small-window model with
    // 2-5 large tool results below `keep_recent_tool_results`), fold all older tool results down
    // to keeping just the single most recent result before resorting to hard summarization.
    if compaction_level == 0 && tr_count > 1 && keep_recent_tr > 1 {
        if let Some(pruned) =
            prune_old_tool_results(&mut working, &mut current, 1, min_fold_bytes, preview_bytes)
        {
            let candidate_until =
                base_offset + pruned.last_folded_idx + 1 - usize::from(has_cp_prefix);
            new_pruned_until =
                new_pruned_until.max(candidate_until.min(authoritative_messages.len()));
        }
        if current.tokens.saturating_add(overhead_tokens) <= hard_tokens {
            return ProjectedMessages::Owned(working, maybe_build_prune_cp(new_pruned_until));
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
        let summary_text = match summarizer {
            Some(s) if !cancel.is_cancelled() => {
                match s
                    .summarize(SummarizeRequest {
                        session_id,
                        run_id,
                        model_alias,
                        messages: prefix,
                        ctx,
                        cancel,
                    })
                    .await
                {
                    Ok(text) if !text.trim().is_empty() => text,
                    _ => deterministic_prefix_digest(prefix),
                }
            }
            _ => deterministic_prefix_digest(prefix),
        };
        let summary_ts = working.get(cut_idx).map(message_timestamp).unwrap_or(0);
        let new_covered_until = if has_cp_prefix {
            base_offset.saturating_add(cut_idx - 1)
        } else {
            cut_idx
        };
        let new_cp = CompactionCheckpoint {
            covered_until: new_covered_until,
            pruned_until: new_covered_until,
            summary: summary_text,
            created_at_ms: summary_ts,
        };
        let auth_tail = &authoritative_messages[new_covered_until..];
        let mut compacted = Vec::with_capacity(1 + auth_tail.len());
        compacted.push(format_checkpoint_message(&new_cp));
        compacted.extend_from_slice(auth_tail);
        let compacted_bytes = auth_tail.iter().map(|m| message_len_and_tokens(m).0).fold(
            message_len_and_tokens(&compacted[0]).0,
            usize::saturating_add,
        );
        if compaction_level >= 1 && compacted_bytes >= orig_bytes {
            compacted.truncate(1);
            compacted.extend_from_slice(&working[cut_idx..]);
        }
        return ProjectedMessages::Owned(compacted, Some(new_cp));
    }

    // Stage 3 (extreme fallback on overflow when a single huge exchange didn't shrink):
    // aggressively trim oversized blocks with progressive step-down so retries strictly shrink.
    let cur_bytes = current.bytes;
    if compaction_level >= 1 && cur_bytes >= orig_bytes {
        let step_budget = match compaction_level {
            1 => 1024,
            2 => 512,
            3 => 256,
            _ => 128,
        };
        shrink_extreme_messages(&mut working, step_budget);
    }
    ProjectedMessages::Owned(working, None)
}

/// Outcome of [`project_messages`]: the projected messages may still be the caller's untouched
/// authoritative history (zero-copy), or a freshly materialized/compacted vector.
enum ProjectedMessages {
    /// Projection is provably byte-identical to the authoritative history owned by the caller.
    Verbatim,
    Owned(Vec<Message>, Option<CompactionCheckpoint>),
}

/// Running `(bytes, tokens, tool_result_count)` totals for a message slice.
#[derive(Clone, Copy, Default)]
struct HistoryScan {
    bytes: usize,
    tokens: usize,
    tool_results: usize,
}

fn measure_messages(messages: &[Message]) -> HistoryScan {
    let mut scan = HistoryScan::default();
    for msg in messages {
        let (bytes, tokens) = message_len_and_tokens(msg);
        scan.bytes = scan.bytes.saturating_add(bytes);
        scan.tokens = scan.tokens.saturating_add(tokens);
        if matches!(msg, Message::ToolResult(_)) {
            scan.tool_results += 1;
        }
    }
    scan
}

fn tools_tokens(tools: &[ToolDefinition]) -> usize {
    tools
        .iter()
        .map(tool_tokens)
        .fold(0usize, usize::saturating_add)
}

/// Language- and media-aware conservative token estimator:
/// - ASCII text: ~4 bytes per token;
/// - Non-ASCII text (CJK, emoji, multi-byte scripts): ~1.5 tokens per Unicode scalar so CJK is
///   never under-estimated by raw UTF-8 byte division;
/// - Images: fixed conservative cost (`IMAGE_TOKEN_ESTIMATE`) instead of raw base64 byte length.
pub fn estimate_context_tokens(
    system_prompt: Option<&str>,
    messages: &[Message],
    tools: &[ToolDefinition],
) -> usize {
    let mut tokens = system_prompt.map_or(0, estimate_text_tokens);
    for msg in messages {
        tokens = tokens.saturating_add(estimate_message_tokens(msg));
    }
    for tool in tools {
        tokens = tokens.saturating_add(tool_tokens(tool));
    }
    tokens
}

pub(crate) fn estimate_text_tokens(text: &str) -> usize {
    // Fast path: pure-ASCII content is the overwhelmingly common case (source code, tool output,
    // JSON), so count bytes with a branch-light scan and skip the `chars()` UTF-8 decoder.
    if text.is_ascii() {
        return text.len().div_ceil(4);
    }
    // Mixed content: every ASCII scalar is 1 byte and every non-ASCII scalar is counted as a char,
    // so the ASCII "byte" tally is exactly the number of low (< 0x80) bytes.
    let bytes = text.as_bytes();
    let mut ascii_bytes = 0usize;
    for &b in bytes {
        if b < 0x80 {
            ascii_bytes += 1;
        }
    }
    let non_ascii_chars = text.chars().count().saturating_sub(ascii_bytes);
    ascii_bytes
        .div_ceil(4)
        .saturating_add(non_ascii_chars.saturating_mul(3).div_ceil(2))
}

#[derive(Default)]
struct JsonTokenByteCounter {
    bytes: usize,
    ascii_bytes: usize,
    non_ascii_chars: usize,
}

impl std::io::Write for JsonTokenByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.bytes = self.bytes.saturating_add(buf.len());
        if buf.is_ascii() {
            self.ascii_bytes = self.ascii_bytes.saturating_add(buf.len());
        } else {
            for &b in buf {
                if b < 0x80 {
                    self.ascii_bytes += 1;
                } else if (b & 0xC0) != 0x80 {
                    self.non_ascii_chars += 1;
                }
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Zero-allocation `(serialized_bytes, estimated_tokens)` for a `serde_json::Value`,
/// identical to `serde_json::to_string(value)` + `estimate_text_tokens`.
fn json_value_len_and_tokens(value: &serde_json::Value) -> (usize, usize) {
    let mut counter = JsonTokenByteCounter::default();
    if serde_json::to_writer(&mut counter, value).is_err() {
        return (0, 0);
    }
    let tokens = counter
        .ascii_bytes
        .div_ceil(4)
        .saturating_add(counter.non_ascii_chars.saturating_mul(3).div_ceil(2));
    (counter.bytes, tokens)
}

fn estimate_compact_json_tokens(value: &serde_json::Value) -> usize {
    json_value_len_and_tokens(value).1
}

fn tool_tokens(tool: &ToolDefinition) -> usize {
    estimate_text_tokens(&tool.name)
        .saturating_add(estimate_text_tokens(&tool.description))
        .saturating_add(estimate_compact_json_tokens(&tool.parameters))
}

fn estimate_user_content_tokens(content: &[UserContent]) -> usize {
    content
        .iter()
        .map(|c| match c {
            UserContent::Text { text } => estimate_text_tokens(text),
            UserContent::Image(_) => IMAGE_TOKEN_ESTIMATE,
        })
        .fold(0usize, usize::saturating_add)
}

fn estimate_message_tokens(msg: &Message) -> usize {
    match msg {
        Message::User { content, .. } => estimate_user_content_tokens(content),
        Message::Assistant(asst) => asst
            .content
            .iter()
            .map(|b| match b {
                ContentBlock::Text { text, .. } => estimate_text_tokens(text),
                ContentBlock::Thinking { thinking, .. } => estimate_text_tokens(thinking),
                ContentBlock::RedactedThinking { data } => data.len().div_ceil(4),
                ContentBlock::ToolCall {
                    name,
                    raw_arguments,
                    arguments,
                    ..
                } => {
                    let args_tokens = if !raw_arguments.is_empty() {
                        estimate_text_tokens(raw_arguments)
                    } else {
                        estimate_compact_json_tokens(arguments)
                    };
                    estimate_text_tokens(name).saturating_add(args_tokens)
                }
            })
            .fold(0usize, usize::saturating_add),
        Message::ToolResult(tr) => estimate_text_tokens(&tr.tool_name)
            .saturating_add(estimate_user_content_tokens(&tr.content)),
    }
}

pub(crate) fn context_byte_size(ctx: &Context) -> usize {
    let mut bytes = ctx.system_prompt.as_deref().map_or(0, str::len);
    for msg in &ctx.messages {
        bytes = bytes.saturating_add(message_byte_len(msg));
    }
    bytes
}

fn message_byte_len(msg: &Message) -> usize {
    message_len_and_tokens(msg).0
}

/// Single-pass `(serialized_structure_bytes, estimated_tokens)` for one message.
///
/// The projection path needs BOTH the byte size and the token estimate of nearly every message
/// (two--three times per turn), so fusing them removes a full duplicate tree walk, and it also
/// avoids the throwaway `arguments.to_string()` allocation by measuring the JSON structurally
/// (identical to `serde_json::to_string(&value).len()`).
fn message_len_and_tokens(msg: &Message) -> (usize, usize) {
    match msg {
        Message::User { content, .. } => {
            let mut bytes = 0usize;
            let mut tokens = 0usize;
            for item in content {
                match item {
                    UserContent::Text { text } => {
                        bytes = bytes.saturating_add(text.len());
                        tokens = tokens.saturating_add(estimate_text_tokens(text));
                    }
                    UserContent::Image(img) => {
                        bytes = bytes.saturating_add(img.data.len());
                        tokens = tokens.saturating_add(IMAGE_TOKEN_ESTIMATE);
                    }
                }
            }
            (bytes, tokens)
        }
        Message::Assistant(asst) => {
            let mut bytes = 0usize;
            let mut tokens = 0usize;
            for block in &asst.content {
                match block {
                    ContentBlock::Text { text, .. } => {
                        bytes = bytes.saturating_add(text.len());
                        tokens = tokens.saturating_add(estimate_text_tokens(text));
                    }
                    ContentBlock::Thinking { thinking, .. } => {
                        bytes = bytes.saturating_add(thinking.len());
                        tokens = tokens.saturating_add(estimate_text_tokens(thinking));
                    }
                    ContentBlock::RedactedThinking { data } => {
                        bytes = bytes.saturating_add(data.len());
                        tokens = tokens.saturating_add(data.len().div_ceil(4));
                    }
                    ContentBlock::ToolCall {
                        name,
                        raw_arguments,
                        arguments,
                        ..
                    } => {
                        let (args_len, args_tokens) = if !raw_arguments.is_empty() {
                            (raw_arguments.len(), estimate_text_tokens(raw_arguments))
                        } else {
                            json_value_len_and_tokens(arguments)
                        };
                        bytes = bytes.saturating_add(name.len()).saturating_add(args_len);
                        tokens = tokens
                            .saturating_add(estimate_text_tokens(name))
                            .saturating_add(args_tokens);
                    }
                }
            }
            (bytes, tokens)
        }
        Message::ToolResult(tr) => {
            let mut bytes = tr.tool_name.len();
            let mut tokens = estimate_text_tokens(&tr.tool_name);
            for item in &tr.content {
                match item {
                    UserContent::Text { text } => {
                        bytes = bytes.saturating_add(text.len());
                        tokens = tokens.saturating_add(estimate_text_tokens(text));
                    }
                    UserContent::Image(img) => {
                        bytes = bytes.saturating_add(img.data.len());
                        tokens = tokens.saturating_add(IMAGE_TOKEN_ESTIMATE);
                    }
                }
            }
            (bytes, tokens)
        }
    }
}

fn user_content_bytes(content: &[UserContent]) -> usize {
    content
        .iter()
        .map(|c| match c {
            UserContent::Text { text } => text.len(),
            UserContent::Image(img) => img.data.len(),
        })
        .fold(0usize, usize::saturating_add)
}

fn message_timestamp(msg: &Message) -> u64 {
    match msg {
        Message::User { timestamp, .. } => *timestamp,
        Message::Assistant(a) => a.timestamp,
        Message::ToolResult(tr) => tr.timestamp,
    }
}

/// Result of [`prune_old_tool_results`]: the highest folded working index.
struct PruneOutcome {
    last_folded_idx: usize,
}

fn prune_old_tool_results(
    messages: &mut [Message],
    totals: &mut HistoryScan,
    keep_recent: usize,
    min_fold_bytes: usize,
    preview_bytes: usize,
) -> Option<PruneOutcome> {
    let tr_count = totals.tool_results;
    if tr_count <= keep_recent {
        return None;
    }
    let fold_count = tr_count - keep_recent;
    let mut seen = 0usize;
    let mut last_folded = None;
    for (idx, msg) in messages.iter_mut().enumerate() {
        if seen == fold_count {
            break;
        }
        if let Message::ToolResult(tr) = msg {
            seen += 1;
            let before_tokens = estimate_text_tokens(&tr.tool_name)
                .saturating_add(estimate_user_content_tokens(&tr.content));
            let before_bytes = tr
                .tool_name
                .len()
                .saturating_add(user_content_bytes(&tr.content));
            if fold_tool_result(tr, min_fold_bytes, preview_bytes) {
                // Replace the pre-fold contribution instead of adding the folded one on top.
                let after_tokens = estimate_text_tokens(&tr.tool_name)
                    .saturating_add(estimate_user_content_tokens(&tr.content));
                let after_bytes = tr
                    .tool_name
                    .len()
                    .saturating_add(user_content_bytes(&tr.content));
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
    }
    last_folded.map(|last_folded_idx| PruneOutcome { last_folded_idx })
}

/// Folds an oversized `ToolResult` payload into the exact `[pruned old tool_result ...]` marker.
/// Returns `true` when the content was mutated so callers can refresh running size totals.
fn fold_tool_result(
    tr: &mut ToolResultMessage,
    min_fold_bytes: usize,
    preview_bytes: usize,
) -> bool {
    if tr.content.is_empty() {
        return false;
    }
    let orig_bytes = user_content_bytes(&tr.content);
    if orig_bytes < min_fold_bytes {
        return false;
    }
    // Single text item: preview directly off the borrowed payload (no flattening allocation).
    if let [UserContent::Text { text }] = &tr.content[..] {
        tr.content = vec![UserContent::text(pruned_marker(
            tr.tool_name.as_str(),
            tr.is_error,
            orig_bytes,
            0,
            text,
            preview_bytes,
        ))];
        return true;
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
    tr.content = vec![UserContent::text(pruned_marker(
        tr.tool_name.as_str(),
        tr.is_error,
        orig_bytes,
        image_count,
        text_buf.as_str(),
        preview_bytes,
    ))];
    true
}

fn pruned_marker(
    tool_name: &str,
    is_error: bool,
    orig_bytes: usize,
    image_count: usize,
    text: &str,
    preview_bytes: usize,
) -> String {
    let preview = utf8_prefix(text.trim(), preview_bytes).replace('\n', " ");
    let img_note = if image_count > 0 {
        format!(", {image_count} image(s) omitted")
    } else {
        String::new()
    };
    let status = if is_error { "error" } else { "ok" };
    format!(
        "[pruned old tool_result for `{tool_name}` ({status}, {orig_bytes} bytes{img_note}): {preview}...]"
    )
}

/// Partition `messages` into indivisible atomic exchange groups so compaction NEVER splits an
/// `Assistant(ToolCall)` from its immediately following `ToolResult` messages.
fn find_safe_compaction_cut(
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
fn deterministic_prefix_digest(prefix: &[Message]) -> String {
    let mut entries: Vec<String> = Vec::new();
    let mut tool_counts: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    for msg in prefix {
        match msg {
            Message::User { content, .. } => {
                let text = content
                    .iter()
                    .filter_map(|c| match c {
                        UserContent::Text { text } => Some(text.as_str()),
                        UserContent::Image(_) => None,
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                let snippet = utf8_prefix(text.trim(), 160).replace('\n', " ");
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
        // Keep earliest 2 entries (prior summary / initial goal) + most recent 10 entries!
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

fn render_single_message_for_summary(msg: &Message) -> Option<String> {
    match msg {
        Message::User { content, .. } => {
            let text = content
                .iter()
                .filter_map(|c| match c {
                    UserContent::Text { text } => Some(text.as_str()),
                    UserContent::Image(_) => None,
                })
                .collect::<Vec<_>>()
                .join(" ");
            Some(format!("USER: {}\n", utf8_prefix(&text, 600)))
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
                        Some(format!("{name}({})", utf8_prefix(&args_str, 80)))
                    }
                    _ => None,
                })
                .collect();
            match (text.is_empty(), tool_calls.is_empty()) {
                (true, true) => None,
                (false, true) => Some(format!("ASSISTANT: {}\n", utf8_prefix(&text, 600))),
                (true, false) => Some(format!(
                    "ASSISTANT [calls: {}]\n",
                    utf8_prefix(&tool_calls.join(", "), 400)
                )),
                (false, false) => Some(format!(
                    "ASSISTANT: {} [calls: {}]\n",
                    utf8_prefix(&text, 450),
                    utf8_prefix(&tool_calls.join(", "), 200)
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
            Some(format!(
                "TOOL({}): {}\n",
                tr.tool_name,
                utf8_prefix(&text, 300)
            ))
        }
    }
}

/// Render messages for LLM summarization using a head (20%) + tail (80%) byte budget so BOTH
/// initial user goals / prior summary AND the most recent conversation history are preserved.
fn render_messages_for_summary(messages: &[Message], max_bytes: usize) -> String {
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

fn shrink_extreme_messages(messages: &mut [Message], max_block_bytes: usize) {
    let drop_images = max_block_bytes <= 512;
    for msg in messages {
        match msg {
            Message::User { content, .. } => {
                for item in content {
                    match item {
                        UserContent::Text { text } => {
                            if text.len() > max_block_bytes {
                                let prefix = utf8_prefix(text, max_block_bytes).to_string();
                                *text = format!(
                                    "{prefix}\n[... compacted due to context overflow ...]"
                                );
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
                let _ = fold_tool_result(tr, (max_block_bytes / 4).max(32), 128);
                if drop_images {
                    for item in &mut tr.content {
                        if matches!(item, UserContent::Image(_)) {
                            *item = UserContent::text("[image omitted due to context overflow]");
                        }
                    }
                }
            }
            Message::Assistant(asst) => {
                for block in &mut asst.content {
                    match block {
                        ContentBlock::Text { text, .. } if text.len() > max_block_bytes => {
                            let prefix = utf8_prefix(text, max_block_bytes).to_string();
                            *text =
                                format!("{prefix}\n[... compacted due to context overflow ...]");
                        }
                        ContentBlock::Thinking { thinking, .. }
                            if thinking.len() > max_block_bytes =>
                        {
                            let prefix = utf8_prefix(thinking, max_block_bytes).to_string();
                            *thinking =
                                format!("{prefix}\n[... compacted due to context overflow ...]");
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn utf8_prefix(s: &str, max_bytes: usize) -> &str {
    &s[..crate::config::floor_char_boundary(s, max_bytes)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordis_agent_ir::{Api, ImageContent, StopReason, Usage};

    fn make_tool_asst(call_id: &str, name: &str) -> Message {
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::ToolCall {
                id: call_id.to_string(),
                name: name.to_string(),
                arguments: serde_json::json!({}),
                raw_arguments: "{}".to_string(),
                parse_error: None,
                incomplete: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "p".to_string(),
            model: "m".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: 1,
        })
    }

    fn make_tr(call_id: &str, name: &str, body: String) -> Message {
        Message::ToolResult(ToolResultMessage {
            tool_call_id: call_id.to_string(),
            tool_name: name.to_string(),
            content: vec![UserContent::text(body)],
            is_error: false,
            timestamp: 2,
        })
    }

    #[test]
    fn safe_compaction_cut_never_splits_tool_call_from_tool_result() {
        let msgs = vec![
            Message::user_text("u1"),
            make_tool_asst("c1", "read_file"),
            make_tr("c1", "read_file", "x".repeat(2000)),
            make_tool_asst("c2", "read_file"),
            make_tr("c2", "read_file", "y".repeat(2000)),
            Message::user_text("u2"),
        ];
        let cut = find_safe_compaction_cut(&msgs, 2, false, 1).unwrap();
        assert_eq!(cut, 3);
        assert!(matches!(msgs[cut], Message::Assistant(_)));
    }

    #[test]
    fn deterministic_pruning_keeps_recent_and_folds_older_tool_results() {
        let mut msgs = vec![
            Message::user_text("start"),
            make_tool_asst("c1", "read_file"),
            make_tr("c1", "read_file", "A".repeat(4000)),
            make_tool_asst("c2", "search_files"),
            make_tr("c2", "search_files", "B".repeat(4000)),
        ];
        let mut totals = measure_messages(&msgs);
        prune_old_tool_results(&mut msgs, &mut totals, 1, 512, 64);
        let Message::ToolResult(old_tr) = &msgs[2] else {
            panic!("expected tool result");
        };
        let Message::ToolResult(new_tr) = &msgs[4] else {
            panic!("expected tool result");
        };
        let UserContent::Text { text: old_t } = &old_tr.content[0] else {
            panic!("expected text");
        };
        let UserContent::Text { text: new_t } = &new_tr.content[0] else {
            panic!("expected text");
        };
        assert!(old_t.starts_with("[pruned old tool_result for `read_file`"));
        assert_eq!(new_t.len(), 4000);
    }

    #[test]
    fn token_estimator_uses_fixed_image_cost_and_cjk_weighting() {
        // A single 500 KiB base64 image must NOT inflate to 125,000 tokens.
        let img_msg = Message::User {
            content: vec![UserContent::Image(ImageContent {
                mime_type: "image/png".to_string(),
                data: "A".repeat(500_000),
                is_url: false,
            })],
            timestamp: 1,
            synthetic: false,
        };
        let img_tokens = estimate_context_tokens(None, &[img_msg], &[]);
        assert_eq!(img_tokens, IMAGE_TOKEN_ESTIMATE);

        // 100 Chinese characters (~300 UTF-8 bytes): old `bytes / 4` gave 75 tokens (severe
        // underestimate); weighted CJK estimation gives 150 tokens (~1.5 tokens/char).
        let cjk = "中".repeat(100);
        let cjk_tokens = estimate_text_tokens(&cjk);
        assert_eq!(cjk_tokens, 150);

        // Small model window scales default thresholds down proportionally.
        let (soft, hard) =
            effective_token_thresholds(&ContextPolicyConfig::default(), Some(8_192), Some(2_048));
        assert!(
            soft < 4_000 && hard < 5_000 && soft < hard,
            "soft={soft} hard={hard}"
        );
    }

    #[test]
    fn summary_render_and_digest_preserve_initial_goal_and_most_recent_tail() {
        let mut msgs = Vec::new();
        msgs.push(Message::user_text("INITIAL_GOAL_KEEP_ME"));
        for i in 1..=60 {
            msgs.push(Message::user_text(format!(
                "MIDDLE_MSG_{i}_{}",
                "x".repeat(450)
            )));
        }
        msgs.push(Message::user_text("LATEST_CRITICAL_ERROR_KEEP_ME"));

        let rendered = render_messages_for_summary(&msgs, 4_000);
        assert!(rendered.contains("INITIAL_GOAL_KEEP_ME"), "{rendered}");
        assert!(
            rendered.contains("LATEST_CRITICAL_ERROR_KEEP_ME"),
            "{rendered}"
        );
        assert!(rendered.contains("middle message(s) omitted"), "{rendered}");

        let digest = deterministic_prefix_digest(&msgs);
        assert!(digest.contains("INITIAL_GOAL_KEEP_ME"), "{digest}");
        assert!(digest.contains("LATEST_CRITICAL_ERROR_KEEP_ME"), "{digest}");
    }

    #[tokio::test]
    async fn pinned_pruned_until_watermark_prevents_sliding_window_prefix_churn() {
        let policy = DefaultContextPolicy::new(ContextPolicyConfig {
            soft_prune_tokens: 1_200,
            hard_compact_tokens: 2_800,
            keep_recent_tool_results: 2,
            keep_recent_messages: 4,
            folded_result_min_bytes: 256,
            ..ContextPolicyConfig::default()
        });
        let app = cordis::core::App::new();
        let cancel = CancelToken::new();

        let mut msgs = vec![Message::user_text("start")];
        for i in 0..4 {
            msgs.push(Message::Assistant(AssistantMessage {
                content: vec![ContentBlock::ToolCall {
                    id: format!("tc_{i}"),
                    name: "read_file".into(),
                    arguments: serde_json::json!({"path": "a.rs"}),
                    raw_arguments: String::new(),
                    parse_error: None,
                    incomplete: false,
                }],
                api: cordis_agent_ir::Api::OpenAiCompletions,
                stop_reason: cordis_agent_ir::StopReason::ToolUse,
                usage: Default::default(),
                model: "m".into(),
                provider: "p".into(),
                response_id: None,
                error_message: None,
                timestamp: i as u64,
            }));
            msgs.push(Message::ToolResult(ToolResultMessage {
                tool_call_id: format!("tc_{i}"),
                tool_name: "read_file".into(),
                content: vec![UserContent::text("A".repeat(1_400))],
                is_error: false,
                timestamp: i as u64,
            }));
        }

        let p1 = policy
            .prepare_context(ContextView {
                session_id: "s",
                run_id: "r",
                turn: 1,
                model_alias: None,
                model_context_window: None,
                model_max_output_tokens: None,
                system_prompt: Some("sys"),
                messages: &msgs,
                compaction_checkpoint: None,
                tools: &[],
                tool_choice: None,
                compaction_level: 0,
                ctx: &app.root,
                cancel: &cancel,
            })
            .await
            .expect("p1");
        let cp = p1.new_checkpoint.expect("soft prune must pin pruned_until");
        assert_eq!(cp.covered_until, 0);
        assert!(cp.pruned_until > 0);
        let mut prev_projected = p1.context.messages;

        // Append 3 small exchanges staying under soft_prune_tokens once `pruned_until` is applied.
        // The prefix MUST remain byte-for-byte identical (no sliding-window mutation).
        for step in 4..7 {
            msgs.push(Message::Assistant(AssistantMessage {
                content: vec![ContentBlock::ToolCall {
                    id: format!("tc_{step}"),
                    name: "read_file".into(),
                    arguments: serde_json::json!({"path": "b.rs"}),
                    raw_arguments: String::new(),
                    parse_error: None,
                    incomplete: false,
                }],
                api: cordis_agent_ir::Api::OpenAiCompletions,
                stop_reason: cordis_agent_ir::StopReason::ToolUse,
                usage: Default::default(),
                model: "m".into(),
                provider: "p".into(),
                response_id: None,
                error_message: None,
                timestamp: step as u64,
            }));
            msgs.push(Message::ToolResult(ToolResultMessage {
                tool_call_id: format!("tc_{step}"),
                tool_name: "read_file".into(),
                content: vec![UserContent::text("ok")],
                is_error: false,
                timestamp: step as u64,
            }));

            let next = policy
                .prepare_context(ContextView {
                    session_id: "s",
                    run_id: "r",
                    turn: step as u32,
                    model_alias: None,
                    model_context_window: None,
                    model_max_output_tokens: None,
                    system_prompt: Some("sys"),
                    messages: &msgs,
                    compaction_checkpoint: Some(&cp),
                    tools: &[],
                    tool_choice: None,
                    compaction_level: 0,
                    ctx: &app.root,
                    cancel: &cancel,
                })
                .await
                .expect("next");
            assert!(
                next.new_checkpoint.is_none(),
                "hysteresis should hold without re-pruning under soft_prune_tokens"
            );
            assert_eq!(
                &next.context.messages[..prev_projected.len()],
                prev_projected.as_slice(),
                "historical prefix must stay strictly append-only at step {step}"
            );
            prev_projected = next.context.messages;
        }
        app.close().await;
    }

    #[tokio::test]
    async fn soft_and_hard_thresholds_include_system_and_tools_with_pinned_watermark() {
        let policy = DefaultContextPolicy::new(ContextPolicyConfig {
            soft_prune_tokens: 400,
            hard_compact_tokens: 900,
            keep_recent_tool_results: 1,
            keep_recent_messages: 2,
            folded_result_min_bytes: 128,
            ..ContextPolicyConfig::default()
        });
        let app = cordis::core::App::new();
        let cancel = CancelToken::new();

        // Messages alone are ~260 tokens (< 400 soft_prune_tokens), but system_prompt + tool
        // schema add ~200 tokens (> 400). With `pruned_until = 1`, soft pruning MUST still trigger.
        let msgs = vec![
            Message::user_text("start"),
            make_tool_asst("tc_0", "read_file"),
            make_tr("tc_0", "read_file", "A".repeat(450)),
            make_tool_asst("tc_1", "read_file"),
            make_tr("tc_1", "read_file", "B".repeat(450)),
        ];
        let cp = CompactionCheckpoint {
            covered_until: 0,
            pruned_until: 1,
            summary: String::new(),
            created_at_ms: 0,
        };
        let sys_prompt = "S".repeat(400);
        let tools = vec![ToolDefinition {
            name: "read_file".to_string(),
            description: "D".repeat(400),
            parameters: serde_json::json!({ "type": "object" }),
            strict: None,
        }];

        let prepared = policy
            .prepare_context(ContextView {
                session_id: "s-overhead",
                run_id: "r-overhead",
                turn: 2,
                model_alias: None,
                model_context_window: None,
                model_max_output_tokens: None,
                system_prompt: Some(&sys_prompt),
                messages: &msgs,
                compaction_checkpoint: Some(&cp),
                tools: &tools,
                tool_choice: None,
                compaction_level: 0,
                ctx: &app.root,
                cancel: &cancel,
            })
            .await
            .expect("prepare_context");

        assert!(
            prepared.new_checkpoint.is_some(),
            "system_prompt + tools overhead must count toward soft_prune_tokens"
        );
        let Message::ToolResult(old_tr) = &prepared.context.messages[2] else {
            panic!("expected ToolResult at index 2");
        };
        let UserContent::Text { text } = &old_tr.content[0] else {
            panic!("expected folded text");
        };
        assert!(text.starts_with("[pruned old tool_result for `read_file`"));
        app.close().await;
    }
}
