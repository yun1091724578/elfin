//! Pluggable LLM compaction summarizer trait and default `"provider@1::complete"` client
//! supporting Cache-Safe prefix-reusing summarization (reusing the live conversation's warm
//! provider KV cache) with automatic standalone fallback, strict truncation/tool-call rejection,
//! and incremental checkpoint merging.

use crate::config::{DEFAULT_MAX_SUMMARY_TOKENS, REASONING_MIN_SUMMARY_TOKENS};
use crate::error::{ContextError, ContextResult};
use crate::estimate::SUMMARY_RENDER_MAX_BYTES;
use crate::prune::render_messages_for_summary;
use corin::core::{BoxFuture, CallOptions, CancelToken, Ctx};
use elfin_ir::{
    messages_prefix_fingerprint, opaque_session_cache_key, sanitize_messages_for_recovery,
    AssistantMessage, CacheRetention, ContentBlock, Context, ContextWireProfile, Message, ModelRef,
    ProviderCallRequest, StopReason, ToolDefinition, Usage, WireStreamOptions,
};

/// Request handed to a [`ContextSummarizer`] when condensing older history prefix messages.
pub struct SummarizeRequest<'a> {
    pub session_id: &'a str,
    pub run_id: &'a str,
    pub model_alias: Option<&'a str>,
    pub model_max_output_tokens: Option<u32>,
    pub model_reasoning: bool,
    pub summarizer_model: Option<&'a str>,
    /// Live conversation system prompt (enables Cache-Safe prefix-reusing summarization).
    pub live_system_prompt: Option<&'a str>,
    /// Live conversation tool schemas (enables Cache-Safe prefix-reusing summarization).
    pub live_tools: &'a [ToolDefinition],
    /// Compaction escalation level (`0` = normal pressure or `/compact`; `>= 1` = overflow recovery).
    pub compaction_level: u32,
    /// Whether the active recovered session strips images on the wire.
    pub strip_images: bool,
    /// Whether the active recovered session strips reasoning blocks on the wire.
    pub strip_reasoning: bool,
    /// Optional non-secret live wire profile (reasoning effort, temperature, cache retention,
    /// opaque cache key) so Cache-Safe Fork matches the active conversation's KV-cache envelope.
    pub live_wire_profile: Option<&'a ContextWireProfile>,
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

/// Pluggable summarizer used by [`crate::policy::DefaultContextPolicy`] during hard context
/// compaction.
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

/// Structured default prompt for first-time hard compaction summaries.
pub const DEFAULT_SUMMARY_PROMPT: &str = "Summarize the earlier agent conversation concisely for continuation using these exact sections:\n\
1. Goals: user objective and non-negotiable constraints.\n\
2. Modified Files & State: exact file paths changed, created, or inspected and their current status.\n\
3. Key Decisions: architectural/implementation choices and why.\n\
4. Failed Approaches / Dead Ends: attempted hypotheses, edits, or commands that failed and why (do not repeat these).\n\
5. Pending Work: remaining steps, open questions, or unresolved errors.\n\
6. Verified Facts: commands/tests run and exact observed outcomes.\n\
Do not invent facts or drop concrete identifiers, file paths, or error messages.";

/// Structured incremental merge prompt when compacting a prefix that already begins with `<context_summary>`.
pub const DEFAULT_INCREMENTAL_MERGE_PROMPT: &str = "Merge the existing <context_summary> with the subsequent conversation turns into a single updated summary using these exact sections:\n\
1. Goals\n\
2. Modified Files & State\n\
3. Key Decisions\n\
4. Failed Approaches / Dead Ends\n\
5. Pending Work\n\
6. Verified Facts\n\
Preserve all still-relevant constraints, decisions, dead ends, and file paths from the prior summary while incorporating newer progress and removing superseded items. Do not invent facts.";

/// Trailing user instruction appended onto the live conversation prefix for Cache-Safe
/// summarization (reusing the provider's warm KV cache over `system_prompt + tools + prefix`).
const CACHE_SAFE_NO_TOOL_GUARD: &str = "\n\nCONTEXT CHECKPOINT COMPACTION DIRECTIVE:\n\
- Output ONLY the checkpoint summary text in plain Markdown.\n\
- Do NOT call any tool and do NOT continue executing the task in this reply.\n\
- Do NOT mention this compaction directive inside the summary.";

fn prefix_has_prior_summary(messages: &[Message]) -> bool {
    matches!(
        messages.first(),
        Some(Message::User {
            synthetic: true,
            content,
            ..
        }) if content.iter().any(|c| matches!(c, elfin_ir::UserContent::Text { text } if text.starts_with("<context_summary")))
    )
}

fn validate_summary_response(msg: &AssistantMessage) -> ContextResult<String> {
    // Positive allowlist: only a clean `StopReason::Stop` completion is eligible to overwrite
    // compacted session history. Reject truncation (`Length`), refusals (`Refusal`,
    // `ContentFilter`), tool-use turns, pauses, aborts, and errors uniformly.
    if msg.stop_reason != StopReason::Stop {
        return Err(ContextError::summarize_failed(format!(
            "compaction summarizer did not finish cleanly (stop_reason: {:?})",
            msg.stop_reason
        )));
    }
    if msg
        .content
        .iter()
        .any(|b| matches!(b, ContentBlock::ToolCall { .. }))
    {
        return Err(ContextError::summarize_failed(
            "compaction summarizer attempted to invoke a tool",
        ));
    }
    if msg.content.iter().any(|b| {
        matches!(
            b,
            ContentBlock::Text {
                is_refusal: true,
                ..
            }
        )
    }) {
        return Err(ContextError::summarize_failed(
            "compaction summarizer returned a refusal block",
        ));
    }
    let text = msg.text();
    if text.trim().is_empty() {
        return Err(ContextError::summarize_failed(
            "compaction summarizer returned empty summary",
        ));
    }
    Ok(text)
}

fn merge_usage(acc: &mut Option<Usage>, next: &Usage) {
    match acc {
        Some(existing) => existing.saturating_add_assign(next),
        None => *acc = Some(next.clone()),
    }
}

/// Built-in summarizer delegating compaction summary generation to Corin `"provider@1::complete"`.
#[derive(Debug, Clone)]
pub struct ProviderContextSummarizer {
    pub model_alias: Option<String>,
    pub max_summary_tokens: Option<u32>,
    pub custom_prompt: Option<String>,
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
            custom_prompt: None,
        }
    }

    pub fn with_max_summary_tokens(mut self, max_summary_tokens: Option<u32>) -> Self {
        self.max_summary_tokens = max_summary_tokens;
        self
    }

    pub fn with_custom_prompt(mut self, custom_prompt: Option<String>) -> Self {
        self.custom_prompt = custom_prompt;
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
        let req_model_alias = req.model_alias.map(str::trim).filter(|s| !s.is_empty());
        let dedicated_summarizer = req
            .summarizer_model
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.model_alias
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let using_different_model =
            dedicated_summarizer.is_some_and(|s| Some(s) != req_model_alias);
        let effective_alias = dedicated_summarizer.or(req_model_alias).map(str::to_string);
        let model = effective_alias.clone().map(ModelRef::Alias);
        let digest_input = render_messages_for_summary(req.messages, SUMMARY_RENDER_MAX_BYTES);
        let max_summary_tokens = self.max_summary_tokens;
        let req_model_reasoning = req.model_reasoning;
        let req_model_max_output_tokens = req.model_max_output_tokens.filter(|&cap| cap > 0);
        let trimmed_sid = req.session_id.trim();
        let live_wire_profile = req.live_wire_profile.cloned();
        let effective_cache_retention = live_wire_profile
            .as_ref()
            .map_or(CacheRetention::Short, |p| p.cache_retention);
        let opaque_sid_key =
            (!trimmed_sid.is_empty()).then(|| opaque_session_cache_key(trimmed_sid));
        let live_cache_key = if effective_cache_retention == CacheRetention::None {
            None
        } else {
            live_wire_profile
                .as_ref()
                .and_then(|p| p.cache_key.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| opaque_sid_key.clone())
        };
        let strip_reasoning = req.strip_reasoning;
        let standalone_cache_key = if effective_cache_retention == CacheRetention::None {
            None
        } else if let Some(opaque) = opaque_sid_key {
            Some(format!("compact:{opaque}"))
        } else {
            Some(format!(
                "compact:{:016x}",
                messages_prefix_fingerprint(req.messages)
            ))
        };
        let summary_instruction = self.custom_prompt.clone().unwrap_or_else(|| {
            if prefix_has_prior_summary(req.messages) {
                DEFAULT_INCREMENTAL_MERGE_PROMPT.to_string()
            } else {
                DEFAULT_SUMMARY_PROMPT.to_string()
            }
        });
        let can_try_cache_safe = !live_wire_profile
            .as_ref()
            .is_some_and(|p| p.single_summary_request)
            && !using_different_model
            && req.compaction_level == 0
            && !req.messages.is_empty()
            && (req.live_system_prompt.is_some() || !req.live_tools.is_empty());
        let cache_safe_ctx = can_try_cache_safe.then(|| {
            let mut fork_msgs = req.messages.to_vec();
            sanitize_messages_for_recovery(&mut fork_msgs, req.strip_images, req.strip_reasoning);
            fork_msgs.push(Message::user_text(format!(
                "{summary_instruction}{CACHE_SAFE_NO_TOOL_GUARD}"
            )));
            Context {
                system_prompt: req.live_system_prompt.map(str::to_string),
                messages: fork_msgs,
                tools: req.live_tools.to_vec(),
                tool_choice: None,
            }
        });

        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(ContextError::cancelled("compaction summarizer cancelled"));
            }
            let (effective_reasoning, effective_max_output) = if using_different_model {
                resolve_dedicated_summarizer_caps(
                    &ctx,
                    &cancel,
                    effective_alias.as_deref().unwrap_or_default(),
                )
                .await
            } else {
                (req_model_reasoning, req_model_max_output_tokens)
            };
            if cancel.is_cancelled() {
                return Err(ContextError::cancelled("compaction summarizer cancelled"));
            }
            let desired = if effective_reasoning {
                Some(
                    max_summary_tokens
                        .unwrap_or(DEFAULT_MAX_SUMMARY_TOKENS)
                        .max(REASONING_MIN_SUMMARY_TOKENS),
                )
            } else {
                max_summary_tokens
            };
            let max_tokens = match (desired, effective_max_output.filter(|&cap| cap > 0)) {
                (Some(t), Some(cap)) => Some(t.min(cap)),
                (other, _) => other,
            };

            let mut total_usage: Option<Usage> = None;

            // Primary path: Cache-Safe prefix-reusing fork over the live request's warm KV cache.
            // Mirrors the active run's non-secret wire profile (`reasoning_effort`, `temperature`,
            // `cache_retention`, opaque `cache_key`, and `strip_reasoning`) so wire reasoning blocks
            // and prompt-cache routing stay byte-aligned across Anthropic, OpenAI, and DeepSeek.
            if let Some(fork_context) = cache_safe_ctx {
                let profile = live_wire_profile.unwrap_or_default();
                let (fork_reasoning_effort, fork_disable_reasoning) = if strip_reasoning {
                    (None, true)
                } else {
                    (profile.reasoning_effort, profile.disable_reasoning)
                };
                let fork_max_tokens = if !fork_disable_reasoning
                    && (effective_reasoning || fork_reasoning_effort.is_some())
                {
                    let desired_fork = max_summary_tokens
                        .unwrap_or(DEFAULT_MAX_SUMMARY_TOKENS)
                        .max(REASONING_MIN_SUMMARY_TOKENS);
                    match effective_max_output.filter(|&cap| cap > 0) {
                        Some(cap) => Some(desired_fork.min(cap)),
                        None => Some(desired_fork),
                    }
                } else {
                    max_tokens
                };
                let fork_req = ProviderCallRequest {
                    model: model.clone(),
                    context: fork_context,
                    options: WireStreamOptions {
                        max_tokens: fork_max_tokens,
                        temperature: profile.temperature,
                        reasoning_effort: fork_reasoning_effort,
                        disable_reasoning: fork_disable_reasoning,
                        cache_retention: effective_cache_retention,
                        cache_key: live_cache_key.clone(),
                        ..WireStreamOptions::default()
                    },
                };
                match elfin_contracts::ProviderContractClient::new(&ctx)
                    .with_options(CallOptions::new().with_cancel(cancel.clone()))
                    .complete(fork_req)
                    .await
                {
                    Ok(msg) => {
                        merge_usage(&mut total_usage, &msg.usage);
                        if let Ok(text) = validate_summary_response(&msg) {
                            return Ok(SummaryOutput {
                                text,
                                usage: total_usage,
                            });
                        }
                    }
                    Err(_) if cancel.is_cancelled() => {
                        return Err(ContextError::cancelled("compaction summarizer cancelled")
                            .with_usage(total_usage));
                    }
                    Err(_) => {
                        // Fall through to standalone rendered-text summarization.
                    }
                }
            }

            if cancel.is_cancelled() {
                return Err(ContextError::cancelled("compaction summarizer cancelled")
                    .with_usage(total_usage));
            }

            // Fallback (or dedicated summarizer model / overflow recovery): standalone text digest
            // with tools omitted and reasoning disabled to minimize cold prefill and latency, while
            // strictly preserving the caller's `cache_retention` policy and opaque cache key.
            let standalone_req = ProviderCallRequest {
                model,
                context: Context {
                    system_prompt: Some(summary_instruction),
                    messages: vec![Message::user_text(digest_input)],
                    tools: Vec::new(),
                    tool_choice: None,
                },
                options: WireStreamOptions {
                    max_tokens,
                    disable_reasoning: effective_reasoning,
                    cache_retention: effective_cache_retention,
                    cache_key: standalone_cache_key,
                    ..WireStreamOptions::default()
                },
            };
            let msg = elfin_contracts::ProviderContractClient::new(&ctx)
                .with_options(CallOptions::new().with_cancel(cancel.clone()))
                .complete(standalone_req)
                .await
                .map_err(|e| {
                    if cancel.is_cancelled() {
                        ContextError::cancelled("compaction summarizer cancelled")
                    } else {
                        ContextError::summarize_failed(format!(
                            "compaction summarizer call failed: {e}"
                        ))
                    }
                    .with_usage(total_usage.clone())
                })?;
            merge_usage(&mut total_usage, &msg.usage);
            let text =
                validate_summary_response(&msg).map_err(|e| e.with_usage(total_usage.clone()))?;
            Ok(SummaryOutput {
                text,
                usage: total_usage,
            })
        })
    }
}

/// Resolve `(reasoning, max_output_tokens)` for a dedicated summarizer model distinct from the
/// main chat model, checking `provider@1::list_models()` first (covers custom registered aliases),
/// then `elfin_ir::catalog::lookup_known_model`, and safely defaulting to `(false, None)` when
/// unknown so we never conflate the main chat model's reasoning flag with a dedicated summarizer.
async fn resolve_dedicated_summarizer_caps(
    ctx: &Ctx,
    cancel: &CancelToken,
    effective_model: &str,
) -> (bool, Option<u32>) {
    if effective_model.is_empty() {
        return (false, None);
    }
    if let Ok(models) = elfin_contracts::ProviderContractClient::new(ctx)
        .with_options(CallOptions::new().with_cancel(cancel.clone()))
        .list_models()
        .await
    {
        if let Some(found) = models
            .iter()
            .find(|m| m.alias == effective_model)
            .or_else(|| models.iter().find(|m| m.id == effective_model))
        {
            return (
                found.reasoning,
                (found.max_tokens > 0).then_some(found.max_tokens),
            );
        }
    }
    if let Some(spec) = elfin_ir::catalog::lookup_known_model(effective_model) {
        return (
            spec.reasoning,
            (spec.max_tokens > 0).then_some(spec.max_tokens),
        );
    }
    (false, None)
}
