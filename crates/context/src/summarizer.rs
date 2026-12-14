//! Pluggable LLM compaction summarizer trait and default `"provider@1::complete"` client
//! (structured first-time summary + incremental merge prompt for repeated compactions).

use crate::config::{DEFAULT_MAX_SUMMARY_TOKENS, REASONING_MIN_SUMMARY_TOKENS};
use crate::error::{ContextError, ContextResult};
use crate::estimate::SUMMARY_RENDER_MAX_BYTES;
use crate::prune::render_messages_for_summary;
use corin::core::{BoxFuture, CallOptions, CancelToken, Ctx};
use elfin_ir::{
    messages_prefix_fingerprint, Context, Message, ModelRef, ProviderCallRequest, Usage,
    WireStreamOptions,
};

/// Request handed to a [`ContextSummarizer`] when condensing older history prefix messages.
pub struct SummarizeRequest<'a> {
    pub session_id: &'a str,
    pub run_id: &'a str,
    pub model_alias: Option<&'a str>,
    pub model_max_output_tokens: Option<u32>,
    pub model_reasoning: bool,
    pub summarizer_model: Option<&'a str>,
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
        let cache_key = if !req.session_id.trim().is_empty() {
            Some(format!("compact:{}", req.session_id.trim()))
        } else {
            Some(format!(
                "compact:{:016x}",
                messages_prefix_fingerprint(req.messages)
            ))
        };
        let system_prompt = self.custom_prompt.clone().unwrap_or_else(|| {
            if prefix_has_prior_summary(req.messages) {
                DEFAULT_INCREMENTAL_MERGE_PROMPT.to_string()
            } else {
                DEFAULT_SUMMARY_PROMPT.to_string()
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
            let disable_reasoning = effective_reasoning;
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
            let call_req = ProviderCallRequest {
                model,
                context: Context {
                    system_prompt: Some(system_prompt),
                    messages: vec![Message::user_text(digest_input)],
                    tools: Vec::new(),
                    tool_choice: None,
                },
                options: WireStreamOptions {
                    max_tokens,
                    disable_reasoning,
                    cache_key,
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
