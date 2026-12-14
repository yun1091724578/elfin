//! In-process [`ContextPolicy`] bridge, [`CorinContextPolicy`] (`context@1`),
//! [`PassThroughContextPolicy`] fallback, and wire recovery sanitization helpers.

use crate::config::{ContextBackendMode, EnginePluginConfig};
use crate::error::{preserve_remote_error, EngineError, EngineResult};
use corin::core::{BoxFuture, CallOptions, CancelToken, Ctx};
use elfin_ir::{
    CompactionCheckpoint, ContentBlock, Context, ContextOverflowRequest, ContextPrepareRequest,
    ContextPrepareResponse, Message, ToolChoice, ToolDefinition, UserContent,
};
use std::sync::Arc;

pub use elfin_ir::{CompactionDecision, CompactionStage, UsageCheckpoint, CONTEXT_SERVICE_KEY};

/// Result of projecting authoritative session history into a wire [`Context`].
#[derive(Debug, Clone)]
pub struct PreparedContext {
    pub context: Context,
    pub new_checkpoint: Option<CompactionCheckpoint>,
    pub decision: CompactionDecision,
    pub summarizer_usage: Option<elfin_ir::Usage>,
}

impl PreparedContext {
    pub fn summarizer_degraded(&self) -> bool {
        self.decision.summarizer_degraded
    }
}

/// Immutable input snapshot handed to [`ContextPolicy`] before each `provider@1` turn.
pub struct ContextView<'a> {
    pub session_id: &'a str,
    pub run_id: &'a str,
    pub turn: u32,
    pub model_alias: Option<&'a str>,
    pub model_context_window: Option<u32>,
    pub model_max_output_tokens: Option<u32>,
    pub model_reasoning: bool,
    pub summarizer_model: Option<&'a str>,
    pub system_prompt: Option<&'a str>,
    pub messages: &'a [Message],
    pub compaction_checkpoint: Option<&'a CompactionCheckpoint>,
    pub tools: &'a [ToolDefinition],
    pub tool_choice: Option<&'a ToolChoice>,
    pub compaction_level: u32,
    pub usage_checkpoint: Option<&'a UsageCheckpoint>,
    pub strip_images: bool,
    pub strip_reasoning: bool,
    pub ctx: &'a Ctx,
    pub cancel: &'a CancelToken,
}

/// Decision trait controlling how authoritative session history is projected into the per-turn
/// [`Context`] sent to `provider@1` and how `ContextLengthExceeded` overflows are recovered.
pub trait ContextPolicy: Send + Sync {
    fn prepare_context(&self, view: ContextView<'_>) -> BoxFuture<EngineResult<PreparedContext>>;

    fn on_context_overflow(
        &self,
        view: ContextView<'_>,
        attempt: u32,
    ) -> BoxFuture<EngineResult<Option<PreparedContext>>> {
        let _ = (view, attempt);
        Box::pin(async { Ok(None) })
    }

    /// Explicit compaction (e.g. `/compact`) preserving the resulting checkpoint.
    fn compact_context(
        &self,
        view: ContextView<'_>,
    ) -> BoxFuture<EngineResult<Option<PreparedContext>>> {
        self.on_context_overflow(view, 1)
    }
}

/// Minimal fallback [`ContextPolicy`] used when no `"context@1"` service is mounted and no custom
/// policy was injected: passes authoritative history through verbatim without compaction.
#[derive(Debug, Clone, Copy, Default)]
pub struct PassThroughContextPolicy;

impl ContextPolicy for PassThroughContextPolicy {
    fn prepare_context(&self, view: ContextView<'_>) -> BoxFuture<EngineResult<PreparedContext>> {
        let context = Context {
            system_prompt: view.system_prompt.map(str::to_string),
            messages: view.messages.to_vec(),
            tools: view.tools.to_vec(),
            tool_choice: view.tool_choice.cloned(),
        };
        let level = view.compaction_level;
        Box::pin(async move {
            Ok(PreparedContext {
                context,
                new_checkpoint: None,
                decision: CompactionDecision {
                    stage: CompactionStage::None,
                    cut_at: None,
                    tokens_before: 0,
                    tokens_after: 0,
                    compaction_level: level,
                    summarizer_degraded: false,
                },
                summarizer_usage: None,
            })
        })
    }
}

pub(crate) fn resolve_context_policy(
    ctx: &Ctx,
    config: &EnginePluginConfig,
) -> std::result::Result<Arc<dyn ContextPolicy>, String> {
    let effective_mode = if config.require_context_service {
        ContextBackendMode::CorinService
    } else {
        config.context_backend
    };
    match effective_mode {
        ContextBackendMode::Passthrough => Ok(Arc::new(PassThroughContextPolicy)),
        ContextBackendMode::CorinService => {
            if ctx.get(CONTEXT_SERVICE_KEY).is_some() {
                Ok(Arc::new(CorinContextPolicy))
            } else {
                Err(
                    "context_backend=corin_service (or require_context_service=true), but Corin `context@1` service is not mounted (fail-closed)"
                        .to_string(),
                )
            }
        }
        ContextBackendMode::Auto => {
            if ctx.get(CONTEXT_SERVICE_KEY).is_some() {
                Ok(Arc::new(CorinContextPolicy))
            } else {
                Ok(Arc::new(PassThroughContextPolicy))
            }
        }
    }
}

/// [`ContextPolicy`] delegating projection & overflow recovery to Corin Tier-1 `"context@1"`.
#[derive(Debug, Clone, Copy, Default)]
pub struct CorinContextPolicy;

fn build_prepare_request(view: &ContextView<'_>) -> ContextPrepareRequest {
    ContextPrepareRequest {
        session_id: view.session_id.to_string(),
        run_id: view.run_id.to_string(),
        turn: view.turn,
        model_alias: view.model_alias.map(str::to_string),
        model_context_window: view.model_context_window,
        model_max_output_tokens: view.model_max_output_tokens,
        model_reasoning: view.model_reasoning,
        summarizer_model: view.summarizer_model.map(str::to_string),
        system_prompt: view.system_prompt.map(str::to_string),
        messages: view.messages.to_vec(),
        compaction_checkpoint: view.compaction_checkpoint.cloned(),
        tools: view.tools.to_vec(),
        tool_choice: view.tool_choice.cloned(),
        compaction_level: view.compaction_level,
        usage_checkpoint: view.usage_checkpoint.cloned(),
        strip_images: view.strip_images,
        strip_reasoning: view.strip_reasoning,
    }
}

fn from_prepare_response(resp: ContextPrepareResponse) -> PreparedContext {
    PreparedContext {
        context: resp.context,
        new_checkpoint: resp.new_checkpoint,
        decision: resp.decision,
        summarizer_usage: resp.summarizer_usage,
    }
}

fn map_context_rpc_error(err: corin::core::Error, cancel: &CancelToken) -> EngineError {
    let payload = corin::core::to_error_payload(err.as_ref());
    if payload.category == "cancel"
        || matches!(payload.code.as_str(), "context.cancelled" | "host_cancel")
    {
        return preserve_remote_error(EngineError::cancelled(payload.error.clone()), &payload);
    }
    if cancel.is_cancelled() && payload.code == "unknown" {
        return EngineError::cancelled(format!("context@1 call cancelled: {err}"));
    }
    if payload.code != "unknown" {
        return preserve_remote_error(
            EngineError::protocol(format!(
                "context@1 call failed ({}): {}",
                payload.code, payload.error
            )),
            &payload,
        );
    }
    EngineError::protocol(format!("context@1 call failed: {err}"))
}

impl ContextPolicy for CorinContextPolicy {
    fn prepare_context(&self, view: ContextView<'_>) -> BoxFuture<EngineResult<PreparedContext>> {
        let ctx = view.ctx.clone();
        let cancel = view.cancel.clone();
        if cancel.is_cancelled() {
            return Box::pin(async { Err(EngineError::cancelled("context@1::prepare cancelled")) });
        }
        let req = build_prepare_request(&view);
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(EngineError::cancelled("context@1::prepare cancelled"));
            }
            let resp = elfin_contracts::ContextContractClient::new(&ctx)
                .with_options(CallOptions::new().with_cancel(cancel.clone()))
                .prepare(req)
                .await
                .map_err(|e| map_context_rpc_error(e, &cancel))?;
            Ok(from_prepare_response(resp))
        })
    }

    fn on_context_overflow(
        &self,
        view: ContextView<'_>,
        attempt: u32,
    ) -> BoxFuture<EngineResult<Option<PreparedContext>>> {
        let ctx = view.ctx.clone();
        let cancel = view.cancel.clone();
        if cancel.is_cancelled() {
            return Box::pin(async {
                Err(EngineError::cancelled("context@1::on_overflow cancelled"))
            });
        }
        let req = ContextOverflowRequest {
            prepare: build_prepare_request(&view),
            attempt,
        };
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(EngineError::cancelled("context@1::on_overflow cancelled"));
            }
            let resp = elfin_contracts::ContextContractClient::new(&ctx)
                .with_options(CallOptions::new().with_cancel(cancel.clone()))
                .on_overflow(req)
                .await
                .map_err(|e| map_context_rpc_error(e, &cancel))?;
            Ok(resp.prepared.map(from_prepare_response))
        })
    }

    fn compact_context(
        &self,
        view: ContextView<'_>,
    ) -> BoxFuture<EngineResult<Option<PreparedContext>>> {
        let ctx = view.ctx.clone();
        let cancel = view.cancel.clone();
        if cancel.is_cancelled() {
            return Box::pin(async { Err(EngineError::cancelled("context@1::compact cancelled")) });
        }
        let req = build_prepare_request(&view);
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(EngineError::cancelled("context@1::compact cancelled"));
            }
            let resp = elfin_contracts::ContextContractClient::new(&ctx)
                .with_options(CallOptions::new().with_cancel(cancel.clone()))
                .compact(req)
                .await
                .map_err(|e| map_context_rpc_error(e, &cancel))?;
            Ok(resp.prepared.map(from_prepare_response))
        })
    }
}

/// Sanitize a projected [`Context`] in-place for bounded session-poisoning recovery:
/// - `strip_images`: replaces every `UserContent::Image` with a text placeholder;
/// - `strip_reasoning`: removes `Thinking` / `RedactedThinking` blocks from assistant messages,
///   preserving message alternation with a placeholder if a message becomes empty.
pub(crate) fn sanitize_context_for_recovery(
    context: &mut Context,
    strip_images: bool,
    strip_reasoning: bool,
) -> bool {
    if !strip_images && !strip_reasoning {
        return false;
    }
    let mut changed = false;
    for msg in &mut context.messages {
        match msg {
            Message::User { content, .. } if strip_images => {
                for item in content.iter_mut() {
                    if matches!(item, UserContent::Image(_)) {
                        *item = UserContent::text("[image removed: rejected by provider API]");
                        changed = true;
                    }
                }
            }
            Message::ToolResult(tr) if strip_images => {
                for item in tr.content.iter_mut() {
                    if matches!(item, UserContent::Image(_)) {
                        *item = UserContent::text("[image removed: rejected by provider API]");
                        changed = true;
                    }
                }
            }
            Message::Assistant(asst) if strip_reasoning => {
                let before = asst.content.len();
                asst.content.retain(|b| {
                    !matches!(
                        b,
                        ContentBlock::Thinking { .. } | ContentBlock::RedactedThinking { .. }
                    )
                });
                if asst.content.len() != before {
                    changed = true;
                    if asst.content.is_empty() {
                        asst.content.push(ContentBlock::Text {
                            text: "[reasoning omitted]".to_string(),
                            phase: None,
                            item_id: None,
                            is_refusal: false,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    changed
}

struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn json_encoded_byte_len(val: &serde_json::Value) -> usize {
    let mut counter = CountingWriter(0);
    let _ = serde_json::to_writer(&mut counter, val);
    counter.0
}

pub(crate) fn context_byte_size(ctx: &Context) -> usize {
    let mut bytes = ctx.system_prompt.as_deref().map_or(0, str::len);
    for tool in &ctx.tools {
        bytes = bytes
            .saturating_add(tool.name.len())
            .saturating_add(tool.description.len())
            .saturating_add(json_encoded_byte_len(&tool.parameters));
    }
    for msg in &ctx.messages {
        match msg {
            Message::User { content, .. } => {
                for item in content {
                    match item {
                        UserContent::Text { text } => bytes = bytes.saturating_add(text.len()),
                        UserContent::Image(img) => bytes = bytes.saturating_add(img.data.len()),
                    }
                }
            }
            Message::Assistant(asst) => {
                for block in &asst.content {
                    match block {
                        ContentBlock::Text { text, .. } => {
                            bytes = bytes.saturating_add(text.len());
                        }
                        ContentBlock::Thinking {
                            thinking,
                            signature,
                            ..
                        } => {
                            bytes = bytes
                                .saturating_add(thinking.len())
                                .saturating_add(signature.as_deref().map_or(0, str::len));
                        }
                        ContentBlock::RedactedThinking { data } => {
                            bytes = bytes.saturating_add(data.len());
                        }
                        ContentBlock::ToolCall {
                            name,
                            raw_arguments,
                            arguments,
                            ..
                        } => {
                            bytes = bytes.saturating_add(name.len());
                            if !raw_arguments.is_empty() {
                                bytes = bytes.saturating_add(raw_arguments.len());
                            } else {
                                bytes = bytes.saturating_add(json_encoded_byte_len(arguments));
                            }
                        }
                    }
                }
            }
            Message::ToolResult(tr) => {
                bytes = bytes.saturating_add(tr.tool_name.len());
                for item in &tr.content {
                    match item {
                        UserContent::Text { text } => bytes = bytes.saturating_add(text.len()),
                        UserContent::Image(img) => bytes = bytes.saturating_add(img.data.len()),
                    }
                }
            }
        }
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{EngineErrorExt, EngineErrorKind};
    use corin::core::ErrorPayload;

    #[test]
    fn context_rpc_error_preserves_remote_payload() {
        let remote = ErrorPayload::new("context backend unavailable")
            .with_code("context.unavailable")
            .with_category("lifecycle")
            .with_certainty("not_executed")
            .with_retry("safe")
            .with_detail(serde_json::json!({"operation": "prepare"}));
        let err: corin::core::Error = Box::new(remote);
        let mapped = map_context_rpc_error(err, &CancelToken::new());
        assert_eq!(mapped.kind, EngineErrorKind::Protocol);
        let payload = mapped.to_abi_error_payload();
        assert_eq!(payload.code, "context.unavailable");
        assert_eq!(payload.category, "lifecycle");
        assert_eq!(payload.certainty, "not_executed");
        assert_eq!(payload.retry, "safe");
        assert_eq!(payload.detail, serde_json::json!({"operation": "prepare"}));
    }
}
