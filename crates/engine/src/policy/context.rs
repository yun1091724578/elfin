//! In-process [`ContextPolicy`] bridge, [`CorinContextPolicy`] (`context@1`),
//! [`PassThroughContextPolicy`] fallback, and wire recovery sanitization helpers.

use crate::config::{ContextBackendMode, EnginePluginConfig};
use crate::error::{preserve_remote_error, EngineError, EngineResult};
use corin::core::{BoxFuture, CallOptions, CancelToken, Ctx};
use elfin_ir::{ContentBlock, Context, ContextOverflowRequest, Message, UserContent};
use std::sync::Arc;

pub use elfin_ir::{CompactionDecision, CompactionStage, UsageCheckpoint, CONTEXT_SERVICE_KEY};

pub use elfin_contracts::context::ContextView;
pub use elfin_ir::ContextPrepareResponse as PreparedContext;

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
                    heuristic_tokens_after: 0,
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
        let req = view.to_request();
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(EngineError::cancelled("context@1::prepare cancelled"));
            }
            elfin_contracts::ContextContractClient::new(&ctx)
                .with_options(CallOptions::new().with_cancel(cancel.clone()))
                .prepare(req)
                .await
                .map_err(|e| map_context_rpc_error(e, &cancel))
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
            prepare: view.to_request(),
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
            Ok(resp.prepared)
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
        let req = view.to_request();
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(EngineError::cancelled("context@1::compact cancelled"));
            }
            let resp = elfin_contracts::ContextContractClient::new(&ctx)
                .with_options(CallOptions::new().with_cancel(cancel.clone()))
                .compact(req)
                .await
                .map_err(|e| map_context_rpc_error(e, &cancel))?;
            Ok(resp.prepared)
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
    bytes.saturating_add(elfin_ir::messages_content_byte_size(&ctx.messages))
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

    #[test]
    fn context_byte_size_tracks_tool_result_context_blocks() {
        let make_ctx = |block: &str| Context {
            system_prompt: Some("sys".to_string()),
            messages: vec![Message::ToolResult(
                elfin_ir::ToolResultMessage::new(
                    "c1",
                    "read_file",
                    vec![UserContent::text("ok")],
                    false,
                    1,
                )
                .with_context_blocks(vec![block.to_string()]),
            )],
            tools: Vec::new(),
            tool_choice: None,
        };
        let before = context_byte_size(&make_ctx(&"g".repeat(2048)));
        let after = context_byte_size(&make_ctx(&"g".repeat(128)));
        assert_eq!(before - after, 2048 - 128);
    }
}
