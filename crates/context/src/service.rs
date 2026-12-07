//! Cordis Tier-1 `"context@1"` service exposing `prepare`, `on_overflow`, and `estimate`.

use crate::config::{validate_config, ContextPluginConfig};
use crate::error::{to_abi_error_payload, ContextError, ContextResult};
use crate::estimate::estimate_context_tokens;
use crate::policy::{
    ContextPolicy, ContextSummarizer, ContextView, DefaultContextPolicy, PreparedContext,
    ProviderContextSummarizer,
};
use cordis::core::{
    BoxFuture, CallContext, CancelToken, Config, Ctx, ErrorPayload, ExternService, ResolveError,
};
use elfin_ir::{
    ContextEstimateRequest, ContextEstimateResponse, ContextOverflowRequest,
    ContextOverflowResponse, ContextPrepareRequest, ContextPrepareResponse, CONTEXT_SERVICE_KEY,
};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// Tier-1 Cordis service providing KV-cache-friendly context projection, compaction, and token
/// estimation on `"context@1"`.
pub struct ContextService {
    config: RwLock<ContextPluginConfig>,
    custom_policy: Option<Arc<dyn ContextPolicy>>,
    custom_summarizer: Option<Arc<dyn ContextSummarizer>>,
    plugin_ctx: Ctx,
}

impl ContextService {
    pub(crate) fn new(
        config: ContextPluginConfig,
        custom_policy: Option<Arc<dyn ContextPolicy>>,
        custom_summarizer: Option<Arc<dyn ContextSummarizer>>,
        plugin_ctx: Ctx,
    ) -> Self {
        Self {
            config: RwLock::new(config),
            custom_policy,
            custom_summarizer,
            plugin_ctx,
        }
    }

    pub fn of(ctx: &Ctx) -> std::result::Result<Arc<Self>, ResolveError> {
        ctx.require_as::<Self>(CONTEXT_SERVICE_KEY)
    }

    fn read_config(&self) -> RwLockReadGuard<'_, ContextPluginConfig> {
        self.config
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write_config(&self) -> RwLockWriteGuard<'_, ContextPluginConfig> {
        self.config
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn config(&self) -> ContextPluginConfig {
        self.read_config().clone()
    }

    /// Atomically update `ContextPluginConfig` after running full schema/domain validation.
    pub fn update_config(
        &self,
        f: impl FnOnce(&mut ContextPluginConfig) -> ContextResult<()>,
    ) -> ContextResult<()> {
        let mut guard = self.write_config();
        let mut candidate = guard.clone();
        f(&mut candidate)?;
        if let Err(issues) = validate_config(&candidate) {
            return Err(ContextError::config(format!(
                "invalid elfin-context config update: {}",
                issues.join("; ")
            )));
        }
        *guard = candidate;
        Ok(())
    }

    fn active_policy(&self) -> Arc<dyn ContextPolicy> {
        if let Some(custom) = &self.custom_policy {
            return Arc::clone(custom);
        }
        let cfg = self.read_config().clone();
        let mut policy = DefaultContextPolicy::new(cfg.to_policy_config());
        if let Some(summarizer) = &self.custom_summarizer {
            policy = policy.with_summarizer(Arc::clone(summarizer));
        } else if cfg.auto_summarize {
            policy = policy.with_summarizer(Arc::new(
                ProviderContextSummarizer::new(cfg.summary_model_alias)
                    .with_max_summary_tokens(cfg.max_summary_tokens),
            ));
        }
        Arc::new(policy)
    }

    pub async fn prepare(
        &self,
        req: ContextPrepareRequest,
        cancel: &CancelToken,
    ) -> ContextResult<ContextPrepareResponse> {
        prepare_with_policy(&*self.active_policy(), &self.plugin_ctx, req, cancel).await
    }

    pub async fn on_overflow(
        &self,
        req: ContextOverflowRequest,
        cancel: &CancelToken,
    ) -> ContextResult<ContextOverflowResponse> {
        on_overflow_with_policy(&*self.active_policy(), &self.plugin_ctx, req, cancel).await
    }

    pub fn estimate(&self, req: &ContextEstimateRequest) -> ContextEstimateResponse {
        ContextEstimateResponse {
            estimated_tokens: estimate_context_tokens(
                req.system_prompt.as_deref(),
                &req.messages,
                &req.tools,
            ),
        }
    }
}

async fn prepare_with_policy(
    policy: &dyn ContextPolicy,
    plugin_ctx: &Ctx,
    req: ContextPrepareRequest,
    cancel: &CancelToken,
) -> ContextResult<ContextPrepareResponse> {
    let view = ContextView {
        session_id: &req.session_id,
        run_id: &req.run_id,
        turn: req.turn,
        model_alias: req.model_alias.as_deref(),
        model_context_window: req.model_context_window,
        model_max_output_tokens: req.model_max_output_tokens,
        system_prompt: req.system_prompt.as_deref(),
        messages: &req.messages,
        compaction_checkpoint: req.compaction_checkpoint.as_ref(),
        tools: &req.tools,
        tool_choice: req.tool_choice.as_ref(),
        compaction_level: req.compaction_level,
        usage_checkpoint: req.usage_checkpoint.as_ref(),
        ctx: plugin_ctx,
        cancel,
    };
    let prepared = policy.prepare_context(view).await?;
    Ok(to_prepare_response(prepared))
}

async fn on_overflow_with_policy(
    policy: &dyn ContextPolicy,
    plugin_ctx: &Ctx,
    req: ContextOverflowRequest,
    cancel: &CancelToken,
) -> ContextResult<ContextOverflowResponse> {
    let p = &req.prepare;
    let view = ContextView {
        session_id: &p.session_id,
        run_id: &p.run_id,
        turn: p.turn,
        model_alias: p.model_alias.as_deref(),
        model_context_window: p.model_context_window,
        model_max_output_tokens: p.model_max_output_tokens,
        system_prompt: p.system_prompt.as_deref(),
        messages: &p.messages,
        compaction_checkpoint: p.compaction_checkpoint.as_ref(),
        tools: &p.tools,
        tool_choice: p.tool_choice.as_ref(),
        compaction_level: p.compaction_level,
        usage_checkpoint: p.usage_checkpoint.as_ref(),
        ctx: plugin_ctx,
        cancel,
    };
    let prepared = policy.on_context_overflow(view, req.attempt).await?;
    Ok(ContextOverflowResponse {
        prepared: prepared.map(to_prepare_response),
    })
}

fn to_prepare_response(prepared: PreparedContext) -> ContextPrepareResponse {
    ContextPrepareResponse {
        context: prepared.context,
        new_checkpoint: prepared.new_checkpoint,
        decision: prepared.decision,
        summarizer_usage: prepared.summarizer_usage,
    }
}

fn to_abi_error(err: ContextError) -> cordis::core::Error {
    Box::new(to_abi_error_payload(err))
}

fn bad_request_err(msg: impl Into<String>) -> cordis::core::Error {
    Box::new(
        ErrorPayload::new(msg.into())
            .with_code("context.bad_request")
            .with_category("bad_request")
            .with_certainty("not_executed")
            .with_retry("never"),
    )
}

fn protocol_err(msg: impl Into<String>) -> cordis::core::Error {
    Box::new(
        ErrorPayload::new(msg.into())
            .with_code("context.protocol")
            .with_category("protocol")
            .with_certainty("unknown")
            .with_retry("never"),
    )
}

impl ExternService for ContextService {
    fn service(&self) -> &str {
        "context"
    }

    fn version(&self) -> u32 {
        1
    }

    fn methods(&self) -> Vec<String> {
        vec![
            "prepare".to_string(),
            "on_overflow".to_string(),
            "estimate".to_string(),
        ]
    }

    fn has_method(&self, method: &str) -> bool {
        matches!(method, "prepare" | "on_overflow" | "estimate")
    }

    fn trace_native_calls(&self) -> bool {
        true
    }

    fn call(
        &self,
        call_ctx: CallContext,
        method: String,
        args: Config,
    ) -> BoxFuture<cordis::core::Result<Config>> {
        let cancel = call_ctx.cancel().clone();
        let wire = args;
        match method.as_str() {
            "prepare" => match serde_json::from_value::<ContextPrepareRequest>(wire) {
                Ok(req) => {
                    let policy = self.active_policy();
                    let plugin_ctx = self.plugin_ctx.clone();
                    Box::pin(async move {
                        let resp = prepare_with_policy(&*policy, &plugin_ctx, req, &cancel)
                            .await
                            .map_err(to_abi_error)?;
                        serde_json::to_value(resp).map_err(|e| {
                            protocol_err(format!("serialize context@1::prepare failed: {e}"))
                        })
                    })
                }
                Err(e) => {
                    let msg = format!("invalid context@1::prepare request: {e}");
                    Box::pin(async move { Err(bad_request_err(msg)) })
                }
            },
            "on_overflow" => match serde_json::from_value::<ContextOverflowRequest>(wire) {
                Ok(req) => {
                    let policy = self.active_policy();
                    let plugin_ctx = self.plugin_ctx.clone();
                    Box::pin(async move {
                        let resp = on_overflow_with_policy(&*policy, &plugin_ctx, req, &cancel)
                            .await
                            .map_err(to_abi_error)?;
                        serde_json::to_value(resp).map_err(|e| {
                            protocol_err(format!("serialize context@1::on_overflow failed: {e}"))
                        })
                    })
                }
                Err(e) => {
                    let msg = format!("invalid context@1::on_overflow request: {e}");
                    Box::pin(async move { Err(bad_request_err(msg)) })
                }
            },
            "estimate" => match serde_json::from_value::<ContextEstimateRequest>(wire) {
                Ok(req) => {
                    let resp = self.estimate(&req);
                    Box::pin(async move {
                        serde_json::to_value(resp).map_err(|e| {
                            protocol_err(format!("serialize context@1::estimate failed: {e}"))
                        })
                    })
                }
                Err(e) => {
                    let msg = format!("invalid context@1::estimate request: {e}");
                    Box::pin(async move { Err(bad_request_err(msg)) })
                }
            },
            other => {
                let msg = format!("context@1 has no method `{other}`");
                Box::pin(async move { Err(bad_request_err(msg)) })
            }
        }
    }
}
