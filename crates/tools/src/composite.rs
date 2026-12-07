//! Composite `"tools@1"` aggregator merging multiple `ExternService` delegates
//! (e.g. local [`crate::ToolsService`] + [`crate::McpToolsService`]) under a single `"tools@1"` contract.

use crate::mcp::McpToolsService;
use crate::service::TOOLS_SERVICE_KEY;
use crate::wire_dispatch::{cordis_error_to_payload, protocol_payload, send_final_stream_frame};
use cordis::core::{
    BoxFuture, CallContext, Config, Ctx, Disposable, ErrorPayload, ExternService, Plugin,
    StreamSink,
};
use elfin_contracts::{ToolsContract, ToolsContractService};
use elfin_ir::{ToolExecutionOutput, ToolExecutionRequest, ToolSpec};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

/// Aggregates multiple `tools@1` [`ExternService`] delegates under a single `"tools@1"` surface,
/// failing closed on duplicate tool names and preserving streaming deltas for streaming delegates.
pub struct CompositeToolsService {
    delegates: Vec<Arc<dyn ExternService>>,
    routes: Arc<RwLock<HashMap<String, usize>>>,
    populated: Arc<AtomicBool>,
}

impl CompositeToolsService {
    pub fn new(delegates: Vec<Arc<dyn ExternService>>) -> Self {
        Self {
            delegates,
            routes: Arc::new(RwLock::new(HashMap::new())),
            populated: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn collect_specs(
        &self,
        call_ctx: &CallContext,
    ) -> std::result::Result<Vec<ToolSpec>, Box<ErrorPayload>> {
        let mut merged = Vec::new();
        let mut seen = BTreeSet::new();
        let mut new_routes = HashMap::new();
        for (idx, delegate) in self.delegates.iter().enumerate() {
            let raw = delegate
                .call(call_ctx.clone(), "list".to_string(), json!({}))
                .await
                .map_err(|e| Box::new(cordis_error_to_payload(e.as_ref())))?;
            let specs: Vec<ToolSpec> = serde_json::from_value(raw).map_err(|e| {
                Box::new(protocol_payload(
                    format!("delegate tools@1::list invalid response: {e}"),
                    "not_executed",
                    "never",
                ))
            })?;
            for spec in specs {
                let name = spec.definition.name.clone();
                if name.trim().is_empty() {
                    return Err(Box::new(protocol_payload(
                        "delegate tools@1::list returned a tool with an empty name",
                        "not_executed",
                        "never",
                    )));
                }
                if !seen.insert(name.clone()) {
                    return Err(Box::new(protocol_payload(
                        format!("composite tools@1 detected duplicate tool name `{name}`"),
                        "not_executed",
                        "never",
                    )));
                }
                new_routes.insert(name, idx);
                merged.push(spec);
            }
        }
        merged.sort_by(|a, b| a.definition.name.cmp(&b.definition.name));
        *self.routes.write().unwrap_or_else(|e| e.into_inner()) = new_routes;
        self.populated.store(true, Ordering::Release);
        Ok(merged)
    }

    async fn resolve_delegate(
        &self,
        call_ctx: &CallContext,
        tool_name: &str,
    ) -> std::result::Result<Option<Arc<dyn ExternService>>, Box<ErrorPayload>> {
        if let Some(&idx) = self
            .routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(tool_name)
        {
            return Ok(self.delegates.get(idx).cloned());
        }
        if !self.populated.load(Ordering::Acquire) {
            let _ = self.collect_specs(call_ctx).await?;
        }
        Ok(self
            .routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(tool_name)
            .and_then(|&idx| self.delegates.get(idx).cloned()))
    }
}

#[cordis::service_impl]
impl ToolsContract for CompositeToolsService {
    async fn list(
        &self,
        call_ctx: CallContext,
    ) -> std::result::Result<Vec<ToolSpec>, ErrorPayload> {
        self.collect_specs(&call_ctx).await.map_err(|e| *e)
    }

    async fn execute(
        &self,
        call_ctx: CallContext,
        req: ToolExecutionRequest,
    ) -> std::result::Result<ToolExecutionOutput, ErrorPayload> {
        let Some(delegate) = self
            .resolve_delegate(&call_ctx, &req.name)
            .await
            .map_err(|e| *e)?
        else {
            return Ok(ToolExecutionOutput::err_text(format!(
                "unknown tool `{}`",
                req.name
            )));
        };
        let args = serde_json::to_value(&req).map_err(|e| {
            protocol_payload(
                format!("failed to serialize composite tools@1::execute request: {e}"),
                "not_executed",
                "never",
            )
        })?;
        let raw = delegate
            .call(call_ctx, "execute".to_string(), args)
            .await
            .map_err(|e| cordis_error_to_payload(e.as_ref()))?;
        serde_json::from_value(raw).map_err(|e| {
            protocol_payload(
                format!("delegate tools@1::execute invalid output: {e}"),
                "unknown",
                "unknown",
            )
        })
    }

    async fn execute_stream(
        &self,
        call_ctx: CallContext,
        req: ToolExecutionRequest,
        sink: StreamSink,
    ) -> std::result::Result<(), ErrorPayload> {
        let Some(delegate) = self
            .resolve_delegate(&call_ctx, &req.name)
            .await
            .map_err(|e| *e)?
        else {
            return send_final_stream_frame(
                &sink,
                ToolExecutionOutput::err_text(format!("unknown tool `{}`", req.name)),
                "not_executed",
                "never",
            )
            .await
            .map_err(|e| *e);
        };
        let args = serde_json::to_value(&req).map_err(|e| {
            protocol_payload(
                format!("failed to serialize composite tools@1::execute_stream request: {e}"),
                "not_executed",
                "never",
            )
        })?;
        if delegate.is_method_stream("execute_stream") {
            delegate
                .call_stream(call_ctx, "execute_stream".to_string(), args, sink)
                .await
                .map_err(|e| cordis_error_to_payload(e.as_ref()))
        } else if delegate.is_async_stream() {
            delegate
                .call_stream(call_ctx, "execute".to_string(), args, sink)
                .await
                .map_err(|e| cordis_error_to_payload(e.as_ref()))
        } else {
            let raw = delegate
                .call(call_ctx, "execute".to_string(), args)
                .await
                .map_err(|e| cordis_error_to_payload(e.as_ref()))?;
            let output: ToolExecutionOutput = serde_json::from_value(raw).map_err(|e| {
                protocol_payload(
                    format!("delegate tools@1::execute invalid output: {e}"),
                    "not_executed",
                    "never",
                )
            })?;
            send_final_stream_frame(&sink, output, "not_executed", "never")
                .await
                .map_err(|e| *e)
        }
    }
}

/// Cordis plugin mounting [`CompositeToolsService`] on `"tools@1"`.
pub struct CompositeToolsPlugin {
    delegates: Vec<Arc<dyn ExternService>>,
    mcp_services: Vec<Arc<McpToolsService>>,
}

impl CompositeToolsPlugin {
    pub fn new(delegates: Vec<Arc<dyn ExternService>>) -> Self {
        Self {
            delegates,
            mcp_services: Vec::new(),
        }
    }

    pub fn with_tools_contract<T: ToolsContract + 'static>(mut self, svc: Arc<T>) -> Self {
        self.delegates.push(ToolsContractService::adapter(svc));
        self
    }

    pub fn with_mcp_service(mut self, mcp: Arc<McpToolsService>) -> Self {
        self.delegates.push(ToolsContractService::adapter(
            Arc::clone(&mcp) as Arc<dyn ToolsContract>
        ));
        self.mcp_services.push(mcp);
        self
    }
}

impl Plugin for CompositeToolsPlugin {
    fn name(&self) -> &str {
        "elfin-composite-tools"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn provision(&self) -> Vec<String> {
        vec![TOOLS_SERVICE_KEY.to_string()]
    }

    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<cordis::core::Result<()>> {
        let svc = Arc::new(CompositeToolsService::new(self.delegates.clone()));
        let mcp_services = self.mcp_services.clone();
        Box::pin(async move {
            for mcp in mcp_services {
                ctx.effect(move |_| {
                    Disposable::new(move || {
                        Box::pin(async move {
                            let _ = cordis::core::run_blocking_io(
                                cordis::core::CancelToken::new(),
                                move |_| mcp.close_all(),
                            )
                            .await;
                        })
                    })
                });
            }
            ToolsContractService::provide(&ctx, svc)?;
            Ok(())
        })
    }
}
