//! Composite `"tools@1"` aggregator merging multiple `ExternService` delegates
//! (e.g. local [`ToolsService`] + [`McpToolsService`]) under a single `"tools@1"` contract.

use crate::mcp::McpToolsService;
use crate::service::{bad_request_err, TOOLS_SERVICE_KEY};
use cordis::core::{
    BoxFuture, CallContext, Config, Ctx, Disposable, Dyn, ErrorPayload, ExternService, Plugin,
    PushOutcome, StreamSink,
};
use cordis_agent_ir::{
    unwrap_wire_args, ToolExecutionOutput, ToolExecutionRequest, ToolSpec, ToolStreamFrame,
};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

fn composite_protocol_err(msg: impl Into<String>) -> cordis::core::Error {
    Box::new(
        ErrorPayload::new(msg.into())
            .with_code("tools.protocol")
            .with_category("protocol")
            .with_certainty("not_executed")
            .with_retry("never"),
    )
}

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

    async fn collect_specs(&self, call_ctx: &CallContext) -> cordis::core::Result<Vec<ToolSpec>> {
        let mut merged = Vec::new();
        let mut seen = BTreeSet::new();
        let mut new_routes = HashMap::new();
        for (idx, delegate) in self.delegates.iter().enumerate() {
            let raw = delegate
                .call(call_ctx.clone(), "list".to_string(), json!({}))
                .await?;
            let specs: Vec<ToolSpec> = serde_json::from_value(raw).map_err(|e| {
                composite_protocol_err(format!("delegate tools@1::list invalid response: {e}"))
            })?;
            for spec in specs {
                let name = spec.definition.name.clone();
                if name.trim().is_empty() {
                    return Err(composite_protocol_err(
                        "delegate tools@1::list returned a tool with an empty name",
                    ));
                }
                if !seen.insert(name.clone()) {
                    return Err(composite_protocol_err(format!(
                        "composite tools@1 detected duplicate tool name `{name}`"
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
    ) -> cordis::core::Result<Option<Arc<dyn ExternService>>> {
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

impl ExternService for CompositeToolsService {
    fn service(&self) -> &str {
        "tools"
    }

    fn version(&self) -> u32 {
        1
    }

    fn methods(&self) -> Vec<String> {
        vec!["list".to_string(), "execute".to_string()]
    }

    fn has_method(&self, method: &str) -> bool {
        matches!(method, "list" | "execute")
    }

    fn trace_native_calls(&self) -> bool {
        true
    }

    fn stream_window(&self) -> usize {
        32
    }

    fn is_async_stream(&self) -> bool {
        self.delegates.iter().any(|d| d.is_async_stream())
    }

    fn call(
        &self,
        call_ctx: CallContext,
        method: String,
        args: Config,
    ) -> BoxFuture<cordis::core::Result<Config>> {
        let this = CompositeToolsService {
            delegates: self.delegates.clone(),
            routes: Arc::clone(&self.routes),
            populated: Arc::clone(&self.populated),
        };
        match method.as_str() {
            "list" => Box::pin(async move {
                let specs = this.collect_specs(&call_ctx).await?;
                serde_json::to_value(&specs).map_err(|e| {
                    composite_protocol_err(format!(
                        "failed to serialize composite tools@1::list response: {e}"
                    ))
                })
            }),
            "execute" => {
                let req: ToolExecutionRequest =
                    match serde_json::from_value(unwrap_wire_args(args.clone())) {
                        Ok(r) => r,
                        Err(e) => {
                            let msg = format!("invalid tools@1::execute request: {e}");
                            return Box::pin(async move { Err(bad_request_err(msg)) });
                        }
                    };
                Box::pin(async move {
                    let Some(delegate) = this.resolve_delegate(&call_ctx, &req.name).await? else {
                        let out =
                            ToolExecutionOutput::err_text(format!("unknown tool `{}`", req.name));
                        return serde_json::to_value(&out).map_err(|e| {
                            composite_protocol_err(format!(
                                "failed to serialize tools@1::execute output: {e}"
                            ))
                        });
                    };
                    delegate.call(call_ctx, "execute".to_string(), args).await
                })
            }
            other => {
                let msg = format!("tools@1 has no method `{other}`");
                Box::pin(async move { Err(bad_request_err(msg)) })
            }
        }
    }

    fn call_stream(
        &self,
        call_ctx: CallContext,
        method: String,
        args: Config,
        sink: StreamSink,
    ) -> BoxFuture<cordis::core::Result<()>> {
        if method != "execute" {
            let fut = self.call(call_ctx, method, args);
            return Box::pin(async move {
                let val = fut.await?;
                match sink.send(val).await {
                    PushOutcome::Sent => {
                        sink.close();
                        Ok(())
                    }
                    _ => Ok(()),
                }
            });
        }
        let req: ToolExecutionRequest = match serde_json::from_value(unwrap_wire_args(args.clone()))
        {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("invalid tools@1::execute request: {e}");
                return Box::pin(async move { Err(bad_request_err(msg)) });
            }
        };
        let this = CompositeToolsService {
            delegates: self.delegates.clone(),
            routes: Arc::clone(&self.routes),
            populated: Arc::clone(&self.populated),
        };
        Box::pin(async move {
            let Some(delegate) = this.resolve_delegate(&call_ctx, &req.name).await? else {
                let frame = serde_json::to_value(ToolStreamFrame::Final {
                    output: ToolExecutionOutput::err_text(format!("unknown tool `{}`", req.name)),
                })
                .map_err(|e| {
                    composite_protocol_err(format!(
                        "failed to serialize tools@1::execute frame: {e}"
                    ))
                })?;
                let _ = sink.send(frame).await;
                sink.close();
                return Ok(());
            };
            if delegate.is_async_stream() {
                delegate
                    .call_stream(call_ctx, "execute".to_string(), args, sink)
                    .await
            } else {
                let raw = delegate.call(call_ctx, "execute".to_string(), args).await?;
                let output: ToolExecutionOutput = serde_json::from_value(raw).map_err(|e| {
                    composite_protocol_err(format!("delegate tools@1::execute invalid output: {e}"))
                })?;
                let frame =
                    serde_json::to_value(ToolStreamFrame::Final { output }).map_err(|e| {
                        composite_protocol_err(format!(
                            "failed to serialize tools@1::execute frame: {e}"
                        ))
                    })?;
                let _ = sink.send(frame).await;
                sink.close();
                Ok(())
            }
        })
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

    pub fn with_mcp_service(mut self, mcp: Arc<McpToolsService>) -> Self {
        self.delegates
            .push(Arc::clone(&mcp) as Arc<dyn ExternService>);
        self.mcp_services.push(mcp);
        self
    }
}

impl Plugin for CompositeToolsPlugin {
    fn name(&self) -> &str {
        "cordis-agent-composite-tools"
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
                    Disposable::sync(move || {
                        mcp.close_all();
                    })
                });
            }
            let dyn_service = Dyn::shared(Arc::clone(&svc)).with_adapter(svc);
            ctx.provide(TOOLS_SERVICE_KEY, dyn_service)?;
            Ok(())
        })
    }
}
