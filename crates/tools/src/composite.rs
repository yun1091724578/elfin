//! Composite `"tools@1"` aggregator merging multiple `ExternService` delegates
//! (e.g. local [`crate::ToolsService`] + [`crate::McpToolsService`]) under a single `"tools@1"` contract.

use crate::mcp::McpToolsService;
use crate::service::TOOLS_SERVICE_KEY;
use crate::wire_dispatch::{
    decode_execute_request, err_future, protocol_err, send_final_stream_frame, stream_unary_call,
    tools_has_method, tools_methods, unknown_method_err, TOOLS_SERVICE_NAME, TOOLS_SERVICE_VERSION,
    TOOLS_STREAM_WINDOW,
};
use cordis::core::{
    BoxFuture, CallContext, Config, Ctx, Disposable, Dyn, ExternService, Plugin, StreamSink,
};
use elfin_ir::{ToolExecutionOutput, ToolSpec};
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

    async fn collect_specs(&self, call_ctx: &CallContext) -> cordis::core::Result<Vec<ToolSpec>> {
        let mut merged = Vec::new();
        let mut seen = BTreeSet::new();
        let mut new_routes = HashMap::new();
        for (idx, delegate) in self.delegates.iter().enumerate() {
            let raw = delegate
                .call(call_ctx.clone(), "list".to_string(), json!({}))
                .await?;
            let specs: Vec<ToolSpec> = serde_json::from_value(raw).map_err(|e| {
                protocol_err(
                    format!("delegate tools@1::list invalid response: {e}"),
                    "not_executed",
                    "never",
                )
            })?;
            for spec in specs {
                let name = spec.definition.name.clone();
                if name.trim().is_empty() {
                    return Err(protocol_err(
                        "delegate tools@1::list returned a tool with an empty name",
                        "not_executed",
                        "never",
                    ));
                }
                if !seen.insert(name.clone()) {
                    return Err(protocol_err(
                        format!("composite tools@1 detected duplicate tool name `{name}`"),
                        "not_executed",
                        "never",
                    ));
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
        TOOLS_SERVICE_NAME
    }

    fn version(&self) -> u32 {
        TOOLS_SERVICE_VERSION
    }

    fn methods(&self) -> Vec<String> {
        tools_methods()
    }

    fn has_method(&self, method: &str) -> bool {
        tools_has_method(method)
    }

    fn trace_native_calls(&self) -> bool {
        true
    }

    fn stream_window(&self) -> usize {
        TOOLS_STREAM_WINDOW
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
                    protocol_err(
                        format!("failed to serialize composite tools@1::list response: {e}"),
                        "not_executed",
                        "never",
                    )
                })
            }),
            "execute" => {
                let req = match decode_execute_request(args.clone()) {
                    Ok(r) => r,
                    Err(err) => return err_future(err),
                };
                Box::pin(async move {
                    let Some(delegate) = this.resolve_delegate(&call_ctx, &req.name).await? else {
                        let out =
                            ToolExecutionOutput::err_text(format!("unknown tool `{}`", req.name));
                        return serde_json::to_value(&out).map_err(|e| {
                            protocol_err(
                                format!("failed to serialize tools@1::execute output: {e}"),
                                "not_executed",
                                "never",
                            )
                        });
                    };
                    delegate.call(call_ctx, "execute".to_string(), args).await
                })
            }
            other => err_future(unknown_method_err(other)),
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
            return stream_unary_call(self.call(call_ctx, method, args), sink);
        }
        let req = match decode_execute_request(args.clone()) {
            Ok(r) => r,
            Err(err) => return err_future(err),
        };
        let this = CompositeToolsService {
            delegates: self.delegates.clone(),
            routes: Arc::clone(&self.routes),
            populated: Arc::clone(&self.populated),
        };
        Box::pin(async move {
            let Some(delegate) = this.resolve_delegate(&call_ctx, &req.name).await? else {
                return send_final_stream_frame(
                    &sink,
                    ToolExecutionOutput::err_text(format!("unknown tool `{}`", req.name)),
                    "not_executed",
                    "never",
                )
                .await;
            };
            if delegate.is_async_stream() {
                delegate
                    .call_stream(call_ctx, "execute".to_string(), args, sink)
                    .await
            } else {
                let raw = delegate.call(call_ctx, "execute".to_string(), args).await?;
                let output: ToolExecutionOutput = serde_json::from_value(raw).map_err(|e| {
                    protocol_err(
                        format!("delegate tools@1::execute invalid output: {e}"),
                        "not_executed",
                        "never",
                    )
                })?;
                send_final_stream_frame(&sink, output, "not_executed", "never").await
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
                            let _ = cordis_process::run_blocking_io(
                                cordis::core::CancelToken::new(),
                                move |_| mcp.close_all(),
                            )
                            .await;
                        })
                    })
                });
            }
            let dyn_service = Dyn::shared(Arc::clone(&svc)).with_adapter(svc);
            ctx.provide(TOOLS_SERVICE_KEY, dyn_service)?;
            Ok(())
        })
    }
}
