//! Corin Tier-1 `"tools@1"` service exposing workspace-confined filesystem & shell tools.

use crate::coerce::coerce_arguments_against_schema;
use crate::config::{validate_config, ToolsPluginConfig};
use crate::error::{ToolExecOutcome, ToolsError, ToolsResult};
use crate::fs_tools::{
    edit_file_spec, exec_edit_file, exec_list_dir, exec_read_file, exec_read_image,
    exec_search_files, list_dir_spec, read_file_spec, read_image_spec, search_files_spec,
    ReadLedger,
};
use crate::patch::{apply_patch_spec, exec_apply_patch};
use crate::registry::{ToolHandler, ToolHandlerContext, ToolRegistry};
use crate::sandbox::WorkspaceSandbox;
use crate::shell::{
    exec_proc_kill, exec_proc_poll, exec_proc_start, exec_shell_with_sink, proc_kill_spec,
    proc_poll_spec, proc_start_spec, shell_spec, BackgroundProcessRegistry,
};
use crate::wire_dispatch::{cancel_payload, send_final_stream_frame};
use crate::write_tool::{delete_file_spec, exec_delete_file, exec_write_file, write_file_spec};
use corin::core::sync::RwLock;
use corin::core::{
    run_blocking_io, BlockingError, BoxFuture, CallContext, CallOptions, CancelToken, Ctx,
    ErrorPayload, StreamSink,
};
use elfin_contracts::{SessionContractClient, ToolsContract};
pub use elfin_ir::TOOLS_SERVICE_KEY;
use elfin_ir::{
    SessionReadArtifactRequest, ToolDefinition, ToolExecutionOutput, ToolExecutionRequest,
    ToolSpec, SESSION_SERVICE_KEY,
};
use serde_json::json;
use std::sync::Arc;

pub(crate) fn read_artifact_spec() -> ToolSpec {
    ToolSpec::read_only_parallel(ToolDefinition {
        name: "read_artifact".to_string(),
        description: "Read a bounded UTF-8 slice of an externalized session artifact (referenced by `-> artifact: art_<hex>` in pruned tool outputs).".to_string(),
        parameters: json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["artifact_id"],
            "properties": {
                "artifact_id": {
                    "type": "string",
                    "description": "Content-addressed artifact ID (`art_<16hex>`)."
                },
                "offset_bytes": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Byte offset to start reading from (default: 0)."
                },
                "max_bytes": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Maximum UTF-8 bytes to return in this page (default: 24576, capped at 262144)."
                }
            }
        }),
        strict: None,
    })
    .with_source("builtin")
    .with_usage_hint(
        "Use read_artifact(artifact_id, offset_bytes, max_bytes) to inspect pruned tool outputs referenced by `-> artifact: art_*`.",
    )
}

/// Built-in `read_file` handler registered through [`ToolRegistry`].
struct ReadFileBuiltin {
    read_ledger: Arc<ReadLedger>,
}

impl ToolHandler for ReadFileBuiltin {
    fn spec(&self, _cfg: &ToolsPluginConfig) -> ToolSpec {
        read_file_spec()
    }

    fn execute(
        &self,
        ctx: ToolHandlerContext,
        arguments: serde_json::Value,
        cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome> {
        let ledger = Arc::clone(&self.read_ledger);
        Box::pin(async move {
            run_blocking_read_tool(cancel, move |task_cancel| {
                exec_read_file(
                    &ctx.sandbox,
                    &ctx.config,
                    ledger.for_session(ctx.session_id.as_deref()),
                    arguments,
                    task_cancel,
                )
            })
            .await
        })
    }
}

/// Built-in `write_file` handler registered through [`ToolRegistry`].
struct WriteFileBuiltin {
    read_ledger: Arc<ReadLedger>,
}

impl ToolHandler for WriteFileBuiltin {
    fn spec(&self, _cfg: &ToolsPluginConfig) -> ToolSpec {
        write_file_spec()
    }

    fn is_enabled(&self, cfg: &ToolsPluginConfig) -> bool {
        cfg.enable_write
    }

    fn execute(
        &self,
        ctx: ToolHandlerContext,
        arguments: serde_json::Value,
        cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome> {
        let ledger = Arc::clone(&self.read_ledger);
        Box::pin(async move {
            run_blocking_write_tool(cancel, move |task_cancel| {
                exec_write_file(
                    &ctx.sandbox,
                    &ctx.config,
                    ledger.for_session(ctx.session_id.as_deref()),
                    arguments,
                    task_cancel,
                )
            })
            .await
        })
    }
}

/// Concrete Tier-1 `tools@1` service backed by a canonical [`WorkspaceSandbox`] and a shared
/// `ReadLedger` for read-before-edit and external-modification conflict checks.
pub struct ToolsService {
    config: Arc<RwLock<ToolsPluginConfig>>,
    sandbox: Arc<WorkspaceSandbox>,
    read_ledger: Arc<ReadLedger>,
    bg_procs: Arc<BackgroundProcessRegistry>,
    registry: Arc<ToolRegistry>,
    plugin_ctx: Option<Ctx>,
}

impl ToolsService {
    pub fn new(config: ToolsPluginConfig) -> ToolsResult<Self> {
        validate_config(&config).map_err(|issues| ToolsError::Config(issues.join("; ")))?;
        let root = config.resolve_workspace_root()?;
        let sandbox = WorkspaceSandbox::with_extra_read_roots(root, &config.extra_read_roots)?;
        let read_ledger = Arc::new(ReadLedger::default());
        let mut registry = ToolRegistry::default();
        registry.register_builtin(
            &config,
            Arc::new(ReadFileBuiltin {
                read_ledger: Arc::clone(&read_ledger),
            }),
        );
        registry.register_builtin(
            &config,
            Arc::new(WriteFileBuiltin {
                read_ledger: Arc::clone(&read_ledger),
            }),
        );
        Ok(Self {
            config: Arc::new(RwLock::new(config)),
            sandbox: Arc::new(sandbox),
            read_ledger,
            bg_procs: Arc::new(BackgroundProcessRegistry::default()),
            registry: Arc::new(registry),
            plugin_ctx: None,
        })
    }

    /// Register a lightweight custom [`ToolHandler`] on this service.
    ///
    /// Fails closed if the tool name is empty, already registered, or attempts to shadow a
    /// built-in tool.
    pub fn register_tool(&self, handler: Arc<dyn ToolHandler>) -> ToolsResult<String> {
        let cfg = self.config();
        self.registry.register_custom(&cfg, handler)
    }

    /// Builder-style helper to register a custom [`ToolHandler`] during construction.
    pub fn with_tool(self, handler: Arc<dyn ToolHandler>) -> ToolsResult<Self> {
        self.register_tool(handler)?;
        Ok(self)
    }

    /// Terminate and reap all managed background processes owned by this service.
    ///
    /// Performs blocking OS process-tree termination; async callers should invoke this inside
    /// `corin::core::run_blocking_io`.
    pub(crate) fn shutdown_background_processes(&self) {
        self.bg_procs.shutdown_all();
    }

    pub(crate) fn with_ctx(mut self, ctx: Ctx) -> Self {
        self.plugin_ctx = Some(ctx);
        self
    }

    pub(crate) fn has_plugin_ctx(&self) -> bool {
        self.plugin_ctx.is_some()
    }

    fn has_session_store(&self) -> bool {
        self.plugin_ctx
            .as_ref()
            .is_some_and(|ctx| ctx.get(SESSION_SERVICE_KEY).is_some())
    }

    pub fn sandbox(&self) -> &WorkspaceSandbox {
        &self.sandbox
    }

    pub fn config(&self) -> ToolsPluginConfig {
        self.config.read().clone()
    }

    /// Hot-update runtime configuration (used by Corin `volatile_paths` / `apply_volatile`).
    pub fn apply_config(&self, next: ToolsPluginConfig) -> ToolsResult<()> {
        self.update_config(|cfg| {
            *cfg = next;
            Ok(())
        })
        .map_err(|e| ToolsError::Config(e.to_string()))
    }

    pub(crate) fn update_config<F>(&self, update: F) -> corin::core::Result<()>
    where
        F: FnOnce(&mut ToolsPluginConfig) -> corin::core::Result<()>,
    {
        let mut guard = self.config.write();
        let mut next = guard.clone();
        update(&mut next)?;
        if next.workspace_root != guard.workspace_root {
            return Err(Box::new(ToolsError::Config(
                "workspace_root is immutable at runtime".to_string(),
            )));
        }
        validate_config(&next).map_err(|issues| -> corin::core::Error {
            Box::new(ToolsError::Config(issues.join("; ")))
        })?;
        *guard = next;
        Ok(())
    }

    /// Return the deterministic, canonically ordered tool catalog for `tools@1::list`.
    pub fn list(&self) -> Vec<ToolSpec> {
        let cfg = self.config();
        let mut specs = vec![list_dir_spec(), read_image_spec(), search_files_spec()];
        if cfg.enable_write {
            specs.push(apply_patch_spec());
            specs.push(delete_file_spec());
            specs.push(edit_file_spec());
        }
        if cfg.enable_shell {
            specs.push(proc_kill_spec());
            specs.push(proc_poll_spec());
            specs.push(proc_start_spec(&cfg));
            specs.push(shell_spec(&cfg));
        }
        if self.has_session_store() {
            specs.push(read_artifact_spec());
        }
        specs.extend(self.registry.specs(&cfg));
        specs.sort_by(|a, b| a.definition.name.cmp(&b.definition.name));
        specs
    }

    fn schema_for_tool(&self, cfg: &ToolsPluginConfig, name: &str) -> Option<serde_json::Value> {
        if let Some(handler) = self.registry.get(name) {
            return Some(handler.spec(cfg).definition.parameters);
        }
        let spec = match name {
            "apply_patch" => apply_patch_spec(),
            "delete_file" => delete_file_spec(),
            "edit_file" => edit_file_spec(),
            "list_dir" => list_dir_spec(),
            "proc_kill" => proc_kill_spec(),
            "proc_poll" => proc_poll_spec(),
            "proc_start" => proc_start_spec(cfg),
            "read_artifact" => read_artifact_spec(),
            "read_image" => read_image_spec(),
            "search_files" => search_files_spec(),
            "shell" => shell_spec(cfg),
            _ => return None,
        };
        Some(spec.definition.parameters)
    }

    /// Execute a single tool invocation with cooperative cancellation, offloading blocking
    /// filesystem and subprocess I/O off the Tokio runtime workers.
    pub async fn execute(
        &self,
        req: ToolExecutionRequest,
        cancel: CancelToken,
    ) -> ToolExecutionOutput {
        match self.execute_checked(req, cancel).await {
            ToolExecOutcome::Completed(out) => out,
            ToolExecOutcome::Cancelled { message, .. } => ToolExecutionOutput::err_text(message),
        }
    }

    #[doc(hidden)]
    pub async fn execute_checked(
        &self,
        req: ToolExecutionRequest,
        cancel: CancelToken,
    ) -> ToolExecOutcome {
        self.execute_checked_with_sink(req, cancel, None).await
    }

    pub(crate) async fn execute_checked_with_sink(
        &self,
        mut req: ToolExecutionRequest,
        cancel: CancelToken,
        sink: Option<&StreamSink>,
    ) -> ToolExecOutcome {
        let cfg = self.config();
        if let Some(schema) = self.schema_for_tool(&cfg, &req.name) {
            req.arguments = coerce_arguments_against_schema(&schema, req.arguments);
        }
        let sandbox = Arc::clone(&self.sandbox);
        let ledger = Arc::clone(&self.read_ledger);
        let bg_procs = Arc::clone(&self.bg_procs);
        let session_id = req.session_id.clone();
        if let Some(handler) = self.registry.get(&req.name) {
            if !handler.is_enabled(&cfg) {
                return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                    "{} is disabled by workspace configuration",
                    req.name
                )));
            }
            let hctx = ToolHandlerContext {
                sandbox,
                config: cfg,
                session_id,
                run_id: req.run_id,
                timeout_ms: req.timeout_ms,
            };
            return handler.execute(hctx, req.arguments, cancel).await;
        }
        match req.name.as_str() {
            "apply_patch" => {
                run_blocking_write_tool(cancel, move |task_cancel| {
                    exec_apply_patch(
                        &sandbox,
                        &cfg,
                        ledger.for_session(session_id.as_deref()),
                        req.arguments,
                        task_cancel,
                    )
                })
                .await
            }
            "list_dir" => {
                run_blocking_read_tool(cancel, move |task_cancel| {
                    exec_list_dir(&sandbox, &cfg, req.arguments, task_cancel)
                })
                .await
            }
            "delete_file" => {
                run_blocking_write_tool(cancel, move |task_cancel| {
                    exec_delete_file(
                        &sandbox,
                        &cfg,
                        ledger.for_session(session_id.as_deref()),
                        req.arguments,
                        task_cancel,
                    )
                })
                .await
            }
            "read_image" => {
                run_blocking_read_tool(cancel, move |_| {
                    ToolExecOutcome::Completed(exec_read_image(&sandbox, &cfg, req.arguments))
                })
                .await
            }
            "edit_file" => {
                run_blocking_write_tool(cancel, move |task_cancel| {
                    exec_edit_file(
                        &sandbox,
                        &cfg,
                        ledger.for_session(session_id.as_deref()),
                        req.arguments,
                        task_cancel,
                    )
                })
                .await
            }
            "search_files" => {
                run_blocking_read_tool(cancel, move |task_cancel| {
                    exec_search_files(&sandbox, &cfg, req.arguments, task_cancel)
                })
                .await
            }
            "shell" => {
                exec_shell_with_sink(&sandbox, &cfg, req.arguments, req.timeout_ms, &cancel, sink)
                    .await
            }
            "proc_start" => {
                exec_proc_start(
                    &sandbox,
                    &cfg,
                    &bg_procs,
                    session_id.as_deref(),
                    req.arguments,
                    &cancel,
                )
                .await
            }
            "proc_poll" => {
                exec_proc_poll(
                    &cfg,
                    &bg_procs,
                    session_id.as_deref(),
                    req.arguments,
                    &cancel,
                )
                .await
            }
            "proc_kill" => {
                exec_proc_kill(
                    &cfg,
                    &bg_procs,
                    session_id.as_deref(),
                    req.arguments,
                    &cancel,
                )
                .await
            }
            "read_artifact" => self.exec_read_artifact(req, cancel).await,
            other => ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "unknown tool `{other}`"
            ))),
        }
    }

    async fn exec_read_artifact(
        &self,
        req: ToolExecutionRequest,
        cancel: CancelToken,
    ) -> ToolExecOutcome {
        let Some(ctx) = self.plugin_ctx.as_ref() else {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
                "read_artifact unavailable: ToolsService is not mounted with a Corin context",
            ));
        };
        exec_read_artifact_with_ctx(ctx, req, cancel).await
    }
}

async fn run_blocking_read_tool<F>(cancel: CancelToken, f: F) -> ToolExecOutcome
where
    F: FnOnce(&CancelToken) -> ToolExecOutcome + Send + 'static,
{
    match run_blocking_io(cancel, f).await {
        Ok(outcome) => outcome,
        Err(BlockingError::CancelledBeforeStart(m) | BlockingError::CancelledInFlight(m)) => {
            ToolExecOutcome::Cancelled {
                certainty: "not_executed",
                message: m,
            }
        }
        Err(BlockingError::Failed(m)) => {
            ToolExecOutcome::Completed(ToolExecutionOutput::err_text(m))
        }
    }
}

async fn run_blocking_write_tool<F>(cancel: CancelToken, f: F) -> ToolExecOutcome
where
    F: FnOnce(&CancelToken) -> ToolExecOutcome + Send + 'static,
{
    match run_blocking_io(cancel, f).await {
        Ok(outcome) => outcome,
        Err(BlockingError::CancelledBeforeStart(m)) => ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message: m,
        },
        Err(BlockingError::CancelledInFlight(m)) => ToolExecOutcome::Cancelled {
            certainty: "unknown",
            message: m,
        },
        Err(BlockingError::Failed(m)) => {
            ToolExecOutcome::Completed(ToolExecutionOutput::err_text(m))
        }
    }
}

pub(crate) async fn exec_read_artifact_with_ctx(
    ctx: &Ctx,
    req: ToolExecutionRequest,
    cancel: CancelToken,
) -> ToolExecOutcome {
    if cancel.is_cancelled() {
        return ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message: "read_artifact cancelled".to_string(),
        };
    }
    if ctx.get(SESSION_SERVICE_KEY).is_none() {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "read_artifact unavailable: `session@1` service is not mounted",
        ));
    }
    let Some(session_id) = req.session_id.filter(|s| !s.trim().is_empty()) else {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "read_artifact requires an active `session_id` in ToolExecutionRequest",
        ));
    };
    let Some(artifact_id) = req
        .arguments
        .get("artifact_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
    else {
        return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
            "missing required string argument `artifact_id`",
        ));
    };
    let offset_bytes = match req.arguments.get("offset_bytes") {
        None => 0usize,
        Some(v) => match v.as_u64().and_then(|n| usize::try_from(n).ok()) {
            Some(n) => n,
            None => {
                return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
                    "`offset_bytes` must be a non-negative integer",
                ));
            }
        },
    };
    let max_bytes = match req.arguments.get("max_bytes") {
        None => None,
        Some(v) => match v.as_u64().and_then(|n| usize::try_from(n).ok()) {
            Some(n) if n > 0 => Some(n),
            _ => {
                return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
                    "`max_bytes` must be a positive integer",
                ));
            }
        },
    };
    match SessionContractClient::new(ctx)
        .with_options(CallOptions::new().with_cancel(cancel.clone()))
        .read_artifact(SessionReadArtifactRequest {
            session_id,
            artifact_id: artifact_id.clone(),
            offset_bytes,
            max_bytes,
        })
        .await
    {
        Ok(resp) if resp.found => ToolExecOutcome::Completed(
            ToolExecutionOutput::ok_text(resp.content).with_metadata(json!({
                "artifact_id": artifact_id,
                "found": true,
                "offset_bytes": offset_bytes,
                "total_bytes": resp.total_bytes,
                "truncated": resp.truncated,
            })),
        ),
        Ok(resp) => ToolExecOutcome::Completed(
            ToolExecutionOutput::err_text(format!("artifact `{artifact_id}` not found"))
                .with_metadata(json!({
                    "artifact_id": artifact_id,
                    "found": false,
                    "offset_bytes": offset_bytes,
                    "total_bytes": resp.total_bytes,
                    "truncated": false,
                })),
        ),
        Err(e) => {
            let payload = corin::core::to_error_payload(e.as_ref());
            if cancel.is_cancelled()
                || payload.category == "cancel"
                || payload.code == "host_cancel"
                || payload.code == "session.cancelled"
            {
                ToolExecOutcome::Cancelled {
                    certainty: "not_executed",
                    message: format!("read_artifact cancelled: {}", payload.error),
                }
            } else {
                ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                    "read_artifact failed: {}",
                    payload.error
                )))
            }
        }
    }
}

/// Host-side `ToolsContract` delegate exposing `read_artifact` whenever `session@1` is mounted,
/// enabling uniform artifact recovery across `CompositeToolsPlugin` (local/remote + MCP).
pub(crate) struct ArtifactToolsDelegate {
    plugin_ctx: Ctx,
}

impl ArtifactToolsDelegate {
    pub(crate) fn new(plugin_ctx: Ctx) -> Self {
        Self { plugin_ctx }
    }
}

#[corin::service_impl]
impl ToolsContract for ArtifactToolsDelegate {
    async fn list(
        &self,
        _call_ctx: CallContext,
    ) -> std::result::Result<Vec<ToolSpec>, ErrorPayload> {
        if self.plugin_ctx.get(SESSION_SERVICE_KEY).is_some() {
            Ok(vec![read_artifact_spec()])
        } else {
            Ok(Vec::new())
        }
    }

    async fn execute(
        &self,
        call_ctx: CallContext,
        req: ToolExecutionRequest,
    ) -> std::result::Result<ToolExecutionOutput, ErrorPayload> {
        if req.name != "read_artifact" {
            return Ok(ToolExecutionOutput::err_text(format!(
                "unknown tool `{}`",
                req.name
            )));
        }
        match exec_read_artifact_with_ctx(&self.plugin_ctx, req, call_ctx.cancel().clone()).await {
            ToolExecOutcome::Completed(out) => Ok(out),
            ToolExecOutcome::Cancelled { certainty, message } => {
                Err(cancel_payload(message, certainty))
            }
        }
    }

    async fn execute_stream(
        &self,
        call_ctx: CallContext,
        req: ToolExecutionRequest,
        sink: StreamSink,
    ) -> std::result::Result<(), ErrorPayload> {
        let out = self.execute(call_ctx, req).await?;
        send_final_stream_frame(&sink, out, "not_executed", "never")
            .await
            .map_err(|e| *e)
    }
}

#[corin::service_impl]
impl ToolsContract for ToolsService {
    async fn list(
        &self,
        _call_ctx: CallContext,
    ) -> std::result::Result<Vec<ToolSpec>, ErrorPayload> {
        Ok(self.list())
    }

    async fn execute(
        &self,
        call_ctx: CallContext,
        mut req: ToolExecutionRequest,
    ) -> std::result::Result<ToolExecutionOutput, ErrorPayload> {
        if let Some(deadline_ms) = call_ctx.deadline_ms() {
            req.timeout_ms = Some(match req.timeout_ms {
                Some(t) => t.min(deadline_ms),
                None => deadline_ms,
            });
        }
        match self.execute_checked(req, call_ctx.cancel().clone()).await {
            ToolExecOutcome::Completed(out) => Ok(out),
            ToolExecOutcome::Cancelled { certainty, message } => {
                Err(cancel_payload(message, certainty))
            }
        }
    }

    async fn execute_stream(
        &self,
        call_ctx: CallContext,
        mut req: ToolExecutionRequest,
        sink: StreamSink,
    ) -> std::result::Result<(), ErrorPayload> {
        if let Some(deadline_ms) = call_ctx.deadline_ms() {
            req.timeout_ms = Some(match req.timeout_ms {
                Some(t) => t.min(deadline_ms),
                None => deadline_ms,
            });
        }
        match self
            .execute_checked_with_sink(req, call_ctx.cancel().clone(), Some(&sink))
            .await
        {
            ToolExecOutcome::Completed(out) => {
                send_final_stream_frame(&sink, out, "unknown", "unknown")
                    .await
                    .map_err(|e| *e)
            }
            ToolExecOutcome::Cancelled { certainty, message } => {
                let payload = cancel_payload(message, certainty);
                let _ = sink.fail_after_drain_payload(payload.clone());
                Err(payload)
            }
        }
    }
}
