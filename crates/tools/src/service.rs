//! Cordis Tier-1 `"tools@1"` service exposing workspace-confined filesystem & shell tools.

use crate::config::{validate_config, ToolsPluginConfig};
use crate::error::{ToolExecOutcome, ToolsError, ToolsResult};
use crate::fs_tools::{
    edit_file_spec, exec_edit_file, exec_read_file, exec_read_image, exec_search_files,
    read_file_spec, read_image_spec, search_files_spec, ReadLedger,
};
use crate::sandbox::WorkspaceSandbox;
use crate::shell::{exec_shell_with_sink, shell_spec};
use cordis::core::{
    BoxFuture, CallContext, CancelToken, Config, Ctx, ErrorPayload, ExternService, PushOutcome,
    ResolveError, StreamSink,
};
use cordis_agent_ir::{
    unwrap_wire_args, ToolExecutionOutput, ToolExecutionRequest, ToolSpec, ToolStreamFrame,
};
use cordis_process::{run_blocking_io, BlockingError};
use std::sync::{Arc, RwLock};

pub const TOOLS_SERVICE_KEY: &str = "tools@1";

/// Concrete Tier-1 `tools@1` service backed by a canonical [`WorkspaceSandbox`] and a shared
/// [`ReadLedger`] for read-before-edit and external-modification conflict checks.
pub struct ToolsService {
    config: Arc<RwLock<ToolsPluginConfig>>,
    sandbox: Arc<WorkspaceSandbox>,
    read_ledger: Arc<ReadLedger>,
}

impl ToolsService {
    pub fn new(config: ToolsPluginConfig) -> ToolsResult<Self> {
        validate_config(&config).map_err(|issues| ToolsError::Config(issues.join("; ")))?;
        let root = config.resolve_workspace_root()?;
        let sandbox = WorkspaceSandbox::new(root)?;
        Ok(Self {
            config: Arc::new(RwLock::new(config)),
            sandbox: Arc::new(sandbox),
            read_ledger: Arc::new(ReadLedger::default()),
        })
    }

    pub fn of(ctx: &Ctx) -> std::result::Result<Arc<Self>, ResolveError> {
        ctx.require_as::<Self>(TOOLS_SERVICE_KEY)
    }

    pub fn sandbox(&self) -> &WorkspaceSandbox {
        &self.sandbox
    }

    pub fn config(&self) -> ToolsPluginConfig {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Hot-update runtime configuration (used by Cordis `volatile_paths` / `apply_volatile`).
    pub fn apply_config(&self, next: ToolsPluginConfig) -> ToolsResult<()> {
        self.update_config(|cfg| {
            *cfg = next;
            Ok(())
        })
        .map_err(|e| ToolsError::Config(e.to_string()))
    }

    pub(crate) fn update_config<F>(&self, update: F) -> cordis::core::Result<()>
    where
        F: FnOnce(&mut ToolsPluginConfig) -> cordis::core::Result<()>,
    {
        let mut guard = self.config.write().unwrap_or_else(|e| e.into_inner());
        let mut next = guard.clone();
        update(&mut next)?;
        if next.workspace_root != guard.workspace_root {
            return Err(Box::new(ToolsError::Config(
                "workspace_root is immutable at runtime".to_string(),
            )));
        }
        validate_config(&next).map_err(|issues| -> cordis::core::Error {
            Box::new(ToolsError::Config(issues.join("; ")))
        })?;
        *guard = next;
        Ok(())
    }

    /// Return the deterministic, canonically ordered tool catalog for `tools@1::list`.
    pub fn list(&self) -> Vec<ToolSpec> {
        let cfg = self.config();
        let mut specs = vec![read_file_spec(), read_image_spec(), search_files_spec()];
        if cfg.enable_write {
            specs.push(edit_file_spec());
        }
        if cfg.enable_shell {
            specs.push(shell_spec());
        }
        specs.sort_by(|a, b| a.definition.name.cmp(&b.definition.name));
        specs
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

    pub(crate) async fn execute_checked(
        &self,
        req: ToolExecutionRequest,
        cancel: CancelToken,
    ) -> ToolExecOutcome {
        self.execute_checked_with_sink(req, cancel, None).await
    }

    pub(crate) async fn execute_checked_with_sink(
        &self,
        req: ToolExecutionRequest,
        cancel: CancelToken,
        sink: Option<&StreamSink>,
    ) -> ToolExecOutcome {
        let cfg = self.config();
        let sandbox = Arc::clone(&self.sandbox);
        let ledger = Arc::clone(&self.read_ledger);
        match req.name.as_str() {
            "read_file" => {
                match run_blocking_io(cancel, move |_| {
                    exec_read_file(&sandbox, &cfg, &ledger, req.arguments)
                })
                .await
                {
                    Ok(out) => ToolExecOutcome::Completed(out),
                    Err(
                        BlockingError::CancelledBeforeStart(m)
                        | BlockingError::CancelledInFlight(m),
                    ) => ToolExecOutcome::Cancelled {
                        certainty: "not_executed",
                        message: m,
                    },
                    Err(BlockingError::Failed(m)) => {
                        ToolExecOutcome::Completed(ToolExecutionOutput::err_text(m))
                    }
                }
            }
            "read_image" => {
                match run_blocking_io(cancel, move |_| {
                    exec_read_image(&sandbox, &cfg, req.arguments)
                })
                .await
                {
                    Ok(out) => ToolExecOutcome::Completed(out),
                    Err(
                        BlockingError::CancelledBeforeStart(m)
                        | BlockingError::CancelledInFlight(m),
                    ) => ToolExecOutcome::Cancelled {
                        certainty: "not_executed",
                        message: m,
                    },
                    Err(BlockingError::Failed(m)) => {
                        ToolExecOutcome::Completed(ToolExecutionOutput::err_text(m))
                    }
                }
            }
            "edit_file" => {
                match run_blocking_io(cancel, move |task_cancel| {
                    exec_edit_file(&sandbox, &cfg, &ledger, req.arguments, task_cancel)
                })
                .await
                {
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
            "search_files" => {
                match run_blocking_io(cancel, move |task_cancel| {
                    exec_search_files(&sandbox, &cfg, req.arguments, task_cancel)
                })
                .await
                {
                    Ok(outcome) => outcome,
                    Err(
                        BlockingError::CancelledBeforeStart(m)
                        | BlockingError::CancelledInFlight(m),
                    ) => ToolExecOutcome::Cancelled {
                        certainty: "not_executed",
                        message: m,
                    },
                    Err(BlockingError::Failed(m)) => {
                        ToolExecOutcome::Completed(ToolExecutionOutput::err_text(m))
                    }
                }
            }
            "shell" => {
                exec_shell_with_sink(&sandbox, &cfg, req.arguments, req.timeout_ms, &cancel, sink)
                    .await
            }
            other => ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "unknown tool `{other}`"
            ))),
        }
    }
}

pub(crate) fn bad_request_err(msg: impl Into<String>) -> cordis::core::Error {
    Box::new(
        ErrorPayload::new(msg.into())
            .with_code("tools.bad_request")
            .with_category("business")
            .with_certainty("reported")
            .with_retry("never"),
    )
}

fn protocol_err(msg: impl Into<String>) -> cordis::core::Error {
    Box::new(
        ErrorPayload::new(msg.into())
            .with_code("tools.protocol")
            .with_category("protocol")
            .with_certainty("unknown")
            .with_retry("unknown"),
    )
}

impl ExternService for ToolsService {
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
        true
    }

    fn call(
        &self,
        call_ctx: CallContext,
        method: String,
        args: Config,
    ) -> BoxFuture<cordis::core::Result<Config>> {
        match method.as_str() {
            "list" => {
                let specs = self.list();
                Box::pin(async move {
                    serde_json::to_value(&specs).map_err(|e| {
                        protocol_err(format!("failed to serialize tools@1::list response: {e}"))
                    })
                })
            }
            "execute" => {
                let req: ToolExecutionRequest = match serde_json::from_value(unwrap_wire_args(args))
                {
                    Ok(r) => r,
                    Err(e) => {
                        let msg = format!("invalid tools@1::execute request: {e}");
                        return Box::pin(async move { Err(bad_request_err(msg)) });
                    }
                };
                let cancel = call_ctx.cancel().clone();
                let svc = ToolsService {
                    config: Arc::clone(&self.config),
                    sandbox: Arc::clone(&self.sandbox),
                    read_ledger: Arc::clone(&self.read_ledger),
                };
                Box::pin(async move {
                    match svc.execute_checked(req, cancel).await {
                        ToolExecOutcome::Completed(out) => {
                            serde_json::to_value(&out).map_err(|e| {
                                protocol_err(format!(
                                    "failed to serialize tools@1::execute output: {e}"
                                ))
                            })
                        }
                        ToolExecOutcome::Cancelled { certainty, message } => Err(Box::new(
                            ErrorPayload::new(message)
                                .with_code("host_cancel")
                                .with_category("cancel")
                                .with_certainty(certainty)
                                .with_retry("unknown"),
                        )
                            as cordis::core::Error),
                    }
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
        let req: ToolExecutionRequest = match serde_json::from_value(unwrap_wire_args(args)) {
            Ok(r) => r,
            Err(e) => {
                let msg = format!("invalid tools@1::execute request: {e}");
                return Box::pin(async move { Err(bad_request_err(msg)) });
            }
        };
        let cancel = call_ctx.cancel().clone();
        let svc = ToolsService {
            config: Arc::clone(&self.config),
            sandbox: Arc::clone(&self.sandbox),
            read_ledger: Arc::clone(&self.read_ledger),
        };
        Box::pin(async move {
            match svc
                .execute_checked_with_sink(req, cancel, Some(&sink))
                .await
            {
                ToolExecOutcome::Completed(out) => {
                    let frame = serde_json::to_value(ToolStreamFrame::Final { output: out })
                        .map_err(|e| {
                            protocol_err(format!("failed to serialize tools@1::execute frame: {e}"))
                        })?;
                    let _ = sink.send(frame).await;
                    sink.close();
                    Ok(())
                }
                ToolExecOutcome::Cancelled { certainty, message } => Err(Box::new(
                    ErrorPayload::new(message)
                        .with_code("host_cancel")
                        .with_category("cancel")
                        .with_certainty(certainty)
                        .with_retry("unknown"),
                )
                    as cordis::core::Error),
            }
        })
    }
}
