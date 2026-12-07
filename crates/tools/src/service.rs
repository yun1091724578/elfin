//! Cordis Tier-1 `"tools@1"` service exposing workspace-confined filesystem & shell tools.

use crate::config::{validate_config, ToolsPluginConfig};
use crate::error::{ToolExecOutcome, ToolsError, ToolsResult};
use crate::fs_tools::{
    edit_file_spec, exec_edit_file, exec_list_dir, exec_read_file, exec_read_image,
    exec_search_files, list_dir_spec, read_file_spec, read_image_spec, search_files_spec,
    ReadLedger,
};
use crate::sandbox::WorkspaceSandbox;
use crate::shell::{exec_shell_with_sink, shell_spec};
use crate::wire_dispatch::{
    cancel_err, decode_execute_request, err_future, protocol_err, send_final_stream_frame,
    stream_unary_call, tools_has_method, tools_methods, unknown_method_err, TOOLS_SERVICE_NAME,
    TOOLS_SERVICE_VERSION, TOOLS_STREAM_WINDOW,
};
use crate::write_tool::{delete_file_spec, exec_delete_file, exec_write_file, write_file_spec};
use cordis::core::{
    BoxFuture, CallContext, CancelToken, Config, Ctx, ExternService, ResolveError, StreamSink,
};
use cordis_process::{run_blocking_io, BlockingError};
use elfin_ir::{ToolExecutionOutput, ToolExecutionRequest, ToolSpec};
use std::sync::{Arc, RwLock};

pub const TOOLS_SERVICE_KEY: &str = "tools@1";

/// Concrete Tier-1 `tools@1` service backed by a canonical [`WorkspaceSandbox`] and a shared
/// `ReadLedger` for read-before-edit and external-modification conflict checks.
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
        let mut specs = vec![
            list_dir_spec(),
            read_file_spec(),
            read_image_spec(),
            search_files_spec(),
        ];
        if cfg.enable_write {
            specs.push(delete_file_spec());
            specs.push(edit_file_spec());
            specs.push(write_file_spec());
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
        req: ToolExecutionRequest,
        cancel: CancelToken,
        sink: Option<&StreamSink>,
    ) -> ToolExecOutcome {
        let cfg = self.config();
        let sandbox = Arc::clone(&self.sandbox);
        let ledger = Arc::clone(&self.read_ledger);
        match req.name.as_str() {
            "list_dir" => {
                match run_blocking_io(cancel, move |task_cancel| {
                    exec_list_dir(&sandbox, &cfg, req.arguments, task_cancel)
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
            "delete_file" => {
                match run_blocking_io(cancel, move |task_cancel| {
                    exec_delete_file(&sandbox, &cfg, &ledger, req.arguments, task_cancel)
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
            "write_file" => {
                match run_blocking_io(cancel, move |task_cancel| {
                    exec_write_file(&sandbox, &cfg, &ledger, req.arguments, task_cancel)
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

impl ExternService for ToolsService {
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
                        protocol_err(
                            format!("failed to serialize tools@1::list response: {e}"),
                            "unknown",
                            "unknown",
                        )
                    })
                })
            }
            "execute" => {
                let req = match decode_execute_request(args) {
                    Ok(r) => r,
                    Err(err) => return err_future(err),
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
                                protocol_err(
                                    format!("failed to serialize tools@1::execute output: {e}"),
                                    "unknown",
                                    "unknown",
                                )
                            })
                        }
                        ToolExecOutcome::Cancelled { certainty, message } => {
                            Err(cancel_err(message, certainty))
                        }
                    }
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
        let req = match decode_execute_request(args) {
            Ok(r) => r,
            Err(err) => return err_future(err),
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
                    send_final_stream_frame(&sink, out, "unknown", "unknown").await
                }
                ToolExecOutcome::Cancelled { certainty, message } => {
                    Err(cancel_err(message, certainty))
                }
            }
        })
    }
}
