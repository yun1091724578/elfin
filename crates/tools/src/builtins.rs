//! Single-source-of-truth registration of all built-in tools into [`ToolRegistry`].
//!
//! Each built-in declares its [`ToolSpec`], enablement gate, and execution adapter once here so
//! `ToolsService::list`, schema coercion, and dispatch stay structurally incapable of drifting.

use crate::coerce::coerce_arguments_against_schema;
use crate::config::ToolsPluginConfig;
use crate::error::ToolExecOutcome;
use crate::fs_tools::{
    edit_file_spec, exec_edit_file, exec_list_dir, exec_read_file, exec_read_image,
    exec_search_files, list_dir_spec, read_file_spec, read_image_spec, search_files_spec,
    ReadLedger, ScopedReadLedger,
};
use crate::patch::{apply_patch_spec, exec_apply_patch};
use crate::registry::{ToolHandler, ToolHandlerContext, ToolRegistry};
use crate::sandbox::WorkspaceSandbox;
use crate::shell::{
    exec_proc_kill, exec_proc_poll, exec_proc_start, exec_shell_with_sink, proc_kill_spec,
    proc_poll_spec, proc_start_spec, shell_spec, BackgroundProcessRegistry,
};
use crate::write_tool::{delete_file_spec, exec_delete_file, exec_write_file, write_file_spec};
use corin::core::sync::RwLock;
use corin::core::{run_blocking_io, BlockingError, BoxFuture, CallOptions, CancelToken, Ctx};
use elfin_contracts::SessionContractClient;
use elfin_ir::{
    SessionReadArtifactRequest, ToolDefinition, ToolExecutionOutput, ToolExecutionRequest,
    ToolResultDetails, ToolSpec, SESSION_SERVICE_KEY,
};
use serde_json::{json, Value};
use std::sync::Arc;

type SpecFn = fn() -> ToolSpec;
type StatelessReadFn =
    fn(&WorkspaceSandbox, &ToolsPluginConfig, Value, &CancelToken) -> ToolExecOutcome;
type LedgerToolFn = fn(
    &WorkspaceSandbox,
    &ToolsPluginConfig,
    ScopedReadLedger<'_>,
    Value,
    &CancelToken,
) -> ToolExecOutcome;

/// Stateless blocking read-only built-in (`list_dir`, `read_image`, `search_files`).
struct BlockingReadBuiltin {
    spec_fn: fn() -> ToolSpec,
    exec_fn: StatelessReadFn,
}

impl ToolHandler for BlockingReadBuiltin {
    fn spec(&self, _cfg: &ToolsPluginConfig) -> ToolSpec {
        (self.spec_fn)()
    }

    fn execute(
        &self,
        ctx: ToolHandlerContext,
        args: Value,
        cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome> {
        let exec_fn = self.exec_fn;
        Box::pin(async move {
            run_blocking_read_tool(cancel, move |task_cancel| {
                exec_fn(&ctx.sandbox, &ctx.config, args, task_cancel)
            })
            .await
        })
    }
}

/// Blocking filesystem built-in sharing the session-scoped [`ReadLedger`] (`read_file`,
/// `write_file`, `edit_file`, `delete_file`, `apply_patch`).
struct LedgerBlockingBuiltin {
    spec_fn: fn() -> ToolSpec,
    exec_fn: LedgerToolFn,
    is_write: bool,
    read_ledger: Arc<ReadLedger>,
}

impl ToolHandler for LedgerBlockingBuiltin {
    fn spec(&self, _cfg: &ToolsPluginConfig) -> ToolSpec {
        (self.spec_fn)()
    }

    fn is_enabled(&self, cfg: &ToolsPluginConfig) -> bool {
        !self.is_write || cfg.enable_write
    }

    fn execute(
        &self,
        ctx: ToolHandlerContext,
        args: Value,
        cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome> {
        let exec_fn = self.exec_fn;
        let is_write = self.is_write;
        let ledger = Arc::clone(&self.read_ledger);
        Box::pin(async move {
            let work = move |task_cancel: &CancelToken| {
                exec_fn(
                    &ctx.sandbox,
                    &ctx.config,
                    ledger.for_session(ctx.session_id.as_deref()),
                    args,
                    task_cancel,
                )
            };
            if is_write {
                run_blocking_write_tool(cancel, work).await
            } else {
                run_blocking_read_tool(cancel, work).await
            }
        })
    }
}

/// Async streaming `shell` built-in.
struct ShellBuiltin;

impl ToolHandler for ShellBuiltin {
    fn spec(&self, cfg: &ToolsPluginConfig) -> ToolSpec {
        shell_spec(cfg)
    }

    fn is_enabled(&self, cfg: &ToolsPluginConfig) -> bool {
        cfg.enable_shell
    }

    fn execute(
        &self,
        ctx: ToolHandlerContext,
        args: Value,
        cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome> {
        Box::pin(async move {
            exec_shell_with_sink(
                &ctx.sandbox,
                &ctx.config,
                args,
                ctx.timeout_ms,
                &cancel,
                ctx.sink(),
            )
            .await
        })
    }
}

#[derive(Clone, Copy)]
enum BgProcKind {
    Start,
    Poll,
    Kill,
}

/// Async background-process built-in (`proc_start`, `proc_poll`, `proc_kill`).
struct BgProcBuiltin {
    kind: BgProcKind,
    bg_procs: Arc<BackgroundProcessRegistry>,
}

impl ToolHandler for BgProcBuiltin {
    fn spec(&self, cfg: &ToolsPluginConfig) -> ToolSpec {
        match self.kind {
            BgProcKind::Start => proc_start_spec(cfg),
            BgProcKind::Poll => proc_poll_spec(),
            BgProcKind::Kill => proc_kill_spec(),
        }
    }

    fn is_enabled(&self, cfg: &ToolsPluginConfig) -> bool {
        cfg.enable_shell
    }

    fn execute(
        &self,
        ctx: ToolHandlerContext,
        args: Value,
        cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome> {
        let kind = self.kind;
        let bg_procs = Arc::clone(&self.bg_procs);
        Box::pin(async move {
            let sid = ctx.session_id.as_deref();
            match kind {
                BgProcKind::Start => {
                    exec_proc_start(&ctx.sandbox, &ctx.config, &bg_procs, sid, args, &cancel).await
                }
                BgProcKind::Poll => {
                    exec_proc_poll(&ctx.config, &bg_procs, sid, args, &cancel).await
                }
                BgProcKind::Kill => {
                    exec_proc_kill(&ctx.config, &bg_procs, sid, args, &cancel).await
                }
            }
        })
    }
}

/// Session-backed `read_artifact` built-in (dynamically enabled whenever `session@1` is mounted).
struct ReadArtifactBuiltin {
    plugin_ctx: Arc<RwLock<Option<Ctx>>>,
}

impl ToolHandler for ReadArtifactBuiltin {
    fn spec(&self, _cfg: &ToolsPluginConfig) -> ToolSpec {
        read_artifact_spec()
    }

    fn is_enabled(&self, _cfg: &ToolsPluginConfig) -> bool {
        self.plugin_ctx
            .read()
            .as_ref()
            .is_some_and(|ctx| ctx.get(SESSION_SERVICE_KEY).is_some())
    }

    fn execute(
        &self,
        ctx: ToolHandlerContext,
        args: Value,
        cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome> {
        let maybe_corin_ctx = self.plugin_ctx.read().clone();
        Box::pin(async move {
            let Some(corin_ctx) = maybe_corin_ctx else {
                return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(
                    "read_artifact unavailable: ToolsService is not mounted with a Corin context",
                ));
            };
            let req = ToolExecutionRequest {
                tool_call_id: String::new(),
                name: "read_artifact".to_string(),
                arguments: args,
                timeout_ms: ctx.timeout_ms,
                session_id: ctx.session_id,
                run_id: ctx.run_id,
            };
            exec_read_artifact_with_ctx(&corin_ctx, req, cancel).await
        })
    }
}

fn exec_read_image_outcome(
    sandbox: &WorkspaceSandbox,
    cfg: &ToolsPluginConfig,
    args: Value,
    _cancel: &CancelToken,
) -> ToolExecOutcome {
    ToolExecOutcome::Completed(exec_read_image(sandbox, cfg, args))
}

/// Register every built-in `tools@1` handler into `registry` during `ToolsService::new`.
pub(crate) fn register_all_builtins(
    registry: &mut ToolRegistry,
    cfg: &ToolsPluginConfig,
    read_ledger: &Arc<ReadLedger>,
    bg_procs: &Arc<BackgroundProcessRegistry>,
    plugin_ctx: &Arc<RwLock<Option<Ctx>>>,
) {
    // Stateless read-only built-ins.
    registry.register_builtin(
        cfg,
        Arc::new(BlockingReadBuiltin {
            spec_fn: list_dir_spec,
            exec_fn: exec_list_dir,
        }),
    );
    registry.register_builtin(
        cfg,
        Arc::new(BlockingReadBuiltin {
            spec_fn: read_image_spec,
            exec_fn: exec_read_image_outcome,
        }),
    );
    registry.register_builtin(
        cfg,
        Arc::new(BlockingReadBuiltin {
            spec_fn: search_files_spec,
            exec_fn: exec_search_files,
        }),
    );

    // ReadLedger-backed filesystem built-ins.
    let ledger_tools: &[(SpecFn, LedgerToolFn, bool)] = &[
        (read_file_spec, exec_read_file, false),
        (write_file_spec, exec_write_file, true),
        (edit_file_spec, exec_edit_file, true),
        (delete_file_spec, exec_delete_file, true),
        (apply_patch_spec, exec_apply_patch, true),
    ];
    for &(spec_fn, exec_fn, is_write) in ledger_tools {
        registry.register_builtin(
            cfg,
            Arc::new(LedgerBlockingBuiltin {
                spec_fn,
                exec_fn,
                is_write,
                read_ledger: Arc::clone(read_ledger),
            }),
        );
    }

    // Shell and managed background-process built-ins.
    registry.register_builtin(cfg, Arc::new(ShellBuiltin));
    for kind in [BgProcKind::Start, BgProcKind::Poll, BgProcKind::Kill] {
        registry.register_builtin(
            cfg,
            Arc::new(BgProcBuiltin {
                kind,
                bg_procs: Arc::clone(bg_procs),
            }),
        );
    }

    // Session artifact reader.
    registry.register_builtin(
        cfg,
        Arc::new(ReadArtifactBuiltin {
            plugin_ctx: Arc::clone(plugin_ctx),
        }),
    );
}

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

pub(crate) async fn exec_read_artifact_with_ctx(
    ctx: &Ctx,
    mut req: ToolExecutionRequest,
    cancel: CancelToken,
) -> ToolExecOutcome {
    if cancel.is_cancelled() {
        return ToolExecOutcome::Cancelled {
            certainty: "not_executed",
            message: "read_artifact cancelled".to_string(),
        };
    }
    let schema = read_artifact_spec().definition.parameters;
    req.arguments = coerce_arguments_against_schema(&schema, req.arguments);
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
        Ok(resp) if resp.found => {
            ToolExecOutcome::Completed(ToolExecutionOutput::ok_text(resp.content).with_details(
                &ToolResultDetails::ReadArtifact {
                    artifact_id,
                    found: true,
                    offset_bytes,
                    total_bytes: resp.total_bytes,
                    truncated: resp.truncated,
                },
            ))
        }
        Ok(resp) => ToolExecOutcome::Completed(
            ToolExecutionOutput::err_text(format!("artifact `{artifact_id}` not found"))
                .with_details(&ToolResultDetails::ReadArtifact {
                    artifact_id,
                    found: false,
                    offset_bytes,
                    total_bytes: resp.total_bytes,
                    truncated: false,
                }),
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
