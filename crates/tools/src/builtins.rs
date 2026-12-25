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
    exec_proc_kill, exec_proc_poll, exec_proc_start, proc_kill_spec, proc_poll_spec,
    proc_start_spec, sandbox_seam::ShellExecutionBoundary, shell_spec, BackgroundProcessRegistry,
    ShellRunContext,
};
use crate::write_tool::{delete_file_spec, exec_delete_file, exec_write_file, write_file_spec};
use corin::core::sync::{Mutex, RwLock};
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileAccess {
    Read,
    Write,
    Patch,
}
impl FileAccess {
    fn targets(self, args: &Value) -> Vec<String> {
        match self {
            Self::Patch => {
                let mut paths = Vec::new();
                for body in elfin_ir::extract_apply_patch_bodies(args) {
                    for path in crate::patch::patch_paths(body) {
                        if !paths.contains(&path) {
                            paths.push(path);
                        }
                    }
                }
                paths
            }
            Self::Read | Self::Write => args["path"]
                .as_str()
                .map(str::to_owned)
                .into_iter()
                .collect(),
        }
    }
}

/// Blocking filesystem built-in sharing the session-scoped [`ReadLedger`] (`read_file`,
/// `write_file`, `edit_file`, `delete_file`, `apply_patch`).
struct LedgerBlockingBuiltin {
    spec_fn: fn() -> ToolSpec,
    exec_fn: LedgerToolFn,
    access: FileAccess,
    read_ledger: Arc<ReadLedger>,
    instructions: Arc<crate::instructions::InstructionLedger>,
}

impl ToolHandler for LedgerBlockingBuiltin {
    fn spec(&self, _cfg: &ToolsPluginConfig) -> ToolSpec {
        (self.spec_fn)()
    }

    fn is_enabled(&self, cfg: &ToolsPluginConfig) -> bool {
        self.access == FileAccess::Read || cfg.enable_write
    }

    fn execute(
        &self,
        ctx: ToolHandlerContext,
        args: Value,
        cancel: CancelToken,
    ) -> BoxFuture<ToolExecOutcome> {
        let exec_fn = self.exec_fn;
        let access = self.access;
        let is_write = access != FileAccess::Read;
        let ledger = Arc::clone(&self.read_ledger);
        let instructions = Arc::clone(&self.instructions);
        Box::pin(async move {
            let work = move |task_cancel: &CancelToken| {
                let owner = ctx.resource_owner();
                let empty = elfin_ir::ToolExecutionScope::default();
                let delivery = ctx.scope.as_ref().unwrap_or(&empty);
                let paths = if ctx.config.project_instructions && !task_cancel.is_cancelled() {
                    access.targets(&args)
                } else {
                    Vec::new()
                };
                let observe = || {
                    instructions.observe(
                        &ctx.sandbox,
                        owner.as_deref().unwrap_or_default(),
                        ctx.run_id.as_deref().unwrap_or_default(),
                        &paths,
                        delivery,
                    )
                };
                if is_write && !paths.is_empty() {
                    let changed = observe();
                    if !changed.is_empty() {
                        let message = if ctx.scope.is_none() {
                            "[TOOL_NOT_STARTED] Project guidance requires an execution scope. Upgrade the caller to send projected context receipts."
                        } else {
                            "[TOOL_NOT_STARTED] No files changed. Review newly discovered project guidance before retrying."
                        };
                        let out = ToolExecutionOutput::err_text(message)
                            .with_context_blocks(changed)
                            .with_details(&elfin_ir::ToolResultDetails::ContextRequired);
                        return ToolExecOutcome::Completed(out);
                    }
                }
                let mut outcome = exec_fn(
                    &ctx.sandbox,
                    &ctx.config,
                    ledger.for_session_with_scope(owner.as_deref(), delivery, &ctx.sandbox),
                    args,
                    task_cancel,
                );
                if !is_write && !paths.is_empty() {
                    if let ToolExecOutcome::Completed(ref mut output) = outcome {
                        if !output.is_error {
                            output.context_blocks.extend(observe());
                        }
                    }
                }
                outcome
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
struct ShellBuiltin {
    bg_procs: Arc<BackgroundProcessRegistry>,
    shell_sandbox: Arc<RwLock<Option<ShellExecutionBoundary>>>,
    workspace_is_git_root: bool,
}

impl ToolHandler for ShellBuiltin {
    fn spec(&self, cfg: &ToolsPluginConfig) -> ToolSpec {
        shell_spec(cfg, self.workspace_is_git_root)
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
        let bg_procs = Arc::clone(&self.bg_procs);
        let shell_sandbox = if ctx.one_shot_unconfined {
            None
        } else {
            self.shell_sandbox.read().clone()
        };
        Box::pin(async move {
            let owner = ctx.resource_owner();
            // Never allow a one-shot unconfined escalation to outlive its single authorized tool
            // call by auto-promoting into a persistent background `proc_N` process.
            let bg_procs = (!ctx.one_shot_unconfined).then_some(&bg_procs);
            let run_ctx = ShellRunContext {
                sandbox: &ctx.sandbox,
                cfg: &ctx.config,
                shell_sandbox: shell_sandbox.as_ref(),
                bg_procs,
                session_id: owner.as_deref(),
                cancel: &cancel,
            };
            crate::verification::execute(run_ctx, args, ctx.timeout_ms, ctx.sink()).await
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
    shell_sandbox: Arc<RwLock<Option<ShellExecutionBoundary>>>,
}

impl ToolHandler for BgProcBuiltin {
    fn spec(&self, cfg: &ToolsPluginConfig) -> ToolSpec {
        match self.kind {
            BgProcKind::Start => proc_start_spec(cfg),
            BgProcKind::Poll => proc_poll_spec(cfg),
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
        let shell_sandbox = if ctx.one_shot_unconfined {
            None
        } else {
            self.shell_sandbox.read().clone()
        };
        Box::pin(async move {
            let owner = ctx.resource_owner();
            let sid = owner.as_deref();
            match kind {
                BgProcKind::Start => {
                    exec_proc_start(
                        &ctx.sandbox,
                        &ctx.config,
                        &bg_procs,
                        shell_sandbox.as_ref(),
                        sid,
                        args,
                        &cancel,
                    )
                    .await
                }
                BgProcKind::Poll => {
                    exec_proc_poll(&ctx.config, &bg_procs, sid, args, ctx.timeout_ms, &cancel).await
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
                scope: None,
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

pub(crate) struct BuiltinRegistrationDeps<'a> {
    pub(crate) cfg: &'a ToolsPluginConfig,
    pub(crate) workspace_is_git_root: bool,
    pub(crate) read_ledger: &'a Arc<ReadLedger>,
    pub(crate) instructions: &'a Arc<crate::instructions::InstructionLedger>,
    pub(crate) bg_procs: &'a Arc<BackgroundProcessRegistry>,
    pub(crate) shell_sandbox: &'a Arc<RwLock<Option<ShellExecutionBoundary>>>,
    pub(crate) plugin_ctx: &'a Arc<RwLock<Option<Ctx>>>,
}

/// Register every built-in `tools@1` handler into `registry` during `ToolsService::new`.
pub(crate) fn register_all_builtins(
    registry: &mut ToolRegistry,
    deps: BuiltinRegistrationDeps<'_>,
) {
    let BuiltinRegistrationDeps {
        cfg,
        workspace_is_git_root,
        read_ledger,
        instructions,
        bg_procs,
        shell_sandbox,
        plugin_ctx,
    } = deps;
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
    let ledger_tools: &[(SpecFn, LedgerToolFn, FileAccess)] = &[
        (read_file_spec, exec_read_file, FileAccess::Read),
        (write_file_spec, exec_write_file, FileAccess::Write),
        (edit_file_spec, exec_edit_file, FileAccess::Write),
        (delete_file_spec, exec_delete_file, FileAccess::Write),
        (apply_patch_spec, exec_apply_patch, FileAccess::Patch),
    ];
    for &(spec_fn, exec_fn, access) in ledger_tools {
        registry.register_builtin(
            cfg,
            Arc::new(LedgerBlockingBuiltin {
                spec_fn,
                exec_fn,
                access,
                read_ledger: Arc::clone(read_ledger),
                instructions: Arc::clone(instructions),
            }),
        );
    }

    // Shell and managed background-process built-ins.
    registry.register_builtin(
        cfg,
        Arc::new(ShellBuiltin {
            bg_procs: Arc::clone(bg_procs),
            shell_sandbox: Arc::clone(shell_sandbox),
            workspace_is_git_root,
        }),
    );
    for kind in [BgProcKind::Start, BgProcKind::Poll, BgProcKind::Kill] {
        registry.register_builtin(
            cfg,
            Arc::new(BgProcBuiltin {
                kind,
                bg_procs: Arc::clone(bg_procs),
                shell_sandbox: Arc::clone(shell_sandbox),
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
    let not_started = || ToolExecOutcome::Cancelled {
        certainty: "not_executed",
        message: "file mutation cancelled before start".to_string(),
    };
    if cancel.is_cancelled() {
        return not_started();
    }

    // Only one side may take the queued operation. Cancelling before the
    // worker claims it is conclusive, even when the blocking pool is busy.
    let pending = Arc::new(Mutex::new(Some(f)));
    let worker_slot = Arc::clone(&pending);
    let worker_cancel = cancel.clone();
    // A cancelled join loses the receipt of an already committed write.
    // Keep the join alive, but pass the original cancellation to the operation.
    let job = corin::core::run_tracked_blocking_io(CancelToken::new(), move |_| {
        let Some(work) = worker_slot.lock().take() else {
            return not_started();
        };
        if worker_cancel.is_cancelled() {
            return not_started();
        }
        work(&worker_cancel)
    });
    tokio::pin!(job);
    let result = tokio::select! {
        biased;
        outcome = &mut job => outcome,
        _ = cancel.cancelled() => {
            if pending.lock().take().is_some() {
                return not_started();
            }
            // Already running. The RPC deadline and engine grace still bound this wait.
            job.await
        }
    };
    match result {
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

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn a_pre_cancelled_write_never_starts() {
        let cancel = CancelToken::new();
        cancel.cancel();
        let outcome = run_blocking_write_tool(cancel, |_| panic!("pre-cancelled write ran")).await;
        assert!(matches!(
            outcome,
            ToolExecOutcome::Cancelled {
                certainty: "not_executed",
                ..
            }
        ));
    }

    #[test]
    fn cancelling_while_queued_returns_before_the_blocking_thread_is_available() {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()
            .unwrap()
            .block_on(async {
                let (ready, started) = tokio::sync::oneshot::channel();
                let (release, wait) = std::sync::mpsc::channel();
                let hold = run_blocking_io(CancelToken::new(), move |_| {
                    ready.send(()).unwrap();
                    wait.recv_timeout(Duration::from_secs(5)).unwrap();
                });
                tokio::pin!(hold);
                tokio::select! {
                    _ = &mut hold => panic!("pool blocker returned early"),
                    ready = started => ready.unwrap(),
                }
                let cancel = CancelToken::new();
                let (probe, ran) = tokio::sync::oneshot::channel();
                let write = run_blocking_write_tool(cancel.clone(), move |_| {
                    let _ = probe.send(());
                    ToolExecOutcome::Completed(ToolExecutionOutput::ok_text("unexpected write"))
                });
                tokio::pin!(write);
                tokio::select! {
                    biased;
                    _ = &mut write => panic!("write was not queued"),
                    _ = std::future::ready(()) => {}
                }
                cancel.cancel();
                let result = tokio::select! {
                    biased;
                    result = &mut write => Some(result),
                    _ = std::future::ready(()) => None,
                };
                release.send(()).unwrap();
                hold.await.unwrap();
                assert!(
                    matches!(
                        result,
                        Some(ToolExecOutcome::Cancelled {
                            certainty: "not_executed",
                            ..
                        })
                    ),
                    "{result:?}"
                );
                assert!(
                    ran.await.is_err(),
                    "queued operation ran after cancellation"
                );
            });
    }

    #[tokio::test]
    async fn a_committed_blocking_write_can_still_deliver_its_result_after_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("committed.txt");
        let path = file.clone();
        let cancel = CancelToken::new();
        let (committed_tx, committed_rx) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let write = run_blocking_write_tool(cancel.clone(), move |task_cancel| {
            std::fs::write(path, "once").unwrap();
            committed_tx.send(()).unwrap();
            wait.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(
                task_cancel.is_cancelled(),
                "worker must still observe cancellation"
            );
            ToolExecOutcome::Completed(ToolExecutionOutput::ok_text("write complete"))
        });
        tokio::pin!(write);
        tokio::select! {
            result = &mut write => panic!("unexpected early return: {result:?}"),
            committed = committed_rx => committed.unwrap(),
        }
        cancel.cancel();
        // Poll cancellation while the worker is still holding its receipt. The
        // worker cannot finish until we have observed the state of the waiter.
        let early = tokio::select! {
            biased;
            result = &mut write => Some(result),
            _ = std::future::ready(()) => None,
        };
        release.send(()).unwrap();
        assert!(early.is_none(), "lost the in-flight write: {early:?}");
        let outcome = tokio::time::timeout(Duration::from_secs(5), write)
            .await
            .unwrap();
        let ToolExecOutcome::Completed(output) = outcome else {
            panic!("missing write receipt")
        };
        assert_eq!(output, ToolExecutionOutput::ok_text("write complete"));
        assert_eq!(std::fs::read(file).unwrap(), b"once");
    }
}
