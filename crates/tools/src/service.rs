//! Corin Tier-1 `"tools@1"` service exposing workspace-confined filesystem & shell tools.

pub(crate) use crate::builtins::{exec_read_artifact_with_ctx, read_artifact_spec};
use crate::builtins::{register_all_builtins, BuiltinRegistrationDeps};
use crate::coerce::coerce_arguments_against_schema;
use crate::config::{validate_config, ToolsPluginConfig};
use crate::error::{ToolExecOutcome, ToolsError, ToolsResult};
use crate::fs_tools::ReadLedger;
use crate::registry::{ToolHandler, ToolHandlerContext, ToolRegistry};
use crate::sandbox::WorkspaceSandbox;
use crate::shell::sandbox_seam::ShellExecutionBoundary;
use crate::shell::{BackgroundProcessRegistry, OUTPUT_SUPERVISOR_INTERVAL};
use crate::wire_dispatch::{cancel_payload, send_final_stream_frame};
use corin::core::sync::RwLock;
use corin::core::{
    run_blocking_io, CallContext, CancelToken, Ctx, Disposable, ErrorPayload, StreamSink,
};
use elfin_contracts::ToolsContract;
pub use elfin_ir::TOOLS_SERVICE_KEY;
use elfin_ir::{ToolExecutionOutput, ToolExecutionRequest, ToolSpec, SESSION_SERVICE_KEY};
use std::sync::{Arc, Weak};

/// Concrete Tier-1 `tools@1` service backed by a canonical [`WorkspaceSandbox`], a shared
/// `ReadLedger`, and a unified `ToolRegistry` covering both built-in and custom tools.
pub struct ToolsService {
    config: Arc<RwLock<ToolsPluginConfig>>,
    sandbox: Arc<WorkspaceSandbox>,
    bg_procs: Arc<BackgroundProcessRegistry>,
    shell_sandbox: Arc<RwLock<Option<ShellExecutionBoundary>>>,
    reads: Arc<ReadLedger>,
    checks: crate::checks::CheckHistory,
    instructions: Arc<crate::instructions::InstructionLedger>,
    registry: Arc<ToolRegistry>,
    plugin_ctx: Arc<RwLock<Option<Ctx>>>,
}

impl ToolsService {
    pub fn new(config: ToolsPluginConfig) -> ToolsResult<Self> {
        validate_config(&config).map_err(|issues| ToolsError::Config(issues.join("; ")))?;
        let root = config.resolve_workspace_root()?;
        let sandbox = WorkspaceSandbox::with_extra_read_roots(root, &config.extra_read_roots)?
            .with_extra_deny_paths(config.extra_deny_paths.clone());
        let read_ledger = Arc::new(ReadLedger::default());
        let bg_procs = Arc::new(BackgroundProcessRegistry::default());
        let shell_sandbox = Arc::new(RwLock::new(None));
        let plugin_ctx = Arc::new(RwLock::new(None));
        let mut registry = ToolRegistry::default();
        let instructions = Arc::new(crate::instructions::InstructionLedger::default());
        register_all_builtins(
            &mut registry,
            BuiltinRegistrationDeps {
                cfg: &config,
                workspace_is_git_root: sandbox.is_git_root(),
                read_ledger: &read_ledger,
                instructions: &instructions,
                bg_procs: &bg_procs,
                shell_sandbox: &shell_sandbox,
                plugin_ctx: &plugin_ctx,
            },
        );
        Ok(Self {
            config: Arc::new(RwLock::new(config)),
            sandbox: Arc::new(sandbox),
            bg_procs,
            shell_sandbox,
            reads: read_ledger,
            checks: Default::default(),
            instructions,
            registry: Arc::new(registry),
            plugin_ctx,
        })
    }

    /// Attach an OS sandbox execution boundary for `shell` and `proc_start` child processes.
    pub fn with_shell_sandbox(self, boundary: ShellExecutionBoundary) -> Self {
        *self.shell_sandbox.write() = Some(boundary);
        self
    }

    /// Update or clear the OS sandbox execution boundary for `shell` and `proc_start`.
    pub fn set_shell_sandbox(&self, boundary: Option<ShellExecutionBoundary>) {
        *self.shell_sandbox.write() = boundary;
    }

    /// Inspect the currently attached shell OS sandbox execution boundary, if any.
    pub fn shell_sandbox(&self) -> Option<ShellExecutionBoundary> {
        self.shell_sandbox.read().clone()
    }

    /// Report the active OS sandbox status for `shell` and `proc_start` on this service.
    pub fn shell_sandbox_report(&self) -> elfin_ir::SandboxStatusReport {
        self.shell_sandbox
            .read()
            .as_ref()
            .map(ShellExecutionBoundary::enforcement_report)
            .unwrap_or_else(elfin_ir::SandboxStatusReport::unconfined)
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

    /// Enforce the background-process output disk cap once (blocking `stat` + process-tree kill).
    /// Async callers must run this inside `corin::core::run_blocking_io`.
    pub fn enforce_background_output_caps(&self) -> usize {
        let max_output = self.config.read().max_shell_output_bytes;
        self.bg_procs.enforce_output_caps_for(max_output)
    }

    /// Long-running supervisor that enforces background output caps on a fixed interval,
    /// independent of whether anyone calls `proc_poll`. Holds only a [`Weak`] handle, so it never
    /// extends the service lifetime, and exits when `cancel` fires or the service is dropped.
    pub async fn supervise_background_output(service: Weak<ToolsService>, cancel: CancelToken) {
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(OUTPUT_SUPERVISOR_INTERVAL) => {}
            }
            let Some(svc) = service.upgrade() else {
                return;
            };
            if !svc.bg_procs.has_running() {
                continue;
            }
            let _ = run_blocking_io(cancel.clone(), move |_| {
                svc.enforce_background_output_caps();
            })
            .await;
        }
    }

    /// Bind the output supervisor to `ctx`'s fiber lifecycle (`Ctx::spawn_scoped`).
    pub(crate) fn spawn_background_output_supervisor(
        service: &Arc<ToolsService>,
        ctx: &Ctx,
    ) -> corin::core::Result<()> {
        let weak = Arc::downgrade(service);
        ctx.fiber()
            .spawn_scoped(move |cancel| Self::supervise_background_output(weak, cancel))
            .map(|_| ())
            .map_err(|e| -> corin::core::Error {
                format!("spawn tools background output supervisor: {e}").into()
            })
    }

    /// Bind a local [`ToolsService`]'s background-process resources (output-cap supervisor and
    /// Fiber-unload process-tree shutdown) to `ctx`'s Fiber lifecycle.
    ///
    /// Shared by standalone [`crate::ToolsPlugin`] and [`crate::CompositeToolsPlugin`] so local
    /// tool resources have identical lifecycle guarantees across all host assemblies.
    pub(crate) fn attach_local_lifecycle(
        service: &Arc<ToolsService>,
        ctx: &Ctx,
    ) -> corin::core::Result<()> {
        Self::spawn_background_output_supervisor(service, ctx)?;
        let cleanup_service = Arc::clone(service);
        ctx.effect(move |_| {
            Disposable::new(move || {
                Box::pin(async move {
                    let _ = run_blocking_io(CancelToken::new(), move |_| {
                        cleanup_service.shutdown_background_processes();
                    })
                    .await;
                })
            })
        });
        Ok(())
    }

    pub(crate) fn with_ctx(self, ctx: Ctx) -> Self {
        *self.plugin_ctx.write() = Some(ctx);
        self
    }

    pub(crate) fn has_plugin_ctx(&self) -> bool {
        self.plugin_ctx.read().is_some()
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
        self.registry.specs(&self.config())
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
        sink: Option<Arc<StreamSink>>,
    ) -> ToolExecOutcome {
        let cfg = self.config();
        let Some(handler) = self.registry.get(&req.name) else {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "unknown tool `{}`",
                req.name
            )));
        };
        if !handler.is_enabled(&cfg) {
            return ToolExecOutcome::Completed(ToolExecutionOutput::err_text(format!(
                "{} is disabled by workspace configuration",
                req.name
            )));
        }
        let spec = handler.spec(&cfg);
        let schema = spec.definition.parameters;
        req.arguments = coerce_arguments_against_schema(&schema, req.arguments);
        let hctx = ToolHandlerContext {
            scope: req.scope,
            sandbox: Arc::clone(&self.sandbox),
            config: cfg,
            session_id: req.session_id,
            run_id: req.run_id,
            timeout_ms: req.timeout_ms,
            sink,
        };
        // Read-only polls can settle a previously started process.
        let scope = hctx.resource_owner().zip(hctx.run_id.clone());
        let check_key = crate::checks::scope_key(&req.arguments);
        let mut outcome = handler.execute(hctx, req.arguments, cancel).await;
        if let ToolExecOutcome::Completed(out) = &mut outcome {
            if let Some(observation) = crate::checks::classify(out) {
                out.set_check_observation(observation);
            }
            if !spec.read_only || out.check_observation().is_some() {
                if let Some((owner, run)) = scope {
                    self.checks.observe(owner, run, check_key, out);
                }
            }
        }
        outcome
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
    async fn release_session(
        &self,
        _ctx: CallContext,
        _session_id: String,
    ) -> std::result::Result<(), ErrorPayload> {
        Ok(())
    }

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
    async fn release_session(
        &self,
        call_ctx: CallContext,
        session_id: String,
    ) -> std::result::Result<(), ErrorPayload> {
        self.reads.release_session(&session_id);
        self.instructions.release_session(&session_id);
        self.checks.release_session(&session_id);
        let registry = self.bg_procs.clone();
        corin::core::run_tracked_blocking_io(call_ctx.cancel().clone(), move |_| {
            registry.release_session(&session_id)
        })
        .await
        .map_err(|err| {
            ErrorPayload::new(format!("release tool resources: {err}"))
                .with_code("tools.release_failed")
                .with_category("business")
                .with_certainty("unknown")
                .with_retry("safe")
        })
    }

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
        let sink = Arc::new(sink);
        match self
            .execute_checked_with_sink(req, call_ctx.cancel().clone(), Some(Arc::clone(&sink)))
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn req(name: &str, args: serde_json::Value) -> ToolExecutionRequest {
        ToolExecutionRequest {
            scope: None,
            tool_call_id: format!("call_{name}"),
            name: name.to_string(),
            arguments: args,
            timeout_ms: None,
            session_id: None,
            run_id: None,
        }
    }

    #[tokio::test]
    async fn output_cap_is_enforced_without_any_proc_poll() {
        let ws = std::env::temp_dir().join(format!("elfin_bg_cap_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&ws);
        std::fs::create_dir_all(&ws).expect("create ws");
        let svc = ToolsService::new(
            ToolsPluginConfig::default()
                .with_workspace_root(ws.to_string_lossy())
                .with_shell(true),
        )
        .expect("tools service");
        #[cfg(windows)]
        let cmd = "echo BG_OUTPUT & ping -n 30 127.0.0.1 >nul";
        #[cfg(unix)]
        let cmd = "echo BG_OUTPUT; sleep 30";
        let started = svc
            .execute(
                req("proc_start", json!({ "command": cmd })),
                CancelToken::new(),
            )
            .await;
        assert!(!started.is_error);
        let proc_id = started
            .metadata
            .as_ref()
            .and_then(|m| m["proc_id"].as_str())
            .map(str::to_string)
            .expect("proc_id");

        // Wait for the first byte of output to land on disk, then enforce a 1-byte cap with no poll.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let killed = loop {
            let killed = svc.bg_procs.enforce_output_caps(1);
            if killed > 0 || std::time::Instant::now() > deadline {
                break killed;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        assert_eq!(
            killed, 1,
            "supervisor must kill the over-cap process without polling"
        );
        assert!(
            !svc.bg_procs.has_running(),
            "killed process must no longer count as running"
        );

        let polled = svc
            .execute(
                req("proc_poll", json!({ "proc_id": proc_id })),
                CancelToken::new(),
            )
            .await;
        assert!(polled.is_error);
        assert_eq!(
            polled
                .metadata
                .as_ref()
                .and_then(|m| m["disk_cap_exceeded"].as_bool()),
            Some(true)
        );
        let _ = std::fs::remove_dir_all(&ws);
    }
}
