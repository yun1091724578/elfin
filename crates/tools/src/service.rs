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
use corin::core::sync::{Mutex as SyncMutex, RwLock};
use corin::core::{
    run_blocking_io, CallContext, CancelToken, Ctx, Disposable, ErrorPayload, StreamSink,
};
use elfin_contracts::ToolsContract;
pub use elfin_ir::TOOLS_SERVICE_KEY;
use elfin_ir::{ToolExecutionOutput, ToolExecutionRequest, ToolSpec, SESSION_SERVICE_KEY};
use std::collections::BTreeSet;

// A provider may reuse tool-call IDs across turns or sessions.
type RetryKey = (String, String, String, String);
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

enum LeaseMode {
    Ordinary,
    Exclusive,
    HostManaged,
}

/// Concrete Tier-1 `tools@1` service backed by a canonical [`WorkspaceSandbox`], a shared
/// `ReadLedger`, and a unified `ToolRegistry` covering both built-in and custom tools.
pub struct ToolsService {
    config: Arc<RwLock<ToolsPluginConfig>>,
    sandbox: Arc<RwLock<Arc<WorkspaceSandbox>>>,
    host_managed_lease: bool,
    bg_procs: Arc<BackgroundProcessRegistry>,
    shell_sandbox: Arc<RwLock<Option<ShellExecutionBoundary>>>,
    one_shot_unconfined: Arc<SyncMutex<BTreeSet<RetryKey>>>,
    reads: Arc<ReadLedger>,
    checks: crate::checks::CheckHistory,
    instructions: Arc<crate::instructions::InstructionLedger>,
    registry: Arc<ToolRegistry>,
    plugin_ctx: Arc<RwLock<Option<Ctx>>>,
}

impl ToolsService {
    pub fn new(config: ToolsPluginConfig) -> ToolsResult<Self> {
        Self::open(config, LeaseMode::Ordinary)
    }

    /// For the built-in T3 worker only. Its supervisor must already hold admission
    /// for the configured write roots for the lifetime of the worker.
    #[doc(hidden)]
    pub fn new_with_host_lease(config: ToolsPluginConfig) -> ToolsResult<Self> {
        Self::open(config, LeaseMode::HostManaged)
    }

    /// Host-owned private verification root. It may not include other write grants.
    pub fn new_exclusive(config: ToolsPluginConfig) -> ToolsResult<Self> {
        if config.host_full_access || !config.extra_write_roots.is_empty() {
            return Err(ToolsError::Config("unexpected private write grants".into()));
        }
        Self::open(config, LeaseMode::Exclusive)
    }

    fn open(config: ToolsPluginConfig, mode: LeaseMode) -> ToolsResult<Self> {
        validate_config(&config).map_err(|issues| ToolsError::Config(issues.join("; ")))?;
        let sandbox = crate::config::sandbox_from_config(&config)?;
        let sandbox = match mode {
            LeaseMode::Ordinary => sandbox.registered(false)?,
            LeaseMode::Exclusive => sandbox.registered(true)?,
            LeaseMode::HostManaged => sandbox,
        };
        let read_ledger = Arc::new(ReadLedger::default());
        let bg_procs = Arc::new(BackgroundProcessRegistry::default());
        let shell_sandbox = Arc::new(RwLock::new(None));
        let one_shot_unconfined = Arc::new(SyncMutex::new(BTreeSet::new()));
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
            sandbox: Arc::new(RwLock::new(Arc::new(sandbox))),
            host_managed_lease: matches!(mode, LeaseMode::HostManaged),
            bg_procs,
            shell_sandbox,
            one_shot_unconfined,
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

    pub fn sandbox(&self) -> Arc<WorkspaceSandbox> {
        Arc::clone(&self.sandbox.read())
    }

    pub fn authorize_one_shot_unconfined(
        &self,
        session: String,
        run: String,
        call: String,
        tool: String,
    ) {
        let mut permits = self.one_shot_unconfined.lock();
        if permits.len() >= 128 {
            permits.clear();
        }
        permits.insert((session, run, call, tool));
    }

    fn take_one_shot_unconfined(&self, req: &ToolExecutionRequest) -> bool {
        let (Some(session), Some(run)) = (&req.session_id, &req.run_id) else {
            return false;
        };
        self.one_shot_unconfined.lock().remove(&(
            session.clone(),
            run.clone(),
            req.tool_call_id.clone(),
            req.name.clone(),
        ))
    }

    pub fn has_running_background_processes(&self) -> bool {
        self.bg_procs.has_running()
    }

    fn register_update(&self, sandbox: WorkspaceSandbox) -> ToolsResult<WorkspaceSandbox> {
        if self.host_managed_lease {
            Ok(sandbox)
        } else {
            sandbox.registered(false)
        }
    }

    /// Restore a validated project snapshot without resolving paths against a new cwd.
    pub fn restore_access_roots(
        &self,
        roots: &WorkspaceSandbox,
        reads: &[String],
        writes: &[String],
    ) -> ToolsResult<()> {
        let mut cfg = self.config.write();
        let restored =
            self.register_update(roots.clone().with_host_full_access(cfg.host_full_access))?;
        cfg.extra_read_roots = reads.to_vec();
        cfg.extra_write_roots = writes.to_vec();
        *self.sandbox.write() = Arc::new(restored);
        Ok(())
    }

    pub fn clear_session_permits(&self) {
        self.one_shot_unconfined.lock().clear();
    }

    /// Host-only live update toggling Full Access path confinement (`host_full_access`) plus
    /// `enable_write` and `enable_shell` without restarting the process.
    pub fn set_access_posture(
        &self,
        host_full_access: bool,
        enable_write: bool,
        enable_shell: bool,
    ) -> ToolsResult<()> {
        let mut cfg = self.config.write();
        let mut sandbox = self.sandbox.write();
        if cfg.host_full_access != host_full_access {
            let next = self.register_update(
                sandbox
                    .as_ref()
                    .clone()
                    .with_host_full_access(host_full_access),
            )?;
            *sandbox = Arc::new(next);
        }
        cfg.host_full_access = host_full_access;
        cfg.enable_write = enable_write;
        cfg.enable_shell = enable_shell;
        Ok(())
    }

    /// Host-only runtime grant adding an existing non-sensitive directory to `extra_read_roots`
    /// or `extra_write_roots` and hot-swapping the active [`WorkspaceSandbox`].
    pub fn grant_extra_root(&self, dir: &Path, writable: bool) -> ToolsResult<PathBuf> {
        let (path, roots) = self.prepare_extra_root(dir, writable)?;
        let mut cfg = self.config.write();
        let target = if writable {
            &mut cfg.extra_write_roots
        } else {
            &mut cfg.extra_read_roots
        };
        let entry = path.to_string_lossy().into_owned();
        if !target.contains(&entry) {
            target.push(entry);
        }
        *self.sandbox.write() = Arc::new(roots.with_host_full_access(cfg.host_full_access));
        Ok(path)
    }

    /// Validate a proposed grant without making it visible to file tools.
    pub fn prepare_extra_root(
        &self,
        dir: &Path,
        writable: bool,
    ) -> ToolsResult<(PathBuf, WorkspaceSandbox)> {
        let canon = crate::sandbox::canonicalize(dir).map_err(|e| {
            ToolsError::Config(format!("cannot canonicalize `{}`: {e}", dir.display()))
        })?;
        if !canon.is_dir() {
            return Err(ToolsError::Config(format!(
                "`{}` is not a directory",
                dir.display()
            )));
        }
        let stripped = elfin_fs::strip_verbatim_prefix(&canon);
        let entry = stripped.to_string_lossy().into_owned();
        if self.sandbox().sensitive_policy().is_sensitive(&entry) {
            return Err(ToolsError::SandboxViolation(format!(
                "refusing to grant sensitive directory `{entry}`"
            )));
        }
        let next_cfg = {
            let mut cfg = self.config();
            let target = if writable {
                &mut cfg.extra_write_roots
            } else {
                &mut cfg.extra_read_roots
            };
            if !target.iter().any(|p| p == &entry) {
                target.push(entry);
            }
            cfg
        };
        let rebuilt = self.register_update(crate::config::sandbox_from_config(&next_cfg)?)?;
        Ok((stripped, rebuilt))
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
            if ((guard.enable_shell && !next.enable_shell)
                || (guard.host_full_access && !next.host_full_access)
                || (guard.enable_write && !next.enable_write))
                && self.has_running_background_processes()
            {
                return Err("stop active background processes before reducing access".into());
            }
            if self.host_managed_lease
                && (next.extra_read_roots != guard.extra_read_roots
                    || next.extra_write_roots != guard.extra_write_roots
                    || next.extra_deny_paths != guard.extra_deny_paths)
            {
                // A remote Configure can replace grants as well as toggle Full Access.
                *self.sandbox.write() = Arc::new(crate::config::sandbox_from_config(&next)?);
            } else if next.host_full_access != guard.host_full_access {
                let mut sandbox = self.sandbox.write();
                let updated = self.register_update(
                    sandbox
                        .as_ref()
                        .clone()
                        .with_host_full_access(next.host_full_access),
                )?;
                *sandbox = Arc::new(updated);
            }
            *guard = next;
        }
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
        let one_shot_unconfined = self.take_one_shot_unconfined(&req);
        let base_sandbox = self.sandbox();
        let effective_sandbox = if one_shot_unconfined && !base_sandbox.host_full_access() {
            Arc::new(base_sandbox.as_ref().clone().with_host_full_access(true))
        } else {
            Arc::clone(&base_sandbox)
        };
        let mut effective_cfg = cfg;
        if one_shot_unconfined {
            effective_cfg.host_full_access = true;
        }
        let hctx = ToolHandlerContext {
            scope: req.scope,
            sandbox: effective_sandbox,
            config: effective_cfg,
            session_id: req.session_id,
            run_id: req.run_id,
            timeout_ms: req.timeout_ms,
            sink,
            one_shot_unconfined,
        };
        // Read-only polls can settle a previously started process.
        let scope = hctx.resource_owner().zip(hctx.run_id.clone());
        let check_key = crate::checks::scope_key(&req.arguments);
        let args_for_diag = req.arguments.clone();
        let timing = req.name == "shell"
            && std::env::var_os("ELFIN_SHELL_TIMING").as_deref() == Some(std::ffi::OsStr::new("1"));
        let run = timing.then(|| hctx.run_id.clone()).flatten();
        let handler = handler.execute(hctx, req.arguments, cancel);
        let mut outcome = if timing {
            crate::shell::timing::observe(run.as_deref(), &req.tool_call_id, handler).await
        } else {
            handler.await
        };
        if let ToolExecOutcome::Completed(out) = &mut outcome {
            if !one_shot_unconfined {
                let shell_report = self.shell_sandbox_report();
                crate::shell::diagnostics::attach_sandbox_block_metadata(
                    &req.name,
                    &args_for_diag,
                    &base_sandbox,
                    &shell_report,
                    out,
                );
            }
            // Historical slices are never evidence, even if they contain test summaries.
            if crate::checks::historical_poll(out) {
                return outcome;
            }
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
        self.one_shot_unconfined
            .lock()
            .retain(|(session, ..)| session != &session_id);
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
    async fn historical_poll_is_independent_of_sequential_reads_and_checks() {
        let ws = tempfile::tempdir().unwrap();
        let svc = ToolsService::new(
            ToolsPluginConfig::default()
                .with_workspace_root(ws.path().to_string_lossy())
                .with_shell(true),
        )
        .unwrap();
        let cmd = if cfg!(windows) {
            "echo ABCDEFGHIJ & echo STDERR_MARKER >&2"
        } else {
            "echo ABCDEFGHIJ; echo STDERR_MARKER >&2"
        };
        let start = svc
            .execute(
                req("proc_start", json!({"command":cmd})),
                CancelToken::new(),
            )
            .await;
        let id = &start.metadata.as_ref().unwrap()["proc_id"];
        let poll = |args| svc.execute(req("proc_poll", args), CancelToken::new());
        let first = poll(json!({"proc_id":id,"wait_ms":5000,"max_output_bytes":4})).await;
        assert!(!first.is_error);
        let history = poll(json!({"proc_id":id,"stdout_offset":1,"max_output_bytes":3})).await;
        let text = history.all_text_blocks().collect::<String>();
        assert!(
            text.contains("[1, 4) / ") && text.contains("BCD") && !text.contains("STDERR_MARKER"),
            "{text}"
        );
        assert!(crate::checks::historical_poll(&history));
        assert!(
            history.check_observation().is_none() && crate::checks::classify(&history).is_none()
        );
        let next = poll(json!({"proc_id":id,"wait_for_exit":true})).await;
        assert!(next
            .all_text_blocks()
            .collect::<String>()
            .contains("EFGHIJ"));
        let replay = poll(json!({"proc_id":id,"stderr_offset":0})).await;
        assert!(replay
            .all_text_blocks()
            .collect::<String>()
            .contains("STDERR_MARKER"));
        let last = poll(json!({"proc_id":id})).await;
        assert!(last
            .all_text_blocks()
            .collect::<String>()
            .contains("no new output"));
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
