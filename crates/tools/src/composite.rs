//! Composite `"tools@1"` aggregator merging multiple `ExternService` delegates
//! (e.g. local [`crate::ToolsService`] + [`crate::McpToolsService`]) under a single `"tools@1"` contract.

use crate::config::{apply_volatile_tools_config, TOOLS_VOLATILE_PATHS};
use crate::mcp::McpToolsService;
use crate::remote::{build_remote_tools_service, RemoteToolsConfig, RemoteToolsService};
use crate::service::{ArtifactToolsDelegate, ToolsService, TOOLS_SERVICE_KEY};
use crate::shell::sandbox_seam::ShellExecutionBoundary;
use crate::skills_bridge::SkillsToolsDelegate;
use crate::web_bridge::WebToolsDelegate;
use crate::wire_dispatch::{corin_error_to_payload, protocol_payload, send_final_stream_frame};
use corin::core::sync::RwLock;
use corin::core::{
    BoxFuture, CallContext, Config, Ctx, Disposable, ErrorPayload, ExternService, Plugin,
    StreamSink,
};
use elfin_contracts::{ToolsContract, ToolsContractService};
use elfin_ir::{
    ToolExecutionOutput, ToolExecutionRequest, ToolSpec, SESSION_SERVICE_KEY, SKILLS_SERVICE_KEY,
    WEB_SERVICE_KEY,
};
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Clone)]
struct DelegateEntry {
    service: Arc<dyn ExternService>,
    required: bool,
}

const MAX_STORED_COMPOSITE_WARNINGS: usize = 64;

/// Aggregates multiple `tools@1` [`ExternService`] delegates under a single `"tools@1"` surface,
/// failing closed on duplicate tool names and preserving streaming deltas for streaming delegates.
pub struct CompositeToolsService {
    delegates: Vec<DelegateEntry>,
    routes: Arc<RwLock<HashMap<String, usize>>>,
    populated: Arc<AtomicBool>,
    warnings: Arc<RwLock<Vec<String>>>,
}

impl CompositeToolsService {
    pub fn new(delegates: Vec<Arc<dyn ExternService>>) -> Self {
        let entries = delegates
            .into_iter()
            .map(|service| DelegateEntry {
                service,
                required: false,
            })
            .collect();
        Self::with_entries(entries)
    }

    fn with_entries(delegates: Vec<DelegateEntry>) -> Self {
        Self {
            delegates,
            routes: Arc::new(RwLock::new(HashMap::new())),
            populated: Arc::new(AtomicBool::new(false)),
            warnings: Arc::new(RwLock::new(Vec::new())),
        }
    }

    /// Drain recorded non-fatal optional-delegate warnings (captured without raw `eprintln!` so
    /// TUI raw mode is never corrupted).
    pub fn take_warnings(&self) -> Vec<String> {
        std::mem::take(&mut *self.warnings.write())
    }

    fn record_warning(&self, msg: String) {
        let mut guard = self.warnings.write();
        if guard.len() >= MAX_STORED_COMPOSITE_WARNINGS {
            guard.remove(0);
        }
        guard.push(msg);
    }

    async fn collect_specs(
        &self,
        call_ctx: &CallContext,
    ) -> std::result::Result<Vec<ToolSpec>, Box<ErrorPayload>> {
        let mut merged = Vec::new();
        let mut seen = BTreeSet::new();
        let mut new_routes = HashMap::new();
        let mut first_err: Option<Box<ErrorPayload>> = None;
        let mut succeeded = 0usize;
        let mut had_optional_failure = false;
        let mut failed_optional_indices = BTreeSet::new();
        for (idx, entry) in self.delegates.iter().enumerate() {
            let raw = match entry
                .service
                .call(call_ctx.clone(), "list".to_string(), json!({}))
                .await
            {
                Ok(raw) => raw,
                Err(e) => {
                    let payload = Box::new(corin_error_to_payload(e.as_ref()));
                    let is_cancel = call_ctx.cancel().is_cancelled()
                        || payload.category == "cancel"
                        || payload.code == "host_cancel";
                    if is_cancel || entry.required || self.delegates.len() == 1 {
                        return Err(payload);
                    }
                    self.record_warning(format!(
                        "[elfin-tools] warning: optional delegate #{idx} tools@1::list failed: {}",
                        payload.error
                    ));
                    had_optional_failure = true;
                    failed_optional_indices.insert(idx);
                    if first_err.is_none() {
                        first_err = Some(payload);
                    }
                    continue;
                }
            };
            succeeded += 1;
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
        if succeeded == 0 {
            if let Some(err) = first_err {
                return Err(err);
            }
        }
        if !failed_optional_indices.is_empty() {
            // Preserve previously known routes for transiently failing optional delegates.
            let prev = self.routes.read();
            for (tool, &idx) in prev.iter() {
                if failed_optional_indices.contains(&idx) && !new_routes.contains_key(tool) {
                    new_routes.insert(tool.clone(), idx);
                }
            }
        }
        merged.sort_by(|a, b| a.definition.name.cmp(&b.definition.name));
        *self.routes.write() = new_routes;
        // Leave `populated = false` on partial optional failures so `resolve_delegate` retries
        // once a transiently down MCP server recovers.
        self.populated
            .store(!had_optional_failure, Ordering::Release);
        Ok(merged)
    }

    async fn resolve_delegate(
        &self,
        call_ctx: &CallContext,
        tool_name: &str,
    ) -> std::result::Result<Option<Arc<dyn ExternService>>, Box<ErrorPayload>> {
        if let Some(&idx) = self.routes.read().get(tool_name) {
            return Ok(self.delegates.get(idx).map(|e| Arc::clone(&e.service)));
        }
        if !self.populated.load(Ordering::Acquire) {
            let _ = self.collect_specs(call_ctx).await?;
        }
        Ok(self
            .routes
            .read()
            .get(tool_name)
            .and_then(|&idx| self.delegates.get(idx).map(|e| Arc::clone(&e.service))))
    }
}

#[corin::service_impl]
impl ToolsContract for CompositeToolsService {
    async fn release_session(
        &self,
        call_ctx: CallContext,
        session_id: String,
    ) -> std::result::Result<(), ErrorPayload> {
        let mut failure = None;
        for entry in &self.delegates {
            let delegate = &entry.service;
            if delegate.has_method("release_session") {
                if let Err(err) = delegate
                    .call(
                        call_ctx.clone(),
                        "release_session".into(),
                        json!({"session_id":session_id}),
                    )
                    .await
                {
                    failure.get_or_insert_with(|| corin_error_to_payload(err.as_ref()));
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }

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
        call_value_delegate(&delegate, call_ctx, args)
            .await
            .map_err(|e| *e)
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
                .map_err(|e| corin_error_to_payload(e.as_ref()))
        } else if delegate.is_async_stream() {
            delegate
                .call_stream(call_ctx, "execute".to_string(), args, sink)
                .await
                .map_err(|e| corin_error_to_payload(e.as_ref()))
        } else {
            let output = call_value_delegate(&delegate, call_ctx, args)
                .await
                .map_err(|e| *e)?;
            send_final_stream_frame(&sink, output, "unknown", "unknown")
                .await
                .map_err(|e| *e)
        }
    }
}

/// Invoke a value-only `tools@1` delegate and decode its [`ToolExecutionOutput`].
///
/// Shared by `execute` and `execute_stream`'s value-delegate compatibility branch so
/// post-execution decode failures always report `certainty = "unknown", retry = "unknown"`
/// (the delegate may already have produced side effects).
async fn call_value_delegate(
    delegate: &Arc<dyn ExternService>,
    call_ctx: CallContext,
    args: serde_json::Value,
) -> std::result::Result<ToolExecutionOutput, Box<ErrorPayload>> {
    let raw = delegate
        .call(call_ctx, "execute".to_string(), args)
        .await
        .map_err(|e| Box::new(corin_error_to_payload(e.as_ref())))?;
    serde_json::from_value(raw).map_err(|e| {
        Box::new(protocol_payload(
            format!("delegate tools@1::execute invalid output: {e}"),
            "unknown",
            "unknown",
        ))
    })
}

/// Corin plugin mounting [`CompositeToolsService`] on `"tools@1"`.
pub struct CompositeToolsPlugin {
    delegates: Vec<DelegateEntry>,
    mcp_services: Vec<Arc<McpToolsService>>,
    local_service: Option<Arc<ToolsService>>,
    // Removing a composite override restores this delegate's original settings.
    local_defaults: Option<crate::ToolsPluginConfig>,
    shell_sandbox: Option<ShellExecutionBoundary>,
    remote_config: Option<RemoteToolsConfig>,
    launcher: Option<Arc<dyn corin_process::ProcessLauncher>>,
    mounted_remote: corin::Mounted<RemoteToolsService>,
}

impl CompositeToolsPlugin {
    pub fn new(delegates: Vec<Arc<dyn ExternService>>) -> Self {
        Self {
            delegates: delegates
                .into_iter()
                .map(|service| DelegateEntry {
                    service,
                    required: false,
                })
                .collect(),
            mcp_services: Vec::new(),
            local_service: None,
            local_defaults: None,
            shell_sandbox: None,
            remote_config: None,
            launcher: None,
            mounted_remote: Default::default(),
        }
    }

    pub fn with_tools_contract<T: ToolsContract + 'static>(mut self, svc: Arc<T>) -> Self {
        self.delegates.push(DelegateEntry {
            service: ToolsContractService::adapter(svc),
            required: false,
        });
        self
    }

    /// Attach a local in-process [`ToolsService`] delegate and enable `apply_volatile` forwarding.
    pub fn with_local_service(mut self, svc: Arc<ToolsService>) -> Self {
        if let Some(boundary) = self.shell_sandbox.clone() {
            svc.set_shell_sandbox(Some(boundary));
        }
        self.local_defaults = Some(svc.config());
        self.local_service = Some(Arc::clone(&svc));
        self.delegates.push(DelegateEntry {
            service: ToolsContractService::adapter(svc),
            required: true,
        });
        self
    }

    /// Attach an OS sandbox execution boundary to the local [`ToolsService`] delegate (if present)
    /// for `shell` and `proc_start` child processes.
    pub fn with_shell_sandbox(mut self, boundary: ShellExecutionBoundary) -> Self {
        if let Some(local) = self.local_service.as_ref() {
            local.set_shell_sandbox(Some(boundary.clone()));
        }
        self.shell_sandbox = Some(boundary);
        self
    }

    /// Attach a process-isolated [`RemoteToolsService`] delegate built and fiber-attached inside
    /// `Plugin::apply`, enabling `--isolate-tools` + MCP composition and `apply_volatile` forwarding.
    pub fn with_remote_tools_config(mut self, cfg: RemoteToolsConfig) -> Self {
        self.remote_config = Some(cfg);
        self
    }

    pub fn with_launcher(mut self, launcher: Arc<dyn corin_process::ProcessLauncher>) -> Self {
        self.launcher = Some(launcher);
        self
    }

    pub fn with_mcp_service(mut self, mcp: Arc<McpToolsService>) -> Self {
        self.delegates.push(DelegateEntry {
            service: ToolsContractService::adapter(Arc::clone(&mcp) as Arc<dyn ToolsContract>),
            required: false,
        });
        self.mcp_services.push(mcp);
        self
    }

    /// Host control handle for acknowledged access changes on the isolated delegate.
    pub fn remote_service(&self) -> Option<Arc<RemoteToolsService>> {
        self.mounted_remote.current()
    }

    /// Read the live `enable_shell` setting from the active local or isolated tools delegate.
    pub fn enable_shell(&self) -> Option<bool> {
        if let Some(local) = &self.local_service {
            return Some(local.config().enable_shell);
        }
        self.mounted_remote
            .current()
            .map(|r| r.config().enable_shell)
    }
}

impl Plugin for CompositeToolsPlugin {
    fn name(&self) -> &str {
        "elfin-composite-tools"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn optional_inject(&self) -> Vec<String> {
        vec![
            SESSION_SERVICE_KEY.to_string(),
            WEB_SERVICE_KEY.to_string(),
            SKILLS_SERVICE_KEY.to_string(),
        ]
    }

    fn provision(&self) -> Vec<String> {
        vec![TOOLS_SERVICE_KEY.to_string()]
    }

    fn validate(&self, raw: Config) -> Result<Config, corin::core::ValidationError> {
        let Some(defaults) = self
            .local_defaults
            .as_ref()
            .or_else(|| self.remote_config.as_ref().map(|remote| &remote.tools))
        else {
            return Ok(raw);
        };
        let mut candidate = defaults.clone();
        let values = corin::core::values_at(&raw, &self.volatile_paths());
        apply_volatile_tools_config(&mut candidate, &values).map_err(|e| {
            corin::core::ValidationError {
                issues: vec![e.to_string()],
            }
        })?;
        crate::config::validate_config(&candidate)
            .map_err(|issues| corin::core::ValidationError { issues })?;
        let mut resolved = elfin_contracts::config::resolved(&candidate)?;
        if let Some(fields) = resolved.as_object_mut() {
            fields.retain(|name, _| TOOLS_VOLATILE_PATHS.contains(&name.as_str()));
        }
        Ok(resolved)
    }

    fn volatile_paths(&self) -> Vec<String> {
        if self.local_service.is_some() || self.remote_config.is_some() {
            TOOLS_VOLATILE_PATHS
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            Vec::new()
        }
    }

    fn apply_volatile(&self, _ctx: &Ctx, values: &[(String, Config)]) -> corin::core::Result<()> {
        if let Some(local) = &self.local_service {
            local.update_config(|cfg| apply_volatile_tools_config(cfg, values))?;
            return Ok(());
        }
        if let Some(remote) = self.mounted_remote.current() {
            remote.update_tools_config(|cfg| apply_volatile_tools_config(cfg, values))?;
            return Ok(());
        }
        Err("elfin-composite-tools has no volatile-configurable tools delegate".into())
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let values = corin::core::values_at(&config, &self.volatile_paths());
        let mut delegates = self.delegates.clone();
        let mcp_services = self.mcp_services.clone();
        let remote_config = self.remote_config.clone();
        let launcher = self.launcher.clone();
        let mounted_remote = self.mounted_remote.clone();
        let local_has_ctx = self
            .local_service
            .as_ref()
            .is_some_and(|s| s.has_plugin_ctx());
        let local_service = self.local_service.clone();
        let shell_sandbox = self.shell_sandbox.clone();
        Box::pin(async move {
            let workspace_root_for_mcp: Option<std::path::PathBuf> = local_service
                .as_ref()
                .map(|s| s.sandbox().root().to_path_buf())
                .or_else(|| {
                    remote_config
                        .as_ref()
                        .and_then(|r| r.tools.workspace_root.as_deref())
                        .map(std::path::PathBuf::from)
                });
            if let Some(ws_root) = workspace_root_for_mcp {
                let mcps = mcp_services.clone();
                corin::core::run_blocking_io(corin::core::CancelToken::new(), move |_| {
                    for mcp in &mcps {
                        mcp.validate_pin_stores_outside_workspace(&ws_root)?;
                    }
                    Ok::<(), crate::ToolsError>(())
                })
                .await
                .map_err(|e| -> corin::core::Error { e.to_string().into() })?
                .map_err(|e| -> corin::core::Error { Box::new(e) })?;
            }
            if let Some(local) = local_service.as_ref() {
                local.update_config(|cfg| apply_volatile_tools_config(cfg, &values))?;
                if let Some(boundary) = shell_sandbox.as_ref() {
                    local.set_shell_sandbox(Some(boundary.clone()));
                }
                ToolsService::attach_local_lifecycle(local, &ctx)?;
            }
            if let Some(mut rcfg) = remote_config {
                apply_volatile_tools_config(&mut rcfg.tools, &values)?;
                let remote_svc = build_remote_tools_service(&ctx, rcfg, launcher).await?;
                delegates.insert(
                    0,
                    DelegateEntry {
                        service: ToolsContractService::adapter(
                            Arc::clone(&remote_svc) as Arc<dyn ToolsContract>
                        ),
                        required: true,
                    },
                );
                mounted_remote.publish(&ctx, remote_svc)?;
            }
            if !local_has_ctx {
                delegates.push(DelegateEntry {
                    service: ToolsContractService::adapter(Arc::new(ArtifactToolsDelegate::new(
                        ctx.clone(),
                    ))),
                    required: false,
                });
            }
            delegates.push(DelegateEntry {
                service: ToolsContractService::adapter(Arc::new(WebToolsDelegate::new(
                    ctx.clone(),
                ))),
                required: false,
            });
            delegates.push(DelegateEntry {
                service: ToolsContractService::adapter(Arc::new(SkillsToolsDelegate::new(
                    ctx.clone(),
                ))),
                required: false,
            });
            let svc = Arc::new(CompositeToolsService::with_entries(delegates));
            for mcp in mcp_services {
                ctx.effect(move |_| {
                    Disposable::new(move || {
                        Box::pin(async move {
                            let _ = corin::core::run_blocking_io(
                                corin::core::CancelToken::new(),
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
