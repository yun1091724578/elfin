//! Shared Tier-1 host runtime stack composition (`mount_host_stack`).
//!
//! Mounts the canonical Elfin security and runtime stack on a [`corin::core::App`] in strict order:
//! 1. Canonicalize `workspace` ONCE off the Tokio executor (`run_blocking_io`);
//! 2. Open `ToolBoundary` (`InPlace` / `Offline` / `Unconfined`) and mount [`SandboxPlugin`];
//! 3. Install L1 Corin RBAC (`install_default_rbac`) when `rbac_enforced` is `true`;
//! 4. Mount persistent or ephemeral `session@1` (`SessionPlugin`) when `session_dir` is `Some`;
//! 5. Mount `tools@1` (`ToolsPlugin`, `RemoteToolsPlugin`, or `CompositeToolsPlugin` with
//!    sandboxed `McpToolsService`) ONLY when `tools_config` is `Some` (`--no-tools` mounts
//!    neither local tools nor unsandboxed MCP);
//! 6. Mount Tier-1 stateless `approval@1` (`ApprovalPlugin`) + L2 `permission@1`
//!    (`PermissionPlugin`) + [`PermissionCallInterceptor`];
//! 7. Mount `context@1` (`ContextPlugin`) when `mount_context` is `true`.

pub use crate::lifecycle::HostStackError;

use crate::lifecycle::format_proxy_summary;
use crate::rbac::install_default_rbac;
use corin::core::sync::Mutex as SyncMutex;
use corin::core::{run_blocking_io, App, CancelToken, Disposable, Fiber, Plugin};
use elfin_context::ContextPlugin;
use elfin_contracts::ApprovalProvider;
use elfin_hooks::{HooksPlugin, HooksPluginConfig};
use elfin_ir::{PermissionMode, SandboxStatusReport, APPROVAL_SERVICE_KEY};
use elfin_permission::{
    ApprovalPlugin, PermissionCallInterceptor, PermissionPlugin, PermissionPluginConfig,
};
use elfin_sandbox::{
    EgressProxyPolicy, InPlaceSandboxConfig, ProxyStatsSnapshot, SandboxPlugin, ToolBoundary,
};
use elfin_session::SessionPlugin;
use elfin_skills::{SkillsPlugin, SkillsPluginConfig};
use elfin_tools::{
    validate_mcp_plugin_config, CompositeToolsPlugin, McpServerConfig, McpToolsPluginConfig,
    RemoteToolsPlugin, RemoteToolsService, ToolsPlugin, ToolsPluginConfig, ToolsService,
};
use elfin_web::{WebPlugin, WebPluginConfig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

/// OS process/shell sandbox backend specification for [`mount_host_stack`].
#[derive(Debug, Clone, Default)]
pub enum HostSandboxSpec {
    /// Default in-place workspace OS sandbox (`windows-appcontainer` / `linux-bwrap` /
    /// `macos-seatbelt`) with optional fiber-scoped [`elfin_sandbox::HostEgressProxy`].
    InPlace {
        config: Box<InPlaceSandboxConfig>,
        proxy_policy: Option<Box<EgressProxyPolicy>>,
    },
    /// In-place workspace OS sandbox with fast synchronous preflight and deferred NTFS ACL
    /// materialization on first child process launch (fail-closed barrier).
    InPlaceDeferred {
        config: Box<InPlaceSandboxConfig>,
        proxy_policy: Option<Box<EgressProxyPolicy>>,
    },
    /// Pre-initialized offline snapshot sandbox rooted at `root`.
    Offline { root: String },
    /// Explicit unconfined boundary (no OS-level process sandbox).
    #[default]
    Unconfined,
}

impl HostSandboxSpec {
    /// Construct an [`Self::InPlace`] sandbox specification.
    pub fn in_place(config: InPlaceSandboxConfig, proxy_policy: Option<EgressProxyPolicy>) -> Self {
        Self::InPlace {
            config: Box::new(config),
            proxy_policy: proxy_policy.map(Box::new),
        }
    }

    /// Construct a deferred [`Self::InPlaceDeferred`] sandbox specification (fast preflight at
    /// startup; fail-closed OS ACL materialization on first shell/process launch).
    pub fn in_place_deferred(
        config: InPlaceSandboxConfig,
        proxy_policy: Option<EgressProxyPolicy>,
    ) -> Self {
        Self::InPlaceDeferred {
            config: Box::new(config),
            proxy_policy: proxy_policy.map(Box::new),
        }
    }

    /// Construct an [`Self::Offline`] sandbox specification rooted at `root`.
    pub fn offline(root: impl Into<String>) -> Self {
        Self::Offline { root: root.into() }
    }
}

/// Complete host runtime stack configuration consumed by [`mount_host_stack`].
pub struct HostStackConfig {
    /// Optional workspace directory; canonicalized ONCE via `run_blocking_io` before opening
    /// [`ToolBoundary`] and propagated to sandbox, tools, and permission configs.
    pub workspace: Option<PathBuf>,
    /// OS sandbox boundary specification (`InPlace`, `Offline`, or `Unconfined`).
    pub sandbox: HostSandboxSpec,
    /// Install the canonical L1 Corin [`corin::core::MethodAllowList`] (default `true`).
    pub rbac_enforced: bool,
    /// Active `permission@1` posture (`Auto`, `AcceptEdits`, or `BypassPermissions`).
    pub permission_mode: PermissionMode,
    /// Full `permission@1` configuration (its `mode` and `workspace_root` are synchronized from
    /// `permission_mode` and canonical `workspace`).
    pub permission_config: PermissionPluginConfig,
    /// Optional interactive [`ApprovalProvider`] backing Tier-1 stateless [`ApprovalPlugin`].
    /// When `None`, mounts fail-closed [`ApprovalPlugin::deny_all`] unless caller pre-mounted
    /// `approval@1`.
    pub approval_provider: Option<Arc<dyn ApprovalProvider>>,
    /// Local/remote `tools@1` configuration. When `None` (`--no-tools`), neither local tools nor
    /// MCP servers are mounted.
    pub tools_config: Option<ToolsPluginConfig>,
    /// Run built-in tools out-of-process via [`RemoteToolsPlugin`] (`--isolate-tools`).
    pub isolate_tools: bool,
    /// Stdio MCP servers to compose with `tools@1` (skipped when `tools_config.is_none()`).
    pub mcp_servers: Vec<McpServerConfig>,
    /// Optional default cross-restart MCP schema pin store path (must stay outside workspace).
    pub mcp_pin_store_path: Option<PathBuf>,
    /// Optional Tier-1 `web@1` configuration (`WebPlugin`). Defaults to `None` so offline evals
    /// and embedded hosts keep deterministic tool catalogs unless explicitly enabled.
    pub web_config: Option<WebPluginConfig>,
    /// Optional Tier-1 `skills@1` configuration (`SkillsPlugin`). Defaults to `None` so offline
    /// evals and embedded hosts keep deterministic tool catalogs unless explicitly enabled.
    pub skills_config: Option<SkillsPluginConfig>,
    /// Mount `context@1` ([`ContextPlugin`]; default `true`).
    pub mount_context: bool,
    /// Configuration JSON passed to [`ContextPlugin`] when `mount_context` is `true`.
    pub context_config: Value,
    /// Optional Tier-1 `hooks@1` configuration (`HooksPlugin`). Defaults to `None` so embedded
    /// hosts and offline evals do not implicitly execute user/project hooks unless opted in.
    pub hooks_config: Option<HooksPluginConfig>,
    /// Optional directory for persistent or ephemeral `session@1` ([`SessionPlugin`]).
    pub session_dir: Option<PathBuf>,
    /// When `true`, `session_dir` is treated as ephemeral and removed off the Tokio executor via
    /// `run_blocking_io` during `app.close()` teardown or explicit
    /// [`HostStackHandle::cleanup_ephemeral_session`].
    pub ephemeral_session_dir: bool,
}

impl Default for HostStackConfig {
    fn default() -> Self {
        Self {
            workspace: None,
            sandbox: HostSandboxSpec::Unconfined,
            rbac_enforced: true,
            permission_mode: PermissionMode::Auto,
            permission_config: PermissionPluginConfig::default(),
            approval_provider: None,
            tools_config: None,
            isolate_tools: false,
            mcp_servers: Vec::new(),
            mcp_pin_store_path: None,
            web_config: None,
            skills_config: None,
            mount_context: true,
            context_config: json!({}),
            hooks_config: None,
            session_dir: None,
            ephemeral_session_dir: false,
        }
    }
}

/// Structured, secret-free runtime report describing the mounted host security and plugin stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStackReport {
    pub rbac_enforced: bool,
    pub permission_mode: PermissionMode,
    pub context_service_required: bool,
    pub session_enabled: bool,
    pub sandbox_status: SandboxStatusReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_stats: Option<ProxyStatsSnapshot>,
}

/// Active handle returned by [`mount_host_stack`] exposing the live [`ToolBoundary`], canonical
/// workspace path, optional proxy summary, mounted tools fiber, and non-blocking ephemeral
/// session cleanup.
pub struct HostStackHandle {
    pub boundary: Arc<ToolBoundary>,
    pub canonical_workspace: Option<PathBuf>,
    pub proxy_summary: Option<String>,
    pub tools_fiber: Option<Arc<Fiber>>,
    pub local_tools: Option<Arc<ToolsService>>,
    pub remote_tools: Option<Arc<RemoteToolsService>>,
    pub web_fiber: Option<Arc<Fiber>>,
    pub skills_fiber: Option<Arc<Fiber>>,
    /// Includes isolated worker staging and handshake when eager startup is enabled.
    pub tools_mount_ms: u64,
    rbac_enforced: bool,
    initial_permission_mode: PermissionMode,
    permission: Arc<PermissionPlugin>,
    context_service_required: bool,
    session_enabled: bool,
    ephemeral_session_dir: Arc<SyncMutex<Option<PathBuf>>>,
}

impl HostStackHandle {
    /// Snapshot the active [`SandboxStatusReport`] from [`Self::boundary`].
    pub fn sandbox_status(&self) -> SandboxStatusReport {
        self.boundary.status_report()
    }

    /// Snapshot the current [`HostStackReport`] including live sandbox status and proxy counters.
    pub fn report(&self) -> HostStackReport {
        HostStackReport {
            rbac_enforced: self.rbac_enforced,
            permission_mode: self
                .permission
                .mode()
                .unwrap_or(self.initial_permission_mode),
            context_service_required: self.context_service_required,
            session_enabled: self.session_enabled,
            sandbox_status: self.boundary.status_report(),
            proxy_summary: self.proxy_summary.clone(),
            proxy_stats: self.boundary.proxy_stats(),
        }
    }

    /// Remove the ephemeral session directory (if configured) off the Tokio executor via
    /// [`run_blocking_io`]. Idempotent; safe to call before or after `app.close()`.
    pub async fn cleanup_ephemeral_session(&self) {
        let dir = self.ephemeral_session_dir.lock().take();
        if let Some(path) = dir {
            let _ = run_blocking_io(CancelToken::new(), move |_| {
                let _ = std::fs::remove_dir_all(&path);
            })
            .await;
        }
    }
}

/// Mount the shared Elfin host security and plugin runtime stack onto `app`.
pub async fn mount_host_stack(
    app: &App,
    mut cfg: HostStackConfig,
) -> Result<HostStackHandle, HostStackError> {
    // 1. Canonicalize workspace ONCE up front off the Tokio executor.
    let canonical_workspace = match cfg.workspace.take() {
        Some(ws) => {
            let resolved = run_blocking_io(CancelToken::new(), move |_| {
                let path = std::fs::canonicalize(&ws).unwrap_or(ws);
                elfin_fs::strip_verbatim_prefix(&path)
            })
            .await
            .map_err(|e| HostStackError::Runtime(format!("canonicalize workspace: {e}")))?;
            Some(resolved)
        }
        None => None,
    };
    let canonical_workspace_str = canonical_workspace
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());

    // 2. Open ToolBoundary and mount SandboxPlugin so Corin's fiber lifecycle owns teardown.
    let (boundary, proxy_summary) =
        open_host_boundary(app, cfg.sandbox, canonical_workspace.as_deref()).await?;

    if let Err(err) = app
        .plugin(
            Arc::new(SandboxPlugin::new(Arc::clone(&boundary))),
            Value::Null,
        )
        .await
    {
        boundary.shutdown();
        return Err(HostStackError::Runtime(format!(
            "mount elfin-sandbox: {err}"
        )));
    }

    // 3. Install L1 Corin RBAC when enabled.
    if cfg.rbac_enforced {
        install_default_rbac(app);
    }

    // 4. Mount session@1 (with LIFO async cleanup disposer when ephemeral).
    let ephemeral_session_dir = Arc::new(SyncMutex::new(None));
    let session_enabled = if let Some(dir) = cfg.session_dir.take() {
        if cfg.ephemeral_session_dir {
            *ephemeral_session_dir.lock() = Some(dir.clone());
            let cleanup_slot = Arc::clone(&ephemeral_session_dir);
            app.root.effect(move |_| {
                Disposable::new(move || {
                    Box::pin(async move {
                        let pending = cleanup_slot.lock().take();
                        if let Some(path) = pending {
                            let _ = run_blocking_io(CancelToken::new(), move |_| {
                                let _ = std::fs::remove_dir_all(&path);
                            })
                            .await;
                        }
                    })
                })
            });
        }
        app.plugin(
            Arc::new(SessionPlugin::new()),
            json!({ "data_dir": dir.to_string_lossy() }),
        )
        .await
        .map_err(|e| HostStackError::Runtime(format!("mount session@1: {e}")))?;
        true
    } else {
        false
    };

    // 4.5. Mount web@1 (WebPlugin) BEFORE tools@1 so CompositeToolsPlugin's optional_inject("web@1")
    //      resolves cleanly in acyclic topological order.
    let web_fiber = if let Some(web_cfg) = cfg.web_config.take() {
        let web_cfg_val = serde_json::to_value(&web_cfg)
            .map_err(|e| HostStackError::Config(format!("serialize web@1 config: {e}")))?;
        let fiber = app
            .plugin(Arc::new(WebPlugin::new()), web_cfg_val)
            .await
            .map_err(|e| HostStackError::Runtime(format!("mount web@1: {e}")))?;
        Some(fiber)
    } else {
        None
    };

    // 4.6. Mount skills@1 (SkillsPlugin) BEFORE tools@1 so CompositeToolsPlugin's
    //      optional_inject("skills@1") resolves cleanly in acyclic topological order.
    let skills_fiber = if let Some(mut skills_cfg) = cfg.skills_config.take() {
        if let Some(ws) = canonical_workspace_str.as_ref() {
            skills_cfg.workspace_root = Some(ws.clone());
        }
        let skills_cfg_val = serde_json::to_value(&skills_cfg)
            .map_err(|e| HostStackError::Config(format!("serialize skills@1 config: {e}")))?;
        let fiber = app
            .plugin(Arc::new(SkillsPlugin::new()), skills_cfg_val)
            .await
            .map_err(|e| HostStackError::Runtime(format!("mount skills@1: {e}")))?;
        Some(fiber)
    } else {
        None
    };

    // 5. Mount tools@1 only when tools_config is Some (--no-tools mounts neither local nor MCP).
    let tools_started = std::time::Instant::now();
    let (tools_fiber, local_tools, remote_tools) =
        if let Some(mut tools_cfg) = cfg.tools_config.take() {
            if let Some(ws) = canonical_workspace_str.as_ref() {
                tools_cfg.workspace_root = Some(ws.clone());
            }
            let (fiber, local_svc, remote_svc) = mount_tools_plugin(
                app,
                ToolsMountSpec {
                    boundary: &boundary,
                    tools_cfg,
                    isolate_tools: cfg.isolate_tools,
                    web_enabled: web_fiber.is_some(),
                    skills_enabled: skills_fiber.is_some(),
                    mcp_servers: cfg.mcp_servers,
                    mcp_pin_store_path: cfg.mcp_pin_store_path.as_deref(),
                    canonical_workspace_str: canonical_workspace_str.as_deref(),
                },
            )
            .await?;
            (Some(fiber), local_svc, remote_svc)
        } else {
            (None, None, None)
        };

    let tools_mount_ms = tools_started.elapsed().as_millis() as u64;

    // 6. Mount Tier-1 stateless approval@1 + L2 permission@1 + PermissionCallInterceptor.
    match cfg.approval_provider {
        Some(provider) => {
            app.plugin(Arc::new(ApprovalPlugin::new(provider)), Value::Null)
                .await
                .map_err(|e| HostStackError::Runtime(format!("mount approval@1: {e}")))?;
        }
        None if app.root.get(APPROVAL_SERVICE_KEY).is_none() => {
            app.plugin(Arc::new(ApprovalPlugin::deny_all()), Value::Null)
                .await
                .map_err(|e| HostStackError::Runtime(format!("mount approval@1: {e}")))?;
        }
        None => {}
    }

    let perm_plugin = Arc::new(PermissionPlugin::new());
    let _ = app.add_call_interceptor(Arc::new(PermissionCallInterceptor::from_handle(
        perm_plugin.service_handle(),
    )));
    let mut perm_cfg = cfg.permission_config;
    perm_cfg.mode = cfg.permission_mode;
    if let Some(ws) = canonical_workspace_str.as_ref() {
        perm_cfg.workspace_root = Some(ws.clone());
    }
    let perm_cfg_val = serde_json::to_value(&perm_cfg)
        .map_err(|e| HostStackError::Config(format!("serialize permission@1 config: {e}")))?;
    app.plugin(Arc::clone(&perm_plugin) as Arc<dyn Plugin>, perm_cfg_val)
        .await
        .map_err(|e| HostStackError::Runtime(format!("mount permission@1: {e}")))?;

    // 7. Mount context@1 when requested.
    if cfg.mount_context {
        app.plugin(Arc::new(ContextPlugin::new()), cfg.context_config)
            .await
            .map_err(|e| HostStackError::Runtime(format!("mount context@1: {e}")))?;
    }

    // 7.5. Mount hooks@1 when requested (default enabled by CLI unless `--no-hooks`).
    if let Some(mut hooks_cfg) = cfg.hooks_config.take() {
        if hooks_cfg.workspace_root.is_none() {
            hooks_cfg.workspace_root = canonical_workspace_str.clone();
        }
        app.plugin(Arc::new(HooksPlugin::new(hooks_cfg)), Value::Null)
            .await
            .map_err(|e| HostStackError::Runtime(format!("mount hooks@1: {e}")))?;
    }

    Ok(HostStackHandle {
        boundary,
        canonical_workspace,
        proxy_summary,
        tools_fiber,
        local_tools,
        remote_tools,
        web_fiber,
        skills_fiber,
        tools_mount_ms,
        rbac_enforced: cfg.rbac_enforced,
        initial_permission_mode: cfg.permission_mode,
        permission: perm_plugin,
        context_service_required: cfg.mount_context,
        session_enabled,
        ephemeral_session_dir,
    })
}

async fn open_host_boundary(
    app: &App,
    spec: HostSandboxSpec,
    canonical_workspace: Option<&std::path::Path>,
) -> Result<(Arc<ToolBoundary>, Option<String>), HostStackError> {
    match spec {
        HostSandboxSpec::InPlace {
            config,
            proxy_policy,
        } => {
            let mut config = *config;
            if let Some(ws) = canonical_workspace {
                config.workspace_root = ws.to_path_buf();
            }
            if config.proxy_bridge_binary.is_none() {
                config.proxy_bridge_binary = std::env::current_exe().ok();
            }
            match proxy_policy {
                Some(policy) => {
                    let policy = *policy;
                    let summary = format_proxy_summary(&policy);
                    let boundary =
                        ToolBoundary::open_in_place_with_proxy(config, policy, app.root_fiber())
                            .await?;
                    Ok((Arc::new(boundary), Some(summary)))
                }
                None => {
                    let boundary = ToolBoundary::open_in_place(config).await?;
                    Ok((Arc::new(boundary), None))
                }
            }
        }
        HostSandboxSpec::InPlaceDeferred {
            config,
            proxy_policy,
        } => {
            let mut config = *config;
            if let Some(ws) = canonical_workspace {
                config.workspace_root = ws.to_path_buf();
            }
            if config.proxy_bridge_binary.is_none() {
                config.proxy_bridge_binary = std::env::current_exe().ok();
            }
            match proxy_policy {
                Some(policy) => {
                    let policy = *policy;
                    let summary = format_proxy_summary(&policy);
                    let boundary = ToolBoundary::open_in_place_deferred_with_proxy(
                        config,
                        policy,
                        app.root_fiber(),
                    )
                    .await?;
                    Ok((Arc::new(boundary), Some(summary)))
                }
                None => {
                    let boundary = ToolBoundary::open_in_place_deferred(config).await?;
                    Ok((Arc::new(boundary), None))
                }
            }
        }
        HostSandboxSpec::Offline { root } => {
            let boundary = ToolBoundary::open_offline(root).await?;
            Ok((Arc::new(boundary), None))
        }
        HostSandboxSpec::Unconfined => Ok((Arc::new(ToolBoundary::unconfined()), None)),
    }
}

struct ToolsMountSpec<'a> {
    boundary: &'a Arc<ToolBoundary>,
    tools_cfg: ToolsPluginConfig,
    isolate_tools: bool,
    web_enabled: bool,
    skills_enabled: bool,
    mcp_servers: Vec<McpServerConfig>,
    mcp_pin_store_path: Option<&'a std::path::Path>,
    canonical_workspace_str: Option<&'a str>,
}

async fn mount_tools_plugin(
    app: &App,
    mut spec: ToolsMountSpec<'_>,
) -> Result<
    (
        Arc<Fiber>,
        Option<Arc<ToolsService>>,
        Option<Arc<RemoteToolsService>>,
    ),
    HostStackError,
> {
    if !spec.mcp_servers.is_empty() || spec.web_enabled || spec.skills_enabled {
        let mut composite = CompositeToolsPlugin::new(vec![]);
        if !spec.mcp_servers.is_empty() {
            let default_pin = spec
                .mcp_pin_store_path
                .map(|p| p.to_string_lossy().into_owned());
            for server in &mut spec.mcp_servers {
                let has_explicit = server
                    .pin_store_path
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty());
                if !has_explicit {
                    server.pin_store_path = default_pin.clone();
                }
            }
            let validate_cfg = McpToolsPluginConfig {
                servers: spec.mcp_servers.clone(),
                pin_store_path: None,
                workspace_root: spec.canonical_workspace_str.map(str::to_owned),
            };
            let validation = run_blocking_io(CancelToken::new(), move |_| {
                validate_mcp_plugin_config(&validate_cfg)
            })
            .await
            .map_err(|e| HostStackError::Runtime(format!("validate mcp_servers config: {e}")))?;
            if let Err(issues) = validation {
                return Err(HostStackError::Config(format!(
                    "invalid mcp_servers config: {}",
                    issues.join("; ")
                )));
            }

            let mcp_service =
                crate::sandbox_wiring::build_mcp_service(spec.boundary, spec.mcp_servers)
                    .map_err(HostStackError::Config)?;
            composite = composite.with_mcp_service(mcp_service);
        }

        let initial_shell_enabled = spec.tools_cfg.enable_shell;
        let local_handle = if spec.isolate_tools {
            composite = composite.with_remote_tools_config(
                crate::sandbox_wiring::configure_remote_tools(spec.boundary, spec.tools_cfg),
            );
            if let Some(backend) = spec.boundary.launcher() {
                composite = composite.with_launcher(backend);
            }
            None
        } else {
            let tools_cfg = spec.tools_cfg;
            let local_svc =
                run_blocking_io(CancelToken::new(), move |_| ToolsService::new(tools_cfg))
                    .await
                    .map_err(|e| HostStackError::Runtime(format!("init local tools@1: {e}")))?
                    .map_err(|e| HostStackError::Config(format!("init local tools@1: {e}")))?;
            let local_arc = Arc::new(local_svc);
            composite = composite.with_local_service(Arc::clone(&local_arc));
            if let Some(sbx) = spec.boundary.shell_sandbox() {
                composite = composite.with_shell_sandbox(sbx);
            }
            Some(local_arc)
        };
        let composite = Arc::new(composite);
        let fiber = app
            .plugin(
                composite.clone(),
                json!({ "enable_shell": initial_shell_enabled }),
            )
            .await
            .map_err(|e| HostStackError::Runtime(format!("mount tools@1: {e}")))?;
        return Ok((fiber, local_handle, composite.remote_service()));
    }

    if spec.isolate_tools {
        let mut plugin = RemoteToolsPlugin::new();
        if let Some(backend) = spec.boundary.launcher() {
            plugin = plugin.with_launcher(backend);
        }
        let remote_cfg = serde_json::to_value(crate::sandbox_wiring::configure_remote_tools(
            spec.boundary,
            spec.tools_cfg,
        ))
        .map_err(|e| HostStackError::Config(format!("serialize remote tools@1 config: {e}")))?;
        let plugin = Arc::new(plugin);
        let fiber = app
            .plugin(plugin.clone(), remote_cfg)
            .await
            .map_err(|e| HostStackError::Runtime(format!("mount tools@1: {e}")))?;
        return Ok((fiber, None, plugin.service()));
    }

    let mut plugin = ToolsPlugin::new();
    if let Some(sbx) = spec.boundary.shell_sandbox() {
        plugin = plugin.with_shell_sandbox(sbx);
    }
    let plugin = Arc::new(plugin);
    let tools_cfg_val = serde_json::to_value(spec.tools_cfg)
        .map_err(|e| HostStackError::Config(format!("serialize tools@1 config: {e}")))?;
    let fiber = app
        .plugin(Arc::clone(&plugin) as Arc<dyn Plugin>, tools_cfg_val)
        .await
        .map_err(|e| HostStackError::Runtime(format!("mount tools@1: {e}")))?;
    Ok((fiber, plugin.service(), None))
}
