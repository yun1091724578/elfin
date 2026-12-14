//! Tier-0 production-stack composition for `elfin-eval` (`--prod-stack`).
//!
//! Solves eval-vs-production drift as a single class by mounting the exact same security and
//! runtime stack as `elfin-cli`:
//! - L1 Corin service/method RBAC (`build_default_method_allow_list()`);
//! - L2 `permission@1` (`PermissionPlugin`) + host-level `PermissionCallInterceptor`;
//! - L3 `ToolBoundary` OS sandbox (`InPlaceWorkspaceSandbox` + optional `HostEgressProxy`) wired
//!   into `ToolsPlugin::with_shell_sandbox`;
//! - `approval@1` (`SessionApprovalPlugin`), `context@1` (`ContextPlugin`), and optional
//!   persistent `session@1` (`SessionPlugin`).
//!
//! Strictly Tier-0 within `elfin-eval`: zero intra-crate imports so `runner` (Tier 1),
//! `swe_bench` (Tier 4), and `main` share one composition path with a clean downward DAG.

use corin::core::{
    run_blocking_io, set_method_allow_list_for, App, CancelToken, Disposable, Plugin,
};
use elfin_context::ContextPlugin;
use elfin_contracts::PermissionContractClient;
use elfin_engine::{SessionApprovalPlugin, SessionApprovalService};
use elfin_ir::{
    GrantRuleRequest, PermissionMode, PermissionRule, PermissionRuleEffect, PermissionScope,
    SandboxEnforcementLevel, SandboxModeKind, SandboxStatusReport, APPROVAL_SERVICE_KEY,
};
use elfin_permission::{
    build_default_method_allow_list, PermissionCallInterceptor, PermissionPlugin,
};
use elfin_sandbox::{
    CredentialPreset, EgressProxyPolicy, InPlaceSandboxConfig, ProxyStatsSnapshot, ToolBoundary,
};
use elfin_session::SessionPlugin;
use elfin_tools::{ToolsPlugin, ToolsPluginConfig};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static PROD_SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration for running `elfin-eval` against the full production runtime & security stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProdStackOptions {
    /// Enable the full production stack (`--prod-stack`).
    pub enabled: bool,
    /// OS sandbox mode (`workspace` default, or explicit `off`).
    pub sandbox_mode: SandboxModeKind,
    /// `permission@1` posture (default `bypass_permissions` for headless non-interactive evals
    /// while still enforcing L1 RBAC, L2 lexical hard-deny, and L3 OS sandbox).
    pub permission_mode: PermissionMode,
    /// Allowed HTTPS egress domains routed via `HostEgressProxy` (`--prod-allow-domain`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow_domains: Vec<String>,
    /// Allowed ecosystem egress presets (`rust`, `node`, `python`, `github`; `--prod-allow-preset`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow_presets: Vec<String>,
    /// Explicitly allow Windows advisory proxy fallback when AppContainer loopback exemption is
    /// unavailable (`--prod-allow-advisory-proxy`).
    pub allow_advisory_proxy: bool,
    /// Require `context@1` on `engine@1` (default `true`).
    pub require_context_service: bool,
    /// Mount persistent `session@1` (default `true`).
    pub enable_session: bool,
}

impl Default for ProdStackOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            sandbox_mode: SandboxModeKind::InPlaceWorkspace,
            permission_mode: PermissionMode::BypassPermissions,
            allow_domains: Vec::new(),
            allow_presets: Vec::new(),
            allow_advisory_proxy: false,
            require_context_service: true,
            enable_session: true,
        }
    }
}

impl ProdStackOptions {
    /// Construct production-stack defaults with `enabled = true`.
    pub fn enabled_defaults() -> Self {
        Self {
            enabled: true,
            ..Self::default()
        }
    }

    /// Return `true` when any egress proxy allowlist domain or ecosystem preset is configured.
    pub fn wants_egress_proxy(&self) -> bool {
        !self.allow_domains.is_empty() || !self.allow_presets.is_empty()
    }

    /// Validate sandbox, preset, and egress domain invariants fail-closed.
    pub fn validate(&self) -> Result<(), String> {
        match self.sandbox_mode {
            SandboxModeKind::InPlaceWorkspace => {}
            SandboxModeKind::Off => {
                if self.wants_egress_proxy() || self.allow_advisory_proxy {
                    return Err(
                        "`--prod-allow-domain`, `--prod-allow-preset`, and `--prod-allow-advisory-proxy` require `--prod-sandbox-mode workspace` (fail-closed)"
                            .to_string(),
                    );
                }
            }
            SandboxModeKind::OfflineSnapshot => {
                return Err(
                    "invalid `--prod-sandbox-mode`: `offline_snapshot` is not supported (expected `workspace` or `off`)"
                        .to_string(),
                );
            }
        }
        if self.wants_egress_proxy() {
            let _ = build_egress_policy(self)?;
        }
        Ok(())
    }
}

/// Parse `--prod-sandbox-mode` strictly (`workspace` or `off`).
pub fn parse_prod_sandbox_mode(raw: &str) -> Result<SandboxModeKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "workspace" | "in-place" | "in_place" | "in_place_workspace" | "in-place-workspace" => {
            Ok(SandboxModeKind::InPlaceWorkspace)
        }
        "off" | "none" | "unconfined" => Ok(SandboxModeKind::Off),
        other => Err(format!(
            "invalid `--prod-sandbox-mode` value `{other}` (expected `workspace` or `off`)"
        )),
    }
}

/// Parse `--prod-permission-mode` strictly (`auto`, `accept-edits`, or `bypass`).
pub fn parse_prod_permission_mode(raw: &str) -> Result<PermissionMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(PermissionMode::Auto),
        "accept-edits" | "accept_edits" => Ok(PermissionMode::AcceptEdits),
        "bypass" | "bypass-permissions" | "bypass_permissions" => {
            Ok(PermissionMode::BypassPermissions)
        }
        other => Err(format!(
            "invalid `--prod-permission-mode` value `{other}` (expected `auto`, `accept-edits`, or `bypass`)"
        )),
    }
}

/// Parse `--prod-allow-preset` strictly (`rust`, `node`, `python`, or `github`).
pub fn parse_prod_preset(raw: &str) -> Result<CredentialPreset, String> {
    CredentialPreset::parse(raw).ok_or_else(|| {
        format!(
            "invalid `--prod-allow-preset` value `{raw}` (expected `rust`, `node`, `python`, or `github`)"
        )
    })
}

/// Incremental CLI parser for `--prod-stack` and its sub-flags.
///
/// Fails closed in [`Self::finalize`] if any `--prod-*` sub-flag is passed without `--prod-stack`.
#[derive(Debug, Clone, Default)]
pub struct ProdStackCliOptions {
    enabled: bool,
    sandbox_mode: Option<SandboxModeKind>,
    permission_mode: Option<PermissionMode>,
    allow_domains: Vec<String>,
    allow_presets: Vec<String>,
    allow_advisory_proxy: bool,
}

impl ProdStackCliOptions {
    /// Attempt to consume `arg` (and its value from `args` if applicable).
    pub fn try_consume_arg<I: Iterator<Item = String>>(
        &mut self,
        arg: &str,
        args: &mut I,
    ) -> Result<bool, String> {
        let next = |args: &mut I, flag: &str| {
            args.next()
                .ok_or_else(|| format!("option `{flag}` requires a value"))
        };
        match arg {
            "--prod-stack" => self.enabled = true,
            "--prod-sandbox-mode" => {
                self.sandbox_mode = Some(parse_prod_sandbox_mode(&next(args, arg)?)?);
            }
            "--prod-permission-mode" => {
                self.permission_mode = Some(parse_prod_permission_mode(&next(args, arg)?)?);
            }
            "--prod-allow-domain" => {
                let raw = next(args, arg)?;
                let d = raw.trim().to_ascii_lowercase();
                if d.is_empty()
                    || d.starts_with('.')
                    || d.ends_with('.')
                    || d.contains('*')
                    || d.contains("://")
                    || d.contains('/')
                    || d.contains(':')
                    || d.contains('@')
                    || d == "localhost"
                    || d.ends_with(".localhost")
                    || d.parse::<std::net::IpAddr>().is_ok()
                    || d.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(format!("invalid `--prod-allow-domain` value `{raw}`"));
                }
                self.allow_domains.push(d);
            }
            "--prod-allow-preset" => {
                let preset = parse_prod_preset(&next(args, arg)?)?;
                self.allow_presets.push(preset.as_str().to_string());
            }
            "--prod-allow-advisory-proxy" => self.allow_advisory_proxy = true,
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Finalize parsed flags into [`ProdStackOptions`], rejecting sub-flags without `--prod-stack`.
    pub fn finalize(self) -> Result<ProdStackOptions, String> {
        if !self.enabled {
            let stray: Vec<&str> = [
                self.sandbox_mode.is_some().then_some("--prod-sandbox-mode"),
                self.permission_mode
                    .is_some()
                    .then_some("--prod-permission-mode"),
                (!self.allow_domains.is_empty()).then_some("--prod-allow-domain"),
                (!self.allow_presets.is_empty()).then_some("--prod-allow-preset"),
                self.allow_advisory_proxy
                    .then_some("--prod-allow-advisory-proxy"),
            ]
            .into_iter()
            .flatten()
            .collect();
            if !stray.is_empty() {
                return Err(format!(
                    "{} requires `--prod-stack` (fail-closed)",
                    stray.join(", ")
                ));
            }
            return Ok(ProdStackOptions::default());
        }
        let opts = ProdStackOptions {
            enabled: true,
            sandbox_mode: self
                .sandbox_mode
                .unwrap_or(SandboxModeKind::InPlaceWorkspace),
            permission_mode: self
                .permission_mode
                .unwrap_or(PermissionMode::BypassPermissions),
            allow_domains: self.allow_domains,
            allow_presets: self.allow_presets,
            allow_advisory_proxy: self.allow_advisory_proxy,
            require_context_service: true,
            enable_session: true,
        };
        opts.validate()?;
        Ok(opts)
    }
}

/// Convenience parser extracting `--prod-*` flags and returning `(ProdStackOptions, remaining_args)`.
pub fn parse_prod_stack_args<I: IntoIterator<Item = String>>(
    iter: I,
) -> Result<(ProdStackOptions, Vec<String>), String> {
    let mut cli = ProdStackCliOptions::default();
    let mut rest = Vec::new();
    let mut args = iter.into_iter();
    while let Some(arg) = args.next() {
        if !cli.try_consume_arg(&arg, &mut args)? {
            rest.push(arg);
        }
    }
    let opts = cli.finalize()?;
    Ok((opts, rest))
}

/// Structured runtime verification report recorded on eval outputs when `--prod-stack` is enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProdStackReport {
    pub enabled: bool,
    pub rbac_enforced: bool,
    pub permission_mode: String,
    pub context_service_required: bool,
    pub session_enabled: bool,
    pub sandbox_status: SandboxStatusReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_stats: Option<ProxyStatsSnapshot>,
}

/// Active production-stack lifecycle guard for an evaluation [`App`].
///
/// Holds the active [`ToolBoundary`] (including any attached host egress proxy), shuts it down
/// cooperatively on [`Drop`], and cleans up any ephemeral session directory created on the
/// caller's behalf.
pub struct ProdStackGuard {
    boundary: Arc<ToolBoundary>,
    rbac_enforced: bool,
    permission_mode: PermissionMode,
    context_service_required: bool,
    session_enabled: bool,
    ephemeral_session_dir: Option<PathBuf>,
}

impl ProdStackGuard {
    /// Snapshot the current [`ProdStackReport`] including live sandbox status and proxy counters.
    pub fn report(&self) -> ProdStackReport {
        ProdStackReport {
            enabled: true,
            rbac_enforced: self.rbac_enforced,
            permission_mode: self.permission_mode.as_str().to_string(),
            context_service_required: self.context_service_required,
            session_enabled: self.session_enabled,
            sandbox_status: self.boundary.status_report(),
            proxy_stats: self.boundary.proxy_stats(),
        }
    }

    /// Snapshot the active [`SandboxStatusReport`].
    pub fn sandbox_status(&self) -> SandboxStatusReport {
        self.boundary.status_report()
    }

    /// Borrow the active [`ToolBoundary`].
    pub fn boundary(&self) -> &ToolBoundary {
        &self.boundary
    }
}

impl Drop for ProdStackGuard {
    fn drop(&mut self) {
        self.boundary.shutdown();
        if let Some(dir) = self.ephemeral_session_dir.take() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

fn build_egress_policy(options: &ProdStackOptions) -> Result<EgressProxyPolicy, String> {
    let mut policy = EgressProxyPolicy::new();
    for raw_preset in &options.allow_presets {
        let preset = parse_prod_preset(raw_preset)?;
        policy = policy.with_preset(preset);
    }
    policy = policy.with_allowed_domains(options.allow_domains.iter().cloned());
    policy
        .validate()
        .map_err(|e| format!("invalid prod-stack egress proxy policy: {e}"))?;
    Ok(policy)
}

fn create_ephemeral_session_dir_sync() -> std::io::Result<PathBuf> {
    let seq = PROD_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "elfin_eval_prod_sessions_{}_{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Mount the full production security, sandbox, RBAC, permission, context, and session stack on
/// `app` with parity to `elfin-cli` (`crates/cli/src/app.rs`).
///
/// Layers mounted:
/// 1. L1 Corin service/method RBAC (`build_default_method_allow_list()`).
/// 2. L3 `ToolBoundary` OS sandbox (`open_in_place` or `open_in_place_with_proxy` when domains or
///    presets are configured; `unconfined` when `sandbox_mode == Off`).
/// 3. Optional persistent `session@1` (`SessionPlugin`) when `options.enable_session` is `true`
///    (uses `extra_session_dir` if supplied, otherwise creates a temp dir outside `workspace`).
/// 4. `tools@1` (`ToolsPlugin` wired with `boundary.shell_sandbox()`).
/// 5. `approval@1` (`SessionApprovalPlugin`, mounted if not already present on `app`).
/// 6. L2 `permission@1` (`PermissionPlugin`) + host-level `PermissionCallInterceptor`.
/// 7. `context@1` (`ContextPlugin`).
pub async fn mount_prod_stack_on_app(
    app: &App,
    workspace: &Path,
    options: &ProdStackOptions,
    mut tools_config: ToolsPluginConfig,
    extra_session_dir: Option<PathBuf>,
) -> Result<ProdStackGuard, String> {
    options.validate()?;

    let ws_owned = workspace.to_path_buf();
    let canonical_ws = run_blocking_io(CancelToken::new(), move |_| {
        std::fs::canonicalize(&ws_owned).unwrap_or(ws_owned)
    })
    .await
    .map_err(|e| format!("canonicalize prod-stack workspace: {e}"))?;
    let canonical_ws_str = canonical_ws.to_string_lossy().into_owned();

    // L3: Open OS sandbox boundary (with optional fiber-scoped HostEgressProxy).
    let boundary = match options.sandbox_mode {
        SandboxModeKind::InPlaceWorkspace => {
            let sandbox_cfg = InPlaceSandboxConfig::new(canonical_ws.clone())
                .with_extra_read_dirs(
                    tools_config
                        .extra_read_roots
                        .iter()
                        .map(PathBuf::from)
                        .collect(),
                )
                .with_extra_deny_paths(tools_config.extra_deny_paths.clone())
                .with_allow_windows_advisory_proxy(options.allow_advisory_proxy);
            if options.wants_egress_proxy() {
                let policy = build_egress_policy(options)?;
                ToolBoundary::open_in_place_with_proxy(sandbox_cfg, policy, app.root_fiber())
                    .await
                    .map_err(|e| format!("open prod-stack sandbox with proxy: {e}"))?
            } else {
                ToolBoundary::open_in_place(sandbox_cfg)
                    .await
                    .map_err(|e| format!("open prod-stack sandbox: {e}"))?
            }
        }
        SandboxModeKind::Off => ToolBoundary::unconfined(),
        SandboxModeKind::OfflineSnapshot => {
            return Err("prod-stack does not support offline_snapshot sandbox mode".to_string());
        }
    };

    let (session_dir, ephemeral_session_dir) = if options.enable_session {
        let is_ephemeral = extra_session_dir.is_none();
        let dir = run_blocking_io(CancelToken::new(), move |_| match extra_session_dir {
            Some(dir) => std::fs::create_dir_all(&dir).map(|()| dir),
            None => create_ephemeral_session_dir_sync(),
        })
        .await
        .map_err(|e| format!("create prod-stack session dir: {e}"))?
        .map_err(|e| format!("create prod-stack session dir: {e}"))?;
        let ephem = is_ephemeral.then(|| dir.clone());
        (Some(dir), ephem)
    } else {
        (None, None)
    };

    let boundary = Arc::new(boundary);
    let boundary_for_dispose = Arc::clone(&boundary);
    app.root.effect(move |_| {
        Disposable::sync(move || {
            boundary_for_dispose.shutdown();
        })
    });

    let guard = ProdStackGuard {
        boundary,
        rbac_enforced: true,
        permission_mode: options.permission_mode,
        context_service_required: options.require_context_service,
        session_enabled: session_dir.is_some(),
        ephemeral_session_dir,
    };

    // L1: Default-deny service/method RBAC keyed on unforgeable CallerIdentity (ADR 0005).
    set_method_allow_list_for(app, Some(build_default_method_allow_list()));

    // Persistent `session@1` when enabled.
    if let Some(dir) = session_dir {
        app.plugin(
            Arc::new(SessionPlugin::new()),
            json!({ "data_dir": dir.to_string_lossy() }),
        )
        .await
        .map_err(|e| format!("mount session@1: {e}"))?;
    }

    // L3-wired `tools@1`.
    tools_config.workspace_root = Some(canonical_ws_str.clone());
    let mut tools_plugin = ToolsPlugin::new();
    if let Some(sbx) = guard.boundary.shell_sandbox() {
        tools_plugin = tools_plugin.with_shell_sandbox(sbx);
    }
    let tools_cfg_json = serde_json::to_value(&tools_config)
        .map_err(|e| format!("serialize tools@1 config: {e}"))?;
    app.plugin(Arc::new(tools_plugin), tools_cfg_json)
        .await
        .map_err(|e| format!("mount tools@1: {e}"))?;

    // Fail-closed `approval@1` if caller did not pre-mount one (e.g. with pre-allowed rules).
    if app.root.get(APPROVAL_SERVICE_KEY).is_none() {
        app.plugin(
            Arc::new(SessionApprovalPlugin::new(Arc::new(
                SessionApprovalService::new(),
            ))),
            json!({}),
        )
        .await
        .map_err(|e| format!("mount approval@1: {e}"))?;
    }

    // L2: `permission@1` policy plugin + host-level `PermissionCallInterceptor`.
    let perm_plugin = Arc::new(PermissionPlugin::new());
    let _ = app.add_call_interceptor(Arc::new(PermissionCallInterceptor::from_handle(
        perm_plugin.service_handle(),
    )));
    let perm_cfg = json!({
        "mode": options.permission_mode,
        "workspace_root": canonical_ws_str,
    });
    app.plugin(Arc::clone(&perm_plugin) as Arc<dyn Plugin>, perm_cfg)
        .await
        .map_err(|e| format!("mount permission@1: {e}"))?;

    // `context@1` context management plugin.
    app.plugin(Arc::new(ContextPlugin::new()), json!({}))
        .await
        .map_err(|e| format!("mount context@1: {e}"))?;

    Ok(guard)
}

/// Apply production `engine@1` defaults matching `crates/cli/src/app.rs` when `--prod-stack` is
/// enabled:
/// - `require_context_service`: `options.require_context_service` (`true` by default);
/// - `require_session_service` & `session_backend`: `"corin_service"` when `options.enable_session`;
/// - `approval_mode`: `"fail_closed_writes"` (when `permission@1` is mounted, `permission@1`
///   enforces `options.permission_mode` while engine fails closed if `permission@1` is absent).
pub fn apply_prod_stack_engine_defaults(
    engine_cfg: &mut serde_json::Value,
    options: &ProdStackOptions,
) {
    if !options.enabled {
        return;
    }
    let Some(obj) = engine_cfg.as_object_mut() else {
        return;
    };
    obj.insert(
        "require_context_service".to_string(),
        json!(options.require_context_service),
    );
    obj.insert(
        "require_session_service".to_string(),
        json!(options.enable_session),
    );
    if options.enable_session {
        obj.insert("session_backend".to_string(), json!("corin_service"));
    }
    obj.insert("approval_mode".to_string(), json!("fail_closed_writes"));
}

/// Grant a session-scoped `Ask` rule on `permission@1` so eval cases explicitly testing
/// `fail_closed_writes` still route write tool calls through `approval@1::decide` under
/// `--prod-stack`.
pub async fn grant_eval_fail_closed_write_ask_rule(
    app: &App,
    session_id: &str,
) -> Result<(), String> {
    PermissionContractClient::new(&app.root)
        .grant_rule(GrantRuleRequest {
            session_id: Some(session_id.to_string()),
            rule: PermissionRule {
                id: "eval-fail-closed-writes".to_string(),
                effect: PermissionRuleEffect::Ask,
                scope: PermissionScope::Session,
                tool_pattern: "*".to_string(),
                path_glob: None,
                command_prefix: None,
                source_pattern: None,
                domain_glob: None,
                reason: Some("eval case requires fail-closed write approval".to_string()),
            },
        })
        .await
        .map(|_| ())
        .map_err(|e| format!("grant eval fail-closed ask rule: {e}"))
}

/// Aggregate per-case/per-task [`ProdStackReport`] snapshots into one suite-level summary.
pub fn summarize_prod_stack_reports<'a>(
    reports: impl IntoIterator<Item = &'a ProdStackReport>,
) -> Option<ProdStackReport> {
    let mut iter = reports.into_iter();
    let mut summary = iter.next()?.clone();
    for next in iter {
        summary.sandbox_status.network_isolated &= next.sandbox_status.network_isolated;
        summary.sandbox_status.sensitive_paths_masked &= next.sandbox_status.sensitive_paths_masked;
        summary.sandbox_status.enforcement = match (
            summary.sandbox_status.enforcement,
            next.sandbox_status.enforcement,
        ) {
            (SandboxEnforcementLevel::Unconfined, _) | (_, SandboxEnforcementLevel::Unconfined) => {
                SandboxEnforcementLevel::Unconfined
            }
            (SandboxEnforcementLevel::Partial, _) | (_, SandboxEnforcementLevel::Partial) => {
                SandboxEnforcementLevel::Partial
            }
            (SandboxEnforcementLevel::Full, SandboxEnforcementLevel::Full) => {
                SandboxEnforcementLevel::Full
            }
        };
        for gap in &next.sandbox_status.gaps {
            if !summary.sandbox_status.gaps.contains(gap) {
                summary.sandbox_status.gaps.push(gap.clone());
            }
        }
        if let Some(src) = &next.proxy_stats {
            let d = summary
                .proxy_stats
                .get_or_insert_with(ProxyStatsSnapshot::default);
            d.total_connections = d.total_connections.saturating_add(src.total_connections);
            d.active_connections = d.active_connections.max(src.active_connections);
            d.connect_allowed = d.connect_allowed.saturating_add(src.connect_allowed);
            d.connect_denied_domain = d
                .connect_denied_domain
                .saturating_add(src.connect_denied_domain);
            d.connect_denied_port = d
                .connect_denied_port
                .saturating_add(src.connect_denied_port);
            d.connect_denied_ssrf = d
                .connect_denied_ssrf
                .saturating_add(src.connect_denied_ssrf);
            d.forward_allowed = d.forward_allowed.saturating_add(src.forward_allowed);
            d.forward_denied = d.forward_denied.saturating_add(src.forward_denied);
            d.broker_requests_allowed = d
                .broker_requests_allowed
                .saturating_add(src.broker_requests_allowed);
            d.broker_requests_denied = d
                .broker_requests_denied
                .saturating_add(src.broker_requests_denied);
            d.broker_secrets_redacted = d
                .broker_secrets_redacted
                .saturating_add(src.broker_secrets_redacted);
            d.malformed_requests = d.malformed_requests.saturating_add(src.malformed_requests);
        }
    }
    Some(summary)
}
