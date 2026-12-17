//! Tier-0 production-stack composition for `elfin-eval` (`--prod-stack`).
//!
//! Solves eval-vs-production drift by delegating directly to [`elfin_host::mount_host_stack`] so
//! `elfin-eval` mounts the exact same 7-layer security and runtime stack as `elfin-cli`:
//! - L1 Corin service/method RBAC (`elfin_host::install_default_rbac`);
//! - L2 `permission@1` (`PermissionPlugin`) + host-level `PermissionCallInterceptor`;
//! - L3 `ToolBoundary` OS sandbox (`InPlaceWorkspaceSandbox` + optional `HostEgressProxy`) +
//!   `SandboxPlugin` wired into `ToolsPlugin` or `RemoteToolsPlugin` (`--prod-isolate-tools`);
//! - Tier-1 stateless `approval@1` (`ApprovalPlugin::deny_all` when not pre-mounted),
//!   `context@1` (`ContextPlugin`), and persistent/ephemeral `session@1` (`SessionPlugin`) with
//!   async LIFO cleanup on `app.close()`.
//!
//! Strictly Tier-0 within `elfin-eval`: zero intra-crate imports so `runner` (Tier 1),
//! `swe_bench` (Tier 4), and `main` share one composition path with a clean downward DAG.

use corin::core::App;
use elfin_contracts::PermissionContractClient;
use elfin_host::{
    mount_host_stack, resolve_proxy_policy, HostSandboxSpec, HostStackConfig, HostStackHandle,
};
use elfin_ir::{
    GrantRuleRequest, PermissionMode, PermissionRule, PermissionRuleEffect, PermissionScope,
    SandboxEnforcementLevel, SandboxModeKind, SandboxStatusReport,
};
use elfin_sandbox::{
    normalize_allow_domain, parse_allow_preset, run_unix_proxy_bridge, CredentialPreset,
    InPlaceSandboxConfig, ProxyStatsSnapshot, ToolBoundary,
};
use elfin_tools::ToolsPluginConfig;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static PROD_SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

/// Exact non-read-only built-in tool names gated by [`grant_eval_fail_closed_write_ask_rule`].
///
/// Matches `fail_closed_writes` semantics without ever matching read-only tools (`read_file`,
/// `read_image`, `read_artifact`, `list_dir`, `search_files`, `proc_poll`, `glob`, `grep`).
pub const EVAL_FAIL_CLOSED_WRITE_TOOLS: &[&str] = &[
    "write_file",
    "edit_file",
    "delete_file",
    "apply_patch",
    "shell",
    "proc_start",
    "proc_kill",
];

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
    /// Run built-in tools out-of-process via `RemoteToolsPlugin` + `boundary.launcher()`
    /// (`--prod-isolate-tools`).
    pub isolate_tools: bool,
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
            isolate_tools: false,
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
            let _ = resolve_proxy_policy(&self.allow_domains, &self.allow_presets, &[])
                .map_err(|e| format!("invalid prod-stack egress proxy policy: {e}"))?;
        }
        Ok(())
    }
}

/// Parse `--prod-sandbox-mode` strictly (`workspace` or `off`) via [`SandboxModeKind::parse_cli`].
pub fn parse_prod_sandbox_mode(raw: &str) -> Result<SandboxModeKind, String> {
    match SandboxModeKind::parse_cli(raw) {
        Some(SandboxModeKind::InPlaceWorkspace) => Ok(SandboxModeKind::InPlaceWorkspace),
        Some(SandboxModeKind::Off) => Ok(SandboxModeKind::Off),
        Some(SandboxModeKind::OfflineSnapshot) | None => Err(format!(
            "invalid `--prod-sandbox-mode` value `{}` (expected `workspace` or `off`)",
            raw.trim()
        )),
    }
}

/// Parse `--prod-permission-mode` strictly (`auto`, `accept-edits`, or `bypass`) via
/// [`PermissionMode::parse_cli`].
pub fn parse_prod_permission_mode(raw: &str) -> Result<PermissionMode, String> {
    PermissionMode::parse_cli(raw).ok_or_else(|| {
        format!(
            "invalid `--prod-permission-mode` value `{}` (expected `auto`, `accept-edits`, or `bypass`)",
            raw.trim()
        )
    })
}

/// Parse `--prod-allow-preset` strictly (`rust`, `node`, `python`, or `github`) via
/// [`elfin_sandbox::parse_allow_preset`].
pub fn parse_prod_preset(raw: &str) -> Result<CredentialPreset, String> {
    parse_allow_preset(raw).map_err(|_| {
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
    isolate_tools: bool,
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
                let normalized = normalize_allow_domain(&raw)
                    .map_err(|e| format!("invalid `--prod-allow-domain` value `{raw}`: {e}"))?;
                self.allow_domains.push(normalized);
            }
            "--prod-allow-preset" => {
                let preset = parse_prod_preset(&next(args, arg)?)?;
                self.allow_presets.push(preset.as_str().to_string());
            }
            "--prod-allow-advisory-proxy" => self.allow_advisory_proxy = true,
            "--prod-isolate-tools" => self.isolate_tools = true,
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
                self.isolate_tools.then_some("--prod-isolate-tools"),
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
            isolate_tools: self.isolate_tools,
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

/// Parsed Linux UDS proxy bridge invocation (`--internal-proxy-bridge <unix-sock> -- <program> [args...]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalProxyBridgeArgs {
    pub unix_socket: PathBuf,
    pub program: OsString,
    pub args: Vec<OsString>,
}

/// Early OS-string interceptor for `--internal-proxy-bridge` in `main.rs` so non-UTF-8 Unix child
/// arguments never panic `std::env::args()` and `current_exe()` (`elfin-eval`) works inside Linux
/// `bwrap --unshare-net`.
pub fn try_parse_internal_proxy_bridge_os<I>(
    iter: I,
) -> Option<Result<InternalProxyBridgeArgs, String>>
where
    I: IntoIterator<Item = OsString>,
{
    let mut it = iter.into_iter().peekable();
    if it.peek().map(OsString::as_os_str) != Some(OsStr::new("--internal-proxy-bridge")) {
        return None;
    }
    let _flag = it.next();
    let Some(sock) = it.next() else {
        return Some(Err(
            "--internal-proxy-bridge requires <unix-socket> -- <program> [args...]".to_string(),
        ));
    };
    if sock.is_empty() || sock == OsStr::new("--") {
        return Some(Err(
            "--internal-proxy-bridge requires a non-empty <unix-socket> path".to_string(),
        ));
    }
    let Some(sep) = it.next() else {
        return Some(Err(
            "--internal-proxy-bridge requires `-- <program> [args...]`".to_string(),
        ));
    };
    if sep != OsStr::new("--") {
        return Some(Err(
            "--internal-proxy-bridge expects `--` separator after <unix-socket>".to_string(),
        ));
    }
    let Some(program) = it.next() else {
        return Some(Err(
            "--internal-proxy-bridge requires <program> after `--`".to_string()
        ));
    };
    if program.is_empty() {
        return Some(Err(
            "--internal-proxy-bridge <program> must not be empty".to_string()
        ));
    }
    Some(Ok(InternalProxyBridgeArgs {
        unix_socket: PathBuf::from(sock),
        program,
        args: it.collect(),
    }))
}

/// Dispatch `--internal-proxy-bridge` via [`elfin_sandbox::run_unix_proxy_bridge`], returning the
/// child process exit code truncated to `u8` (preserving non-zero failure codes).
pub async fn run_internal_proxy_bridge(bridge: &InternalProxyBridgeArgs) -> Result<u8, String> {
    let code = run_unix_proxy_bridge(&bridge.unix_socket, &bridge.program, &bridge.args)
        .await
        .map_err(|e| format!("proxy bridge failed: {e}"))?;
    let exit_u8 = if code == 0 {
        0
    } else {
        let low = (code & 0xff) as u8;
        if low == 0 {
            1
        } else {
            low
        }
    };
    Ok(exit_u8)
}

/// Concise CLI usage help text printed for `elfin-eval --help` / `-h`.
pub fn eval_usage_text() -> &'static str {
    "elfin-eval — deterministic offline evaluation & benchmark harness for elfin\n\
\n\
USAGE:\n\
  elfin-eval [OPTIONS]\n\
\n\
MODES (default: offline golden suite + dispatch benchmark):\n\
  -h, --help                         Show this help message and exit\n\
  --json                             Emit structured JSON report\n\
  --bench-iters <N>                  Dispatch benchmark iterations (default: 20, 0 to skip)\n\
  --baseline <PATH>                  Compare against a saved baseline JSON report\n\
  --write-baseline <PATH>            Save current report as a baseline JSON file\n\
  --long-horizon                     Run long-horizon KV-cache benchmark\n\
  --head-bench                       Run clean-HEAD context projection & KV benchmark\n\
  --soak                             Run T3 soak suite (--soak-requests, --soak-concurrency)\n\
  --swe-eval                         Run SWE-bench evaluation (--swe-split, --swe-tasks, --swe-repeat <N>, --concurrency)\n\
  --swe-reasoning-effort <LEVEL>     Native Elfin effort: default, off, minimal, low, medium, high, xhigh, or max\n\
  --swe-compare <BASE> <CAND>        Compare two SweEvalReport JSON files under the fail-closed provenance gate\n\
  --swe-smoke-cache                  Run DeepSWE cache smoke check\n\
  --swe-meta-rsi                     Run live SWE Meta-RSI loop\n\
  --rsi-demo | --rsi-live            Run offline or live RSI closed loop\n\
  --meta-rsi | --meta-rsi-live       Run offline or live Meta-RSI loop\n\
  --meta-rsi-head                    Run clean-HEAD Meta-RSI loop\n\
\n\
PRODUCTION STACK OPTIONS (parity with elfin-cli via elfin-host):\n\
  --prod-stack                       Enable full 7-layer production stack (RBAC, permission, OS sandbox)\n\
  --prod-sandbox-mode <MODE>         OS sandbox mode: `workspace` (default) or `off`\n\
  --prod-permission-mode <MODE>      Permission mode: `auto`, `accept-edits`, or `bypass` (default)\n\
  --prod-allow-domain <DOMAIN>       Allow HTTPS egress domain via HostEgressProxy (repeatable, e.g. `*.npmjs.org`)\n\
  --prod-allow-preset <PRESET>       Allow ecosystem preset: `rust`, `node`, `python`, or `github` (repeatable)\n\
  --prod-allow-advisory-proxy        Allow Windows advisory proxy fallback when loopback exemption is absent\n\
  --prod-isolate-tools               Run built-in tools out-of-process via RemoteToolsPlugin + boundary.launcher()\n"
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

/// Active production-stack lifecycle handle for an evaluation [`App`].
///
/// Wraps [`HostStackHandle`] from `elfin-host`: `SandboxPlugin` and ephemeral `session@1` cleanup
/// run asynchronously in LIFO order during `app.close().await` (zero synchronous `Drop` I/O on
/// Tokio worker threads).
pub struct ProdStackGuard {
    handle: HostStackHandle,
    context_service_required: bool,
}

impl ProdStackGuard {
    /// Snapshot the current [`ProdStackReport`] including live sandbox status and proxy counters.
    pub fn report(&self) -> ProdStackReport {
        let host = self.handle.report();
        ProdStackReport {
            enabled: true,
            rbac_enforced: host.rbac_enforced,
            permission_mode: host.permission_mode.as_str().to_string(),
            context_service_required: self.context_service_required,
            session_enabled: host.session_enabled,
            sandbox_status: host.sandbox_status,
            proxy_stats: host.proxy_stats,
        }
    }

    /// Snapshot the active [`SandboxStatusReport`].
    pub fn sandbox_status(&self) -> SandboxStatusReport {
        self.handle.sandbox_status()
    }

    /// Borrow the active [`ToolBoundary`].
    pub fn boundary(&self) -> &ToolBoundary {
        &self.handle.boundary
    }

    /// Borrow the underlying [`HostStackHandle`].
    pub fn host_handle(&self) -> &HostStackHandle {
        &self.handle
    }

    /// Idempotently remove the ephemeral session directory off the Tokio executor via
    /// [`HostStackHandle::cleanup_ephemeral_session`].
    pub async fn cleanup_ephemeral_session(&self) {
        self.handle.cleanup_ephemeral_session().await;
    }
}

fn next_ephemeral_session_dir() -> PathBuf {
    let seq = PROD_SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "elfin_eval_prod_sessions_{}_{seq}",
        std::process::id()
    ))
}

/// Mount the full production security, sandbox, RBAC, permission, context, and session stack on
/// `app` by delegating directly to [`elfin_host::mount_host_stack`].
pub async fn mount_prod_stack_on_app(
    app: &App,
    workspace: &Path,
    options: &ProdStackOptions,
    tools_config: ToolsPluginConfig,
    extra_session_dir: Option<PathBuf>,
) -> Result<ProdStackGuard, String> {
    options.validate()?;

    let proxy_policy = resolve_proxy_policy(&options.allow_domains, &options.allow_presets, &[])
        .map_err(|e| format!("invalid prod-stack egress proxy policy: {e}"))?;

    let sandbox = match options.sandbox_mode {
        SandboxModeKind::InPlaceWorkspace => {
            // Golden cases have a fixed tool set and no interactive shell toggle.
            let sandbox_cfg = InPlaceSandboxConfig::new(workspace.to_path_buf())
                .with_windows_shell_runtimes(tools_config.enable_shell)
                .with_extra_read_dirs(
                    tools_config
                        .extra_read_roots
                        .iter()
                        .map(PathBuf::from)
                        .collect(),
                )
                .with_extra_deny_paths(tools_config.extra_deny_paths.clone())
                .with_allow_windows_advisory_proxy(options.allow_advisory_proxy);
            HostSandboxSpec::in_place(sandbox_cfg, proxy_policy)
        }
        SandboxModeKind::Off => HostSandboxSpec::Unconfined,
        SandboxModeKind::OfflineSnapshot => {
            return Err("prod-stack does not support offline_snapshot sandbox mode".to_string());
        }
    };

    let (session_dir, ephemeral_session_dir) = if options.enable_session {
        match extra_session_dir {
            Some(dir) => (Some(dir), false),
            None => (Some(next_ephemeral_session_dir()), true),
        }
    } else {
        (None, false)
    };

    let host_cfg = HostStackConfig {
        workspace: Some(workspace.to_path_buf()),
        sandbox,
        rbac_enforced: true,
        permission_mode: options.permission_mode,
        tools_config: Some(tools_config),
        isolate_tools: options.isolate_tools,
        mount_context: true,
        session_dir,
        ephemeral_session_dir,
        ..HostStackConfig::default()
    };

    let handle = mount_host_stack(app, host_cfg)
        .await
        .map_err(|e| format!("mount prod-stack: {e}"))?;

    Ok(ProdStackGuard {
        handle,
        context_service_required: options.require_context_service,
    })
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

/// Grant session-scoped `Ask` rules on `permission@1` strictly for mutating/write tools
/// ([`EVAL_FAIL_CLOSED_WRITE_TOOLS`]) so eval cases explicitly testing `fail_closed_writes` route
/// write tool calls through `approval@1::decide` under `--prod-stack` without ever gating
/// read-only tools (`read_file`, `search_files`, `list_dir`, `read_image`, `read_artifact`,
/// `proc_poll`).
pub async fn grant_eval_fail_closed_write_ask_rule(
    app: &App,
    session_id: &str,
) -> Result<(), String> {
    let client = PermissionContractClient::new(&app.root);
    for tool in EVAL_FAIL_CLOSED_WRITE_TOOLS {
        client
            .grant_rule(GrantRuleRequest {
                session_id: Some(session_id.to_string()),
                rule: PermissionRule {
                    id: format!("eval-fail-closed-writes-{tool}"),
                    effect: PermissionRuleEffect::Ask,
                    scope: PermissionScope::Session,
                    tool_pattern: (*tool).to_string(),
                    path_glob: None,
                    command_prefix: None,
                    source_pattern: None,
                    domain_glob: None,
                    reason: Some("eval case requires fail-closed write approval".to_string()),
                },
            })
            .await
            .map_err(|e| format!("grant eval fail-closed ask rule for `{tool}`: {e}"))?;
    }
    Ok(())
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
