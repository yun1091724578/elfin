//! Translate CLI configuration at the host boundary, including Phase 3B egress proxy policy,
//! zero-trust credential broker specs, Windows loopback exemption setup, and Linux UDS proxy
//! bridge dispatch.
use crate::config::{CliArgs, CliParseOutcome};
pub use crate::sandbox_command::{
    normalize_allow_domain, parse_allow_preset, validate_credential_spec,
};
use crate::sandbox_command::{
    parse_credential_spec, parse_internal_proxy_bridge_parts, validate_proxy_flag_combination,
    ParsedCredentialSpec,
};
use corin::core::{run_blocking_io, CancelToken, Fiber};
use elfin_ir::{SandboxModeKind, SandboxNetworkMode, SandboxStatusReport, SecretString};
pub use elfin_sandbox::{admin, initialize};
use elfin_sandbox::{
    CredentialPreset, CredentialRoute, EgressProxyPolicy, InPlaceSandboxConfig, ToolBoundary,
};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Opened host sandbox boundary along with optional non-secret proxy summary metadata.
pub(crate) struct OpenedBoundary {
    pub(crate) boundary: ToolBoundary,
    pub(crate) proxy_summary: Option<String>,
}

/// Returns `true` if any Phase 3B egress proxy or credential broker flag is configured.
pub(crate) fn has_proxy_policy_flags(args: &CliArgs) -> bool {
    !args.sandbox_allow_domains.is_empty()
        || !args.sandbox_allow_presets.is_empty()
        || !args.sandbox_credentials.is_empty()
}

/// Returns `true` if any Phase 3B proxy flag (including `--sandbox-allow-advisory-proxy`) is set.
pub(crate) fn has_any_proxy_flags(args: &CliArgs) -> bool {
    has_proxy_policy_flags(args) || args.sandbox_allow_advisory_proxy
}

/// Fail-closed validation for Phase 3B proxy/credential CLI flag combinations.
pub(crate) fn validate_proxy_cli_flags(
    args: &CliArgs,
    sandbox_allow_network_explicit: bool,
) -> Result<(), String> {
    validate_proxy_flag_combination(
        has_any_proxy_flags(args),
        sandbox_allow_network_explicit,
        &args.sandbox_network,
        args.sandbox_mode,
    )
}

/// Early OS-string interceptor for `--internal-proxy-bridge` in `main.rs` so non-UTF-8 Unix child
/// arguments never panic `std::env::args()`.
pub fn try_parse_internal_proxy_bridge_os<I>(iter: I) -> Option<Result<CliParseOutcome, String>>
where
    I: IntoIterator<Item = OsString>,
{
    let mut peekable = iter.into_iter().peekable();
    if peekable.peek().map(OsString::as_os_str) == Some(OsStr::new("--internal-proxy-bridge")) {
        Some(
            parse_internal_proxy_bridge_parts(peekable).map(|(unix_socket, program, args)| {
                CliParseOutcome::InternalProxyBridge {
                    unix_socket,
                    program,
                    args,
                }
            }),
        )
    } else {
        None
    }
}

/// Build and validate an [`EgressProxyPolicy`] from `args`, reading real credential secrets from
/// host environment variables wrapped in [`SecretString`] at startup.
///
/// Returns `Ok(None)` when no proxy domains, presets, or credential routes were configured.
pub fn build_proxy_policy(args: &CliArgs) -> Result<Option<EgressProxyPolicy>, String> {
    if !has_proxy_policy_flags(args) {
        return Ok(None);
    }

    let mut normalized_domains = Vec::with_capacity(args.sandbox_allow_domains.len());
    for raw in &args.sandbox_allow_domains {
        normalized_domains.push(normalize_allow_domain(raw)?);
    }

    let mut presets = Vec::with_capacity(args.sandbox_allow_presets.len());
    for raw in &args.sandbox_allow_presets {
        let preset = CredentialPreset::parse(raw).ok_or_else(|| {
            format!(
                "invalid --sandbox-allow-preset `{raw}` (expected: rust, node, python, or github)"
            )
        })?;
        presets.push(preset);
    }

    let mut routes = Vec::with_capacity(args.sandbox_credentials.len());
    let mut seen_ids = BTreeSet::new();
    for spec_raw in &args.sandbox_credentials {
        let parsed = parse_credential_spec(spec_raw)?;
        let route = match parsed {
            ParsedCredentialSpec::Preset { preset, env_var } => {
                let secret = read_host_secret_env(preset.as_str(), &env_var)?;
                preset.default_credential_route(secret)
            }
            ParsedCredentialSpec::Explicit {
                id,
                origin,
                env_var,
                auth_header,
                auth_prefix,
            } => {
                let secret = read_host_secret_env(&id, &env_var)?;
                CredentialRoute::new(id, origin, auth_header, auth_prefix, secret)
            }
        };
        if !seen_ids.insert(route.id.clone()) {
            return Err(format!(
                "duplicate --sandbox-credential route id `{}`",
                route.id
            ));
        }
        routes.push(route);
    }

    let policy = EgressProxyPolicy::new()
        .with_presets(presets)
        .with_allowed_domains(normalized_domains)
        .with_credential_routes(routes);
    policy
        .validate()
        .map_err(|e| format!("invalid egress proxy policy: {e}"))?;
    Ok(Some(policy))
}

fn read_host_secret_env(route_label: &str, env_var: &str) -> Result<SecretString, String> {
    let val = std::env::var(env_var).map_err(|_| {
        format!(
            "--sandbox-credential for `{route_label}` requires host environment variable `{env_var}` to be set"
        )
    })?;
    if val.is_empty() {
        return Err(format!(
            "--sandbox-credential for `{route_label}` requires non-empty host environment variable `{env_var}`"
        ));
    }
    if val.contains(['\r', '\n', '\0']) {
        return Err(format!(
            "--sandbox-credential host environment variable `{env_var}` must not contain CR, LF, or NUL"
        ));
    }
    Ok(SecretString::new(val))
}

/// Format concise, secret-free proxy summary metadata for CLI/TUI banners and `/settings show`.
pub(crate) fn format_proxy_summary(allowed_domains: usize, broker_routes: usize) -> String {
    let dom_word = if allowed_domains == 1 {
        "domain"
    } else {
        "domains"
    };
    let route_word = if broker_routes == 1 {
        "broker route"
    } else {
        "broker routes"
    };
    format!("proxy={allowed_domains} {dom_word}, {broker_routes} {route_word}")
}

/// Format the honest sandbox status badge, appending concise proxy/broker counts when active.
pub(crate) fn format_sandbox_badge(
    status: &SandboxStatusReport,
    proxy_summary: Option<&str>,
) -> String {
    let base = status.summary_badge();
    match proxy_summary.map(str::trim).filter(|s| !s.is_empty()) {
        Some(proxy) => format!("{base} [{proxy}]"),
        None => base,
    }
}

/// Execute `--sandbox-enable-loopback [dir]` via Corin's blocking I/O pool.
pub async fn run_enable_loopback(workspace: &Path) -> Result<String, String> {
    let ws = workspace.to_path_buf();
    run_blocking_io(CancelToken::new(), move |_| {
        match elfin_sandbox::enable_workspace_loopback_exemption(&ws) {
            Ok(sid) => Ok(format!(
                "Enabled Windows AppContainer loopback exemption for `{}` (SID: {sid}).",
                ws.display()
            )),
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("CheckNetIsolation LoopbackExempt") {
                    Err(msg)
                } else if let Ok(sid) = elfin_sandbox::workspace_appcontainer_sid_string(&ws) {
                    Err(format!(
                        "{msg}\nTo enable manually from an Administrator shell, run:\n  CheckNetIsolation LoopbackExempt -a -p={sid}"
                    ))
                } else {
                    Err(msg)
                }
            }
        }
    })
    .await
    .map_err(|e| format!("failed to run loopback exemption setup: {e:?}"))?
}

/// Execute `--internal-proxy-bridge <unix-socket> -- <program> [args...]`, returning child exit code.
pub async fn run_internal_proxy_bridge(
    unix_socket: &Path,
    program: &OsStr,
    args: &[OsString],
) -> Result<u8, String> {
    let code = elfin_sandbox::run_unix_proxy_bridge(unix_socket, program, args)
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

pub(crate) async fn open_boundary(
    args: &CliArgs,
    fiber: Arc<Fiber>,
) -> Result<OpenedBoundary, String> {
    if let Some(root) = &args.sandbox_root {
        if !args.isolate_tools
            || !args.extra_read_dirs.is_empty()
            || args.workspace.as_deref().map(Path::new) != Some(&Path::new(root).join("work"))
            || args.sandbox_mode == SandboxModeKind::Off
            || args.sandbox_network != SandboxNetworkMode::Disabled
            || has_any_proxy_flags(args)
        {
            return Err("invalid offline sandbox workspace, isolation, or network settings".into());
        }
        let boundary = ToolBoundary::open_offline(root.clone()).await?;
        return Ok(OpenedBoundary {
            boundary,
            proxy_summary: None,
        });
    }

    validate_proxy_cli_flags(args, false)?;

    if let Some(ws) = args.workspace.as_deref() {
        if args.sandbox_mode == SandboxModeKind::InPlaceWorkspace {
            let mut cfg = InPlaceSandboxConfig::new(PathBuf::from(ws))
                .with_extra_read_dirs(args.extra_read_dirs.iter().map(PathBuf::from).collect())
                .with_network_mode(args.sandbox_network.clone())
                .with_memory_limit_bytes(Some(args.sandbox_memory_bytes))
                .with_active_process_limit(Some(args.sandbox_max_procs))
                .with_allow_windows_advisory_proxy(args.sandbox_allow_advisory_proxy);

            if let Some(policy) = build_proxy_policy(args)? {
                let summary = format_proxy_summary(
                    policy.allowed_domains.len(),
                    policy.credential_routes.len(),
                );
                cfg = cfg.with_proxy_bridge_binary(std::env::current_exe().ok());
                let boundary = ToolBoundary::open_in_place_with_proxy(cfg, policy, fiber)
                    .await
                    .map_err(format_open_in_place_error)?;
                return Ok(OpenedBoundary {
                    boundary,
                    proxy_summary: Some(summary),
                });
            }

            let boundary = ToolBoundary::open_in_place(cfg)
                .await
                .map_err(format_open_in_place_error)?;
            return Ok(OpenedBoundary {
                boundary,
                proxy_summary: None,
            });
        }
    }

    Ok(OpenedBoundary {
        boundary: ToolBoundary::unconfined(),
        proxy_summary: None,
    })
}

fn format_open_in_place_error(err: String) -> String {
    if err.contains("--sandbox-mode off")
        || err.contains("--no-sandbox")
        || err.contains("--sandbox-allow-advisory-proxy")
        || err.contains("--sandbox-enable-loopback")
    {
        err
    } else {
        format!("{err}. Pass `--sandbox-mode off` or `--no-sandbox` to run without OS sandboxing")
    }
}
