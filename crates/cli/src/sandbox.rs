//! Translate CLI configuration at the host boundary, including Phase 3B egress proxy policy,
//! zero-trust credential broker specs, Windows loopback exemption setup, and Linux UDS proxy
//! bridge dispatch.
use crate::config::{CliArgs, CliParseOutcome};
pub use crate::sandbox_command::{
    normalize_allow_domain, parse_allow_preset, validate_credential_spec,
};
use crate::sandbox_command::{parse_internal_proxy_bridge_parts, validate_proxy_flag_combination};
use corin::core::{run_blocking_io, CancelToken};
use elfin_host::{HostSandboxSpec, HostStackError};
use elfin_ir::{SandboxModeKind, SandboxNetworkMode, SandboxStatusReport};
pub use elfin_sandbox::{admin, initialize};
use elfin_sandbox::{EgressProxyPolicy, InPlaceSandboxConfig, SandboxError};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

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

/// Build and validate an [`EgressProxyPolicy`] from `args` via `elfin_host::resolve_proxy_policy`,
/// reading real credential secrets from host environment variables into `SecretString` at startup.
///
/// Returns `Ok(None)` when no proxy domains, presets, or credential routes were configured.
pub fn build_proxy_policy(args: &CliArgs) -> Result<Option<EgressProxyPolicy>, String> {
    elfin_host::resolve_proxy_policy(
        &args.sandbox_allow_domains,
        &args.sandbox_allow_presets,
        &args.sandbox_credentials,
    )
    .map_err(Into::into)
}

/// Format the honest sandbox status badge, appending concise proxy/broker counts when active.
pub(crate) fn format_sandbox_badge(
    status: &SandboxStatusReport,
    proxy_summary: Option<&str>,
) -> String {
    let base = status.summary_badge();
    if status.mode == elfin_ir::SandboxModeKind::Off {
        return base;
    }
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
            Err(err) => Err(format_enable_loopback_error(&ws, &err)),
        }
    })
    .await
    .map_err(|e| format!("failed to run loopback exemption setup: {e:?}"))?
}

/// Execute `elfin sandbox cleanup [dir]` / `--sandbox-cleanup [dir]` via Corin's blocking I/O pool.
pub async fn run_cleanup_acls(workspace: &Path) -> Result<String, String> {
    let ws = workspace.to_path_buf();
    run_blocking_io(
        CancelToken::new(),
        move |_| match elfin_sandbox::cleanup_workspace_acls(&ws) {
            Ok(()) => Ok(format!(
                "Cleaned up Elfin in-place sandbox ACLs for `{}`.",
                ws.display()
            )),
            Err(err) => Err(err.to_string()),
        },
    )
    .await
    .map_err(|e| format!("failed to run sandbox ACL cleanup: {e:?}"))?
}

fn format_enable_loopback_error(workspace: &Path, err: &SandboxError) -> String {
    if err.loopback_exemption_command().is_some()
        || err.is_unsupported_host()
        || err.is_unsafe_workspace_root()
    {
        return err.to_string();
    }
    if let Ok(sid) = elfin_sandbox::workspace_appcontainer_sid_string(workspace) {
        format!(
            "{err}\nTo enable manually from an Administrator shell, run:\n  CheckNetIsolation LoopbackExempt -a -p={sid}"
        )
    } else {
        err.to_string()
    }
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

/// Construct the validated [`InPlaceSandboxConfig`] for `workspace` from CLI flags (shared by
/// initial startup and lazy downgrade from `FullAccess` -> `Standard`).
pub(crate) fn build_in_place_sandbox_config(
    args: &CliArgs,
    workspace: &Path,
) -> InPlaceSandboxConfig {
    InPlaceSandboxConfig::new(workspace.to_path_buf())
        .with_windows_shell_runtimes(!args.read_only || !args.mcp_servers.is_empty())
        .with_extra_read_dirs(args.extra_read_dirs.iter().map(PathBuf::from).collect())
        .with_extra_write_dirs(args.extra_write_dirs.iter().map(PathBuf::from).collect())
        .with_network_mode(args.sandbox_network.clone())
        .with_memory_limit_bytes(Some(args.sandbox_memory_bytes))
        .with_active_process_limit(Some(args.sandbox_max_procs))
        .with_allow_windows_advisory_proxy(args.sandbox_allow_advisory_proxy)
        .with_proxy_bridge_binary(
            args.proxy_bridge_binary
                .clone()
                .or_else(|| std::env::current_exe().ok()),
        )
}

/// Translate parsed [`CliArgs`] into a validated [`HostSandboxSpec`] for `elfin_host::mount_host_stack`.
pub(crate) fn build_host_sandbox_spec(args: &CliArgs) -> Result<HostSandboxSpec, String> {
    if let Some(root) = &args.sandbox_root {
        if !args.isolate_tools
            || !args.extra_read_dirs.is_empty()
            || !args.extra_write_dirs.is_empty()
            || args.workspace.as_deref().map(Path::new) != Some(&Path::new(root).join("work"))
            || args.sandbox_mode == SandboxModeKind::Off
            || args.sandbox_network != SandboxNetworkMode::Disabled
            || has_any_proxy_flags(args)
        {
            return Err("invalid offline sandbox workspace, isolation, or network settings".into());
        }
        return Ok(HostSandboxSpec::offline(root.clone()));
    }

    validate_proxy_cli_flags(args, false)?;

    if let Some(ws) = args.workspace.as_deref() {
        if args.sandbox_mode == SandboxModeKind::InPlaceWorkspace {
            let cfg = build_in_place_sandbox_config(args, Path::new(ws));
            let policy = build_proxy_policy(args)?;
            // A preflight report alone cannot certify that the OS lease and
            // filesystem protections can actually be applied for this attempt.
            if !args.require_offline_tools && !args.isolate_tools && args.mcp_servers.is_empty() {
                return Ok(HostSandboxSpec::in_place_deferred(cfg, policy));
            }
            return Ok(HostSandboxSpec::in_place(cfg, policy));
        }
    }

    Ok(HostSandboxSpec::Unconfined)
}

/// Format [`HostStackError`] into actionable CLI diagnostics using structured [`SandboxError`]
/// classification instead of ad-hoc substring matching.
pub(crate) fn format_host_stack_error(err: HostStackError) -> String {
    match err {
        HostStackError::Sandbox(ref sbx_err) => format_sandbox_error(sbx_err),
        other => other.to_string(),
    }
}

pub(crate) fn format_host_stack_error_from_sandbox(err: SandboxError) -> String {
    format_sandbox_error(&err)
}

fn format_sandbox_error(err: &SandboxError) -> String {
    if err.loopback_exemption_command().is_some() {
        return err.to_string();
    }
    if err.is_unsupported_host() || err.is_unsafe_workspace_root() {
        return format!(
            "{err}. Pass `--sandbox-mode off` or `--no-sandbox` to run without OS sandboxing"
        );
    }
    match err {
        SandboxError::ProxyStartup(_) | SandboxError::Io(_) => format!(
            "{err}. Pass `--sandbox-mode off` or `--no-sandbox` to run without OS sandboxing"
        ),
        SandboxError::InvalidConfig(_) => err.to_string(),
        SandboxError::UnsafeWorkspaceRoot { .. }
        | SandboxError::UnsupportedHost(_)
        | SandboxError::WindowsLoopbackExemptionRequired { .. } => err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_eval_opens_the_boundary_before_the_first_model_request() {
        let mut args = CliArgs {
            workspace: Some(".".into()),
            ..Default::default()
        };
        assert!(matches!(
            build_host_sandbox_spec(&args).unwrap(),
            HostSandboxSpec::InPlaceDeferred { .. }
        ));
        args.require_offline_tools = true;
        assert!(matches!(
            build_host_sandbox_spec(&args).unwrap(),
            HostSandboxSpec::InPlace { .. }
        ));
    }

    #[test]
    fn structured_sandbox_error_formatting_avoids_string_matching() {
        let loopback =
            SandboxError::windows_loopback_required("S-1-15-2-9999", "requires loopback exemption");
        let formatted_loopback = format_host_stack_error(HostStackError::Sandbox(loopback));
        assert_eq!(formatted_loopback, "requires loopback exemption");
        assert!(!formatted_loopback.contains("--sandbox-mode off"));

        let unsup = SandboxError::UnsupportedHost("missing bwrap".into());
        let formatted_unsup = format_host_stack_error(HostStackError::Sandbox(unsup));
        assert!(formatted_unsup.contains("missing bwrap"));
        assert!(formatted_unsup.contains("--sandbox-mode off"));

        let unsafe_ws = SandboxError::UnsafeWorkspaceRoot {
            path: PathBuf::from("/"),
            reason: "filesystem root".into(),
        };
        let formatted_unsafe = format_host_stack_error(HostStackError::Sandbox(unsafe_ws));
        assert!(formatted_unsafe.contains("filesystem root"));
        assert!(formatted_unsafe.contains("--no-sandbox"));

        let invalid = SandboxError::InvalidConfig("bad config".into());
        assert_eq!(
            format_host_stack_error(HostStackError::Sandbox(invalid)),
            "bad config"
        );
    }
}
