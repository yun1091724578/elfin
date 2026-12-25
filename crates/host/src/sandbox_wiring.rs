//! Tier-3 composition helpers binding `elfin-sandbox` [`ToolBoundary`] profiles to `elfin-tools`
//! remote workers (`RemoteToolsConfig`) and MCP subprocess services (`McpToolsService`).
//!
//! Keeping this composition in Tier-3 `elfin-host` ensures Tier-2 `elfin-sandbox` stays strictly
//! decoupled from `elfin-tools` concrete MCP and remote-worker configuration types.

use corin_process::sandbox::{ProcessLauncher, SandboxPolicy};
use elfin_ir::WORKER_BINARY_NAME;
use elfin_sandbox::{InPlaceSandboxConfig, ToolBoundary, ToolBoundaryProfile};
use elfin_tools::{
    McpServerConfig, McpToolsService, RemoteToolsConfig, ToolsError, ToolsPluginConfig,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Translate an active [`ToolBoundary`] profile into a hardened [`RemoteToolsConfig`] for
/// `--isolate-tools` worker execution.
pub fn configure_remote_tools(
    boundary: &ToolBoundary,
    tools: ToolsPluginConfig,
) -> RemoteToolsConfig {
    let mut config = RemoteToolsConfig {
        tools,
        ..Default::default()
    };
    match boundary.profile() {
        ToolBoundaryProfile::Offline {
            bin_dir,
            worker_sha256,
            policy,
            max_processes,
            max_job_bytes,
            ..
        } => {
            config.worker_path = Some(
                bin_dir
                    .join(WORKER_BINARY_NAME)
                    .to_string_lossy()
                    .into_owned(),
            );
            config.worker_sha256 = Some(worker_sha256.to_string());
            config.eager_start = true;
            config.active_process_limit = max_processes;
            config.job_memory_limit_bytes = max_job_bytes;
            config.sandbox_deny_privilege_escalation = policy.deny_privilege_escalation;
            config.sandbox_enforcement = Some("strict".into());
            config.sandbox_deny_network = policy.deny_network;
            config.sandbox_deny_ui_access = policy.deny_ui_access;
            config.sandbox_writable_paths = policy
                .writable_paths
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
        }
        ToolBoundaryProfile::InPlace {
            config: sbx_cfg,
            policy,
            ..
        } => {
            configure_inplace_remote(&mut config, sbx_cfg, policy, |worker_bin| {
                boundary.allow_worker_binary(worker_bin);
            });
        }
        ToolBoundaryProfile::Unconfined => {}
    }
    config
}

/// Bind configured stdio MCP servers to the active [`ToolBoundary`] OS launcher and policy.
pub fn build_mcp_service(
    boundary: &ToolBoundary,
    mut servers: Vec<McpServerConfig>,
) -> Result<Arc<McpToolsService>, String> {
    let service = match boundary.profile() {
        ToolBoundaryProfile::Offline {
            bin_dir,
            workspace_dir,
            policy,
            launcher,
            max_processes,
            max_job_bytes,
            ..
        } => {
            for server in &mut servers {
                let path = Path::new(&server.command);
                if server.inherit_all_env
                    || !server.env.is_empty()
                    || server.cwd.is_some()
                    || path.file_name() != Some(path.as_os_str())
                    || (cfg!(windows)
                        && !path
                            .extension()
                            .is_some_and(|v| v.eq_ignore_ascii_case("exe")))
                {
                    return Err("offline MCP requires an installed executable name without cwd or environment overrides".into());
                }
                server.command = bin_dir.join(path).to_string_lossy().into_owned();
                server.cwd = Some(workspace_dir.to_string_lossy().into_owned());
                server.env_allowlist.clear();
                if !cfg!(windows) {
                    if server.active_process_limit.is_some()
                        || server.job_memory_limit_bytes.is_some()
                    {
                        return Err("MCP job limits require Windows".into());
                    }
                    continue;
                }
                if let Some(max_p) = max_processes {
                    server.active_process_limit =
                        Some(server.active_process_limit.unwrap_or(max_p).min(max_p));
                }
                if let Some(max_b) = max_job_bytes {
                    server.job_memory_limit_bytes =
                        Some(server.job_memory_limit_bytes.unwrap_or(max_b).min(max_b));
                }
            }
            McpToolsService::with_launcher(servers, launcher, policy)
        }
        ToolBoundaryProfile::InPlace {
            workspace_root,
            config: sbx_cfg,
            policy,
            launcher,
        } => configure_inplace_mcp(servers, workspace_root, sbx_cfg, launcher, policy),
        ToolBoundaryProfile::Unconfined => McpToolsService::new(servers),
    };
    service
        .map(Arc::new)
        .map_err(|e| format!("invalid mcp_servers config: {e}"))
}

fn configure_inplace_remote(
    config: &mut RemoteToolsConfig,
    sbx_cfg: &InPlaceSandboxConfig,
    policy: SandboxPolicy,
    allow_worker_binary: impl FnOnce(&Path),
) {
    // Stage and handshake the isolated worker during mount, before the first run's budget.
    config.eager_start = true;
    config.active_process_limit = sbx_cfg.active_process_limit;
    config.job_memory_limit_bytes = sbx_cfg.memory_limit_bytes;
    config.sandbox_deny_privilege_escalation = policy.deny_privilege_escalation;
    config.sandbox_enforcement = Some("strict".into());
    config.sandbox_deny_network = policy.deny_network;
    config.sandbox_deny_ui_access = policy.deny_ui_access;
    config.sandbox_writable_paths = policy
        .writable_paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    if !sbx_cfg.proxy_env_vars.is_empty() {
        for (k, _) in &sbx_cfg.proxy_env_vars {
            if !config
                .tools
                .shell_env_allowlist
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(k))
            {
                config.tools.shell_env_allowlist.push(k.clone());
            }
        }
        if !config
            .tools
            .shell_env_allowlist
            .iter()
            .any(|existing| existing == "ELFIN_BROKER_*")
        {
            config
                .tools
                .shell_env_allowlist
                .push("ELFIN_BROKER_*".to_string());
        }
    }
    if let Some(worker_bin) = resolve_inplace_worker_candidate() {
        allow_worker_binary(&worker_bin);
        config.worker_path = Some(worker_bin.to_string_lossy().into_owned());
    }
}

fn configure_inplace_mcp(
    mut servers: Vec<McpServerConfig>,
    workspace_root: &Path,
    sbx_cfg: &InPlaceSandboxConfig,
    launcher: Arc<dyn ProcessLauncher>,
    policy: SandboxPolicy,
) -> Result<McpToolsService, ToolsError> {
    if servers.is_empty() {
        McpToolsService::new(servers)
    } else {
        for server in &mut servers {
            if server.cwd.is_none() {
                server.cwd = Some(workspace_root.to_string_lossy().into_owned());
            }
            if let Some(sbx_procs) = sbx_cfg.active_process_limit {
                server.active_process_limit = Some(
                    server
                        .active_process_limit
                        .map_or(sbx_procs, |v| v.min(sbx_procs)),
                );
            }
            if let Some(sbx_mem) = sbx_cfg.memory_limit_bytes {
                server.job_memory_limit_bytes = Some(
                    server
                        .job_memory_limit_bytes
                        .map_or(sbx_mem, |v| v.min(sbx_mem)),
                );
            }
        }
        McpToolsService::with_launcher(servers, launcher, policy)
    }
}

fn resolve_inplace_worker_candidate() -> Option<PathBuf> {
    for env_key in ["ELFIN_TOOLS_WORKER_BIN", "CORIN_TOOLS_WORKER_BIN"] {
        if let Some(val) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
            let p = PathBuf::from(val);
            if p.is_file() {
                return Some(p.canonicalize().unwrap_or(p));
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let direct = dir.join(WORKER_BINARY_NAME);
            if direct.is_file() {
                return Some(direct.canonicalize().unwrap_or(direct));
            }
            if let Some(parent) = dir.parent() {
                let up = parent.join(WORKER_BINARY_NAME);
                if up.is_file() {
                    return Some(up.canonicalize().unwrap_or(up));
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configure_inplace_remote_forwards_proxy_and_broker_env_allowlist() {
        let mut sbx_cfg = InPlaceSandboxConfig::new(PathBuf::from("."));
        sbx_cfg.proxy_env_vars = vec![
            (
                "HTTP_PROXY".to_string(),
                "http://127.0.0.1:8080".to_string(),
            ),
            (
                "HTTPS_PROXY".to_string(),
                "http://127.0.0.1:8080".to_string(),
            ),
        ];
        let mut remote = RemoteToolsConfig::default();
        configure_inplace_remote(&mut remote, &sbx_cfg, SandboxPolicy::default(), |_| {});
        assert!(remote.eager_start);
        assert_eq!(remote.sandbox_enforcement.as_deref(), Some("strict"));
        assert!(remote
            .tools
            .shell_env_allowlist
            .iter()
            .any(|v| v == "HTTP_PROXY"));
        assert!(remote
            .tools
            .shell_env_allowlist
            .iter()
            .any(|v| v == "HTTPS_PROXY"));
        assert!(remote
            .tools
            .shell_env_allowlist
            .iter()
            .any(|v| v == "ELFIN_BROKER_*"));
    }

    #[test]
    fn unconfined_boundary_builds_empty_mcp_and_default_remote() {
        let boundary = ToolBoundary::unconfined();
        let remote = configure_remote_tools(&boundary, ToolsPluginConfig::default());
        assert!(!remote.eager_start);
        assert!(build_mcp_service(&boundary, Vec::new()).is_ok());
    }
}
