//! Host composition of the offline tools boundary.
pub mod admin;
mod batch;
mod fetch;
mod files;
mod journal;
mod review;
mod snapshot;
mod status;
use crate::config::CliArgs;

use corin_sandbox::{OfflineSandbox, WorkspaceLease};
use elfin_tools::{McpToolsService, RemoteToolsConfig, ToolsPluginConfig, WORKER_BINARY_NAME};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_PROCESSES: u32 = 32;
const MAX_JOB_BYTES: usize = 1024 * 1024 * 1024;

fn trusted_worker() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let worker = exe.with_file_name(WORKER_BINARY_NAME);
    if !worker.is_file() {
        return Err(format!(
            "install {WORKER_BINARY_NAME} alongside elfin first"
        ));
    }
    Ok(worker)
}

fn provision(root: &Path) -> std::io::Result<WorkspaceLease> {
    let source = trusted_worker().map_err(std::io::Error::other)?;
    let lease = WorkspaceLease::provision(root)?;
    std::fs::copy(source, lease.bin().join(WORKER_BINARY_NAME))?;
    Ok(lease)
}

pub fn initialize(root: &Path) -> Result<PathBuf, String> {
    provision(root)
        .map(|lease| lease.workspace().to_owned())
        .map_err(|e| e.to_string())
}

pub(crate) struct ToolBoundary {
    pub(crate) sandbox: Option<Arc<OfflineSandbox>>,
    digest: Option<String>,
}

impl ToolBoundary {
    pub(crate) async fn from_args(args: &CliArgs) -> Result<Self, String> {
        let Some(root) = args.sandbox_root.clone() else {
            return Ok(Self {
                sandbox: None,
                digest: None,
            });
        };
        if !args.isolate_tools
            || !args.extra_read_dirs.is_empty()
            || args.workspace.as_deref().map(Path::new) != Some(&Path::new(&root).join("work"))
        {
            return Err("invalid sandbox workspace or isolation settings".into());
        }
        let (sandbox, digest) = corin::core::run_blocking_io(
            corin::core::CancelToken::new(),
            move |_| -> Result<_, String> {
                let home = OfflineSandbox::open(Path::new(&root))
                    .map_err(|e| format!("cannot open offline sandbox: {e}"))?;
                let digest = elfin_tools::remote::wire::sha256_file_hex(&trusted_worker()?)
                    .map_err(|e| e.to_string())?;
                Ok((Arc::new(home), digest))
            },
        )
        .await
        .map_err(|e| e.to_string())??;
        Ok(Self {
            sandbox: Some(sandbox),
            digest: Some(digest),
        })
    }

    pub(crate) fn remote(&self, tools: ToolsPluginConfig) -> RemoteToolsConfig {
        let mut config = RemoteToolsConfig {
            tools,
            ..Default::default()
        };
        if let Some(home) = &self.sandbox {
            let policy = home.policy();
            config.worker_path = Some(
                home.bin()
                    .join(WORKER_BINARY_NAME)
                    .to_string_lossy()
                    .into_owned(),
            );
            config.worker_sha256 = self.digest.clone();
            config.eager_start = true;
            config.active_process_limit = cfg!(windows).then_some(MAX_PROCESSES);
            config.job_memory_limit_bytes = cfg!(windows).then_some(MAX_JOB_BYTES);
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
        config
    }

    pub(crate) fn mcp(&self, args: &CliArgs) -> Result<Arc<McpToolsService>, String> {
        let mut servers = args.mcp_servers.clone();
        let service = if let Some(home) = &self.sandbox {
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
                server.command = home.bin().join(path).to_string_lossy().into_owned();
                server.cwd = Some(home.workspace().to_string_lossy().into_owned());
                server.env_allowlist.clear();
                if !cfg!(windows) {
                    if server.active_process_limit.is_some()
                        || server.job_memory_limit_bytes.is_some()
                    {
                        return Err("MCP job limits require Windows".into());
                    }
                    continue;
                }
                server.active_process_limit = Some(
                    server
                        .active_process_limit
                        .unwrap_or(MAX_PROCESSES)
                        .min(MAX_PROCESSES),
                );
                server.job_memory_limit_bytes = Some(
                    server
                        .job_memory_limit_bytes
                        .unwrap_or(MAX_JOB_BYTES)
                        .min(MAX_JOB_BYTES),
                );
            }
            McpToolsService::with_launcher(servers, home.clone(), home.policy())
        } else {
            McpToolsService::new(servers)
        };
        service
            .map(Arc::new)
            .map_err(|e| format!("invalid mcp_servers config: {e}"))
    }
}
