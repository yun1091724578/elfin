//! Host composition of the offline tools boundary.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod admin;
mod batch;
pub mod command;
mod fetch;
mod files;
mod journal;
mod review;
mod snapshot;
mod status;
mod worker;
pub use worker::initialize;

use corin_sandbox::OfflineSandbox;
use elfin_tools::{McpToolsService, RemoteToolsConfig, ToolsPluginConfig, WORKER_BINARY_NAME};
use std::{path::Path, sync::Arc};

const MAX_PROCESSES: u32 = 32;
const MAX_JOB_BYTES: usize = 1024 * 1024 * 1024;

pub struct ToolBoundary {
    sandbox: Option<Arc<OfflineSandbox>>,
    digest: Option<String>,
}

impl ToolBoundary {
    pub fn launcher(&self) -> Option<Arc<dyn elfin_tools::ProcessLauncher>> {
        self.sandbox
            .as_ref()
            .map(|home| home.clone() as Arc<dyn elfin_tools::ProcessLauncher>)
    }

    pub async fn open(root: Option<String>) -> Result<Self, String> {
        let Some(root) = root else {
            return Ok(Self {
                sandbox: None,
                digest: None,
            });
        };
        let (sandbox, digest) = corin::core::run_blocking_io(
            corin::core::CancelToken::new(),
            move |_| -> Result<_, String> {
                let home = OfflineSandbox::open(Path::new(&root))
                    .map_err(|e| format!("cannot open offline sandbox: {e}"))?;
                let digest = elfin_tools::remote::wire::sha256_file_hex(&worker::trusted_worker()?)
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

    pub fn remote(&self, tools: ToolsPluginConfig) -> RemoteToolsConfig {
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

    pub fn mcp(
        &self,
        mut servers: Vec<elfin_tools::McpServerConfig>,
    ) -> Result<Arc<McpToolsService>, String> {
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
