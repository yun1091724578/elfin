//! Host composition of OS sandbox boundaries (default in-place workspace OS sandbox and
//! offline snapshot sub-mode).
#![deny(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod admin;
mod batch;
pub mod command;
mod fetch;
mod files;
pub mod inplace;
mod journal;
mod review;
mod snapshot;
mod status;
mod worker;

pub use inplace::{
    build_bwrap_args, cleanup_workspace_acls, render_sbpl_profile, BwrapLaunchSpec,
    InPlaceSandboxConfig, InPlaceWorkspaceSandbox, SeatbeltPolicySpec, SensitivePathScanner,
    SensitiveTarget, SensitiveTargetKind, ToolchainDiscovery, ToolchainDiscoveryInputs,
    BWRAP_BINARY, DEFAULT_INPLACE_MAX_PROCESSES, DEFAULT_INPLACE_MEMORY_LIMIT_BYTES,
    SANDBOX_EXEC_BINARY,
};
pub use worker::initialize;

use corin_sandbox::OfflineSandbox;
use elfin_ir::{SandboxEnforcementLevel, SandboxModeKind, SandboxStatusReport};
use elfin_tools::{
    McpToolsService, ProcessLauncher, RemoteToolsConfig, ShellExecutionBoundary, ToolsPluginConfig,
    WORKER_BINARY_NAME,
};
use std::{path::Path, sync::Arc};

const MAX_PROCESSES: u32 = 32;
const MAX_JOB_BYTES: usize = 1024 * 1024 * 1024;

enum BoundaryBackend {
    InPlace(Arc<InPlaceWorkspaceSandbox>),
    Offline {
        sandbox: Arc<OfflineSandbox>,
        digest: String,
    },
    Unconfined,
}

/// Active host-side process and shell execution boundary.
pub struct ToolBoundary {
    backend: BoundaryBackend,
}

impl ToolBoundary {
    /// Construct an explicit unconfined boundary (no OS-level process sandbox).
    pub fn unconfined() -> Self {
        Self {
            backend: BoundaryBackend::Unconfined,
        }
    }

    /// Backward-compatible constructor: `Some(root)` opens the offline snapshot sandbox,
    /// `None` returns [`ToolBoundary::unconfined`].
    pub async fn open(root: Option<String>) -> Result<Self, String> {
        match root {
            Some(dir) => Self::open_offline(dir).await,
            None => Ok(Self::unconfined()),
        }
    }

    /// Open and preflight the default in-place workspace OS sandbox (`windows-appcontainer` /
    /// `linux-bwrap` / `macos-seatbelt`).
    pub async fn open_in_place(config: InPlaceSandboxConfig) -> Result<Self, String> {
        let sandbox = corin::core::run_blocking_io(
            corin::core::CancelToken::new(),
            move |_| -> Result<_, String> {
                InPlaceWorkspaceSandbox::open(config)
                    .map(Arc::new)
                    .map_err(|e| format!("cannot open in-place workspace sandbox: {e}"))
            },
        )
        .await
        .map_err(|e| e.to_string())??;
        Ok(Self {
            backend: BoundaryBackend::InPlace(sandbox),
        })
    }

    /// Open a pre-initialized offline snapshot sandbox directory.
    pub async fn open_offline(root: String) -> Result<Self, String> {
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
            backend: BoundaryBackend::Offline { sandbox, digest },
        })
    }

    /// Return the underlying [`ProcessLauncher`] for remote workers (`--isolate-tools`) and MCP
    /// subprocesses, or `None` when unconfined.
    pub fn launcher(&self) -> Option<Arc<dyn ProcessLauncher>> {
        match &self.backend {
            BoundaryBackend::InPlace(sbx) => Some(Arc::clone(sbx) as Arc<dyn ProcessLauncher>),
            BoundaryBackend::Offline { sandbox, .. } => {
                Some(Arc::clone(sandbox) as Arc<dyn ProcessLauncher>)
            }
            BoundaryBackend::Unconfined => None,
        }
    }

    /// Return the [`ShellExecutionBoundary`] for `shell` and `proc_start` when running under the
    /// in-place workspace OS sandbox. Returns `None` for unconfined mode and for offline snapshot
    /// mode (where the entire worker process already runs inside `OfflineSandbox`).
    pub fn shell_sandbox(&self) -> Option<ShellExecutionBoundary> {
        match &self.backend {
            BoundaryBackend::InPlace(sbx) => Some(sbx.shell_boundary()),
            BoundaryBackend::Offline { .. } | BoundaryBackend::Unconfined => None,
        }
    }

    /// Honest status report describing active sandbox mode, backend, enforcement level, and gaps.
    pub fn status_report(&self) -> SandboxStatusReport {
        match &self.backend {
            BoundaryBackend::InPlace(sbx) => sbx.status_report(),
            BoundaryBackend::Offline { sandbox, .. } => SandboxStatusReport {
                mode: SandboxModeKind::OfflineSnapshot,
                backend: sandbox.name().to_string(),
                enforcement: SandboxEnforcementLevel::Full,
                network_isolated: true,
                sensitive_paths_masked: true,
                memory_limit_bytes: cfg!(windows).then_some(MAX_JOB_BYTES as u64),
                max_processes: cfg!(windows).then_some(MAX_PROCESSES),
                gaps: Vec::new(),
            },
            BoundaryBackend::Unconfined => SandboxStatusReport::unconfined(),
        }
    }

    pub fn remote(&self, tools: ToolsPluginConfig) -> RemoteToolsConfig {
        let mut config = RemoteToolsConfig {
            tools,
            ..Default::default()
        };
        match &self.backend {
            BoundaryBackend::Offline { sandbox, digest } => {
                let policy = sandbox.policy();
                config.worker_path = Some(
                    sandbox
                        .bin()
                        .join(WORKER_BINARY_NAME)
                        .to_string_lossy()
                        .into_owned(),
                );
                config.worker_sha256 = Some(digest.clone());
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
            BoundaryBackend::InPlace(sbx) => {
                let policy = sbx.policy();
                config.active_process_limit = sbx.config().active_process_limit;
                config.job_memory_limit_bytes = sbx.config().memory_limit_bytes;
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
            BoundaryBackend::Unconfined => {}
        }
        config
    }

    pub fn mcp(
        &self,
        mut servers: Vec<elfin_tools::McpServerConfig>,
    ) -> Result<Arc<McpToolsService>, String> {
        let service = match &self.backend {
            BoundaryBackend::Offline { sandbox, .. } => {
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
                    server.command = sandbox.bin().join(path).to_string_lossy().into_owned();
                    server.cwd = Some(sandbox.workspace().to_string_lossy().into_owned());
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
                McpToolsService::with_launcher(
                    servers,
                    Arc::clone(sandbox) as Arc<dyn ProcessLauncher>,
                    sandbox.policy(),
                )
            }
            BoundaryBackend::InPlace(sbx) => {
                if servers.is_empty() {
                    McpToolsService::new(servers)
                } else {
                    for server in &mut servers {
                        if server.cwd.is_none() {
                            server.cwd = Some(sbx.workspace_root().to_string_lossy().into_owned());
                        }
                    }
                    McpToolsService::with_launcher(
                        servers,
                        Arc::clone(sbx) as Arc<dyn ProcessLauncher>,
                        sbx.policy(),
                    )
                }
            }
            BoundaryBackend::Unconfined => McpToolsService::new(servers),
        };
        service
            .map(Arc::new)
            .map_err(|e| format!("invalid mcp_servers config: {e}"))
    }
}
