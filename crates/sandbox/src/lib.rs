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
pub mod proxy;
mod review;
mod snapshot;
mod status;
mod worker;

pub use inplace::{
    build_bwrap_args, cleanup_workspace_acls, enable_workspace_loopback_exemption,
    is_workspace_loopback_exempt, parse_loopback_listen_addr, render_sbpl_profile,
    workspace_appcontainer_sid_string, BwrapLaunchSpec, InPlaceSandboxConfig,
    InPlaceWorkspaceSandbox, SeatbeltPolicySpec, SensitivePathScanner, SensitiveTarget,
    SensitiveTargetKind, ToolchainDiscovery, ToolchainDiscoveryInputs, BWRAP_BINARY,
    BWRAP_PROXY_SOCKET_MOUNT, DEFAULT_INPLACE_MAX_PROCESSES, DEFAULT_INPLACE_MEMORY_LIMIT_BYTES,
    SANDBOX_EXEC_BINARY,
};
pub use proxy::{
    build_bridge_child_env, is_public_ip, is_public_ipv4, is_public_ipv6, redact_secret_variants,
    rewrite_loopback_url_port, run_unix_proxy_bridge, validate_resolved_public_addrs,
    BrokerEnvExport, BrokerEnvValue, BrokerRequest, BrokerResponse, BrokerTransportFuture,
    BrokerUpstreamRequest, BrokerUpstreamResponse, BrokerUpstreamTransport, CredentialBroker,
    CredentialPreset, CredentialRoute, EgressProxyPolicy, HostEgressProxy, ProductionDnsResolver,
    ProxyStatsSnapshot, ReqwestHttpsTransport, ResolveFuture, UpstreamResolver,
    BROKER_LOCAL_HOST_SUFFIX, BROKER_REDACTED_MARKER, DEFAULT_BROKER_MAX_BODY_BYTES,
    DEFAULT_PROXY_IDLE_TIMEOUT_SECS, DEFAULT_PROXY_MAX_CONCURRENCY, DEFAULT_PROXY_MAX_HEADER_BYTES,
};
pub use worker::initialize;

use corin::core::Fiber;
use corin_sandbox::OfflineSandbox;
use elfin_ir::{SandboxEnforcementLevel, SandboxModeKind, SandboxNetworkMode, SandboxStatusReport};
use elfin_tools::{
    McpToolsService, ProcessLauncher, RemoteToolsConfig, ShellExecutionBoundary, ToolsPluginConfig,
    WORKER_BINARY_NAME,
};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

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
    proxy: Option<Arc<HostEgressProxy>>,
}

impl ToolBoundary {
    /// Construct an explicit unconfined boundary (no OS-level process sandbox).
    pub fn unconfined() -> Self {
        Self {
            backend: BoundaryBackend::Unconfined,
            proxy: None,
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
            proxy: None,
        })
    }

    /// Open an in-place workspace OS sandbox paired with a fiber-scoped [`HostEgressProxy`] and
    /// zero-trust credential broker under [`SandboxNetworkMode::LoopbackProxy`].
    ///
    /// If opening the underlying OS sandbox fails, the started proxy is shut down cleanly before
    /// returning the error.
    pub async fn open_in_place_with_proxy(
        mut config: InPlaceSandboxConfig,
        proxy_policy: EgressProxyPolicy,
        fiber: Arc<Fiber>,
    ) -> Result<Self, String> {
        #[cfg(unix)]
        let unix_sock_dir = {
            use std::sync::atomic::{AtomicU64, Ordering};
            static PROXY_DIR_SEQ: AtomicU64 = AtomicU64::new(1);
            let seq = PROXY_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            if config.proxy_bridge_binary.is_none() {
                config.proxy_bridge_binary = std::env::current_exe().ok();
            }
            Some(std::env::temp_dir().join(format!("elfin-proxy-{}-{seq}", std::process::id())))
        };
        #[cfg(not(unix))]
        let unix_sock_dir: Option<std::path::PathBuf> = None;

        let proxy = HostEgressProxy::start(proxy_policy, fiber, unix_sock_dir.as_deref())
            .await
            .map_err(|e| format!("cannot start host egress proxy: {e}"))?;

        config.network_mode = SandboxNetworkMode::LoopbackProxy {
            listen_addr: proxy.listen_addr().to_string(),
        };
        if let Some(sock) = proxy.unix_socket_path() {
            config.proxy_unix_socket = Some(sock.to_path_buf());
        }
        config.proxy_env_vars = proxy.child_env_vars(&proxy.proxy_url());

        let open_res = corin::core::run_blocking_io(
            corin::core::CancelToken::new(),
            move |_| -> Result<_, String> {
                InPlaceWorkspaceSandbox::open(config)
                    .map(Arc::new)
                    .map_err(|e| format!("cannot open in-place workspace sandbox: {e}"))
            },
        )
        .await
        .map_err(|e| e.to_string())
        .and_then(|inner| inner);

        match open_res {
            Ok(sandbox) => Ok(Self {
                backend: BoundaryBackend::InPlace(sandbox),
                proxy: Some(proxy),
            }),
            Err(err) => {
                proxy.shutdown();
                Err(err)
            }
        }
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
            proxy: None,
        })
    }

    /// Snapshot runtime counters from the attached [`HostEgressProxy`], if active.
    pub fn proxy_stats(&self) -> Option<ProxyStatsSnapshot> {
        self.proxy.as_ref().map(|p| p.stats())
    }

    /// Loopback TCP address of the attached [`HostEgressProxy`], if active.
    pub fn proxy_addr(&self) -> Option<SocketAddr> {
        self.proxy.as_ref().map(|p| p.listen_addr())
    }

    /// Borrow the active [`HostEgressProxy`], if attached.
    pub fn proxy(&self) -> Option<&Arc<HostEgressProxy>> {
        self.proxy.as_ref()
    }

    /// Cooperatively shut down the attached [`HostEgressProxy`], if active.
    pub fn shutdown(&self) {
        if let Some(ref proxy) = self.proxy {
            proxy.shutdown();
        }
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

impl Drop for ToolBoundary {
    fn drop(&mut self) {
        self.shutdown();
    }
}
