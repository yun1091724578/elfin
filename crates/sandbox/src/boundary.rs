//! Host-side process and shell execution boundary composing in-place workspace OS sandboxes,
//! deferred Windows AppContainer materialization, offline snapshot sandboxes, and optional
//! fiber-scoped loopback egress proxies.

use crate::deferred::DeferredInPlaceSandbox;
use crate::error::SandboxError;
use crate::inplace::{InPlaceSandboxConfig, InPlaceWorkspaceSandbox};
use crate::proxy::{EgressProxyPolicy, HostEgressProxy, ProxyStatsSnapshot};
use crate::worker;
use corin::core::Fiber;
use corin_process::sandbox::{ProcessLauncher, SandboxPolicy};
use corin_sandbox::OfflineSandbox;
use elfin_ir::{SandboxEnforcementLevel, SandboxModeKind, SandboxNetworkMode, SandboxStatusReport};
use elfin_tools::ShellExecutionBoundary;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

const MAX_PROCESSES: u32 = 32;
const MAX_JOB_BYTES: usize = 1024 * 1024 * 1024;

enum BoundaryBackend {
    InPlace(Arc<InPlaceWorkspaceSandbox>),
    DeferredInPlace(Arc<DeferredInPlaceSandbox>),
    Offline {
        sandbox: Arc<OfflineSandbox>,
        digest: String,
    },
    Unconfined,
}

/// Pure OS sandbox posture descriptor exported to Tier-3 host composition (`elfin-host`) so
/// `elfin-sandbox` stays strictly decoupled from `elfin-tools` concrete MCP and remote-worker
/// configuration types.
pub enum ToolBoundaryProfile<'a> {
    Offline {
        bin_dir: &'a Path,
        workspace_dir: &'a Path,
        worker_sha256: &'a str,
        policy: SandboxPolicy,
        launcher: Arc<dyn ProcessLauncher>,
        max_processes: Option<u32>,
        max_job_bytes: Option<usize>,
    },
    InPlace {
        workspace_root: &'a Path,
        config: &'a InPlaceSandboxConfig,
        policy: SandboxPolicy,
        launcher: Arc<dyn ProcessLauncher>,
    },
    Unconfined,
}

/// Active host-side process and shell execution boundary.
pub struct ToolBoundary {
    backend: BoundaryBackend,
    proxy: Option<Arc<HostEgressProxy>>,
}

#[cfg(unix)]
async fn create_proxy_dir() -> Result<std::path::PathBuf, SandboxError> {
    corin::core::run_blocking_io(corin::core::CancelToken::new(), |_| {
        // Darwin's per-user TMPDIR plus a 128-bit random name and proxy.sock
        // can exceed sockaddr_un.sun_path. Keep the private 0700 directory.
        #[cfg(target_os = "macos")]
        let base = std::path::PathBuf::from("/private/tmp");
        #[cfg(not(target_os = "macos"))]
        let base = std::env::temp_dir();
        elfin_fs::create_unique_private_dir_with_rng(
            &base,
            "elfin-proxy",
            crate::inplace::policy::random_hex_128_unix,
        )
    })
    .await
    .map_err(|e| SandboxError::ProxyStartup(e.to_string()))?
    .map_err(|e| SandboxError::ProxyStartup(e.to_string()))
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
    pub async fn open(root: Option<String>) -> Result<Self, SandboxError> {
        match root {
            Some(dir) => Self::open_offline(dir).await,
            None => Ok(Self::unconfined()),
        }
    }

    /// Open and preflight the default in-place workspace OS sandbox (`windows-appcontainer` /
    /// `linux-bwrap` / `macos-seatbelt`).
    pub async fn open_in_place(config: InPlaceSandboxConfig) -> Result<Self, SandboxError> {
        let sandbox = corin::core::run_blocking_io(
            corin::core::CancelToken::new(),
            move |_| -> Result<_, SandboxError> {
                InPlaceWorkspaceSandbox::open(config).map(Arc::new)
            },
        )
        .await
        .map_err(|e| SandboxError::Io(std::io::Error::other(e.to_string())))??;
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
    ) -> Result<Self, SandboxError> {
        #[cfg(unix)]
        let unix_sock_dir = {
            if config.proxy_bridge_binary.is_none() {
                config.proxy_bridge_binary = std::env::current_exe().ok();
            }
            let dir = create_proxy_dir().await?;
            Some(dir)
        };
        #[cfg(not(unix))]
        let unix_sock_dir: Option<std::path::PathBuf> = None;

        let proxy = match HostEgressProxy::start(proxy_policy, fiber, unix_sock_dir.as_deref())
            .await
        {
            Ok(p) => p,
            Err(e) => {
                #[cfg(unix)]
                if let Some(dir) = unix_sock_dir {
                    let _ =
                        corin::core::run_blocking_io(corin::core::CancelToken::new(), move |_| {
                            let _ = std::fs::remove_dir_all(&dir);
                        })
                        .await;
                }
                return Err(SandboxError::ProxyStartup(e.to_string()));
            }
        };

        config.network_mode = SandboxNetworkMode::LoopbackProxy {
            listen_addr: proxy.listen_addr().to_string(),
        };
        if let Some(sock) = proxy.unix_socket_path() {
            config.proxy_unix_socket = Some(sock.to_path_buf());
        }
        config.proxy_env_vars = proxy.child_env_vars(&proxy.proxy_url());

        let open_res = corin::core::run_blocking_io(
            corin::core::CancelToken::new(),
            move |_| -> Result<_, SandboxError> {
                InPlaceWorkspaceSandbox::open(config).map(Arc::new)
            },
        )
        .await
        .map_err(|e| SandboxError::Io(std::io::Error::other(e.to_string())))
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

    /// Open an in-place workspace OS sandbox with fast synchronous preflight and deferred NTFS
    /// ACL materialization on first child process launch (100% fail-closed barrier).
    pub async fn open_in_place_deferred(
        config: InPlaceSandboxConfig,
    ) -> Result<Self, SandboxError> {
        let sandbox = corin::core::run_blocking_io(
            corin::core::CancelToken::new(),
            move |_| -> Result<_, SandboxError> {
                DeferredInPlaceSandbox::open_deferred(config).map(Arc::new)
            },
        )
        .await
        .map_err(|e| SandboxError::Io(std::io::Error::other(e.to_string())))??;
        Ok(Self {
            backend: BoundaryBackend::DeferredInPlace(sandbox),
            proxy: None,
        })
    }

    /// Open a deferred in-place workspace OS sandbox paired with a fiber-scoped
    /// [`HostEgressProxy`] and zero-trust credential broker under
    /// [`SandboxNetworkMode::LoopbackProxy`].
    pub async fn open_in_place_deferred_with_proxy(
        mut config: InPlaceSandboxConfig,
        proxy_policy: EgressProxyPolicy,
        fiber: Arc<Fiber>,
    ) -> Result<Self, SandboxError> {
        #[cfg(unix)]
        let unix_sock_dir = {
            if config.proxy_bridge_binary.is_none() {
                config.proxy_bridge_binary = std::env::current_exe().ok();
            }
            let dir = create_proxy_dir().await?;
            Some(dir)
        };
        #[cfg(not(unix))]
        let unix_sock_dir: Option<std::path::PathBuf> = None;

        let proxy = match HostEgressProxy::start(proxy_policy, fiber, unix_sock_dir.as_deref())
            .await
        {
            Ok(p) => p,
            Err(e) => {
                #[cfg(unix)]
                if let Some(dir) = unix_sock_dir {
                    let _ =
                        corin::core::run_blocking_io(corin::core::CancelToken::new(), move |_| {
                            let _ = std::fs::remove_dir_all(&dir);
                        })
                        .await;
                }
                return Err(SandboxError::ProxyStartup(e.to_string()));
            }
        };

        config.network_mode = SandboxNetworkMode::LoopbackProxy {
            listen_addr: proxy.listen_addr().to_string(),
        };
        if let Some(sock) = proxy.unix_socket_path() {
            config.proxy_unix_socket = Some(sock.to_path_buf());
        }
        config.proxy_env_vars = proxy.child_env_vars(&proxy.proxy_url());

        let open_res = corin::core::run_blocking_io(
            corin::core::CancelToken::new(),
            move |_| -> Result<_, SandboxError> {
                DeferredInPlaceSandbox::open_deferred(config).map(Arc::new)
            },
        )
        .await
        .map_err(|e| SandboxError::Io(std::io::Error::other(e.to_string())))
        .and_then(|inner| inner);

        match open_res {
            Ok(sandbox) => Ok(Self {
                backend: BoundaryBackend::DeferredInPlace(sandbox),
                proxy: Some(proxy),
            }),
            Err(err) => {
                proxy.shutdown();
                Err(err)
            }
        }
    }

    /// Open a pre-initialized offline snapshot sandbox directory.
    pub async fn open_offline(root: String) -> Result<Self, SandboxError> {
        let (sandbox, digest) = corin::core::run_blocking_io(
            corin::core::CancelToken::new(),
            move |_| -> Result<_, SandboxError> {
                let home = OfflineSandbox::open(Path::new(&root)).map_err(|e| {
                    SandboxError::InvalidConfig(format!("cannot open offline sandbox: {e}"))
                })?;
                let worker_path = worker::trusted_worker().map_err(SandboxError::InvalidConfig)?;
                let digest = elfin_fs::sha256_file_hex(&worker_path)?;
                Ok((Arc::new(home), digest))
            },
        )
        .await
        .map_err(|e| SandboxError::Io(std::io::Error::other(e.to_string())))??;
        Ok(Self {
            backend: BoundaryBackend::Offline { sandbox, digest },
            proxy: None,
        })
    }

    /// Dynamically register an additional read-only directory for in-place sandboxes (no-op for
    /// offline or unconfined boundaries).
    pub fn ensure_extra_read_dir(&self, dir: &Path) -> Result<bool, SandboxError> {
        match &self.backend {
            BoundaryBackend::InPlace(sbx) => sbx.ensure_extra_read_dir(dir),
            BoundaryBackend::DeferredInPlace(sbx) => sbx.ensure_extra_read_dir(dir),
            BoundaryBackend::Offline { .. } | BoundaryBackend::Unconfined => Ok(false),
        }
    }

    /// Dynamically register an additional writable directory for in-place sandboxes (no-op for
    /// offline or unconfined boundaries).
    pub fn ensure_extra_write_dir(&self, dir: &Path) -> Result<bool, SandboxError> {
        match &self.backend {
            BoundaryBackend::InPlace(sbx) => sbx.ensure_extra_write_dir(dir),
            BoundaryBackend::DeferredInPlace(sbx) => sbx.ensure_extra_write_dir(dir),
            BoundaryBackend::Offline { .. } | BoundaryBackend::Unconfined => Ok(false),
        }
    }

    /// Force lazy OS setup before acknowledging a live access transition.
    /// Call on the blocking pool. Ordinary startup stays lazy.
    pub fn confirm_ready(&self) -> std::io::Result<()> {
        if let BoundaryBackend::DeferredInPlace(sbx) = &self.backend {
            sbx.ensure_ready()?;
        }
        Ok(())
    }

    /// Only local, deferred launchers can be rematerialized with new directory grants.
    pub fn reset_session_dirs(&self, reads: &[String], writes: &[String]) -> std::io::Result<()> {
        match &self.backend {
            BoundaryBackend::DeferredInPlace(sbx) => sbx.reset_session_dirs(reads, writes),
            _ => Err(std::io::Error::other(
                "fixed sandbox requires a restart to change roots",
            )),
        }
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

    /// Cooperatively shut down the attached [`HostEgressProxy`] and any deferred OS sandbox
    /// backend (idempotent; releases Windows ACL leases cleanly when materialized).
    pub fn shutdown(&self) {
        if let BoundaryBackend::DeferredInPlace(ref sbx) = self.backend {
            sbx.shutdown();
        }
        if let Some(ref proxy) = self.proxy {
            proxy.shutdown();
        }
    }

    /// Return the underlying [`ProcessLauncher`] for remote workers (`--isolate-tools`) and MCP
    /// subprocesses, or `None` when unconfined.
    pub fn launcher(&self) -> Option<Arc<dyn ProcessLauncher>> {
        match &self.backend {
            BoundaryBackend::InPlace(sbx) => Some(Arc::clone(sbx) as Arc<dyn ProcessLauncher>),
            BoundaryBackend::DeferredInPlace(sbx) => {
                Some(Arc::clone(sbx) as Arc<dyn ProcessLauncher>)
            }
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
            BoundaryBackend::DeferredInPlace(sbx) => Some(sbx.shell_boundary()),
            BoundaryBackend::Offline { .. } | BoundaryBackend::Unconfined => None,
        }
    }

    /// Honest status report describing active sandbox mode, backend, enforcement level, and gaps.
    pub fn status_report(&self) -> SandboxStatusReport {
        match &self.backend {
            BoundaryBackend::InPlace(sbx) => sbx.status_report(),
            BoundaryBackend::DeferredInPlace(sbx) => sbx.status_report(),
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

    /// Export the pure OS sandbox profile needed by Tier-3 composition (`elfin-host`) to wire
    /// remote tool workers and MCP subprocesses without coupling `elfin-sandbox` to `elfin-tools`
    /// configuration schemas.
    pub fn profile(&self) -> ToolBoundaryProfile<'_> {
        match &self.backend {
            BoundaryBackend::Offline { sandbox, digest } => ToolBoundaryProfile::Offline {
                bin_dir: sandbox.bin(),
                workspace_dir: sandbox.workspace(),
                worker_sha256: digest.as_str(),
                policy: sandbox.policy(),
                launcher: Arc::clone(sandbox) as Arc<dyn ProcessLauncher>,
                max_processes: cfg!(windows).then_some(MAX_PROCESSES),
                max_job_bytes: cfg!(windows).then_some(MAX_JOB_BYTES),
            },
            BoundaryBackend::InPlace(sbx) => ToolBoundaryProfile::InPlace {
                workspace_root: sbx.workspace_root(),
                config: sbx.config(),
                policy: sbx.policy(),
                launcher: Arc::clone(sbx) as Arc<dyn ProcessLauncher>,
            },
            BoundaryBackend::DeferredInPlace(sbx) => ToolBoundaryProfile::InPlace {
                workspace_root: sbx.workspace_root(),
                config: sbx.config(),
                policy: sbx.policy(),
                launcher: Arc::clone(sbx) as Arc<dyn ProcessLauncher>,
            },
            BoundaryBackend::Unconfined => ToolBoundaryProfile::Unconfined,
        }
    }

    /// Authorize a resolved host worker executable (or its parent directory on Unix) for read/exec
    /// inside an active in-place OS sandbox (no-op for offline or unconfined boundaries).
    pub fn allow_worker_binary(&self, worker_bin: &Path) {
        match &self.backend {
            BoundaryBackend::InPlace(sbx) => {
                #[cfg(windows)]
                let _ = sbx.allow_worker(worker_bin);
                #[cfg(not(windows))]
                if let Some(parent) = worker_bin.parent() {
                    let _ = sbx.ensure_extra_read_dir(parent);
                }
            }
            BoundaryBackend::DeferredInPlace(sbx) => {
                #[cfg(windows)]
                let _ = sbx.allow_worker(worker_bin);
                #[cfg(not(windows))]
                if let Some(parent) = worker_bin.parent() {
                    let _ = sbx.ensure_extra_read_dir(parent);
                }
            }
            BoundaryBackend::Offline { .. } | BoundaryBackend::Unconfined => {}
        }
    }
}

impl Drop for ToolBoundary {
    fn drop(&mut self) {
        self.shutdown();
    }
}
