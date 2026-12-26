//! Default in-place workspace OS sandbox backends (`linux-bwrap`, `macos-seatbelt`,
//! `windows-appcontainer`) implementing both Corin [`ProcessLauncher`] and `elfin-tools`
//! [`ShellSandboxLauncher`].

#[cfg(any(windows, test))]
pub(crate) mod acl_lease;
pub mod config;
pub mod linux;
pub mod macos;
pub mod policy;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) mod windows_acl;
#[cfg(windows)]
mod windows_acl_plan;
#[cfg(windows)]
mod windows_launch;
#[cfg(windows)]
mod windows_runtime;

pub use config::{
    parse_loopback_listen_addr, InPlaceSandboxConfig, DEFAULT_INPLACE_MAX_PROCESSES,
    DEFAULT_INPLACE_MEMORY_LIMIT_BYTES,
};
pub use linux::{build_bwrap_args, BwrapLaunchSpec, BWRAP_BINARY, BWRAP_PROXY_SOCKET_MOUNT};
pub use macos::{render_sbpl_profile, SeatbeltPolicySpec, SANDBOX_EXEC_BINARY};
pub use policy::{
    inspect_workspace_git, validate_workspace_root, SensitivePathScanner, SensitiveScanResult,
    SensitiveTarget, SensitiveTargetKind, ToolchainDiscovery, ToolchainDiscoveryInputs,
    WorkspaceGitKind,
};

use crate::error::SandboxError;

use corin::core::sync::Mutex as SyncMutex;
use corin_process::sandbox::{
    launch_managed, LaunchedProcess, ProcessLauncher, SandboxCapabilities, SandboxPolicy,
};
use corin_process::{JobLimits, ManagedChild};
use elfin_ir::SandboxStatusReport;
use elfin_tools::{ShellExecutionBoundary, ShellSandboxLauncher, ShellStdio};
use std::io;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

#[derive(Debug)]
enum PlatformBackend {
    #[cfg(windows)]
    Windows(windows::WindowsInPlaceBackend),
    #[cfg(target_os = "linux")]
    Linux(linux::LinuxInPlaceBackend),
    #[cfg(target_os = "macos")]
    Macos(macos::MacosInPlaceBackend),
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    Unsupported,
}

/// Active OS-enforced in-place workspace sandbox supporting both piped worker/MCP launches
/// ([`ProcessLauncher`]) and explicit temp-file shell launches ([`ShellSandboxLauncher`]).
#[derive(Debug)]
pub struct InPlaceWorkspaceSandbox {
    backend: PlatformBackend,
}

impl InPlaceWorkspaceSandbox {
    /// Opt in before sharing the launcher. The outer job only observes membership.
    /// Corin retains ownership of the inner kill-on-close job and its limits.
    #[cfg(windows)]
    pub fn track_process_tree(&mut self) -> std::io::Result<()> {
        let PlatformBackend::Windows(b) = &mut self.backend;
        if b.accounting.is_none() {
            b.accounting = Some(windows::Accounting::new()?);
        }
        Ok(())
    }
    #[cfg(windows)]
    pub fn tree_counts(&self) -> std::io::Result<(u32, u32)> {
        let PlatformBackend::Windows(b) = &self.backend;
        b.accounting
            .as_ref()
            .ok_or_else(|| std::io::Error::other("no process accounting"))?
            .counts()
    }

    /// Open and preflight the native OS in-place sandbox for `config.workspace_root`.
    ///
    /// Blocking filesystem/preflight/ACL work; async callers should invoke this inside
    /// `corin::core::run_blocking_io` (see [`crate::ToolBoundary::open_in_place`]).
    pub fn open(config: InPlaceSandboxConfig) -> Result<Self, SandboxError> {
        #[cfg(windows)]
        {
            Ok(Self {
                backend: PlatformBackend::Windows(windows::WindowsInPlaceBackend::open(config)?),
            })
        }
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                backend: PlatformBackend::Linux(linux::LinuxInPlaceBackend::open(config)?),
            })
        }
        #[cfg(target_os = "macos")]
        {
            Ok(Self {
                backend: PlatformBackend::Macos(macos::MacosInPlaceBackend::open(config)?),
            })
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = config;
            Err(SandboxError::UnsupportedHost(
                "in-place OS sandbox requires Windows, Linux, or macOS (pass `--sandbox-mode off` on unsupported platforms)".into(),
            ))
        }
    }

    /// Dynamically register an additional read-only directory (for example, the parent directory
    /// of `elfin-tools-worker` under `--isolate-tools`) after filtering it through
    /// [`ToolchainDiscovery::sanitize_extra_read_dirs`].
    pub fn ensure_extra_read_dir(&self, dir: &Path) -> Result<bool, SandboxError> {
        match &self.backend {
            #[cfg(windows)]
            PlatformBackend::Windows(b) => b.ensure_extra_read_dir(dir),
            #[cfg(target_os = "linux")]
            PlatformBackend::Linux(b) => b.ensure_extra_read_dir(dir),
            #[cfg(target_os = "macos")]
            PlatformBackend::Macos(b) => b.ensure_extra_read_dir(dir),
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            PlatformBackend::Unsupported => {
                let _ = dir;
                Ok(false)
            }
        }
    }

    /// Dynamically register an additional writable directory (for example, a build cache or
    /// user-approved sibling project) after filtering out roots and home secrets.
    pub fn ensure_extra_write_dir(&self, dir: &Path) -> Result<bool, SandboxError> {
        match &self.backend {
            #[cfg(windows)]
            PlatformBackend::Windows(b) => b.ensure_extra_write_dir(dir),
            #[cfg(target_os = "linux")]
            PlatformBackend::Linux(b) => b.ensure_extra_write_dir(dir),
            #[cfg(target_os = "macos")]
            PlatformBackend::Macos(b) => b.ensure_extra_write_dir(dir),
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            PlatformBackend::Unsupported => {
                let _ = dir;
                Ok(false)
            }
        }
    }

    #[cfg(windows)]
    pub(crate) fn allow_worker(&self, worker: &Path) -> std::io::Result<()> {
        let PlatformBackend::Windows(b) = &self.backend;
        b.allow_worker(worker)
    }

    pub fn workspace_root(&self) -> &Path {
        match &self.backend {
            #[cfg(windows)]
            PlatformBackend::Windows(b) => b.canonical_workspace(),
            #[cfg(target_os = "linux")]
            PlatformBackend::Linux(b) => b.canonical_workspace(),
            #[cfg(target_os = "macos")]
            PlatformBackend::Macos(b) => b.canonical_workspace(),
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            PlatformBackend::Unsupported => Path::new(""),
        }
    }

    pub fn config(&self) -> &InPlaceSandboxConfig {
        match &self.backend {
            #[cfg(windows)]
            PlatformBackend::Windows(b) => b.config(),
            #[cfg(target_os = "linux")]
            PlatformBackend::Linux(b) => b.config(),
            #[cfg(target_os = "macos")]
            PlatformBackend::Macos(b) => b.config(),
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            PlatformBackend::Unsupported => unreachable!("open rejects unsupported targets"),
        }
    }

    pub fn policy(&self) -> SandboxPolicy {
        self.config().sandbox_policy(self.workspace_root())
    }

    pub fn job_limits(&self) -> JobLimits {
        self.config().job_limits()
    }

    pub fn status_report(&self) -> SandboxStatusReport {
        match &self.backend {
            #[cfg(windows)]
            PlatformBackend::Windows(b) => b.status_report(),
            #[cfg(target_os = "linux")]
            PlatformBackend::Linux(b) => b.status_report(),
            #[cfg(target_os = "macos")]
            PlatformBackend::Macos(b) => b.status_report(),
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            PlatformBackend::Unsupported => SandboxStatusReport::unconfined(),
        }
    }

    /// Build a [`ShellExecutionBoundary`] wired to this sandbox for `elfin-tools`.
    pub fn shell_boundary(self: &Arc<Self>) -> ShellExecutionBoundary {
        ShellExecutionBoundary::new(
            Arc::clone(self) as Arc<dyn ShellSandboxLauncher>,
            self.policy(),
            self.job_limits(),
        )
    }

    fn launch_with_stdio(
        &self,
        cmd: &Command,
        stdio: Option<ShellStdio>,
        #[cfg(windows)] verification: Option<&Path>,
        policy: &SandboxPolicy,
        limits: JobLimits,
    ) -> io::Result<(ManagedChild, SandboxCapabilities)> {
        match &self.backend {
            #[cfg(windows)]
            PlatformBackend::Windows(b) => {
                b.launch_child_suspended(cmd, stdio, verification, policy, limits)
            }
            #[cfg(target_os = "linux")]
            PlatformBackend::Linux(b) => b.launch_child(cmd, stdio, policy, limits),
            #[cfg(target_os = "macos")]
            PlatformBackend::Macos(b) => b.launch_child(cmd, stdio, policy, limits),
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            PlatformBackend::Unsupported => {
                let _ = (cmd, stdio, policy, limits);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "in-place OS sandbox unavailable",
                ))
            }
        }
    }
}

impl ProcessLauncher for InPlaceWorkspaceSandbox {
    fn name(&self) -> &str {
        match &self.backend {
            #[cfg(windows)]
            PlatformBackend::Windows(_) => "windows-appcontainer",
            #[cfg(target_os = "linux")]
            PlatformBackend::Linux(_) => "linux-bwrap",
            #[cfg(target_os = "macos")]
            PlatformBackend::Macos(_) => "macos-seatbelt",
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            PlatformBackend::Unsupported => "unsupported",
        }
    }

    fn supported_capabilities(&self, policy: &SandboxPolicy) -> SandboxCapabilities {
        match &self.backend {
            #[cfg(windows)]
            PlatformBackend::Windows(b) => b.supported_capabilities(policy),
            #[cfg(target_os = "linux")]
            PlatformBackend::Linux(b) => b.supported_capabilities(policy),
            #[cfg(target_os = "macos")]
            PlatformBackend::Macos(b) => b.supported_capabilities(policy),
            #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
            PlatformBackend::Unsupported => {
                let _ = policy;
                SandboxCapabilities::default()
            }
        }
    }

    fn spawn(&self, _cmd: &mut Command, _policy: &SandboxPolicy) -> io::Result<LaunchedProcess> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "use launch_managed or spawn_shell on InPlaceWorkspaceSandbox",
        ))
    }

    fn spawn_managed(
        &self,
        cmd: &mut Command,
        policy: &SandboxPolicy,
        limits: JobLimits,
    ) -> io::Result<(ManagedChild, SandboxCapabilities)> {
        self.launch_with_stdio(
            cmd,
            None,
            #[cfg(windows)]
            None,
            policy,
            limits,
        )
    }
}

/// One-shot adapter routing explicit [`ShellStdio`] through Corin's [`launch_managed`] so
/// Windows suspended AppContainer children are validated and activated uniformly.
#[derive(Debug)]
struct ShellStdioAdapter<'a> {
    sandbox: &'a InPlaceWorkspaceSandbox,
    stdio: SyncMutex<Option<ShellStdio>>,
    #[cfg(windows)]
    verification: Option<&'a Path>,
}

impl ProcessLauncher for ShellStdioAdapter<'_> {
    fn name(&self) -> &str {
        self.sandbox.name()
    }

    fn supported_capabilities(&self, policy: &SandboxPolicy) -> SandboxCapabilities {
        self.sandbox.supported_capabilities(policy)
    }

    fn spawn(&self, _cmd: &mut Command, _policy: &SandboxPolicy) -> io::Result<LaunchedProcess> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "use launch_managed on ShellStdioAdapter",
        ))
    }

    fn spawn_managed(
        &self,
        cmd: &mut Command,
        policy: &SandboxPolicy,
        limits: JobLimits,
    ) -> io::Result<(ManagedChild, SandboxCapabilities)> {
        let stdio = self.stdio.lock().take();
        self.sandbox.launch_with_stdio(
            cmd,
            stdio,
            #[cfg(windows)]
            self.verification,
            policy,
            limits,
        )
    }
}

impl ShellSandboxLauncher for InPlaceWorkspaceSandbox {
    #[cfg(windows)]
    fn verification_parent(&self) -> Option<std::path::PathBuf> {
        let PlatformBackend::Windows(b) = &self.backend;
        Some(b.verification_parent().to_owned())
    }
    #[cfg(windows)]
    fn spawn_verification(
        &self,
        cmd: &mut Command,
        stdio: ShellStdio,
        policy: &SandboxPolicy,
        limits: &JobLimits,
        root: &Path,
    ) -> io::Result<ManagedChild> {
        let adapter = ShellStdioAdapter {
            sandbox: self,
            stdio: SyncMutex::new(Some(stdio)),
            verification: Some(root),
        };
        launch_managed(cmd, &adapter, policy, *limits).map(|(child, _)| child)
    }

    fn spawn_shell(
        &self,
        cmd: &mut Command,
        stdio: ShellStdio,
        policy: &SandboxPolicy,
        limits: &JobLimits,
    ) -> io::Result<ManagedChild> {
        let adapter = ShellStdioAdapter {
            sandbox: self,
            stdio: SyncMutex::new(Some(stdio)),
            #[cfg(windows)]
            verification: None,
        };
        launch_managed(cmd, &adapter, policy, *limits).map(|(child, _)| child)
    }

    fn enforcement_report(&self) -> SandboxStatusReport {
        self.status_report()
    }
}

#[cfg(windows)]
pub(crate) struct InPlacePreflight {
    pub(crate) canonical_workspace: std::path::PathBuf,
    pub(crate) loopback_exempt: bool,
    pub(crate) status_report: SandboxStatusReport,
}

#[cfg(windows)]
pub(crate) fn preflight_in_place(
    config: &InPlaceSandboxConfig,
) -> Result<InPlacePreflight, SandboxError> {
    let pf = windows::preflight_windows(config)?;
    let status_report =
        windows_acl_plan::build_windows_status_report(config, pf.loopback_exempt, false);
    Ok(InPlacePreflight {
        canonical_workspace: pf.canonical_workspace,
        loopback_exempt: pf.loopback_exempt,
        status_report,
    })
}

#[cfg(windows)]
pub(crate) fn preflight_capabilities(
    config: &InPlaceSandboxConfig,
    loopback_exempt: bool,
    policy: &SandboxPolicy,
) -> SandboxCapabilities {
    windows_acl_plan::build_windows_capabilities(config, loopback_exempt, policy)
}

#[cfg(windows)]
pub use windows_acl::PathDaclAudit;

/// Inspect the real Windows NTFS DACL on `target` relative to `workspace`'s deterministic
/// AppContainer SID (verifying zero leftover AppContainer ACEs, restored inheritance, and zero
/// duplicated explicit host ACEs after teardown).
#[cfg(windows)]
pub fn audit_workspace_path_dacl(workspace: &Path, target: &Path) -> io::Result<PathDaclAudit> {
    let canonical_ws = elfin_fs::strip_verbatim_prefix(&workspace.canonicalize()?);
    let profile_name = windows_acl::workspace_profile_name(&canonical_ws)?;
    let sid = windows_acl::derive_appcontainer_sid(&profile_name)?;
    windows_acl::audit_path_appcontainer_dacl(target, &sid)
}

/// Remove standing per-workspace OS sandbox ACLs (Windows AppContainer SID ACEs).
/// No-op on Unix backends which do not persist ACLs onto workspace files.
pub fn cleanup_workspace_acls(workspace: &Path) -> io::Result<()> {
    cleanup_workspace_acls_with_extra_denies(workspace, &[])
}

/// Remove standing per-workspace OS sandbox ACLs (Windows AppContainer SID ACEs), including
/// custom `extra_deny_paths` targets. Never strips pre-existing user `SE_DACL_PROTECTED` flags.
pub fn cleanup_workspace_acls_with_extra_denies(
    workspace: &Path,
    extra_deny_paths: &[String],
) -> io::Result<()> {
    #[cfg(windows)]
    {
        windows_acl_plan::cleanup_workspace_acls_windows_with_extra_denies(
            workspace,
            extra_deny_paths,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (workspace, extra_deny_paths);
        Ok(())
    }
}

/// Derive the deterministic Windows AppContainer SID string (`S-1-15-2-...`) for `workspace`.
///
/// Returns [`io::ErrorKind::Unsupported`] on non-Windows platforms.
pub fn workspace_appcontainer_sid_string(workspace: &Path) -> io::Result<String> {
    #[cfg(windows)]
    {
        windows::workspace_appcontainer_sid_string_windows(workspace)
    }
    #[cfg(not(windows))]
    {
        let _ = workspace;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "workspace_appcontainer_sid_string is only supported on Windows",
        ))
    }
}

/// Probe whether the deterministic Windows AppContainer SID for `workspace` is registered in the
/// WFP loopback exemption list.
///
/// Returns [`io::ErrorKind::Unsupported`] on non-Windows platforms.
pub fn is_workspace_loopback_exempt(workspace: &Path) -> io::Result<bool> {
    #[cfg(windows)]
    {
        windows::is_workspace_loopback_exempt_windows(workspace)
    }
    #[cfg(not(windows))]
    {
        let _ = workspace;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "is_workspace_loopback_exempt is only supported on Windows",
        ))
    }
}

/// Register the deterministic per-workspace Windows AppContainer SID in the WFP loopback
/// exemption list so `SandboxNetworkMode::LoopbackProxy` runs with `CapabilityCount = 0` (`Full`
/// enforcement). Requires Administrator privileges on Windows; returns the registered SID string
/// or [`SandboxError::WindowsLoopbackExemptionRequired`] containing `CheckNetIsolation LoopbackExempt -a -p=<SID>`.
pub fn enable_workspace_loopback_exemption(workspace: &Path) -> Result<String, SandboxError> {
    #[cfg(windows)]
    {
        windows::enable_workspace_loopback_exemption_windows(workspace)
    }
    #[cfg(not(windows))]
    {
        let _ = workspace;
        Err(SandboxError::UnsupportedHost(
            "enable_workspace_loopback_exemption is only supported on Windows".into(),
        ))
    }
}
