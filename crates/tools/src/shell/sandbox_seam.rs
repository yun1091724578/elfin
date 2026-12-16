//! Tier-1 OS sandbox execution seam for `shell` and `proc_start`.
//!
//! Keeps Tier-1 `elfin-tools` decoupled from Tier-2 `elfin-sandbox` (ADR 0015/0016):
//! `elfin-tools` defines [`ShellStdio`], [`ShellSandboxLauncher`], [`ShellExecutionBoundary`],
//! and [`DefaultShellLauncher`], while Tier-2 OS backends implement [`ShellSandboxLauncher`]
//! and inject a [`ShellExecutionBoundary`] into [`crate::ToolsService`], [`crate::ToolsPlugin`],
//! or [`crate::CompositeToolsPlugin`].

use corin_process::sandbox::{
    launch_managed, DefaultProcessLauncher, LaunchedProcess, ProcessLauncher, SandboxCapabilities,
    SandboxPolicy,
};
use corin_process::{JobLimits, ManagedChild};
use elfin_ir::SandboxStatusReport;
use std::fs::File;
use std::io;
use std::process::{Command, Stdio};
use std::sync::Arc;

/// Explicit stdio file handles handed to [`ShellSandboxLauncher::spawn_shell`].
///
/// `std::process::Command` does not expose getters for configured stdio streams; passing
/// [`ShellStdio`] explicitly lets OS sandbox backends (AppContainer, `bwrap`, `sandbox-exec`)
/// wire lock-free temp-file stdout/stderr/stdin descriptors directly into the sandboxed child.
#[derive(Debug)]
pub struct ShellStdio {
    pub stdin: Option<File>,
    pub stdout: File,
    pub stderr: File,
}

#[cfg(windows)]
impl ShellStdio {
    /// An empty, non-interactive input even when AppContainer cannot open NUL.
    /// Drop the only writer before spawn so the child sees EOF immediately.
    pub fn empty_input() -> io::Result<io::PipeReader> {
        let (reader, writer) = io::pipe()?;
        drop(writer);
        Ok(reader)
    }
}

/// Tier-1 extension trait for launching `shell` and `proc_start` child processes inside an OS
/// sandbox boundary while preserving Corin's [`ProcessLauncher`] and [`ManagedChild`] contracts.
pub trait ShellSandboxLauncher: ProcessLauncher + Send + Sync {
    /// Spawn `cmd` with explicit `stdio` handles under `policy` and `limits`, returning a
    /// Corin [`ManagedChild`] so process-tree termination and job limits remain unified.
    fn spawn_shell(
        &self,
        cmd: &mut Command,
        stdio: ShellStdio,
        policy: &SandboxPolicy,
        limits: &JobLimits,
    ) -> io::Result<ManagedChild>;

    /// Host-only capability for a disposable checkout. Ordinary shell
    /// invocations do not receive this directory or launch method.
    #[cfg(windows)]
    fn verification_parent(&self) -> Option<std::path::PathBuf> {
        None
    }
    #[cfg(windows)]
    fn spawn_verification(
        &self,
        _cmd: &mut Command,
        _stdio: ShellStdio,
        _policy: &SandboxPolicy,
        _limits: &JobLimits,
        _root: &std::path::Path,
    ) -> io::Result<ManagedChild> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "disposable checkout is not supported by this sandbox",
        ))
    }

    /// Report the active OS sandbox backend, enforcement level, and any containment gaps.
    fn enforcement_report(&self) -> SandboxStatusReport;
}

/// Concrete shell sandbox execution boundary threaded through `ToolsService`, `ToolsPlugin`,
/// and `CompositeToolsPlugin`.
#[derive(Debug, Clone)]
pub struct ShellExecutionBoundary {
    pub launcher: Arc<dyn ShellSandboxLauncher>,
    pub policy: SandboxPolicy,
    pub limits: JobLimits,
    #[cfg(windows)]
    pub(crate) verification: Option<std::path::PathBuf>,
}

impl ShellExecutionBoundary {
    pub fn new(
        launcher: Arc<dyn ShellSandboxLauncher>,
        policy: SandboxPolicy,
        limits: JobLimits,
    ) -> Self {
        Self {
            launcher,
            policy,
            limits,
            #[cfg(windows)]
            verification: None,
        }
    }

    pub fn spawn_shell(&self, cmd: &mut Command, stdio: ShellStdio) -> io::Result<ManagedChild> {
        #[cfg(windows)]
        if let Some(root) = &self.verification {
            return self
                .launcher
                .spawn_verification(cmd, stdio, &self.policy, &self.limits, root);
        }
        self.launcher
            .spawn_shell(cmd, stdio, &self.policy, &self.limits)
    }

    pub fn enforcement_report(&self) -> SandboxStatusReport {
        self.launcher.enforcement_report()
    }
}

/// Default unconfined [`ShellSandboxLauncher`] delegating to `corin_process::sandbox::launch_managed`
/// with [`DefaultProcessLauncher`] (zero raw `.spawn()` calls).
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultShellLauncher;

impl ProcessLauncher for DefaultShellLauncher {
    fn name(&self) -> &str {
        "default-shell"
    }

    fn supported_capabilities(&self, policy: &SandboxPolicy) -> SandboxCapabilities {
        DefaultProcessLauncher.supported_capabilities(policy)
    }

    fn spawn(&self, _cmd: &mut Command, _policy: &SandboxPolicy) -> io::Result<LaunchedProcess> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "use launch_managed or spawn_shell on DefaultShellLauncher",
        ))
    }

    fn spawn_managed(
        &self,
        cmd: &mut Command,
        policy: &SandboxPolicy,
        limits: JobLimits,
    ) -> io::Result<(ManagedChild, SandboxCapabilities)> {
        DefaultProcessLauncher.spawn_managed(cmd, policy, limits)
    }
}

impl ShellSandboxLauncher for DefaultShellLauncher {
    fn spawn_shell(
        &self,
        cmd: &mut Command,
        stdio: ShellStdio,
        policy: &SandboxPolicy,
        limits: &JobLimits,
    ) -> io::Result<ManagedChild> {
        match stdio.stdin {
            Some(file) => {
                cmd.stdin(Stdio::from(file));
            }
            None => {
                #[cfg(windows)]
                cmd.stdin(ShellStdio::empty_input()?);
                #[cfg(not(windows))]
                cmd.stdin(Stdio::null());
            }
        }
        cmd.stdout(Stdio::from(stdio.stdout))
            .stderr(Stdio::from(stdio.stderr));
        launch_managed(cmd, &DefaultProcessLauncher, policy, *limits).map(|(child, _)| child)
    }

    fn enforcement_report(&self) -> SandboxStatusReport {
        SandboxStatusReport::unconfined()
    }
}

/// Launch a prepared `shell` / `proc_start` [`Command`] through `boundary`, falling back to
/// [`DefaultShellLauncher`] when no OS sandbox boundary is attached.
pub(crate) fn launch_shell_with_boundary(
    cmd: &mut Command,
    stdio: ShellStdio,
    boundary: Option<&ShellExecutionBoundary>,
) -> io::Result<ManagedChild> {
    match boundary {
        Some(active) => active.spawn_shell(cmd, stdio),
        None => DefaultShellLauncher.spawn_shell(
            cmd,
            stdio,
            &SandboxPolicy::default(),
            &JobLimits::default(),
        ),
    }
}
