//! Fail-closed deferred in-place OS sandbox wrapper (`DeferredInPlaceSandbox`).
//!
//! Performs fast synchronous host preflight at startup (validating workspace safety, NTFS fixed
//! volume, non-symlink `.git`, deterministic AppContainer SID, and loopback proxy exemption in
//! `< 10ms` with ZERO recursive NTFS ACL writes) and defers heavy per-workspace NTFS ACL setup
//! until the first child process (`shell`, `proc_start`, `verify`, worker, or MCP server) is
//! actually launched.
//!
//! Concurrency & safety invariants:
//! - Single-flight initialization behind Corin `Mutex` + `Condvar` (concurrent launchers wait for
//!   the single in-flight open instead of racing);
//! - Unwind-safe RAII `OpeningGuard` ensures a panic inside the opener never deadlocks waiters;
//! - 100% fail-closed: initialization failure or shutdown returns `ErrorKind::PermissionDenied`
//!   and NEVER falls back to unconfined execution;
//! - Zero-cost idle teardown: if no OS child process was ever spawned during the session,
//!   [`DeferredInPlaceSandbox::shutdown`] transitions directly to `Closed` with zero disk I/O.

use crate::error::SandboxError;
use crate::inplace::{InPlaceSandboxConfig, InPlaceWorkspaceSandbox};
use corin::core::sync::{Condvar as SyncCondvar, Mutex as SyncMutex};
use corin_process::sandbox::{
    LaunchedProcess, ProcessLauncher, SandboxCapabilities, SandboxPolicy,
};
use corin_process::{JobLimits, ManagedChild};
use elfin_ir::SandboxStatusReport;
use elfin_tools::{ShellExecutionBoundary, ShellSandboxLauncher, ShellStdio};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

type OpenerFn = Box<
    dyn Fn(InPlaceSandboxConfig) -> Result<InPlaceWorkspaceSandbox, SandboxError> + Send + Sync,
>;

enum WarmupPhase {
    Idle,
    Opening,
    Ready(Arc<InPlaceWorkspaceSandbox>),
    Failed(String),
    Closed,
}

struct WarmupState {
    phase: WarmupPhase,
    shutdown_requested: bool,
    pending_extra_read_dirs: Vec<PathBuf>,
    pending_extra_write_dirs: Vec<PathBuf>,
}

struct OpeningGuard<'a> {
    state: &'a SyncMutex<WarmupState>,
    cv: &'a SyncCondvar,
    completed: bool,
}

impl Drop for OpeningGuard<'_> {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        let mut guard = self.state.lock();
        if matches!(guard.phase, WarmupPhase::Opening) {
            guard.phase = if guard.shutdown_requested {
                WarmupPhase::Closed
            } else {
                WarmupPhase::Failed("in-place OS sandbox initialization panicked".to_string())
            };
            self.cv.notify_all();
        }
    }
}

/// Fail-closed deferred wrapper around [`InPlaceWorkspaceSandbox`].
pub struct DeferredInPlaceSandbox {
    config: InPlaceSandboxConfig,
    canonical_workspace: PathBuf,
    preflight_status: SandboxStatusReport,
    #[cfg(windows)]
    loopback_exempt: bool,
    state: SyncMutex<WarmupState>,
    ready_cv: SyncCondvar,
    opener: OpenerFn,
}

impl std::fmt::Debug for DeferredInPlaceSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeferredInPlaceSandbox")
            .field("canonical_workspace", &self.canonical_workspace)
            .field("preflight_status", &self.preflight_status)
            .finish_non_exhaustive()
    }
}

impl DeferredInPlaceSandbox {
    /// Preflight the native in-place workspace OS sandbox and defer recursive ACL setup until
    /// the first child process launch on Windows. On Unix (`linux-bwrap` / `macos-seatbelt`),
    /// `open()` performs no recursive filesystem ACL writes and completes immediately, so the
    /// sandbox starts directly in `Ready`.
    pub fn open_deferred(config: InPlaceSandboxConfig) -> Result<Self, SandboxError> {
        #[cfg(windows)]
        {
            let pf = crate::inplace::preflight_in_place(&config)?;
            let mut normalized = config;
            normalized.workspace_root = pf.canonical_workspace.clone();
            Ok(Self {
                config: normalized,
                canonical_workspace: pf.canonical_workspace,
                preflight_status: pf.status_report,
                loopback_exempt: pf.loopback_exempt,
                state: SyncMutex::new(WarmupState {
                    phase: WarmupPhase::Idle,
                    shutdown_requested: false,
                    pending_extra_read_dirs: Vec::new(),
                    pending_extra_write_dirs: Vec::new(),
                }),
                ready_cv: SyncCondvar::new(),
                opener: Box::new(InPlaceWorkspaceSandbox::open),
            })
        }
        #[cfg(not(windows))]
        {
            let sbx = Arc::new(InPlaceWorkspaceSandbox::open(config)?);
            Ok(Self {
                config: sbx.config().clone(),
                canonical_workspace: sbx.workspace_root().to_path_buf(),
                preflight_status: sbx.status_report(),
                state: SyncMutex::new(WarmupState {
                    phase: WarmupPhase::Ready(sbx),
                    shutdown_requested: false,
                    pending_extra_read_dirs: Vec::new(),
                    pending_extra_write_dirs: Vec::new(),
                }),
                ready_cv: SyncCondvar::new(),
                opener: Box::new(InPlaceWorkspaceSandbox::open),
            })
        }
    }

    #[cfg(test)]
    fn from_test_opener(
        config: InPlaceSandboxConfig,
        preflight_status: SandboxStatusReport,
        opener: OpenerFn,
    ) -> Self {
        let canonical_workspace = config.workspace_root.clone();
        Self {
            config,
            canonical_workspace,
            preflight_status,
            #[cfg(windows)]
            loopback_exempt: false,
            state: SyncMutex::new(WarmupState {
                phase: WarmupPhase::Idle,
                shutdown_requested: false,
                pending_extra_read_dirs: Vec::new(),
                pending_extra_write_dirs: Vec::new(),
            }),
            ready_cv: SyncCondvar::new(),
            opener,
        }
    }

    /// Block on the single-flight warmup barrier until the underlying [`InPlaceWorkspaceSandbox`]
    /// is ready, or fail closed with `ErrorKind::PermissionDenied` if initialization failed or
    /// the boundary has been shut down.
    pub fn ensure_ready(&self) -> io::Result<Arc<InPlaceWorkspaceSandbox>> {
        let mut guard = self.state.lock();
        loop {
            match &guard.phase {
                WarmupPhase::Ready(sbx) => return Ok(Arc::clone(sbx)),
                WarmupPhase::Failed(msg) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("in-place OS sandbox initialization failed (fail-closed): {msg}"),
                    ));
                }
                WarmupPhase::Closed => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "in-place OS sandbox boundary has been shut down",
                    ));
                }
                WarmupPhase::Opening => {
                    guard = self.ready_cv.wait(guard);
                }
                WarmupPhase::Idle => {
                    if guard.shutdown_requested {
                        guard.phase = WarmupPhase::Closed;
                        self.ready_cv.notify_all();
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "in-place OS sandbox boundary has been shut down",
                        ));
                    }
                    guard.phase = WarmupPhase::Opening;
                    let mut cfg = self.config.clone();
                    let extra_dirs = std::mem::take(&mut guard.pending_extra_read_dirs);
                    for dir in extra_dirs {
                        if !cfg.extra_read_dirs.contains(&dir) {
                            cfg.extra_read_dirs.push(dir);
                        }
                    }
                    let extra_writes = std::mem::take(&mut guard.pending_extra_write_dirs);
                    for dir in extra_writes {
                        if !cfg.extra_write_dirs.contains(&dir) {
                            cfg.extra_write_dirs.push(dir);
                        }
                    }
                    drop(guard);

                    let mut opening_guard = OpeningGuard {
                        state: &self.state,
                        cv: &self.ready_cv,
                        completed: false,
                    };
                    let open_res = (self.opener)(cfg).map(Arc::new);

                    let mut guard = self.state.lock();
                    opening_guard.completed = true;
                    if guard.shutdown_requested {
                        guard.phase = WarmupPhase::Closed;
                        self.ready_cv.notify_all();
                        drop(guard);
                        // Drop any freshly opened sandbox off-lock so NTFS ACL leases tear down cleanly.
                        drop(open_res);
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "in-place OS sandbox boundary has been shut down",
                        ));
                    }
                    match open_res {
                        Ok(sbx) => {
                            let late_dirs = std::mem::take(&mut guard.pending_extra_read_dirs);
                            let late_writes = std::mem::take(&mut guard.pending_extra_write_dirs);
                            guard.phase = WarmupPhase::Ready(Arc::clone(&sbx));
                            self.ready_cv.notify_all();
                            drop(guard);
                            for dir in late_dirs {
                                let _ = sbx.ensure_extra_read_dir(&dir);
                            }
                            for dir in late_writes {
                                let _ = sbx.ensure_extra_write_dir(&dir);
                            }
                            return Ok(sbx);
                        }
                        Err(err) => {
                            let msg = err.to_string();
                            guard.phase = WarmupPhase::Failed(msg.clone());
                            self.ready_cv.notify_all();
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!(
                                    "in-place OS sandbox initialization failed (fail-closed): {msg}"
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }

    /// Cooperatively shut down this deferred sandbox.
    ///
    /// - If initialization never started (`Idle`), transitions directly to `Closed` with zero I/O.
    /// - If initialization already finished (`Ready`), drops the inner [`InPlaceWorkspaceSandbox`]
    ///   outside the state lock so OS ACL leases tear down cleanly.
    /// - If another thread is currently inside `open()`, waits until that thread observes
    ///   `shutdown_requested`, drops its sandbox cleanly, and transitions to `Closed`.
    pub fn shutdown(&self) {
        let mut guard = self.state.lock();
        guard.shutdown_requested = true;
        loop {
            match &guard.phase {
                WarmupPhase::Closed => return,
                WarmupPhase::Idle | WarmupPhase::Failed(_) => {
                    guard.phase = WarmupPhase::Closed;
                    guard.pending_extra_read_dirs.clear();
                    guard.pending_extra_write_dirs.clear();
                    self.ready_cv.notify_all();
                    return;
                }
                WarmupPhase::Ready(_) => {
                    let prev = std::mem::replace(&mut guard.phase, WarmupPhase::Closed);
                    guard.pending_extra_read_dirs.clear();
                    guard.pending_extra_write_dirs.clear();
                    self.ready_cv.notify_all();
                    drop(guard);
                    drop(prev);
                    return;
                }
                WarmupPhase::Opening => {
                    guard = self.ready_cv.wait(guard);
                }
            }
        }
    }

    /// Dynamically register an additional read-only directory. When still `Idle`, queues the path
    /// so it is applied atomically when the OS sandbox opens; when `Ready`, forwards directly.
    pub fn ensure_extra_read_dir(&self, dir: &Path) -> Result<bool, SandboxError> {
        let mut guard = self.state.lock();
        loop {
            match &guard.phase {
                WarmupPhase::Idle => {
                    let candidate = dir.to_path_buf();
                    if !guard.pending_extra_read_dirs.contains(&candidate) {
                        guard.pending_extra_read_dirs.push(candidate);
                        return Ok(true);
                    }
                    return Ok(false);
                }
                WarmupPhase::Opening => {
                    guard = self.ready_cv.wait(guard);
                }
                WarmupPhase::Ready(sbx) => {
                    let sbx = Arc::clone(sbx);
                    drop(guard);
                    return sbx.ensure_extra_read_dir(dir);
                }
                WarmupPhase::Failed(msg) => {
                    return Err(SandboxError::Io(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("in-place OS sandbox initialization failed (fail-closed): {msg}"),
                    )));
                }
                WarmupPhase::Closed => return Ok(false),
            }
        }
    }

    /// Dynamically register an additional writable directory. When still `Idle`, queues the path
    /// so it is applied atomically when the OS sandbox opens; when `Ready`, forwards directly.
    pub fn ensure_extra_write_dir(&self, dir: &Path) -> Result<bool, SandboxError> {
        let mut guard = self.state.lock();
        loop {
            match &guard.phase {
                WarmupPhase::Idle => {
                    let candidate = dir.to_path_buf();
                    if !guard.pending_extra_write_dirs.contains(&candidate) {
                        guard.pending_extra_write_dirs.push(candidate);
                        return Ok(true);
                    }
                    return Ok(false);
                }
                WarmupPhase::Opening => {
                    guard = self.ready_cv.wait(guard);
                }
                WarmupPhase::Ready(sbx) => {
                    let sbx = Arc::clone(sbx);
                    drop(guard);
                    return sbx.ensure_extra_write_dir(dir);
                }
                WarmupPhase::Failed(msg) => {
                    return Err(SandboxError::Io(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("in-place OS sandbox initialization failed (fail-closed): {msg}"),
                    )));
                }
                WarmupPhase::Closed => return Ok(false),
            }
        }
    }

    #[cfg(windows)]
    pub(crate) fn allow_worker(&self, worker: &Path) -> io::Result<()> {
        self.ensure_ready()?.allow_worker(worker)
    }

    /// Discard per-session directory grants. Drop the materialized OS boundary before a
    /// subsequent launch can reopen it, including pending grants made before first launch.
    pub(crate) fn reset_session_dirs(&self, reads: &[String], writes: &[String]) -> io::Result<()> {
        let mut guard = self.state.lock();
        let idle = match &guard.phase {
            WarmupPhase::Ready(sbx) => Arc::strong_count(sbx) == 1,
            WarmupPhase::Opening | WarmupPhase::Closed => false,
            _ => true,
        };
        if !idle || guard.shutdown_requested {
            return Err(io::Error::other(
                "cannot reset directory grants while sandbox is in use",
            ));
        }
        guard.pending_extra_read_dirs = reads.iter().map(PathBuf::from).collect();
        guard.pending_extra_write_dirs = writes.iter().map(PathBuf::from).collect();
        guard.phase = WarmupPhase::Idle;
        Ok(())
    }

    pub fn workspace_root(&self) -> &Path {
        &self.canonical_workspace
    }

    pub fn config(&self) -> &InPlaceSandboxConfig {
        &self.config
    }

    pub fn policy(&self) -> SandboxPolicy {
        self.config.sandbox_policy(&self.canonical_workspace)
    }

    pub fn job_limits(&self) -> JobLimits {
        self.config.job_limits()
    }

    pub fn status_report(&self) -> SandboxStatusReport {
        let guard = self.state.lock();
        match &guard.phase {
            WarmupPhase::Ready(sbx) => sbx.status_report(),
            WarmupPhase::Failed(_) => {
                let mut report = self.preflight_status.clone();
                if !report.gaps.iter().any(|g| g == "sandbox_init_failed") {
                    report.gaps.push("sandbox_init_failed".to_string());
                }
                report
            }
            WarmupPhase::Idle | WarmupPhase::Opening | WarmupPhase::Closed => {
                self.preflight_status.clone()
            }
        }
    }

    /// Build a [`ShellExecutionBoundary`] backed by this deferred fail-closed launcher.
    pub fn shell_boundary(self: &Arc<Self>) -> ShellExecutionBoundary {
        ShellExecutionBoundary::new(
            Arc::clone(self) as Arc<dyn ShellSandboxLauncher>,
            self.policy(),
            self.job_limits(),
        )
    }

    /// Returns `true` iff the underlying OS sandbox has already been materialized (`Ready`).
    #[cfg(test)]
    pub(crate) fn is_materialized(&self) -> bool {
        matches!(self.state.lock().phase, WarmupPhase::Ready(_))
    }
}

impl Drop for DeferredInPlaceSandbox {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl ProcessLauncher for DeferredInPlaceSandbox {
    fn name(&self) -> &str {
        self.preflight_status.backend.as_str()
    }

    fn supported_capabilities(&self, policy: &SandboxPolicy) -> SandboxCapabilities {
        let guard = self.state.lock();
        if let WarmupPhase::Ready(sbx) = &guard.phase {
            return sbx.supported_capabilities(policy);
        }
        drop(guard);
        #[cfg(windows)]
        {
            crate::inplace::preflight_capabilities(&self.config, self.loopback_exempt, policy)
        }
        #[cfg(not(windows))]
        {
            let _ = policy;
            SandboxCapabilities::default()
        }
    }

    fn spawn(&self, _cmd: &mut Command, _policy: &SandboxPolicy) -> io::Result<LaunchedProcess> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "use launch_managed or spawn_shell on DeferredInPlaceSandbox",
        ))
    }

    fn spawn_managed(
        &self,
        cmd: &mut Command,
        policy: &SandboxPolicy,
        limits: JobLimits,
    ) -> io::Result<(ManagedChild, SandboxCapabilities)> {
        let sbx = self.ensure_ready()?;
        sbx.spawn_managed(cmd, policy, limits)
    }
}

impl ShellSandboxLauncher for DeferredInPlaceSandbox {
    #[cfg(windows)]
    fn verification_parent(&self) -> Option<PathBuf> {
        self.ensure_ready().ok()?.verification_parent()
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
        let sbx = self.ensure_ready()?;
        sbx.spawn_verification(cmd, stdio, policy, limits, root)
    }

    fn spawn_shell(
        &self,
        cmd: &mut Command,
        stdio: ShellStdio,
        policy: &SandboxPolicy,
        limits: &JobLimits,
    ) -> io::Result<ManagedChild> {
        let sbx = self.ensure_ready()?;
        sbx.spawn_shell(cmd, stdio, policy, limits)
    }

    fn enforcement_report(&self) -> SandboxStatusReport {
        self.status_report()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elfin_ir::{SandboxEnforcementLevel, SandboxModeKind};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn fake_preflight_status() -> SandboxStatusReport {
        SandboxStatusReport {
            mode: SandboxModeKind::InPlaceWorkspace,
            backend: "test-deferred".to_string(),
            enforcement: SandboxEnforcementLevel::Full,
            network_isolated: true,
            sensitive_paths_masked: true,
            memory_limit_bytes: Some(1024 * 1024),
            max_processes: Some(16),
            gaps: Vec::new(),
        }
    }

    #[test]
    fn idle_shutdown_never_invokes_opener_and_fails_closed_afterwards() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let deferred = DeferredInPlaceSandbox::from_test_opener(
            InPlaceSandboxConfig::new(PathBuf::from("test-ws")),
            fake_preflight_status(),
            Box::new(move |_| {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                Err(SandboxError::UnsupportedHost("should not be called".into()))
            }),
        );

        assert!(!deferred.is_materialized());
        assert_eq!(
            deferred.status_report().enforcement,
            SandboxEnforcementLevel::Full
        );
        deferred.shutdown();
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let err = deferred
            .ensure_ready()
            .expect_err("must fail closed after shutdown");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("shut down"), "{err}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn opener_failure_is_cached_and_fails_closed_with_permission_denied() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);
        let deferred = DeferredInPlaceSandbox::from_test_opener(
            InPlaceSandboxConfig::new(PathBuf::from("test-ws")),
            fake_preflight_status(),
            Box::new(move |_| {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                Err(SandboxError::UnsupportedHost(
                    "simulated ACL failure".into(),
                ))
            }),
        );

        let first = deferred
            .ensure_ready()
            .expect_err("first call must fail closed");
        assert_eq!(first.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            first.to_string().contains("simulated ACL failure"),
            "{first}"
        );

        let second = deferred
            .ensure_ready()
            .expect_err("second call must reuse cached failure");
        assert_eq!(second.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(deferred
            .status_report()
            .gaps
            .iter()
            .any(|g| g == "sandbox_init_failed"));
    }

    #[test]
    fn single_flight_barrier_runs_opener_once_and_unblocks_concurrent_waiters() {
        let entered = Arc::new((SyncMutex::new(false), SyncCondvar::new()));
        let release = Arc::new((SyncMutex::new(false), SyncCondvar::new()));
        let calls = Arc::new(AtomicUsize::new(0));

        let entered_op = Arc::clone(&entered);
        let release_op = Arc::clone(&release);
        let calls_op = Arc::clone(&calls);
        let deferred = Arc::new(DeferredInPlaceSandbox::from_test_opener(
            InPlaceSandboxConfig::new(PathBuf::from("test-ws")),
            fake_preflight_status(),
            Box::new(move |_| {
                calls_op.fetch_add(1, Ordering::SeqCst);
                {
                    let mut flag = entered_op.0.lock();
                    *flag = true;
                    entered_op.1.notify_all();
                }
                {
                    let mut go = release_op.0.lock();
                    while !*go {
                        go = release_op.1.wait(go);
                    }
                }
                Err(SandboxError::UnsupportedHost("single-flight result".into()))
            }),
        ));

        let d1 = Arc::clone(&deferred);
        let t1 = std::thread::spawn(move || d1.ensure_ready().expect_err("t1 err"));

        // Wait deterministically (level-triggered) until t1 enters `Opening`.
        {
            let mut flag = entered.0.lock();
            while !*flag {
                flag = entered.1.wait(flag);
            }
        }

        let d2 = Arc::clone(&deferred);
        let t2 = std::thread::spawn(move || d2.ensure_ready().expect_err("t2 err"));

        // Release the single in-flight opener.
        {
            let mut go = release.0.lock();
            *go = true;
            release.1.notify_all();
        }

        let e1 = t1.join().expect("t1 join");
        let e2 = t2.join().expect("t2 join");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(e1.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(e2.kind(), io::ErrorKind::PermissionDenied);
        assert!(e1.to_string().contains("single-flight result"));
        assert!(e2.to_string().contains("single-flight result"));
    }

    #[test]
    fn shutdown_during_opening_waits_cleanly_and_transitions_to_closed() {
        let entered = Arc::new((SyncMutex::new(false), SyncCondvar::new()));
        let release = Arc::new((SyncMutex::new(false), SyncCondvar::new()));

        let entered_op = Arc::clone(&entered);
        let release_op = Arc::clone(&release);
        let deferred = Arc::new(DeferredInPlaceSandbox::from_test_opener(
            InPlaceSandboxConfig::new(PathBuf::from("test-ws")),
            fake_preflight_status(),
            Box::new(move |_| {
                {
                    let mut flag = entered_op.0.lock();
                    *flag = true;
                    entered_op.1.notify_all();
                }
                {
                    let mut go = release_op.0.lock();
                    while !*go {
                        go = release_op.1.wait(go);
                    }
                }
                Err(SandboxError::UnsupportedHost("late opener result".into()))
            }),
        ));

        let d1 = Arc::clone(&deferred);
        let opener_thread =
            std::thread::spawn(move || d1.ensure_ready().expect_err("shutdown err"));

        {
            let mut flag = entered.0.lock();
            while !*flag {
                flag = entered.1.wait(flag);
            }
        }

        let d2 = Arc::clone(&deferred);
        let shutdown_thread = std::thread::spawn(move || d2.shutdown());

        // Wait until shutdown has set `shutdown_requested` under state lock.
        loop {
            if deferred.state.lock().shutdown_requested {
                break;
            }
            std::thread::yield_now();
        }

        // Release opener -> both opener and shutdown must complete cleanly without deadlock.
        {
            let mut go = release.0.lock();
            *go = true;
            release.1.notify_all();
        }

        let err = opener_thread.join().expect("opener join");
        shutdown_thread.join().expect("shutdown join");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("shut down"), "{err}");
    }

    #[test]
    fn opener_panic_unwinds_safely_without_deadlocking_waiters() {
        let deferred = Arc::new(DeferredInPlaceSandbox::from_test_opener(
            InPlaceSandboxConfig::new(PathBuf::from("test-ws")),
            fake_preflight_status(),
            Box::new(|_| panic!("simulated opener panic")),
        ));

        let d1 = Arc::clone(&deferred);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _ = d1.ensure_ready();
        }));
        assert!(res.is_err());

        let err = deferred
            .ensure_ready()
            .expect_err("post-panic caller must fail closed without deadlocking");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("panicked"), "{err}");
    }
}
