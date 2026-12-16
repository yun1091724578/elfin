//! Rootless Bubblewrap (`/usr/bin/bwrap`) in-place workspace OS sandbox backend for Linux.
//!
//! Zero `unsafe` code and zero raw `.spawn()` calls: process creation is delegated to
//! `corin_process::sandbox::launch_managed(..., &DefaultProcessLauncher, ...)`.
//!
//! Pure argv construction (`build_bwrap_args`) is compiled on all platforms so mount topology and
//! sensitive-path masking order are unit-tested even on Windows/macOS CI.

use super::config::InPlaceSandboxConfig;
use super::policy::{SensitiveTarget, SensitiveTargetKind, WorkspaceGitKind};
use elfin_ir::{SandboxEnforcementLevel, SandboxModeKind, SandboxNetworkMode, SandboxStatusReport};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Pinned Bubblewrap binary path on Linux hosts (never resolved from `PATH`).
pub const BWRAP_BINARY: &str = "/usr/bin/bwrap";

/// In-sandbox mount path for the host egress proxy Unix domain socket under Linux `LoopbackProxy`.
pub const BWRAP_PROXY_SOCKET_MOUNT: &str = "/tmp/elfin-proxy.sock";

/// Declarative launch specification translated into `/usr/bin/bwrap` CLI arguments.
#[derive(Debug, Clone)]
pub struct BwrapLaunchSpec {
    pub workspace_root: PathBuf,
    pub workspace_git: WorkspaceGitKind,
    pub private_tmp: PathBuf,
    pub denied_file_sentinel: PathBuf,
    pub denied_dir_sentinel: PathBuf,
    pub home_dir: Option<PathBuf>,
    pub toolchain_dirs: Vec<PathBuf>,
    pub extra_read_dirs: Vec<PathBuf>,
    pub extra_write_dirs: Vec<PathBuf>,
    pub sensitive_targets: Vec<SensitiveTarget>,
    pub network_mode: SandboxNetworkMode,
    /// Host Unix domain socket path bind-mounted to [`BWRAP_PROXY_SOCKET_MOUNT`] for `LoopbackProxy`.
    pub proxy_unix_socket: Option<PathBuf>,
    /// Host `elfin` binary path invoked as `--internal-proxy-bridge` for `LoopbackProxy`.
    pub proxy_bridge_binary: Option<PathBuf>,
    pub env: Vec<(OsString, OsString)>,
    pub cwd: PathBuf,
    pub program: OsString,
    pub args: Vec<OsString>,
}

/// Build the security-ordered `/usr/bin/bwrap` argument vector for an in-place workspace launch.
///
/// Strict mount precedence order (later mounts override earlier mounts in Linux VFS):
/// 1. Unshare namespaces + `--cap-drop ALL` (prevents `CAP_DAC_OVERRIDE` from bypassing `0o000`);
/// 2. `--unshare-net` for `Disabled` and `LoopbackProxy`;
/// 3. Base system: `--ro-bind / /`, `--proc /proc`, `--dev /dev`, `--bind <private_tmp> /tmp`
///    (and `--bind <proxy_unix_socket> /tmp/elfin-proxy.sock` for `LoopbackProxy`);
/// 4. `--tmpfs $HOME` (default-deny all home secrets: `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.elfin`);
/// 5. Selective `--ro-bind` of discovered `toolchain_dirs` and `extra_read_dirs`;
/// 6. `--bind <workspace> <workspace>` (writable workspace, works even inside `$HOME`);
/// 7. `--ro-bind <proxy_bridge_binary>` (prevents child from overwriting a workspace-local bridge binary);
/// 8. LAST: `--ro-bind <workspace>/.git` (for regular file or dir; never symlinks) + `--ro-bind <0o000 sentinel>`
///    over every scanned sensitive file and directory.
pub fn build_bwrap_args(spec: &BwrapLaunchSpec) -> Vec<OsString> {
    let mut argv: Vec<OsString> = Vec::with_capacity(64);
    let push = |out: &mut Vec<OsString>, s: &str| out.push(OsString::from(s));
    let push_path = |out: &mut Vec<OsString>, p: &Path| out.push(p.as_os_str().to_os_string());

    for flag in [
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup-try",
        "--disable-userns",
        "--cap-drop",
        "ALL",
        "--new-session",
        "--die-with-parent",
    ] {
        push(&mut argv, flag);
    }

    if matches!(
        spec.network_mode,
        SandboxNetworkMode::Disabled | SandboxNetworkMode::LoopbackProxy { .. }
    ) {
        push(&mut argv, "--unshare-net");
    }

    push(&mut argv, "--ro-bind");
    push(&mut argv, "/");
    push(&mut argv, "/");

    push(&mut argv, "--proc");
    push(&mut argv, "/proc");

    push(&mut argv, "--dev");
    push(&mut argv, "/dev");

    push(&mut argv, "--bind");
    push_path(&mut argv, &spec.private_tmp);
    push(&mut argv, "/tmp");

    if matches!(spec.network_mode, SandboxNetworkMode::LoopbackProxy { .. }) {
        if let Some(sock) = &spec.proxy_unix_socket {
            push(&mut argv, "--bind");
            push_path(&mut argv, sock);
            push(&mut argv, BWRAP_PROXY_SOCKET_MOUNT);
        }
    }

    if let Some(home) = &spec.home_dir {
        if home != Path::new("/") && !home.as_os_str().is_empty() {
            push(&mut argv, "--tmpfs");
            push_path(&mut argv, home);
        }
    }

    for dir in spec
        .toolchain_dirs
        .iter()
        .chain(spec.extra_read_dirs.iter())
    {
        if is_bwrap_reserved_mount(dir) || is_home_root(dir, spec.home_dir.as_deref()) {
            continue;
        }
        push(&mut argv, "--ro-bind");
        push_path(&mut argv, dir);
        push_path(&mut argv, dir);
    }

    push(&mut argv, "--bind");
    push_path(&mut argv, &spec.workspace_root);
    push_path(&mut argv, &spec.workspace_root);

    for dir in &spec.extra_write_dirs {
        if is_bwrap_reserved_mount(dir) || is_home_root(dir, spec.home_dir.as_deref()) {
            continue;
        }
        push(&mut argv, "--bind");
        push_path(&mut argv, dir);
        push_path(&mut argv, dir);
    }

    if matches!(spec.network_mode, SandboxNetworkMode::LoopbackProxy { .. }) {
        if let Some(bridge_bin) = &spec.proxy_bridge_binary {
            if !is_standard_ro_system_binary(bridge_bin) {
                push(&mut argv, "--ro-bind");
                push_path(&mut argv, bridge_bin);
                push_path(&mut argv, bridge_bin);
            }
        }
    }

    // Protect `.git` directory OR regular file (worktree/submodule) read-only; NEVER follow symlinks.
    if matches!(
        spec.workspace_git,
        WorkspaceGitKind::Directory | WorkspaceGitKind::File
    ) {
        let git_entry = posix_join(&spec.workspace_root, ".git");
        push(&mut argv, "--ro-bind");
        argv.push(git_entry.clone());
        argv.push(git_entry);
    }

    // Mounted LAST so 0o000 sentinels take highest precedence over the writable workspace bind.
    // Skip escaping/dangling symlinks (`target.escapes_workspace`) because `bwrap --ro-bind`
    // resolves destination symlinks and fails with ENOENT on dangling or `--tmpfs $HOME`-masked
    // targets (while home secrets are already hidden by `--tmpfs $HOME`).
    for target in &spec.sensitive_targets {
        if target.escapes_workspace {
            continue;
        }
        let sentinel = match target.kind {
            SensitiveTargetKind::File => &spec.denied_file_sentinel,
            SensitiveTargetKind::Directory => &spec.denied_dir_sentinel,
        };
        push(&mut argv, "--ro-bind");
        push_path(&mut argv, sentinel);
        push_path(&mut argv, &target.lexical_path);

        if let Some(canon) = &target.canonical_path {
            if canon != &target.lexical_path {
                push(&mut argv, "--ro-bind");
                push_path(&mut argv, sentinel);
                push_path(&mut argv, canon);
            }
        }
    }

    push(&mut argv, "--clearenv");
    for (k, v) in &spec.env {
        push(&mut argv, "--setenv");
        argv.push(k.clone());
        argv.push(v.clone());
    }

    push(&mut argv, "--chdir");
    push_path(&mut argv, &spec.cwd);

    push(&mut argv, "--");
    if matches!(spec.network_mode, SandboxNetworkMode::LoopbackProxy { .. }) {
        if let Some(bridge_bin) = &spec.proxy_bridge_binary {
            push_path(&mut argv, bridge_bin);
            push(&mut argv, "--internal-proxy-bridge");
            push(&mut argv, BWRAP_PROXY_SOCKET_MOUNT);
            push(&mut argv, "--");
        }
    }
    argv.push(spec.program.clone());
    argv.extend(spec.args.iter().cloned());

    argv
}

fn is_standard_ro_system_binary(path: &Path) -> bool {
    path.to_str().is_some_and(|s| {
        s.starts_with("/usr/") || s.starts_with("/bin/") || s.starts_with("/sbin/")
    })
}

fn posix_join(base: &Path, child: &str) -> OsString {
    let mut s = base.as_os_str().to_os_string();
    let needs_sep = base.to_str().is_none_or(|t| !t.ends_with('/'));
    if needs_sep {
        s.push("/");
    }
    s.push(child);
    s
}

fn is_bwrap_reserved_mount(path: &Path) -> bool {
    matches!(path.to_str(), Some("/" | "/proc" | "/dev" | "/tmp"))
}

fn is_home_root(path: &Path, home_dir: Option<&Path>) -> bool {
    home_dir.is_some_and(|home| path == home)
}

/// Build the honest [`SandboxStatusReport`] for the Linux `bwrap` backend.
pub fn status_report_for_config(config: &InPlaceSandboxConfig) -> SandboxStatusReport {
    status_report_for_config_with_scan(config, false)
}

/// Build the honest [`SandboxStatusReport`] for the Linux `bwrap` backend including scan truncation.
pub fn status_report_for_config_with_scan(
    config: &InPlaceSandboxConfig,
    scan_truncated: bool,
) -> SandboxStatusReport {
    let network_isolated = matches!(
        config.network_mode,
        SandboxNetworkMode::Disabled | SandboxNetworkMode::LoopbackProxy { .. }
    );
    let mut gaps = Vec::new();
    let mut enforcement = if network_isolated {
        SandboxEnforcementLevel::Full
    } else {
        gaps.push("network_unrestricted".to_string());
        SandboxEnforcementLevel::Partial
    };
    if scan_truncated {
        gaps.push("sensitive_scan_truncated".to_string());
        enforcement = SandboxEnforcementLevel::Partial;
    }
    SandboxStatusReport {
        mode: SandboxModeKind::InPlaceWorkspace,
        backend: "linux-bwrap".to_string(),
        enforcement,
        network_isolated,
        sensitive_paths_masked: true,
        memory_limit_bytes: config.memory_limit_bytes.map(|n| n as u64),
        max_processes: config.active_process_limit,
        gaps,
    }
}

#[cfg(target_os = "linux")]
mod runtime {
    use super::{
        build_bwrap_args, status_report_for_config_with_scan, BwrapLaunchSpec, BWRAP_BINARY,
    };
    use crate::error::SandboxError;
    use crate::inplace::config::InPlaceSandboxConfig;
    use crate::inplace::policy::{
        apply_host_injected_env, build_filtered_child_env, inspect_workspace_git,
        random_hex_128_unix, resolve_sandbox_cwd_with_extra_writes, validate_workspace_root,
        SensitivePathScanner, ToolchainDiscovery, WorkspaceGitKind,
    };
    use corin::core::sync::RwLock;
    use corin_process::sandbox::{
        launch_managed, DefaultProcessLauncher, SandboxCapabilities, SandboxPolicy,
    };
    use corin_process::{JobLimits, ManagedChild};
    use elfin_fs::{create_private_dir_all, create_unique_private_dir_with_rng, user_home_dir};
    use elfin_ir::{SandboxNetworkMode, SandboxStatusReport};
    use elfin_tools::ShellStdio;
    use std::fs::{self, Permissions};
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    const PREFLIGHT_TIMEOUT: Duration = Duration::from_millis(500);

    #[derive(Debug)]
    pub struct LinuxInPlaceBackend {
        config: InPlaceSandboxConfig,
        canonical_workspace: PathBuf,
        runtime_dir: PathBuf,
        private_tmp: PathBuf,
        denied_file: PathBuf,
        denied_dir: PathBuf,
        home_dir: Option<PathBuf>,
        toolchain_dirs: Vec<PathBuf>,
        sanitized_extra_read_dirs: RwLock<Vec<PathBuf>>,
        sanitized_extra_write_dirs: RwLock<Vec<PathBuf>>,
        scanner: SensitivePathScanner,
        scan_truncated: AtomicBool,
    }

    impl LinuxInPlaceBackend {
        pub fn open(config: InPlaceSandboxConfig) -> Result<Self, SandboxError> {
            config.validate()?;
            if matches!(
                config.network_mode,
                SandboxNetworkMode::LoopbackProxy { .. }
            ) && (config.proxy_unix_socket.is_none() || config.proxy_bridge_binary.is_none())
            {
                return Err(SandboxError::InvalidConfig(
                    "Linux LoopbackProxy requires both proxy_unix_socket and proxy_bridge_binary (fail-closed; never drops --unshare-net)".into(),
                ));
            }
            let canonical_workspace = validate_workspace_root(&config.workspace_root)?;
            if inspect_workspace_git(&canonical_workspace) == WorkspaceGitKind::Symlink {
                return Err(SandboxError::InvalidConfig(
                    "refusing to open sandbox: workspace `.git` is a symlink".into(),
                ));
            }
            preflight_bwrap()?;

            let runtime_dir = create_unique_private_dir_with_rng(
                &std::env::temp_dir(),
                "elfin-sbx-linux",
                random_hex_128_unix,
            )?;
            let private_tmp = runtime_dir.join("tmp");
            let denied_file = runtime_dir.join("denied_file");
            let denied_dir = runtime_dir.join("denied_dir");

            create_private_dir_all(&private_tmp)?;
            create_private_dir_all(&denied_dir)?;
            fs::File::create_new(&denied_file)?;
            fs::set_permissions(&denied_file, Permissions::from_mode(0o000))?;
            fs::set_permissions(&denied_dir, Permissions::from_mode(0o000))?;

            let home_dir = user_home_dir().map(|p| p.canonicalize().unwrap_or(p));
            let toolchain_dirs = ToolchainDiscovery::discover_default(
                &canonical_workspace,
                &[],
                &config.extra_deny_paths,
                false,
            );
            let sanitized_extra_read_dirs = ToolchainDiscovery::sanitize_extra_read_dirs(
                &canonical_workspace,
                &config.extra_read_dirs,
                &config.extra_deny_paths,
                home_dir.as_deref(),
                false,
            );
            let sanitized_extra_write_dirs = ToolchainDiscovery::sanitize_extra_read_dirs(
                &canonical_workspace,
                &config.extra_write_dirs,
                &config.extra_deny_paths,
                home_dir.as_deref(),
                false,
            );
            let scanner = SensitivePathScanner::new(&config.extra_deny_paths);
            let initial_scan = scanner.scan(&canonical_workspace)?;

            Ok(Self {
                config,
                canonical_workspace,
                runtime_dir,
                private_tmp,
                denied_file,
                denied_dir,
                home_dir,
                toolchain_dirs,
                sanitized_extra_read_dirs: RwLock::new(sanitized_extra_read_dirs),
                sanitized_extra_write_dirs: RwLock::new(sanitized_extra_write_dirs),
                scanner,
                scan_truncated: AtomicBool::new(initial_scan.truncated),
            })
        }

        pub fn canonical_workspace(&self) -> &Path {
            &self.canonical_workspace
        }

        pub fn config(&self) -> &InPlaceSandboxConfig {
            &self.config
        }

        pub fn ensure_extra_read_dir(&self, dir: &Path) -> Result<bool, SandboxError> {
            let safe = ToolchainDiscovery::sanitize_extra_read_dirs(
                &self.canonical_workspace,
                &[dir.to_path_buf()],
                &self.config.extra_deny_paths,
                self.home_dir.as_deref(),
                false,
            );
            let Some(canon) = safe.into_iter().next() else {
                return Ok(false);
            };
            let mut guard = self.sanitized_extra_read_dirs.write();
            if !guard.iter().any(|existing| existing == &canon) {
                guard.push(canon);
                return Ok(true);
            }
            Ok(false)
        }

        pub fn ensure_extra_write_dir(&self, dir: &Path) -> Result<bool, SandboxError> {
            let safe = ToolchainDiscovery::sanitize_extra_read_dirs(
                &self.canonical_workspace,
                &[dir.to_path_buf()],
                &self.config.extra_deny_paths,
                self.home_dir.as_deref(),
                false,
            );
            let Some(canon) = safe.into_iter().next() else {
                return Ok(false);
            };
            let mut guard = self.sanitized_extra_write_dirs.write();
            if !guard.iter().any(|existing| existing == &canon) {
                guard.push(canon);
                return Ok(true);
            }
            Ok(false)
        }

        pub fn status_report(&self) -> SandboxStatusReport {
            status_report_for_config_with_scan(
                &self.config,
                self.scan_truncated.load(Ordering::Relaxed),
            )
        }

        pub fn supported_capabilities(&self, policy: &SandboxPolicy) -> SandboxCapabilities {
            let network_isolated = matches!(
                self.config.network_mode,
                SandboxNetworkMode::Disabled | SandboxNetworkMode::LoopbackProxy { .. }
            );
            SandboxCapabilities {
                env_filtered: true,
                process_tree_isolated: true,
                resource_limits_applied: false,
                no_new_privs: true,
                ui_isolated: false,
                network_isolated: network_isolated || !policy.deny_network,
                fs_isolated: true,
            }
        }

        pub fn launch_child(
            &self,
            cmd: &Command,
            stdio: Option<ShellStdio>,
            policy: &SandboxPolicy,
            _limits: JobLimits,
        ) -> io::Result<(ManagedChild, SandboxCapabilities)> {
            let caps = self.supported_capabilities(policy);
            policy
                .validate_against(caps)
                .map_err(|e| io::Error::new(io::ErrorKind::Unsupported, e))?;

            let workspace_git = inspect_workspace_git(&self.canonical_workspace);
            if workspace_git == WorkspaceGitKind::Symlink {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing to launch sandbox: workspace `.git` is a symlink",
                ));
            }

            let extra_write_dirs = self.sanitized_extra_write_dirs.read().clone();
            let cwd = resolve_sandbox_cwd_with_extra_writes(
                cmd,
                &self.canonical_workspace,
                &extra_write_dirs,
            )?;
            let scan = self.scanner.scan(&self.canonical_workspace)?;
            self.scan_truncated.store(scan.truncated, Ordering::Relaxed);
            let mut env = build_filtered_child_env(cmd, Path::new("/tmp"));
            apply_host_injected_env(&mut env, &self.config.proxy_env_vars);

            if matches!(
                self.config.network_mode,
                SandboxNetworkMode::LoopbackProxy { .. }
            ) && (self.config.proxy_unix_socket.is_none()
                || self.config.proxy_bridge_binary.is_none())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Linux LoopbackProxy requires proxy_unix_socket and proxy_bridge_binary",
                ));
            }

            let extra_read_dirs = self.sanitized_extra_read_dirs.read().clone();
            let spec = BwrapLaunchSpec {
                workspace_root: self.canonical_workspace.clone(),
                workspace_git,
                private_tmp: self.private_tmp.clone(),
                denied_file_sentinel: self.denied_file.clone(),
                denied_dir_sentinel: self.denied_dir.clone(),
                home_dir: self.home_dir.clone(),
                toolchain_dirs: self.toolchain_dirs.clone(),
                extra_read_dirs,
                extra_write_dirs,
                sensitive_targets: scan.targets,
                network_mode: self.config.network_mode.clone(),
                proxy_unix_socket: self.config.proxy_unix_socket.clone(),
                proxy_bridge_binary: self.config.proxy_bridge_binary.clone(),
                env,
                cwd,
                program: cmd.get_program().to_os_string(),
                args: cmd.get_args().map(|a| a.to_os_string()).collect(),
            };

            let mut wrapper = Command::new(BWRAP_BINARY);
            wrapper
                .env_clear()
                .current_dir("/")
                .args(build_bwrap_args(&spec));
            match stdio {
                Some(s) => {
                    match s.stdin {
                        Some(f) => {
                            wrapper.stdin(Stdio::from(f));
                        }
                        None => {
                            wrapper.stdin(Stdio::null());
                        }
                    }
                    wrapper
                        .stdout(Stdio::from(s.stdout))
                        .stderr(Stdio::from(s.stderr));
                }
                None => {
                    wrapper
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                }
            }

            let wrapper_policy = SandboxPolicy::default().with_deny_privilege_escalation(true);
            let (child, _) = launch_managed(
                &mut wrapper,
                &DefaultProcessLauncher,
                &wrapper_policy,
                JobLimits::default(),
            )?;
            Ok((child, caps))
        }
    }

    impl Drop for LinuxInPlaceBackend {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.denied_file, Permissions::from_mode(0o600));
            let _ = fs::set_permissions(&self.denied_dir, Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.runtime_dir);
        }
    }

    fn preflight_bwrap() -> Result<(), SandboxError> {
        if !Path::new(BWRAP_BINARY).is_file() {
            return Err(SandboxError::UnsupportedHost(
                "Linux in-place OS sandbox requires `/usr/bin/bwrap` (install bubblewrap or pass `--sandbox-mode off`)".into(),
            ));
        }
        let mut probe = Command::new(BWRAP_BINARY);
        probe
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .args([
                "--unshare-user",
                "--unshare-net",
                "--cap-drop",
                "ALL",
                "--ro-bind",
                "/",
                "/",
                "/bin/true",
            ]);
        let (mut child, _) = launch_managed(
            &mut probe,
            &DefaultProcessLauncher,
            &SandboxPolicy::default(),
            JobLimits::default(),
        )
        .map_err(|e| {
            SandboxError::UnsupportedHost(format!(
                "failed to start `/usr/bin/bwrap` preflight probe: {e} (check bubblewrap installation or pass `--sandbox-mode off`)"
            ))
        })?;

        let deadline = Instant::now() + PREFLIGHT_TIMEOUT;
        loop {
            if let Some(status) = child.try_wait()? {
                if status.success() {
                    return Ok(());
                }
                return Err(SandboxError::UnsupportedHost(format!(
                    "`/usr/bin/bwrap` rootless user-namespace preflight failed ({status}); check `kernel.apparmor_restrict_unprivileged_userns` / WSL1 restrictions or pass `--sandbox-mode off`"
                )));
            }
            if Instant::now() >= deadline {
                child.terminate_and_reap();
                return Err(SandboxError::UnsupportedHost(
                    "`/usr/bin/bwrap` preflight probe timed out after 500ms (pass `--sandbox-mode off` if user namespaces are unavailable)".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(target_os = "linux")]
pub use runtime::LinuxInPlaceBackend;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(network_mode: SandboxNetworkMode) -> BwrapLaunchSpec {
        BwrapLaunchSpec {
            workspace_root: PathBuf::from("/home/dev/repo"),
            workspace_git: WorkspaceGitKind::Directory,
            private_tmp: PathBuf::from("/tmp/elfin-sbx-1/tmp"),
            denied_file_sentinel: PathBuf::from("/tmp/elfin-sbx-1/denied_file"),
            denied_dir_sentinel: PathBuf::from("/tmp/elfin-sbx-1/denied_dir"),
            home_dir: Some(PathBuf::from("/home/dev")),
            toolchain_dirs: vec![PathBuf::from("/home/dev/.cargo/bin")],
            extra_read_dirs: vec![PathBuf::from("/opt/sdk")],
            extra_write_dirs: Vec::new(),
            sensitive_targets: vec![
                SensitiveTarget {
                    lexical_path: PathBuf::from("/home/dev/repo/.env"),
                    canonical_path: Some(PathBuf::from("/home/dev/repo/.env")),
                    kind: SensitiveTargetKind::File,
                    escapes_workspace: false,
                },
                SensitiveTarget {
                    lexical_path: PathBuf::from("/home/dev/repo/.git/hooks"),
                    canonical_path: Some(PathBuf::from("/home/dev/repo/.git/hooks")),
                    kind: SensitiveTargetKind::Directory,
                    escapes_workspace: false,
                },
            ],
            network_mode,
            proxy_unix_socket: None,
            proxy_bridge_binary: None,
            env: vec![(OsString::from("TMPDIR"), OsString::from("/tmp"))],
            cwd: PathBuf::from("/home/dev/repo"),
            program: OsString::from("python3"),
            args: vec![OsString::from("-c"), OsString::from("print(1)")],
        }
    }

    #[test]
    fn bwrap_argv_enforces_security_mount_precedence_and_cap_drop_all() {
        let argv: Vec<String> = build_bwrap_args(&sample_spec(SandboxNetworkMode::Disabled))
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();

        let cap_drop_pos = argv.iter().position(|a| a == "--cap-drop").unwrap();
        assert_eq!(argv[cap_drop_pos + 1], "ALL");
        assert!(argv.contains(&"--unshare-net".to_string()));
        assert!(argv.contains(&"--disable-userns".to_string()));

        let tmpfs_home_pos = argv.iter().position(|a| a == "--tmpfs").unwrap();
        assert_eq!(argv[tmpfs_home_pos + 1], "/home/dev");

        let extra_ro_pos = argv
            .windows(3)
            .position(|w| w == ["--ro-bind", "/opt/sdk", "/opt/sdk"])
            .unwrap();
        let ws_bind_pos = argv
            .windows(3)
            .position(|w| w == ["--bind", "/home/dev/repo", "/home/dev/repo"])
            .unwrap();
        let git_ro_pos = argv
            .windows(3)
            .position(|w| w == ["--ro-bind", "/home/dev/repo/.git", "/home/dev/repo/.git"])
            .unwrap();
        let env_mask_pos = argv
            .windows(3)
            .position(|w| {
                w == [
                    "--ro-bind",
                    "/tmp/elfin-sbx-1/denied_file",
                    "/home/dev/repo/.env",
                ]
            })
            .unwrap();
        let hooks_mask_pos = argv
            .windows(3)
            .position(|w| {
                w == [
                    "--ro-bind",
                    "/tmp/elfin-sbx-1/denied_dir",
                    "/home/dev/repo/.git/hooks",
                ]
            })
            .unwrap();

        assert!(tmpfs_home_pos < extra_ro_pos);
        assert!(extra_ro_pos < ws_bind_pos);
        assert!(ws_bind_pos < git_ro_pos);
        assert!(git_ro_pos < env_mask_pos);
        assert!(env_mask_pos < hooks_mask_pos);
    }

    #[test]
    fn bwrap_protects_regular_git_file_refuses_git_symlink_and_reports_truncation() {
        let mut file_git = sample_spec(SandboxNetworkMode::Disabled);
        file_git.workspace_git = WorkspaceGitKind::File;
        let argv_file: Vec<String> = build_bwrap_args(&file_git)
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert!(argv_file
            .windows(3)
            .any(|w| w == ["--ro-bind", "/home/dev/repo/.git", "/home/dev/repo/.git"]));

        let mut link_git = sample_spec(SandboxNetworkMode::Disabled);
        link_git.workspace_git = WorkspaceGitKind::Symlink;
        let argv_link: Vec<String> = build_bwrap_args(&link_git)
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert!(!argv_link
            .windows(3)
            .any(|w| w == ["--ro-bind", "/home/dev/repo/.git", "/home/dev/repo/.git"]));

        let cfg = InPlaceSandboxConfig::new(PathBuf::from("/home/dev/repo"));
        let trunc = status_report_for_config_with_scan(&cfg, true);
        assert_eq!(trunc.enforcement, SandboxEnforcementLevel::Partial);
        assert!(trunc.gaps.contains(&"sensitive_scan_truncated".to_string()));
    }

    #[test]
    fn bwrap_argv_omits_unshare_net_only_for_host_unrestricted_and_reports_partial() {
        let argv: Vec<String> =
            build_bwrap_args(&sample_spec(SandboxNetworkMode::HostUnrestricted))
                .into_iter()
                .map(|s| s.to_string_lossy().into_owned())
                .collect();
        assert!(!argv.contains(&"--unshare-net".to_string()));

        let cfg = InPlaceSandboxConfig::new(PathBuf::from("/home/dev/repo"))
            .with_network_mode(SandboxNetworkMode::HostUnrestricted);
        let report = status_report_for_config(&cfg);
        assert_eq!(report.backend, "linux-bwrap");
        assert_eq!(report.enforcement, SandboxEnforcementLevel::Partial);
        assert!(!report.network_isolated);
        assert_eq!(report.gaps, vec!["network_unrestricted".to_string()]);
    }

    #[test]
    fn bwrap_argv_skips_home_root_extra_read_and_escaping_symlink_targets() {
        let mut spec = sample_spec(SandboxNetworkMode::Disabled);
        spec.extra_read_dirs.push(PathBuf::from("/home/dev"));
        spec.extra_read_dirs.push(PathBuf::from("/"));
        spec.sensitive_targets.push(SensitiveTarget {
            lexical_path: PathBuf::from("/home/dev/repo/.env.dangling"),
            canonical_path: None,
            kind: SensitiveTargetKind::File,
            escapes_workspace: true,
        });
        let argv: Vec<String> = build_bwrap_args(&spec)
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert!(
            !argv
                .windows(3)
                .any(|w| w == ["--ro-bind", "/home/dev", "/home/dev"]),
            "must never re-expose $HOME via --ro-bind after --tmpfs $HOME: {argv:?}"
        );
        assert!(
            !argv.iter().any(|a| a.ends_with(".env.dangling")),
            "must skip escaping/dangling symlinks in bwrap --ro-bind: {argv:?}"
        );
    }

    #[test]
    fn bwrap_argv_loopback_proxy_keeps_unshare_net_mounts_uds_and_wraps_bridge() {
        let mut spec = sample_spec(SandboxNetworkMode::LoopbackProxy {
            listen_addr: "127.0.0.1:41234".into(),
        });
        spec.proxy_unix_socket = Some(PathBuf::from("/tmp/elfin-proxy-1/proxy.sock"));
        spec.proxy_bridge_binary = Some(PathBuf::from("/home/dev/.cargo/bin/elfin"));
        spec.env.push((
            OsString::from("HTTP_PROXY"),
            OsString::from("http://127.0.0.1:41234"),
        ));
        spec.env.push((
            OsString::from("ELFIN_BROKER_TOKEN_GITHUB"),
            OsString::from("elfin_broker_0123456789abcdef0123456789abcdef"),
        ));

        let argv: Vec<String> = build_bwrap_args(&spec)
            .into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();

        assert!(argv.contains(&"--unshare-net".to_string()), "{argv:?}");
        assert!(
            argv.windows(3).any(|w| {
                w == [
                    "--bind",
                    "/tmp/elfin-proxy-1/proxy.sock",
                    "/tmp/elfin-proxy.sock",
                ]
            }),
            "must bind host proxy.sock into /tmp/elfin-proxy.sock: {argv:?}"
        );
        let tmpfs_home = argv.iter().position(|a| a == "--tmpfs").unwrap();
        let ws_bind = argv
            .windows(3)
            .position(|w| w == ["--bind", "/home/dev/repo", "/home/dev/repo"])
            .unwrap();
        let bridge_ro = argv
            .windows(3)
            .position(|w| {
                w == [
                    "--ro-bind",
                    "/home/dev/.cargo/bin/elfin",
                    "/home/dev/.cargo/bin/elfin",
                ]
            })
            .unwrap();
        let git_ro = argv
            .windows(3)
            .position(|w| w == ["--ro-bind", "/home/dev/repo/.git", "/home/dev/repo/.git"])
            .unwrap();
        assert!(
            tmpfs_home < ws_bind && ws_bind < bridge_ro && bridge_ro < git_ro,
            "bridge binary must be ro-bound AFTER --bind <workspace> and BEFORE .git/sensitive masks: {argv:?}"
        );
        assert!(
            argv.windows(7).any(|w| {
                w == [
                    "--",
                    "/home/dev/.cargo/bin/elfin",
                    "--internal-proxy-bridge",
                    "/tmp/elfin-proxy.sock",
                    "--",
                    "python3",
                    "-c",
                ]
            }),
            "child command must be wrapped with --internal-proxy-bridge: {argv:?}"
        );

        let cfg = InPlaceSandboxConfig::new(PathBuf::from("/home/dev/repo")).with_network_mode(
            SandboxNetworkMode::LoopbackProxy {
                listen_addr: "127.0.0.1:41234".into(),
            },
        );
        let report = status_report_for_config(&cfg);
        assert_eq!(report.enforcement, SandboxEnforcementLevel::Full);
        assert!(report.network_isolated);
        assert!(report.gaps.is_empty());
    }
}
