//! macOS Seatbelt (`/usr/bin/sandbox-exec`) in-place workspace OS sandbox backend.
//!
//! Zero `unsafe` code and zero raw `.spawn()` calls: process creation is delegated to
//! `corin_process::sandbox::launch_managed(..., &DefaultProcessLauncher, ...)`.
//!
//! SBPL profile generation (`render_sbpl_profile`) is compiled and unit-tested on all platforms so
//! macOS policy regressions are caught even on Windows/Linux CI.

use super::config::{parse_loopback_listen_addr, InPlaceSandboxConfig};
use super::policy::{
    SensitiveTarget, SensitiveTargetKind, WorkspaceGitKind, HOME_SECRET_FILES, HOME_SECRET_SUBDIRS,
};
use elfin_ir::{SandboxEnforcementLevel, SandboxModeKind, SandboxNetworkMode, SandboxStatusReport};
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

/// Pinned macOS Seatbelt binary path (never resolved from `PATH`).
pub const SANDBOX_EXEC_BINARY: &str = "/usr/bin/sandbox-exec";

/// Built-in SBPL POSIX-ERE sensitive path regexes blocking sensitive files/dirs regardless of
/// directory renames (`mv sub sub2` cannot evade pattern-based SBPL denies).
const BUILTIN_SBPL_DENY_REGEXES: &[&str] = &[
    r"/\.[Ee][Nn][Vv](/.*)?$",
    r"/\.[Ss][Ss][Hh](/.*)?$",
    r"/\.[Aa][Ww][Ss](/.*)?$",
    r"/\.[Gg][Nn][Uu][Pp][Gg](/.*)?$",
    r"/\.[Nn][Ee][Tt][Rr][Cc](/.*)?$",
    r"/\.[Gg][Ii][Tt]/[Hh][Oo][Oo][Kk][Ss](/.*)?$",
    r"/\.[Gg][Ii][Tt]/[Cc][Oo][Nn][Ff][Ii][Gg](/.*)?$",
    r"/\.[Cc][Aa][Rr][Gg][Oo]/[Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss](/.*)?$",
    r"/\.[Cc][Aa][Rr][Gg][Oo]/[Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]\.[Tt][Oo][Mm][Ll](/.*)?$",
    r"/\.[Pp][Oo][Ee][Tt][Rr][Yy]/[Aa][Uu][Tt][Hh]\.[Tt][Oo][Mm][Ll](/.*)?$",
];

/// Declarative specification compiled into an SBPL `(version 1)` profile.
#[derive(Debug, Clone)]
pub struct SeatbeltPolicySpec {
    pub workspace_root: PathBuf,
    pub workspace_git: WorkspaceGitKind,
    pub private_tmp: PathBuf,
    pub home_dir: Option<PathBuf>,
    pub toolchain_dirs: Vec<PathBuf>,
    pub extra_read_dirs: Vec<PathBuf>,
    pub extra_write_dirs: Vec<PathBuf>,
    pub sensitive_targets: Vec<SensitiveTarget>,
    pub network_mode: SandboxNetworkMode,
}

fn posix_join_str(base: &Path, child: &str) -> io::Result<String> {
    let raw = base.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("non-UTF-8 path in SBPL policy: {}", base.display()),
        )
    })?;
    let trimmed = raw.trim_end_matches('/');
    let joined = format!("{trimmed}/{child}");
    sbpl_escape_str(&joined)
}

fn sbpl_escape_str(raw: &str) -> io::Result<String> {
    if raw.chars().any(|c| c == '\0' || c == '\r' || c == '\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "control character in SBPL path",
        ));
    }
    Ok(raw.replace('\\', "\\\\").replace('"', "\\\""))
}

fn sbpl_escape_path(path: &Path) -> io::Result<String> {
    let raw = path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("non-UTF-8 path in SBPL policy: {}", path.display()),
        )
    })?;
    sbpl_escape_str(raw)
}

/// Render a complete macOS Seatbelt SBPL policy string.
///
/// In SBPL, explicit `(deny ...)` rules emitted **last** take precedence over earlier `(allow ...)`
/// rules, so all home-secret and workspace-secret denies are emitted at the end of the profile.
pub fn render_sbpl_profile(spec: &SeatbeltPolicySpec) -> io::Result<String> {
    let ws = sbpl_escape_path(&spec.workspace_root)?;
    let tmp = sbpl_escape_path(&spec.private_tmp)?;

    let mut out = String::with_capacity(2048);
    out.push_str("(version 1)\n");
    out.push_str("(deny default)\n");
    out.push_str("(allow process-exec* process-fork)\n");
    out.push_str("(allow signal (target same-sandbox))\n");
    out.push_str("(allow sysctl-read)\n");
    out.push_str("(allow mach-lookup\n");
    for svc in [
        "com.apple.SecurityServer",
        "com.apple.SystemConfiguration.configd",
        "com.apple.system.logger",
        "com.apple.system.notification_center",
        "com.apple.CoreServices.coreservicesd",
        "com.apple.distributed_notifications@Uv3",
    ] {
        out.push_str(&format!("  (global-name \"{svc}\")\n"));
    }
    out.push_str(")\n");

    // Read-only OS & toolchain baseline.
    out.push_str("(allow file-read-metadata)\n");
    // dyld needs the root vnode itself during exec. Never use subpath here.
    out.push_str("(allow file-read-data (literal \"/\"))\n");
    out.push_str("(allow file-read*\n");
    for sys in [
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library",
        "/opt/homebrew",
        "/usr/local",
        "/Applications/Xcode.app",
        "/private/etc",
        "/dev",
    ] {
        out.push_str(&format!("  (subpath \"{sys}\")\n"));
    }
    out.push_str(&format!("  (subpath \"{ws}\")\n"));
    out.push_str(&format!("  (subpath \"{tmp}\")\n"));
    for dir in spec
        .toolchain_dirs
        .iter()
        .chain(spec.extra_read_dirs.iter())
        .chain(spec.extra_write_dirs.iter())
    {
        if dir == Path::new("/") || spec.home_dir.as_deref().is_some_and(|home| dir == home) {
            continue;
        }
        let escaped = sbpl_escape_path(dir)?;
        out.push_str(&format!("  (subpath \"{escaped}\")\n"));
    }
    out.push_str(")\n");

    // Writes strictly confined to workspace + explicit extra_write_dirs + private temp + null devices.
    out.push_str("(deny file-write*)\n");
    out.push_str(&format!(
        "(allow file-write*\n  (subpath \"{ws}\")\n  (subpath \"{tmp}\")\n  (literal \"/dev/null\")\n  (literal \"/dev/zero\")\n"
    ));
    for dir in &spec.extra_write_dirs {
        if dir == Path::new("/") || spec.home_dir.as_deref().is_some_and(|home| dir == home) {
            continue;
        }
        let escaped = sbpl_escape_path(dir)?;
        out.push_str(&format!("  (subpath \"{escaped}\")\n"));
    }
    out.push_str(")\n");

    // Anti-bypass: prevent hardlink / APFS clone aliasing of sensitive files.
    out.push_str("(deny file-link file-clone)\n");

    match spec.workspace_git {
        WorkspaceGitKind::Directory => {
            let git = posix_join_str(&spec.workspace_root, ".git")?;
            out.push_str(&format!("(deny file-write* (subpath \"{git}\"))\n"));
        }
        WorkspaceGitKind::File => {
            let git = posix_join_str(&spec.workspace_root, ".git")?;
            out.push_str(&format!("(deny file-write* (literal \"{git}\"))\n"));
        }
        WorkspaceGitKind::Symlink => {
            let git = posix_join_str(&spec.workspace_root, ".git")?;
            out.push_str(&format!(
                "(deny file-read* file-write* (literal \"{git}\"))\n"
            ));
        }
        WorkspaceGitKind::Absent => {}
    }

    match &spec.network_mode {
        SandboxNetworkMode::Disabled => out.push_str("(deny network*)\n"),
        SandboxNetworkMode::HostUnrestricted => out.push_str("(allow network*)\n"),
        SandboxNetworkMode::LoopbackProxy { listen_addr } => {
            let addr = parse_loopback_listen_addr(listen_addr)?;
            out.push_str("(deny network*)\n");
            out.push_str(&format!(
                "(allow network-outbound (remote ip \"localhost:{}\"))\n",
                addr.port()
            ));
        }
    }

    // Emitted LAST so explicit denies override workspace/toolchain/system allows.
    if let Some(home) = &spec.home_dir {
        for rel in HOME_SECRET_SUBDIRS {
            let escaped = posix_join_str(home, rel)?;
            out.push_str(&format!(
                "(deny file-read* file-write* (subpath \"{escaped}\"))\n"
            ));
        }
        for rel in HOME_SECRET_FILES {
            let escaped = posix_join_str(home, rel)?;
            out.push_str(&format!(
                "(deny file-read* file-write* (literal \"{escaped}\"))\n"
            ));
        }
    }

    // Pattern-based built-in sensitive path denies (defeats ancestor-directory `mv`/`rename`
    // evasion even for newly created or relocated subtrees, while exempting safe `.env` templates).
    for pattern in BUILTIN_SBPL_DENY_REGEXES {
        let escaped = sbpl_escape_str(pattern)?;
        out.push_str(&format!(
            "(deny file-read* file-write* (regex \"{escaped}\"))\n"
        ));
    }
    let env_wildcard = sbpl_escape_str(r"/\.[Ee][Nn][Vv]\.[^/]+(/.*)?$")?;
    let safe_env_tpl = sbpl_escape_str(
        r"/\.[Ee][Nn][Vv]\.([Ee][Xx][Aa][Mm][Pp][Ll][Ee]|[Ss][Aa][Mm][Pp][Ll][Ee]|[Tt][Ee][Mm][Pp][Ll][Aa][Tt][Ee])$",
    )?;
    out.push_str(&format!(
        "(deny file-read* file-write* (require-all (regex \"{env_wildcard}\") (require-not (regex \"{safe_env_tpl}\"))))\n"
    ));

    // Lock every ancestor directory strictly between `workspace_root` and each scanned sensitive
    // target against unlink/rename (`mv sub sub2` cannot evade literal/subpath denies on custom
    // `extra_deny_paths` or scanned targets).
    let mut locked_ancestors: BTreeSet<PathBuf> = BTreeSet::new();
    for target in &spec.sensitive_targets {
        collect_strict_ancestors_within_workspace(
            &spec.workspace_root,
            &target.lexical_path,
            &mut locked_ancestors,
        );
        if let Some(canon) = &target.canonical_path {
            collect_strict_ancestors_within_workspace(
                &spec.workspace_root,
                canon,
                &mut locked_ancestors,
            );
        }
    }
    for ancestor in &locked_ancestors {
        let esc = sbpl_escape_path(ancestor)?;
        out.push_str(&format!("(deny file-write-unlink (literal \"{esc}\"))\n"));
    }

    for target in &spec.sensitive_targets {
        let pred = match target.kind {
            SensitiveTargetKind::File => "literal",
            SensitiveTargetKind::Directory => "subpath",
        };
        let lex = sbpl_escape_path(&target.lexical_path)?;
        out.push_str(&format!(
            "(deny file-read* file-write* ({pred} \"{lex}\"))\n"
        ));
        if let Some(canon) = &target.canonical_path {
            if canon != &target.lexical_path {
                let can = sbpl_escape_path(canon)?;
                out.push_str(&format!(
                    "(deny file-read* file-write* ({pred} \"{can}\"))\n"
                ));
            }
        }
    }

    Ok(out)
}

fn collect_strict_ancestors_within_workspace(
    workspace_root: &Path,
    target: &Path,
    out: &mut BTreeSet<PathBuf>,
) {
    let mut current = target.parent();
    while let Some(dir) = current {
        if dir == workspace_root || !dir.starts_with(workspace_root) {
            break;
        }
        out.insert(dir.to_path_buf());
        current = dir.parent();
    }
}

/// Build the honest [`SandboxStatusReport`] for the macOS Seatbelt backend.
pub fn status_report_for_config(config: &InPlaceSandboxConfig) -> SandboxStatusReport {
    status_report_for_config_with_scan(config, false)
}

/// Build the honest [`SandboxStatusReport`] for the macOS Seatbelt backend including scan truncation.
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
        backend: "macos-seatbelt".to_string(),
        enforcement,
        network_isolated,
        sensitive_paths_masked: true,
        memory_limit_bytes: config.memory_limit_bytes.map(|n| n as u64),
        max_processes: config.active_process_limit,
        gaps,
    }
}

#[cfg(target_os = "macos")]
mod runtime {
    use super::{
        render_sbpl_profile, status_report_for_config_with_scan, SeatbeltPolicySpec,
        SANDBOX_EXEC_BINARY,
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
    use elfin_fs::{create_unique_private_dir_with_rng, user_home_dir};
    use elfin_ir::{SandboxNetworkMode, SandboxStatusReport};
    use elfin_tools::ShellStdio;
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    const PREFLIGHT_TIMEOUT: Duration = Duration::from_millis(500);

    #[derive(Debug)]
    pub struct MacosInPlaceBackend {
        config: InPlaceSandboxConfig,
        canonical_workspace: PathBuf,
        private_tmp: PathBuf,
        home_dir: Option<PathBuf>,
        toolchain_dirs: Vec<PathBuf>,
        sanitized_extra_read_dirs: RwLock<Vec<PathBuf>>,
        sanitized_extra_write_dirs: RwLock<Vec<PathBuf>>,
        scanner: SensitivePathScanner,
        scan_truncated: AtomicBool,
    }

    impl MacosInPlaceBackend {
        pub fn open(config: InPlaceSandboxConfig) -> Result<Self, SandboxError> {
            config.validate()?;
            let canonical_workspace = validate_workspace_root(&config.workspace_root)?;
            if inspect_workspace_git(&canonical_workspace) == WorkspaceGitKind::Symlink {
                return Err(SandboxError::InvalidConfig(
                    "refusing to open sandbox: workspace `.git` is a symlink".into(),
                ));
            }
            preflight_seatbelt()?;

            let raw_tmp = create_unique_private_dir_with_rng(
                &std::env::temp_dir(),
                "elfin-sbx-macos",
                random_hex_128_unix,
            )?;
            let private_tmp = raw_tmp.canonicalize()?;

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
                private_tmp,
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
                no_new_privs: false,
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
            let mut env = build_filtered_child_env(cmd, &self.private_tmp);
            apply_host_injected_env(&mut env, &self.config.proxy_env_vars);

            let extra_read_dirs = self.sanitized_extra_read_dirs.read().clone();
            let profile = render_sbpl_profile(&SeatbeltPolicySpec {
                workspace_root: self.canonical_workspace.clone(),
                workspace_git,
                private_tmp: self.private_tmp.clone(),
                home_dir: self.home_dir.clone(),
                toolchain_dirs: self.toolchain_dirs.clone(),
                extra_read_dirs,
                extra_write_dirs,
                sensitive_targets: scan.targets,
                network_mode: self.config.network_mode.clone(),
            })?;

            let mut wrapper = Command::new(SANDBOX_EXEC_BINARY);
            wrapper
                .env_clear()
                .current_dir(&cwd)
                .arg("-p")
                .arg(&profile)
                .arg("--")
                .arg(cmd.get_program())
                .args(cmd.get_args());
            for (k, v) in env {
                wrapper.env(k, v);
            }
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

            let (child, _) = launch_managed(
                &mut wrapper,
                &DefaultProcessLauncher,
                &SandboxPolicy::default(),
                JobLimits::default(),
            )?;
            Ok((child, caps))
        }
    }

    impl Drop for MacosInPlaceBackend {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.private_tmp);
        }
    }

    fn preflight_seatbelt() -> Result<(), SandboxError> {
        if !Path::new(SANDBOX_EXEC_BINARY).is_file() {
            return Err(SandboxError::UnsupportedHost(
                "macOS in-place OS sandbox requires `/usr/bin/sandbox-exec` (pass `--sandbox-mode off` if unavailable)".into(),
            ));
        }
        let mut probe = Command::new(SANDBOX_EXEC_BINARY);
        probe
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .args(["-p", "(version 1)(allow default)", "/usr/bin/true"]);
        let (mut child, _) = launch_managed(
            &mut probe,
            &DefaultProcessLauncher,
            &SandboxPolicy::default(),
            JobLimits::default(),
        )?;

        let deadline = Instant::now() + PREFLIGHT_TIMEOUT;
        loop {
            if let Some(status) = child.try_wait()? {
                if status.success() {
                    return Ok(());
                }
                return Err(SandboxError::UnsupportedHost(format!(
                    "`/usr/bin/sandbox-exec` preflight failed ({status}); pass `--sandbox-mode off` if Seatbelt is unavailable"
                )));
            }
            if Instant::now() >= deadline {
                child.terminate_and_reap();
                return Err(SandboxError::UnsupportedHost(
                    "`/usr/bin/sandbox-exec` preflight probe timed out after 500ms".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

#[cfg(target_os = "macos")]
pub use runtime::MacosInPlaceBackend;

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(network_mode: SandboxNetworkMode) -> SeatbeltPolicySpec {
        SeatbeltPolicySpec {
            workspace_root: PathBuf::from("/Users/dev/project"),
            workspace_git: WorkspaceGitKind::Directory,
            private_tmp: PathBuf::from("/private/tmp/elfin-sbx-1"),
            home_dir: Some(PathBuf::from("/Users/dev")),
            toolchain_dirs: vec![PathBuf::from("/Users/dev/.cargo/bin")],
            extra_read_dirs: vec![PathBuf::from("/opt/extra")],
            extra_write_dirs: Vec::new(),
            sensitive_targets: vec![
                SensitiveTarget {
                    lexical_path: PathBuf::from("/Users/dev/project/.env"),
                    canonical_path: Some(PathBuf::from("/Users/dev/project/.env")),
                    kind: SensitiveTargetKind::File,
                    escapes_workspace: false,
                },
                SensitiveTarget {
                    lexical_path: PathBuf::from("/Users/dev/project/.env.link"),
                    canonical_path: Some(PathBuf::from("/Users/dev/project/secrets/real.env")),
                    kind: SensitiveTargetKind::File,
                    escapes_workspace: false,
                },
                SensitiveTarget {
                    lexical_path: PathBuf::from("/Users/dev/project/nested/sub/custom.secret"),
                    canonical_path: Some(PathBuf::from(
                        "/Users/dev/project/nested/sub/custom.secret",
                    )),
                    kind: SensitiveTargetKind::File,
                    escapes_workspace: false,
                },
                SensitiveTarget {
                    lexical_path: PathBuf::from("/Users/dev/project/.git/hooks"),
                    canonical_path: Some(PathBuf::from("/Users/dev/project/.git/hooks")),
                    kind: SensitiveTargetKind::Directory,
                    escapes_workspace: false,
                },
            ],
            network_mode,
        }
    }

    #[test]
    fn sbpl_profile_emits_deny_default_anti_link_git_ro_and_trailing_secret_denies() {
        let sbpl = render_sbpl_profile(&sample_spec(SandboxNetworkMode::Disabled)).unwrap();

        assert!(sbpl.starts_with("(version 1)\n(deny default)\n"), "{sbpl}");
        assert!(sbpl.contains("(deny file-link file-clone)"), "{sbpl}");
        assert!(
            sbpl.contains("(deny file-write* (subpath \"/Users/dev/project/.git\"))"),
            "{sbpl}"
        );
        assert!(sbpl.contains("(deny network*)"), "{sbpl}");

        assert!(sbpl.contains(r#"(allow file-read-data (literal "/"))"#));
        assert!(!sbpl.contains(r#"(subpath "/")"#));
        let allow_ws_write = sbpl.find("(allow file-write*").unwrap();
        let deny_ssh = sbpl
            .find("(deny file-read* file-write* (subpath \"/Users/dev/.ssh\"))")
            .unwrap();
        let deny_env = sbpl
            .find("(deny file-read* file-write* (literal \"/Users/dev/project/.env\"))")
            .unwrap();
        let deny_env_canon = sbpl
            .find("(deny file-read* file-write* (literal \"/Users/dev/project/secrets/real.env\"))")
            .unwrap();
        let deny_hooks = sbpl
            .find("(deny file-read* file-write* (subpath \"/Users/dev/project/.git/hooks\"))")
            .unwrap();

        assert!(allow_ws_write < deny_ssh);
        assert!(deny_ssh < deny_env);
        assert!(deny_env < deny_env_canon);
        assert!(deny_env_canon < deny_hooks);

        // P0 #2: pattern-based regex denies + safe `.env` template exemption + ancestor unlink locks.
        assert!(
            sbpl.contains(r#"(deny file-read* file-write* (regex "/\\.[Ee][Nn][Vv](/.*)?$"))"#),
            "{sbpl}"
        );
        assert!(
            sbpl.contains("(require-all (regex \"/\\\\.[Ee][Nn][Vv]\\\\.[^/]+(/.*)?$\") (require-not (regex \"/\\\\.[Ee][Nn][Vv]\\\\.([Ee][Xx][Aa][Mm][Pp][Ll][Ee]|[Ss][Aa][Mm][Pp][Ll][Ee]|[Tt][Ee][Mm][Pp][Ll][Aa][Tt][Ee])$\")))"),
            "{sbpl}"
        );
        assert!(
            sbpl.contains(r#"(deny file-read* file-write* (regex "/\\.[Cc][Aa][Rr][Gg][Oo]/[Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]\\.[Tt][Oo][Mm][Ll](/.*)?$"))"#),
            "{sbpl}"
        );
        assert!(
            sbpl.contains(r#"(deny file-read* file-write* (regex "/\\.[Pp][Oo][Ee][Tt][Rr][Yy]/[Aa][Uu][Tt][Hh]\\.[Tt][Oo][Mm][Ll](/.*)?$"))"#),
            "{sbpl}"
        );
        assert!(
            sbpl.contains("(deny file-write-unlink (literal \"/Users/dev/project/secrets\"))"),
            "{sbpl}"
        );
        assert!(
            sbpl.contains("(deny file-write-unlink (literal \"/Users/dev/project/nested\"))"),
            "{sbpl}"
        );
        assert!(
            sbpl.contains("(deny file-write-unlink (literal \"/Users/dev/project/nested/sub\"))"),
            "{sbpl}"
        );
        // Workspace root itself must NOT be unlink-locked by strict-ancestor collector.
        assert!(
            !sbpl.contains("(deny file-write-unlink (literal \"/Users/dev/project\"))"),
            "{sbpl}"
        );
    }

    #[test]
    fn sbpl_protects_regular_git_file_masks_git_symlink_and_reports_truncation() {
        let mut file_git = sample_spec(SandboxNetworkMode::Disabled);
        file_git.workspace_git = WorkspaceGitKind::File;
        let sbpl_file = render_sbpl_profile(&file_git).unwrap();
        assert!(
            sbpl_file.contains("(deny file-write* (literal \"/Users/dev/project/.git\"))"),
            "{sbpl_file}"
        );

        let mut link_git = sample_spec(SandboxNetworkMode::Disabled);
        link_git.workspace_git = WorkspaceGitKind::Symlink;
        let sbpl_link = render_sbpl_profile(&link_git).unwrap();
        assert!(
            sbpl_link
                .contains("(deny file-read* file-write* (literal \"/Users/dev/project/.git\"))"),
            "{sbpl_link}"
        );

        let cfg = InPlaceSandboxConfig::new(PathBuf::from("/Users/dev/project"));
        let trunc = status_report_for_config_with_scan(&cfg, true);
        assert_eq!(trunc.enforcement, SandboxEnforcementLevel::Partial);
        assert!(trunc.gaps.contains(&"sensitive_scan_truncated".to_string()));
    }

    #[test]
    fn sbpl_profile_supports_host_unrestricted_and_loopback_proxy() {
        let sbpl = render_sbpl_profile(&sample_spec(SandboxNetworkMode::HostUnrestricted)).unwrap();
        assert!(sbpl.contains("(allow network*)"));
        assert!(!sbpl.contains("(deny network*)"));

        let proxy_sbpl = render_sbpl_profile(&sample_spec(SandboxNetworkMode::LoopbackProxy {
            listen_addr: "127.0.0.1:43210".into(),
        }))
        .unwrap();
        let deny_net = proxy_sbpl.find("(deny network*)").unwrap();
        let allow_local = proxy_sbpl
            .find("(allow network-outbound (remote ip \"localhost:43210\"))")
            .unwrap();
        let deny_env = proxy_sbpl
            .find("(deny file-read* file-write* (literal \"/Users/dev/project/.env\"))")
            .unwrap();
        assert!(deny_net < allow_local, "{proxy_sbpl}");
        assert!(allow_local < deny_env, "{proxy_sbpl}");

        let proxy_cfg = InPlaceSandboxConfig::new(PathBuf::from("/Users/dev/project"))
            .with_network_mode(SandboxNetworkMode::LoopbackProxy {
                listen_addr: "127.0.0.1:43210".into(),
            });
        let report = status_report_for_config(&proxy_cfg);
        assert_eq!(report.enforcement, SandboxEnforcementLevel::Full);
        assert!(report.network_isolated);
        assert!(report.gaps.is_empty());

        let err = render_sbpl_profile(&sample_spec(SandboxNetworkMode::LoopbackProxy {
            listen_addr: "10.0.0.1:8080".into(),
        }))
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn sbpl_escaping_prevents_quote_backslash_newline_injection_and_skips_home_root() {
        let mut spec = sample_spec(SandboxNetworkMode::Disabled);
        spec.workspace_root = PathBuf::from(r#"/Users/dev/proj "quoted"\dir"#);
        spec.extra_read_dirs.push(PathBuf::from("/Users/dev"));
        spec.extra_read_dirs.push(PathBuf::from("/"));
        let sbpl = render_sbpl_profile(&spec).unwrap();
        assert!(
            sbpl.contains(r#"(subpath "/Users/dev/proj \"quoted\"\\dir")"#),
            "quotes and backslashes must be SBPL-escaped: {sbpl}"
        );
        assert!(
            !sbpl.contains("(subpath \"/Users/dev\")"),
            "must never expose $HOME root in file-read* allowlist: {sbpl}"
        );
        assert!(
            !sbpl.contains("(subpath \"/\")"),
            "must never expose / root in file-read* allowlist: {sbpl}"
        );

        let mut bad_newline = sample_spec(SandboxNetworkMode::Disabled);
        bad_newline.workspace_root = PathBuf::from("/Users/dev/bad\n(allow default)");
        assert_eq!(
            render_sbpl_profile(&bad_newline).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
