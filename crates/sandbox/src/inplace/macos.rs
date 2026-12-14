//! macOS Seatbelt (`/usr/bin/sandbox-exec`) in-place workspace OS sandbox backend.
//!
//! Zero `unsafe` code and zero raw `.spawn()` calls: process creation is delegated to
//! `corin_process::sandbox::launch_managed(..., &DefaultProcessLauncher, ...)`.
//!
//! SBPL profile generation (`render_sbpl_profile`) is compiled and unit-tested on all platforms so
//! macOS policy regressions are caught even on Windows/Linux CI.

use super::config::{parse_loopback_listen_addr, InPlaceSandboxConfig};
use super::policy::{SensitiveTarget, SensitiveTargetKind, HOME_SECRET_FILES, HOME_SECRET_SUBDIRS};
use elfin_ir::{SandboxEnforcementLevel, SandboxModeKind, SandboxNetworkMode, SandboxStatusReport};
use std::io;
use std::path::{Path, PathBuf};

/// Pinned macOS Seatbelt binary path (never resolved from `PATH`).
pub const SANDBOX_EXEC_BINARY: &str = "/usr/bin/sandbox-exec";

/// Declarative specification compiled into an SBPL `(version 1)` profile.
#[derive(Debug, Clone)]
pub struct SeatbeltPolicySpec {
    pub workspace_root: PathBuf,
    pub workspace_git_dir_exists: bool,
    pub private_tmp: PathBuf,
    pub home_dir: Option<PathBuf>,
    pub toolchain_dirs: Vec<PathBuf>,
    pub extra_read_dirs: Vec<PathBuf>,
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
    {
        if dir == Path::new("/") || spec.home_dir.as_deref().is_some_and(|home| dir == home) {
            continue;
        }
        let escaped = sbpl_escape_path(dir)?;
        out.push_str(&format!("  (subpath \"{escaped}\")\n"));
    }
    out.push_str(")\n");

    // Writes strictly confined to workspace + private session temp + null devices.
    out.push_str("(deny file-write*)\n");
    out.push_str(&format!(
        "(allow file-write*\n  (subpath \"{ws}\")\n  (subpath \"{tmp}\")\n  (literal \"/dev/null\")\n  (literal \"/dev/zero\")\n)\n"
    ));

    // Anti-bypass: prevent hardlink / APFS clone aliasing of sensitive files.
    out.push_str("(deny file-link file-clone)\n");

    if spec.workspace_git_dir_exists {
        let git = posix_join_str(&spec.workspace_root, ".git")?;
        out.push_str(&format!("(deny file-write* (subpath \"{git}\"))\n"));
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

/// Build the honest [`SandboxStatusReport`] for the macOS Seatbelt backend.
pub fn status_report_for_config(config: &InPlaceSandboxConfig) -> SandboxStatusReport {
    let network_isolated = matches!(
        config.network_mode,
        SandboxNetworkMode::Disabled | SandboxNetworkMode::LoopbackProxy { .. }
    );
    let mut gaps = Vec::new();
    let enforcement = if network_isolated {
        SandboxEnforcementLevel::Full
    } else {
        gaps.push("network_unrestricted".to_string());
        SandboxEnforcementLevel::Partial
    };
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
        render_sbpl_profile, status_report_for_config, SeatbeltPolicySpec, SANDBOX_EXEC_BINARY,
    };
    use crate::inplace::config::InPlaceSandboxConfig;
    use crate::inplace::policy::{
        apply_host_injected_env, build_filtered_child_env, resolve_sandbox_cwd,
        SensitivePathScanner, ToolchainDiscovery,
    };
    use corin_process::sandbox::{
        launch_managed, DefaultProcessLauncher, SandboxCapabilities, SandboxPolicy,
    };
    use corin_process::{JobLimits, ManagedChild};
    use elfin_fs::create_private_dir_all;
    use elfin_ir::{SandboxNetworkMode, SandboxStatusReport};
    use elfin_tools::ShellStdio;
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);
    const PREFLIGHT_TIMEOUT: Duration = Duration::from_millis(500);

    #[derive(Debug)]
    pub struct MacosInPlaceBackend {
        config: InPlaceSandboxConfig,
        canonical_workspace: PathBuf,
        private_tmp: PathBuf,
        home_dir: Option<PathBuf>,
        toolchain_dirs: Vec<PathBuf>,
        sanitized_extra_read_dirs: Vec<PathBuf>,
        scanner: SensitivePathScanner,
    }

    impl MacosInPlaceBackend {
        pub fn open(config: InPlaceSandboxConfig) -> io::Result<Self> {
            config.validate()?;
            let canonical_workspace = config.workspace_root.canonicalize()?;
            if !canonical_workspace.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "workspace root is not a directory: {}",
                        canonical_workspace.display()
                    ),
                ));
            }
            preflight_seatbelt()?;

            let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
            let raw_tmp =
                std::env::temp_dir().join(format!("elfin-sbx-macos-{}-{seq}", std::process::id()));
            create_private_dir_all(&raw_tmp)?;
            let private_tmp = raw_tmp.canonicalize()?;

            let home_dir = std::env::home_dir().map(|p| p.canonicalize().unwrap_or(p));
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
            let scanner = SensitivePathScanner::new(&config.extra_deny_paths);
            let _ = scanner.scan_workspace(&canonical_workspace)?;

            Ok(Self {
                config,
                canonical_workspace,
                private_tmp,
                home_dir,
                toolchain_dirs,
                sanitized_extra_read_dirs,
                scanner,
            })
        }

        pub fn canonical_workspace(&self) -> &Path {
            &self.canonical_workspace
        }

        pub fn config(&self) -> &InPlaceSandboxConfig {
            &self.config
        }

        pub fn status_report(&self) -> SandboxStatusReport {
            status_report_for_config(&self.config)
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

            let cwd = resolve_sandbox_cwd(cmd, &self.canonical_workspace)?;
            let sensitive_targets = self.scanner.scan_workspace(&self.canonical_workspace)?;
            let mut env = build_filtered_child_env(cmd, &self.private_tmp);
            apply_host_injected_env(&mut env, &self.config.proxy_env_vars);

            let profile = render_sbpl_profile(&SeatbeltPolicySpec {
                workspace_root: self.canonical_workspace.clone(),
                workspace_git_dir_exists: self.canonical_workspace.join(".git").is_dir(),
                private_tmp: self.private_tmp.clone(),
                home_dir: self.home_dir.clone(),
                toolchain_dirs: self.toolchain_dirs.clone(),
                extra_read_dirs: self.sanitized_extra_read_dirs.clone(),
                sensitive_targets,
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

    fn preflight_seatbelt() -> io::Result<()> {
        if !Path::new(SANDBOX_EXEC_BINARY).is_file() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "macOS in-place OS sandbox requires `/usr/bin/sandbox-exec` (pass `--sandbox-mode off` if unavailable)",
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
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "`/usr/bin/sandbox-exec` preflight failed ({status}); pass `--sandbox-mode off` if Seatbelt is unavailable"
                    ),
                ));
            }
            if Instant::now() >= deadline {
                child.terminate_and_reap();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "`/usr/bin/sandbox-exec` preflight probe timed out after 500ms",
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
            workspace_git_dir_exists: true,
            private_tmp: PathBuf::from("/private/tmp/elfin-sbx-1"),
            home_dir: Some(PathBuf::from("/Users/dev")),
            toolchain_dirs: vec![PathBuf::from("/Users/dev/.cargo")],
            extra_read_dirs: vec![PathBuf::from("/opt/extra")],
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
