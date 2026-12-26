//! Configuration and defaults for the Phase 3A in-place workspace OS sandbox.

use crate::error::SandboxError;
use corin_process::{JobLimits, SandboxPolicy};
use elfin_fs::{strip_verbatim_prefix, user_home_dir};
use elfin_ir::{normalize_lexical_path, SandboxNetworkMode};
use std::io;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

/// Default memory limit for in-place workspace sandbox child processes (6 GiB).
pub const DEFAULT_INPLACE_MEMORY_LIMIT_BYTES: usize = 6 * 1024 * 1024 * 1024;

/// Default maximum active process count inside an in-place workspace sandbox.
pub const DEFAULT_INPLACE_MAX_PROCESSES: u32 = 128;

/// Configuration for [`crate::InPlaceWorkspaceSandbox`] and [`crate::ToolBoundary::open_in_place`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InPlaceSandboxConfig {
    pub workspace_root: PathBuf,
    pub extra_read_dirs: Vec<PathBuf>,
    pub extra_write_dirs: Vec<PathBuf>,
    pub extra_deny_paths: Vec<String>,
    pub network_mode: SandboxNetworkMode,
    pub memory_limit_bytes: Option<usize>,
    pub active_process_limit: Option<u32>,
    /// Host Unix domain socket (`proxy.sock`) bind-mounted into Linux `bwrap --unshare-net`.
    pub proxy_unix_socket: Option<PathBuf>,
    /// Host `elfin` binary path used by Linux `bwrap` for `--internal-proxy-bridge`.
    pub proxy_bridge_binary: Option<PathBuf>,
    /// Host-injected proxy and credential-broker placeholder environment variables (never overridable by child).
    pub proxy_env_vars: Vec<(String, String)>,
    /// Explicitly opt into advisory proxy mode on Windows when AppContainer loopback exemption is unavailable (default `false` — strict fail-closed).
    pub allow_windows_advisory_proxy: bool,
    /// Copy private Python/Git runtimes for the Windows worker. Keep enabled
    /// whenever shell may be enabled later, or other processes share the sandbox.
    pub stage_windows_shell_runtimes: bool,
}

impl InPlaceSandboxConfig {
    /// Construct a default in-place workspace sandbox configuration for `workspace_root`:
    /// - network disabled at the OS kernel layer;
    /// - 6 GiB memory cap;
    /// - 128 active processes cap;
    /// - no extra read roots or extra deny patterns beyond built-ins.
    pub fn new(workspace_root: PathBuf) -> Self {
        Self {
            workspace_root,
            extra_read_dirs: Vec::new(),
            extra_write_dirs: Vec::new(),
            extra_deny_paths: Vec::new(),
            network_mode: SandboxNetworkMode::Disabled,
            memory_limit_bytes: Some(DEFAULT_INPLACE_MEMORY_LIMIT_BYTES),
            active_process_limit: Some(DEFAULT_INPLACE_MAX_PROCESSES),
            proxy_unix_socket: None,
            proxy_bridge_binary: None,
            proxy_env_vars: Vec::new(),
            allow_windows_advisory_proxy: false,
            stage_windows_shell_runtimes: true,
        }
    }

    pub fn with_windows_shell_runtimes(mut self, enabled: bool) -> Self {
        self.stage_windows_shell_runtimes = enabled;
        self
    }

    pub fn with_extra_read_dirs(mut self, extra_read_dirs: Vec<PathBuf>) -> Self {
        self.extra_read_dirs = extra_read_dirs;
        self
    }

    pub fn with_extra_write_dirs(mut self, extra_write_dirs: Vec<PathBuf>) -> Self {
        self.extra_write_dirs = extra_write_dirs;
        self
    }

    pub fn with_extra_deny_paths(mut self, extra_deny_paths: Vec<String>) -> Self {
        self.extra_deny_paths = extra_deny_paths;
        self
    }

    pub fn with_network_mode(mut self, network_mode: SandboxNetworkMode) -> Self {
        self.network_mode = network_mode;
        self
    }

    pub fn with_memory_limit_bytes(mut self, memory_limit_bytes: Option<usize>) -> Self {
        self.memory_limit_bytes = memory_limit_bytes;
        self
    }

    pub fn with_active_process_limit(mut self, active_process_limit: Option<u32>) -> Self {
        self.active_process_limit = active_process_limit;
        self
    }

    pub fn with_proxy_unix_socket(mut self, proxy_unix_socket: Option<PathBuf>) -> Self {
        self.proxy_unix_socket = proxy_unix_socket;
        self
    }

    pub fn with_proxy_bridge_binary(mut self, proxy_bridge_binary: Option<PathBuf>) -> Self {
        self.proxy_bridge_binary = proxy_bridge_binary;
        self
    }

    pub fn with_proxy_env_vars(mut self, proxy_env_vars: Vec<(String, String)>) -> Self {
        self.proxy_env_vars = proxy_env_vars;
        self
    }

    pub fn with_allow_windows_advisory_proxy(mut self, allow: bool) -> Self {
        self.allow_windows_advisory_proxy = allow;
        self
    }

    /// Validate configuration invariants before opening any OS sandbox backend.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.workspace_root.as_os_str().is_empty() {
            return Err(SandboxError::InvalidConfig(
                "in-place sandbox workspace_root must not be empty".into(),
            ));
        }
        check_workspace_root_not_unsafe(
            &self.workspace_root,
            user_home_dir().as_deref(),
            &std::env::temp_dir(),
        )?;
        if let SandboxNetworkMode::LoopbackProxy { listen_addr } = &self.network_mode {
            let _ = parse_loopback_listen_addr(listen_addr)
                .map_err(|e| SandboxError::InvalidConfig(e.to_string()))?;
        }
        if self.memory_limit_bytes == Some(0) {
            return Err(SandboxError::InvalidConfig(
                "in-place sandbox memory_limit_bytes must be > 0 when set".into(),
            ));
        }
        if self.active_process_limit == Some(0) {
            return Err(SandboxError::InvalidConfig(
                "in-place sandbox active_process_limit must be > 0 when set".into(),
            ));
        }
        Ok(())
    }

    /// Convert configured resource limits into Corin [`JobLimits`].
    pub fn job_limits(&self) -> JobLimits {
        JobLimits {
            job_memory_limit_bytes: self.memory_limit_bytes,
            active_process_limit: self.active_process_limit,
        }
    }

    /// Build the strict Corin [`SandboxPolicy`] matching this in-place configuration.
    pub fn sandbox_policy(&self, canonical_workspace: &Path) -> SandboxPolicy {
        let mut writable = Vec::with_capacity(1 + self.extra_write_dirs.len());
        writable.push(canonical_workspace.to_path_buf());
        writable.extend(self.extra_write_dirs.iter().cloned());
        SandboxPolicy::strict()
            .with_deny_network(matches!(self.network_mode, SandboxNetworkMode::Disabled))
            .with_deny_ui_access(cfg!(windows))
            .with_deny_privilege_escalation(cfg!(target_os = "linux"))
            .with_writable_paths(writable)
    }
}

/// Parse and validate a `SandboxNetworkMode::LoopbackProxy` listen address.
///
/// Requires a concrete loopback [`SocketAddr`] (`127.0.0.1:<port>` or `[::1]:<port>`) with a
/// non-zero TCP port; rejects wildcard, LAN, public, or unparseable addresses fail-closed.
pub fn parse_loopback_listen_addr(listen_addr: &str) -> io::Result<SocketAddr> {
    let addr: SocketAddr = listen_addr.trim().parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("SandboxNetworkMode::LoopbackProxy invalid listen_addr `{listen_addr}`"),
        )
    })?;
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "SandboxNetworkMode::LoopbackProxy requires loopback address with non-zero port, got `{listen_addr}`"
            ),
        ));
    }
    Ok(addr)
}

fn canonical_or_stripped(path: &Path) -> PathBuf {
    path.canonicalize()
        .map(|p| strip_verbatim_prefix(&p))
        .unwrap_or_else(|_| strip_verbatim_prefix(path))
}

fn paths_equal_platform(a: &Path, b: &Path) -> bool {
    let a_s = strip_verbatim_prefix(a);
    let b_s = strip_verbatim_prefix(b);
    if cfg!(windows) {
        normalize_lexical_path(&a_s.to_string_lossy())
            .eq_ignore_ascii_case(&normalize_lexical_path(&b_s.to_string_lossy()))
    } else {
        a_s == b_s
    }
}

fn is_root_only(path: &Path) -> bool {
    if path.as_os_str().is_empty() {
        return true;
    }
    let stripped = strip_verbatim_prefix(path);
    !stripped
        .components()
        .any(|c| matches!(c, Component::Normal(_)))
}

/// Fail-closed validation rejecting filesystem/drive roots, `$HOME`/`%USERPROFILE%`, and the
/// system temporary directory (`std::env::temp_dir()`) as `workspace_root` (comparing
/// canonicalized paths whenever resolvable).
pub(crate) fn check_workspace_root_not_unsafe(
    workspace_root: &Path,
    home_dir: Option<&Path>,
    temp_dir: &Path,
) -> Result<(), SandboxError> {
    let canon_ws = canonical_or_stripped(workspace_root);
    if is_root_only(workspace_root) || is_root_only(&canon_ws) {
        return Err(SandboxError::UnsafeWorkspaceRoot {
            path: canon_ws,
            reason: "filesystem or drive root cannot be used as sandbox workspace_root".into(),
        });
    }
    if let Some(home) = home_dir {
        let canon_home = canonical_or_stripped(home);
        if paths_equal_platform(&canon_ws, &canon_home) {
            return Err(SandboxError::UnsafeWorkspaceRoot {
                path: canon_ws,
                reason:
                    "user home directory ($HOME / %USERPROFILE%) cannot be used as sandbox workspace_root"
                        .into(),
            });
        }
    }
    if !temp_dir.as_os_str().is_empty() {
        let canon_tmp = canonical_or_stripped(temp_dir);
        if paths_equal_platform(&canon_ws, &canon_tmp) {
            return Err(SandboxError::UnsafeWorkspaceRoot {
                path: canon_ws,
                reason: "system temporary directory cannot be used as sandbox workspace_root"
                    .into(),
            });
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn encode_windows_env_block(
    pairs: &[(std::ffi::OsString, std::ffi::OsString)],
) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let mut sorted = pairs.to_vec();
    sorted.sort_by(|(a, _), (b, _)| {
        a.to_string_lossy()
            .to_ascii_uppercase()
            .cmp(&b.to_string_lossy().to_ascii_uppercase())
    });
    let mut block = Vec::new();
    for (k, v) in sorted {
        let kw: Vec<u16> = k.encode_wide().collect();
        let vw: Vec<u16> = v.encode_wide().collect();
        if kw.contains(&0) || vw.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "embedded NUL in child environment variable",
            ));
        }
        block.extend_from_slice(&kw);
        block.push(b'=' as u16);
        block.extend_from_slice(&vw);
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

#[cfg(windows)]
fn is_cmd_exe(exe: &Path) -> bool {
    exe.file_name()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|n| n.eq_ignore_ascii_case("cmd.exe") || n.eq_ignore_ascii_case("cmd"))
}

#[cfg(windows)]
fn push_msvcrt_quoted_arg(line: &mut Vec<u16>, arg: &std::ffi::OsStr) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    line.push(b'"' as u16);
    let mut slashes = 0usize;
    for ch in arg.encode_wide() {
        if ch == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "embedded NUL in child argument",
            ));
        }
        if ch == b'\\' as u16 {
            slashes += 1;
            continue;
        }
        let count = if ch == b'"' as u16 {
            slashes * 2 + 1
        } else {
            slashes
        };
        line.extend(std::iter::repeat_n(b'\\' as u16, count));
        slashes = 0;
        line.push(ch);
    }
    line.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2));
    line.push(b'"' as u16);
    Ok(())
}

#[cfg(windows)]
pub(super) fn build_windows_command_line(
    exe: &Path,
    prepend_args: &[std::ffi::OsString],
    cmd: &std::process::Command,
) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let mut line = Vec::new();
    push_msvcrt_quoted_arg(&mut line, exe.as_os_str())?;
    let cmd_mode = is_cmd_exe(exe);
    let mut after_cmd_exec_flag = false;

    for arg in prepend_args
        .iter()
        .map(|arg| arg.as_os_str())
        .chain(cmd.get_args())
    {
        line.push(b' ' as u16);
        if cmd_mode && after_cmd_exec_flag {
            // Preserve `cmd.exe /C` / `/K` raw command payload without MSVCRT `\"` mangling.
            let wide: Vec<u16> = arg.encode_wide().collect();
            if wide.contains(&0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "embedded NUL in cmd.exe argument",
                ));
            }
            line.extend_from_slice(&wide);
            after_cmd_exec_flag = false;
            continue;
        }
        if cmd_mode {
            if let Some(s) = arg.to_str() {
                if s.eq_ignore_ascii_case("/C") || s.eq_ignore_ascii_case("/K") {
                    line.extend(arg.encode_wide());
                    after_cmd_exec_flag = true;
                    continue;
                }
                if s.starts_with('/') && !s.contains([' ', '\t', '"']) {
                    line.extend(arg.encode_wide());
                    continue;
                }
            }
        }
        push_msvcrt_quoted_arg(&mut line, arg)?;
    }

    line.push(0);
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_uses_realistic_limits_and_blocks_network() {
        let cfg = InPlaceSandboxConfig::new(PathBuf::from("/workspace"));
        assert_eq!(
            cfg.memory_limit_bytes,
            Some(DEFAULT_INPLACE_MEMORY_LIMIT_BYTES)
        );
        assert_eq!(
            cfg.active_process_limit,
            Some(DEFAULT_INPLACE_MAX_PROCESSES)
        );
        assert_eq!(cfg.network_mode, SandboxNetworkMode::Disabled);
        assert!(cfg.validate().is_ok());

        let policy = cfg.sandbox_policy(Path::new("/workspace"));
        assert!(policy.deny_network);
        assert_eq!(policy.writable_paths, vec![PathBuf::from("/workspace")]);
    }

    #[test]
    fn loopback_proxy_validates_loopback_and_rejects_non_loopback_or_zero_limits() {
        let valid_proxy = InPlaceSandboxConfig::new(PathBuf::from("/workspace")).with_network_mode(
            SandboxNetworkMode::LoopbackProxy {
                listen_addr: "127.0.0.1:8080".into(),
            },
        );
        assert!(valid_proxy.validate().is_ok());
        assert_eq!(
            parse_loopback_listen_addr("127.0.0.1:8080").unwrap().port(),
            8080
        );
        assert_eq!(
            parse_loopback_listen_addr("[::1]:9090").unwrap().port(),
            9090
        );

        for bad_addr in [
            "0.0.0.0:8080",
            "192.168.1.5:8080",
            "10.0.0.1:8080",
            "127.0.0.1:0",
            "not-an-addr",
        ] {
            let proxy_cfg = InPlaceSandboxConfig::new(PathBuf::from("/workspace"))
                .with_network_mode(SandboxNetworkMode::LoopbackProxy {
                    listen_addr: bad_addr.into(),
                });
            let err = proxy_cfg
                .validate()
                .expect_err(&format!("non-loopback `{bad_addr}` must fail closed"));
            assert_eq!(err.io_error_kind(), io::ErrorKind::InvalidInput);
        }

        let zero_mem =
            InPlaceSandboxConfig::new(PathBuf::from("/workspace")).with_memory_limit_bytes(Some(0));
        assert_eq!(
            zero_mem.validate().unwrap_err().io_error_kind(),
            io::ErrorKind::InvalidInput
        );

        let zero_proc = InPlaceSandboxConfig::new(PathBuf::from("/workspace"))
            .with_active_process_limit(Some(0));
        assert_eq!(
            zero_proc.validate().unwrap_err().io_error_kind(),
            io::ErrorKind::InvalidInput
        );

        let empty_ws = InPlaceSandboxConfig::new(PathBuf::new());
        assert_eq!(
            empty_ws.validate().unwrap_err().io_error_kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn unsafe_workspace_root_rejects_fs_root_home_and_temp_dir() {
        let fs_root = if cfg!(windows) {
            PathBuf::from(r"C:\")
        } else {
            PathBuf::from("/")
        };
        assert!(matches!(
            InPlaceSandboxConfig::new(fs_root).validate(),
            Err(SandboxError::UnsafeWorkspaceRoot { .. })
        ));
        assert!(matches!(
            InPlaceSandboxConfig::new(std::env::temp_dir()).validate(),
            Err(SandboxError::UnsafeWorkspaceRoot { .. })
        ));
        if let Some(home) = user_home_dir() {
            assert!(matches!(
                InPlaceSandboxConfig::new(home).validate(),
                Err(SandboxError::UnsafeWorkspaceRoot { .. })
            ));
        }
        // A dedicated subdirectory inside temp_dir remains valid.
        let sub_tmp = std::env::temp_dir().join("elfin_valid_subdir_check");
        assert!(InPlaceSandboxConfig::new(sub_tmp).validate().is_ok());
    }
}
