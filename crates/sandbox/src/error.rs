//! Structured Tier-0 error types for `elfin-sandbox`.
//!
//! Strictly zero intra-crate dependencies (`mod_tier("sandbox", "error", 0)`), enabling callers in
//! `elfin-cli` and `elfin-eval` to match on concrete failure classes instead of parsing error strings.

use std::fmt;
use std::io;
use std::path::PathBuf;

/// Structured error returned when validating, opening, or configuring an Elfin sandbox boundary.
#[derive(Debug)]
pub enum SandboxError {
    /// Configured `workspace_root` is unsafe (`$HOME`/`%USERPROFILE%`, filesystem/drive root, or
    /// the system temporary directory).
    UnsafeWorkspaceRoot { path: PathBuf, reason: String },
    /// Host OS, kernel feature, or volume cannot enforce the requested OS sandbox (for example:
    /// missing `/usr/bin/bwrap` or user namespaces on Linux, missing `/usr/bin/sandbox-exec` on
    /// macOS, non-NTFS/UNC volume on Windows, or an unsupported OS target).
    UnsupportedHost(String),
    /// Windows AppContainer strict `LoopbackProxy` requires a one-time WFP loopback exemption for
    /// the deterministic workspace AppContainer SID.
    WindowsLoopbackExemptionRequired {
        sid: String,
        command: String,
        detail: String,
    },
    /// Invalid sandbox configuration or argument value.
    InvalidConfig(String),
    /// Host-side egress proxy or credential broker failed to initialize or bind.
    ProxyStartup(String),
    /// Underlying operating-system I/O error.
    Io(io::Error),
}

impl SandboxError {
    /// Construct a [`SandboxError::WindowsLoopbackExemptionRequired`] with canonical command text.
    pub fn windows_loopback_required(sid: impl Into<String>, detail: impl Into<String>) -> Self {
        let sid = sid.into();
        let command = format!("CheckNetIsolation LoopbackExempt -a -p={sid}");
        Self::WindowsLoopbackExemptionRequired {
            sid,
            command,
            detail: detail.into(),
        }
    }

    /// Returns `true` when the failure is an unsupported host/volume/platform condition.
    pub fn is_unsupported_host(&self) -> bool {
        matches!(self, Self::UnsupportedHost(_))
            || matches!(self, Self::Io(err) if err.kind() == io::ErrorKind::Unsupported)
    }

    /// Returns `true` when the failure rejected an unsafe workspace root.
    pub fn is_unsafe_workspace_root(&self) -> bool {
        matches!(self, Self::UnsafeWorkspaceRoot { .. })
    }

    /// Returns the elevated `CheckNetIsolation` command when Windows loopback exemption is needed.
    pub fn loopback_exemption_command(&self) -> Option<&str> {
        match self {
            Self::WindowsLoopbackExemptionRequired { command, .. } => Some(command.as_str()),
            _ => None,
        }
    }

    /// Return the underlying [`io::ErrorKind`] when available or deterministically mappable.
    pub fn io_error_kind(&self) -> io::ErrorKind {
        match self {
            Self::UnsafeWorkspaceRoot { .. } | Self::InvalidConfig(_) => {
                io::ErrorKind::InvalidInput
            }
            Self::UnsupportedHost(_) => io::ErrorKind::Unsupported,
            Self::WindowsLoopbackExemptionRequired { .. } => io::ErrorKind::PermissionDenied,
            Self::ProxyStartup(_) => io::ErrorKind::Other,
            Self::Io(err) => err.kind(),
        }
    }
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsafeWorkspaceRoot { path, reason } => {
                write!(
                    f,
                    "unsafe sandbox workspace root `{}`: {reason}",
                    path.display()
                )
            }
            Self::UnsupportedHost(msg) => f.write_str(msg),
            Self::WindowsLoopbackExemptionRequired { detail, .. } => f.write_str(detail),
            Self::InvalidConfig(msg) => f.write_str(msg),
            Self::ProxyStartup(msg) => write!(f, "cannot start host egress proxy: {msg}"),
            Self::Io(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for SandboxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for SandboxError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<SandboxError> for io::Error {
    fn from(err: SandboxError) -> Self {
        match err {
            SandboxError::Io(io_err) => io_err,
            other => io::Error::new(other.io_error_kind(), other.to_string()),
        }
    }
}

impl From<SandboxError> for String {
    fn from(err: SandboxError) -> Self {
        err.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn sandbox_error_variants_format_and_classify_cleanly() {
        let unsafe_ws = SandboxError::UnsafeWorkspaceRoot {
            path: PathBuf::from("/home/alice"),
            reason: "user home directory cannot be used".into(),
        };
        assert!(unsafe_ws.is_unsafe_workspace_root());
        assert!(!unsafe_ws.is_unsupported_host());
        assert_eq!(unsafe_ws.io_error_kind(), io::ErrorKind::InvalidInput);
        assert!(unsafe_ws.to_string().contains("/home/alice"));

        let loopback = SandboxError::windows_loopback_required(
            "S-1-15-2-1234",
            "Windows AppContainer loopback proxy requires exemption",
        );
        assert_eq!(
            loopback.loopback_exemption_command(),
            Some("CheckNetIsolation LoopbackExempt -a -p=S-1-15-2-1234")
        );
        assert_eq!(loopback.io_error_kind(), io::ErrorKind::PermissionDenied);

        let unsup = SandboxError::UnsupportedHost("missing bwrap".into());
        assert!(unsup.is_unsupported_host());
        assert_eq!(unsup.io_error_kind(), io::ErrorKind::Unsupported);

        let io_err = SandboxError::from(io::Error::new(io::ErrorKind::NotFound, "missing"));
        assert!(io_err.source().is_some());
        assert_eq!(io_err.io_error_kind(), io::ErrorKind::NotFound);

        let as_string: String = SandboxError::InvalidConfig("bad limit".into()).into();
        assert_eq!(as_string, "bad limit");
    }
}
