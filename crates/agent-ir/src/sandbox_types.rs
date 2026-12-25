//! Pure Tier-0 OS sandbox status, mode, and enforcement reporting DTOs.
//!
//! Strictly zero I/O, zero async runtime, and zero Corin dependencies — shared as the
//! Single Source of Truth across `elfin-tools` (Tier-1 shell sandbox seam), `elfin-sandbox`
//! (Tier-2 OS sandbox backends), and `elfin-cli` (CLI flags and status badges).

use serde::{Deserialize, Serialize};

/// Platform-appropriate filename of the isolated `elfin-tools` worker binary shared across
/// Tier-1 (`elfin-tools`), Tier-2 (`elfin-sandbox`), and Tier-3 (`elfin-host`).
pub const WORKER_BINARY_NAME: &str = if cfg!(windows) {
    "elfin-tools-worker.exe"
} else {
    "elfin-tools-worker"
};

/// Structured category of a sandbox restriction hit by a tool invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBlockedKind {
    /// OS sandbox denied filesystem read/write (e.g. `.git`, build cache, toolchain).
    Filesystem,
    /// OS sandbox denied outbound network access.
    Network,
    /// `WorkspaceSandbox` blocked a non-sensitive path outside workspace / configured roots.
    WorkspaceBoundary,
}

/// Structured sandbox-denial signal attached to tool result metadata and escalation prompts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxBlockInfo {
    pub kind: SandboxBlockedKind,
    pub summary: String,
    /// Optional non-sensitive target directory eligible for session/project whitelist grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    /// Whether granting `target_path` requires write access (vs read-only).
    #[serde(default)]
    pub needs_write: bool,
}

/// Effective OS-level containment strength achieved by the active sandbox backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxEnforcementLevel {
    /// All requested containment boundaries (filesystem, network, sensitive-path masking) are enforced.
    Full,
    /// OS containment is active, but one or more boundaries are degraded (see [`SandboxStatusReport::gaps`]).
    Partial,
    /// No OS-level process sandbox is active.
    Unconfined,
}

impl SandboxEnforcementLevel {
    /// Canonical lowercase snake_case representation.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::Unconfined => "unconfined",
        }
    }
}

/// High-level workspace sandbox operating mode selected by configuration or CLI flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxModeKind {
    /// Execute directly inside the live workspace under an OS sandbox boundary.
    InPlaceWorkspace,
    /// Execute against an isolated offline snapshot of the workspace.
    OfflineSnapshot,
    /// Disable OS-level sandboxing (unconfined execution).
    Off,
}

impl SandboxModeKind {
    /// Canonical snake_case representation matching the serde wire format.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::InPlaceWorkspace => "in_place_workspace",
            Self::OfflineSnapshot => "offline_snapshot",
            Self::Off => "off",
        }
    }

    /// Concise human-facing badge label used in status lines.
    pub const fn badge_label(&self) -> &'static str {
        match self {
            Self::InPlaceWorkspace => "workspace",
            Self::OfflineSnapshot => "offline-snapshot",
            Self::Off => "off",
        }
    }

    /// Parse a CLI `--sandbox` flag value (case-insensitive, surrounding whitespace trimmed).
    pub fn parse_cli(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "workspace" | "inplace" | "in-place" | "in_place" | "in_place_workspace"
            | "in-place-workspace" => Some(Self::InPlaceWorkspace),
            "offline" | "snapshot" | "offline-snapshot" | "offline_snapshot" => {
                Some(Self::OfflineSnapshot)
            }
            "off" | "none" | "unconfined" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Network isolation posture configured for a sandboxed child process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxNetworkMode {
    /// All outbound and inbound network access is blocked.
    Disabled,
    /// Network traffic is restricted to a local loopback proxy listener.
    LoopbackProxy { listen_addr: String },
    /// Host network stack is accessible without sandbox filtering.
    HostUnrestricted,
}

/// Structured runtime report describing the active sandbox backend, enforcement level,
/// resource limits, and any containment gaps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxStatusReport {
    pub mode: SandboxModeKind,
    pub backend: String,
    pub enforcement: SandboxEnforcementLevel,
    pub network_isolated: bool,
    pub sensitive_paths_masked: bool,
    pub memory_limit_bytes: Option<u64>,
    pub max_processes: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<String>,
}

impl Default for SandboxStatusReport {
    fn default() -> Self {
        Self::unconfined()
    }
}

impl SandboxStatusReport {
    /// Construct a report representing unconfined execution with no OS sandbox active.
    pub fn unconfined() -> Self {
        Self {
            mode: SandboxModeKind::Off,
            backend: "none".to_string(),
            enforcement: SandboxEnforcementLevel::Unconfined,
            network_isolated: false,
            sensitive_paths_masked: false,
            memory_limit_bytes: None,
            max_processes: None,
            gaps: Vec::new(),
        }
    }

    /// Render a single-line status badge suitable for CLI headers and diagnostics.
    ///
    /// Examples:
    /// - `"sandbox: workspace (windows-appcontainer, enforced, net=off)"`
    /// - `"sandbox: workspace (linux-bwrap, partial: network_unrestricted)"`
    /// - `"sandbox: off (unconfined)"`
    pub fn summary_badge(&self) -> String {
        let mode_label = self.mode.badge_label();
        let backend = self.backend.trim();
        let backend_label = if backend.is_empty() { "none" } else { backend };

        if self.mode == SandboxModeKind::Off
            && self.enforcement == SandboxEnforcementLevel::Unconfined
        {
            return if self.gaps.is_empty() {
                format!("sandbox: {mode_label} (unconfined)")
            } else {
                format!(
                    "sandbox: {mode_label} (unconfined: {})",
                    self.gaps.join(", ")
                )
            };
        }

        match self.enforcement {
            SandboxEnforcementLevel::Full => {
                let net = if self.network_isolated {
                    "net=off"
                } else {
                    "net=on"
                };
                if self.gaps.is_empty() {
                    format!("sandbox: {mode_label} ({backend_label}, enforced, {net})")
                } else {
                    format!(
                        "sandbox: {mode_label} ({backend_label}, enforced, {net}; {})",
                        self.gaps.join(", ")
                    )
                }
            }
            SandboxEnforcementLevel::Partial => {
                if self.gaps.is_empty() {
                    let net = if self.network_isolated {
                        "net=off"
                    } else {
                        "net=on"
                    };
                    format!("sandbox: {mode_label} ({backend_label}, partial, {net})")
                } else {
                    format!(
                        "sandbox: {mode_label} ({backend_label}, partial: {})",
                        self.gaps.join(", ")
                    )
                }
            }
            SandboxEnforcementLevel::Unconfined => {
                if !self.gaps.is_empty() {
                    format!(
                        "sandbox: {mode_label} ({backend_label}, unconfined: {})",
                        self.gaps.join(", ")
                    )
                } else if backend_label == "none" {
                    format!("sandbox: {mode_label} (unconfined)")
                } else {
                    format!("sandbox: {mode_label} ({backend_label}, unconfined)")
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforcement_level_as_str_and_serde_roundtrip() {
        for (level, expected) in [
            (SandboxEnforcementLevel::Full, "full"),
            (SandboxEnforcementLevel::Partial, "partial"),
            (SandboxEnforcementLevel::Unconfined, "unconfined"),
        ] {
            assert_eq!(level.as_str(), expected);
            let json = serde_json::to_string(&level).unwrap();
            assert_eq!(json, format!("\"{expected}\""));
            let decoded: SandboxEnforcementLevel = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, level);
        }
    }

    #[test]
    fn mode_kind_parse_cli_as_str_and_serde_roundtrip() {
        for raw in [
            "workspace",
            "WORKSPACE",
            " inplace ",
            "in-place",
            "in_place",
            "in_place_workspace",
            "in-place-workspace",
        ] {
            assert_eq!(
                SandboxModeKind::parse_cli(raw),
                Some(SandboxModeKind::InPlaceWorkspace),
                "expected InPlaceWorkspace for `{raw}`"
            );
        }
        for raw in ["off", "OFF", " none ", "unconfined"] {
            assert_eq!(
                SandboxModeKind::parse_cli(raw),
                Some(SandboxModeKind::Off),
                "expected Off for `{raw}`"
            );
        }
        for raw in [
            "offline",
            "snapshot",
            "offline-snapshot",
            "offline_snapshot",
        ] {
            assert_eq!(
                SandboxModeKind::parse_cli(raw),
                Some(SandboxModeKind::OfflineSnapshot),
                "expected OfflineSnapshot for `{raw}`"
            );
        }
        for invalid in ["", "   ", "strict", "docker", "container"] {
            assert_eq!(
                SandboxModeKind::parse_cli(invalid),
                None,
                "expected None for `{invalid}`"
            );
        }

        for (mode, expected) in [
            (SandboxModeKind::InPlaceWorkspace, "in_place_workspace"),
            (SandboxModeKind::OfflineSnapshot, "offline_snapshot"),
            (SandboxModeKind::Off, "off"),
        ] {
            assert_eq!(mode.as_str(), expected);
            let json = serde_json::to_string(&mode).unwrap();
            assert_eq!(json, format!("\"{expected}\""));
            let decoded: SandboxModeKind = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, mode);
        }
    }

    #[test]
    fn network_mode_serde_roundtrip() {
        for mode in [
            SandboxNetworkMode::Disabled,
            SandboxNetworkMode::LoopbackProxy {
                listen_addr: "127.0.0.1:8080".to_string(),
            },
            SandboxNetworkMode::HostUnrestricted,
        ] {
            let json = serde_json::to_string(&mode).unwrap();
            let decoded: SandboxNetworkMode = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, mode);
        }
    }

    #[test]
    fn status_report_unconfined_badges_and_serde_skip_empty_gaps() {
        let off = SandboxStatusReport::unconfined();
        assert_eq!(off.mode, SandboxModeKind::Off);
        assert_eq!(off.enforcement, SandboxEnforcementLevel::Unconfined);
        assert!(!off.network_isolated);
        assert!(!off.sensitive_paths_masked);
        assert_eq!(off.memory_limit_bytes, None);
        assert_eq!(off.max_processes, None);
        assert!(off.gaps.is_empty());
        assert_eq!(off.summary_badge(), "sandbox: off (unconfined)");

        let json = serde_json::to_string(&off).unwrap();
        assert!(
            !json.contains("\"gaps\""),
            "empty gaps must be omitted from JSON: {json}"
        );
        let decoded: SandboxStatusReport = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, off);

        let full = SandboxStatusReport {
            mode: SandboxModeKind::InPlaceWorkspace,
            backend: "windows-appcontainer".to_string(),
            enforcement: SandboxEnforcementLevel::Full,
            network_isolated: true,
            sensitive_paths_masked: true,
            memory_limit_bytes: Some(2 * 1024 * 1024 * 1024),
            max_processes: Some(64),
            gaps: Vec::new(),
        };
        assert_eq!(
            full.summary_badge(),
            "sandbox: workspace (windows-appcontainer, enforced, net=off)"
        );

        let partial = SandboxStatusReport {
            mode: SandboxModeKind::InPlaceWorkspace,
            backend: "linux-bwrap".to_string(),
            enforcement: SandboxEnforcementLevel::Partial,
            network_isolated: false,
            sensitive_paths_masked: true,
            memory_limit_bytes: None,
            max_processes: None,
            gaps: vec!["network_unrestricted".to_string()],
        };
        assert_eq!(
            partial.summary_badge(),
            "sandbox: workspace (linux-bwrap, partial: network_unrestricted)"
        );
        let partial_json = serde_json::to_string(&partial).unwrap();
        assert!(partial_json.contains("\"gaps\":[\"network_unrestricted\"]"));
        let partial_decoded: SandboxStatusReport = serde_json::from_str(&partial_json).unwrap();
        assert_eq!(partial_decoded, partial);
    }
}
