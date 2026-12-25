//! Host composition of OS sandbox boundaries (default in-place workspace OS sandbox and
//! offline snapshot sub-mode).
//!
//! Pure thin façade re-exporting public sandbox types; implementation lives in leaf and domain
//! submodules (`boundary`, `inplace`, `proxy`, `plugin`, etc.) with zero root-level cycles.
#![deny(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

pub mod admin;
mod batch;
mod boundary;
pub mod command;
mod deferred;
pub mod error;
mod fetch;
mod files;
pub mod inplace;
mod journal;
pub mod plugin;
pub mod proxy;
mod review;
mod snapshot;
mod status;
mod worker;

pub use boundary::{ToolBoundary, ToolBoundaryProfile};
pub use deferred::DeferredInPlaceSandbox;
pub use error::SandboxError;
#[cfg(windows)]
pub use inplace::{audit_workspace_path_dacl, PathDaclAudit};
pub use inplace::{
    build_bwrap_args, cleanup_workspace_acls, cleanup_workspace_acls_with_extra_denies,
    enable_workspace_loopback_exemption, inspect_workspace_git, is_workspace_loopback_exempt,
    parse_loopback_listen_addr, render_sbpl_profile, validate_workspace_root,
    workspace_appcontainer_sid_string, BwrapLaunchSpec, InPlaceSandboxConfig,
    InPlaceWorkspaceSandbox, SeatbeltPolicySpec, SensitivePathScanner, SensitiveScanResult,
    SensitiveTarget, SensitiveTargetKind, ToolchainDiscovery, ToolchainDiscoveryInputs,
    WorkspaceGitKind, BWRAP_BINARY, BWRAP_PROXY_SOCKET_MOUNT, DEFAULT_INPLACE_MAX_PROCESSES,
    DEFAULT_INPLACE_MEMORY_LIMIT_BYTES, SANDBOX_EXEC_BINARY,
};
pub use plugin::{SandboxPlugin, SANDBOX_PLUGIN_NAME};
pub use proxy::{
    build_bridge_child_env, is_public_ip, is_public_ipv4, is_public_ipv6, normalize_allow_domain,
    parse_allow_preset, parse_credential_spec, redact_secret_variants, rewrite_loopback_url_port,
    run_unix_proxy_bridge, validate_credential_spec, validate_resolved_public_addrs,
    BrokerEnvExport, BrokerEnvValue, BrokerRequest, BrokerResponse, BrokerTransportFuture,
    BrokerUpstreamRequest, BrokerUpstreamResponse, BrokerUpstreamTransport, CredentialBroker,
    CredentialPreset, CredentialRoute, EgressProxyPolicy, HostEgressProxy, ParsedCredentialSpec,
    ProductionDnsResolver, ProxyStatsSnapshot, ReqwestHttpsTransport, ResolveFuture,
    UpstreamResolver, BROKER_LOCAL_HOST_SUFFIX, BROKER_REDACTED_MARKER,
    DEFAULT_BROKER_MAX_BODY_BYTES, DEFAULT_PROXY_IDLE_TIMEOUT_SECS, DEFAULT_PROXY_MAX_CONCURRENCY,
    DEFAULT_PROXY_MAX_HEADER_BYTES,
};
pub use worker::initialize;
