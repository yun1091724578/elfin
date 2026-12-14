//! Host-side loopback egress proxy, SSOT SSRF public-IP guard, zero-trust credential broker,
//! and Linux `--unshare-net` Unix-socket proxy bridge (Phase 3B).
//!
//! 100% safe Rust across the entire `proxy` subtree.

pub mod bridge;
pub mod broker;
pub(crate) mod client;
pub mod config;
pub mod http;
pub mod server;
pub mod ssrf;

pub use bridge::{build_bridge_child_env, rewrite_loopback_url_port, run_unix_proxy_bridge};
pub use broker::{
    BrokerRequest, BrokerResponse, BrokerTransportFuture, BrokerUpstreamRequest,
    BrokerUpstreamResponse, BrokerUpstreamTransport, CredentialBroker, ReqwestHttpsTransport,
};
pub use config::{
    normalize_allow_domain, parse_allow_preset, parse_credential_spec, validate_credential_spec,
    BrokerEnvExport, BrokerEnvValue, CredentialPreset, CredentialRoute, EgressProxyPolicy,
    ParsedCredentialSpec, ProxyStatsSnapshot, BROKER_LOCAL_HOST_SUFFIX, BROKER_REDACTED_MARKER,
    DEFAULT_BROKER_MAX_BODY_BYTES, DEFAULT_PROXY_IDLE_TIMEOUT_SECS, DEFAULT_PROXY_MAX_CONCURRENCY,
    DEFAULT_PROXY_MAX_HEADER_BYTES,
};
pub use http::redact_secret_variants;
pub use server::HostEgressProxy;
pub use ssrf::{
    is_public_ip, is_public_ipv4, is_public_ipv6, validate_resolved_public_addrs,
    ProductionDnsResolver, ResolveFuture, UpstreamResolver,
};
