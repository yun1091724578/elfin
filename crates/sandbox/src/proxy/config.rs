//! Pure Tier-0 configuration, domain presets, credential route specs, and stats DTOs for the
//! Phase 3B host-side egress proxy and zero-trust credential broker.

use elfin_ir::catalog::host_matches;
use elfin_ir::SecretString;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io;

/// Default maximum number of concurrent proxied client connections.
pub const DEFAULT_PROXY_MAX_CONCURRENCY: usize = 64;

/// Default idle timeout in seconds for tunneled `CONNECT` streams and upstream requests.
pub const DEFAULT_PROXY_IDLE_TIMEOUT_SECS: u64 = 120;

/// Default maximum incoming HTTP request header block size in bytes (16 KiB).
pub const DEFAULT_PROXY_MAX_HEADER_BYTES: usize = 16 * 1024;

/// Default maximum request/response body size buffered by the credential broker (16 MiB).
pub const DEFAULT_BROKER_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Replacement marker substituted whenever a real broker secret appears in an upstream response.
pub const BROKER_REDACTED_MARKER: &str = "[REDACTED_BROKER_SECRET]";

/// Virtual local domain suffix routed to the host credential broker (`<route_id>.elfin.local`).
pub const BROKER_LOCAL_HOST_SUFFIX: &str = ".elfin.local";

/// Built-in ecosystem domain allowlist and credential route presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialPreset {
    Rust,
    Node,
    Python,
    Github,
}

impl CredentialPreset {
    /// Return all built-in ecosystem presets in canonical order.
    pub const fn all() -> &'static [Self] {
        &[Self::Rust, Self::Node, Self::Python, Self::Github]
    }

    /// Parse a preset name from CLI flags or configuration (case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rust" | "cargo" => Some(Self::Rust),
            "node" | "npm" | "yarn" | "pnpm" => Some(Self::Node),
            "python" | "pypi" | "pip" | "uv" => Some(Self::Python),
            "github" | "gh" => Some(Self::Github),
            _ => None,
        }
    }

    /// Canonical lowercase preset identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Node => "node",
            Self::Python => "python",
            Self::Github => "github",
        }
    }

    /// Canonical HTTPS domains required by this ecosystem preset.
    pub const fn domains(self) -> &'static [&'static str] {
        match self {
            Self::Rust => &[
                "crates.io",
                "static.crates.io",
                "index.crates.io",
                "static.rust-lang.org",
                "releases.rust-lang.org",
            ],
            Self::Node => &["registry.npmjs.org", "registry.yarnpkg.com"],
            Self::Python => &["pypi.org", "files.pythonhosted.org"],
            Self::Github => &[
                "github.com",
                "api.github.com",
                "objects.githubusercontent.com",
                "raw.githubusercontent.com",
                "codeload.github.com",
            ],
        }
    }

    /// Build a standard host-only [`CredentialRoute`] for this ecosystem preset using `secret`.
    pub fn default_credential_route(self, secret: SecretString) -> CredentialRoute {
        match self {
            Self::Rust => {
                CredentialRoute::new("cargo", "https://crates.io", "Authorization", "", secret)
                    .with_env_exports(vec![BrokerEnvExport::token("CARGO_REGISTRY_TOKEN")])
            }
            Self::Node => CredentialRoute::new(
                "npm",
                "https://registry.npmjs.org",
                "Authorization",
                "Bearer ",
                secret,
            )
            .with_env_exports(vec![
                BrokerEnvExport::token("NPM_TOKEN"),
                BrokerEnvExport::url("NPM_CONFIG_REGISTRY"),
            ]),
            Self::Python => CredentialRoute::new(
                "pypi",
                "https://upload.pypi.org",
                "Authorization",
                "Bearer ",
                secret,
            )
            .with_env_exports(vec![BrokerEnvExport::token("PYPI_TOKEN")]),
            Self::Github => CredentialRoute::new(
                "github",
                "https://api.github.com",
                "Authorization",
                "Bearer ",
                secret,
            )
            .with_env_exports(vec![
                BrokerEnvExport::token("GH_TOKEN"),
                BrokerEnvExport::token("GITHUB_TOKEN"),
            ]),
        }
    }
}

/// Value binding strategy for an ecosystem environment variable exported to a sandboxed child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerEnvValue {
    /// Export the per-session random placeholder token (`elfin_broker_<32hex>`), never the real secret.
    PlaceholderToken,
    /// Export the local broker base URL (`http://127.0.0.1:<port>/broker/<route_id>`).
    BrokerBaseUrl,
    /// Export a template string with `{url}` and `{token}` substituted by the broker URL and placeholder.
    Template(String),
}

/// Extra environment variable exported to sandboxed children for a [`CredentialRoute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerEnvExport {
    pub env_name: String,
    pub value: BrokerEnvValue,
}

impl BrokerEnvExport {
    /// Export the route's placeholder token under `env_name`.
    pub fn token(env_name: impl Into<String>) -> Self {
        Self {
            env_name: env_name.into(),
            value: BrokerEnvValue::PlaceholderToken,
        }
    }

    /// Export the route's local broker base URL under `env_name`.
    pub fn url(env_name: impl Into<String>) -> Self {
        Self {
            env_name: env_name.into(),
            value: BrokerEnvValue::BrokerBaseUrl,
        }
    }

    /// Export a templated string (`{url}` / `{token}`) under `env_name`.
    pub fn template(env_name: impl Into<String>, template: impl Into<String>) -> Self {
        Self {
            env_name: env_name.into(),
            value: BrokerEnvValue::Template(template.into()),
        }
    }
}

/// One host-side zero-trust credential injection route.
///
/// The real `secret` stays exclusively in host memory and is injected ONLY into HTTPS requests
/// sent to `upstream_origin` after constant-time verification of the per-session placeholder token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRoute {
    /// Lowercase route identifier matching `[a-z0-9_-]{1,32}` (e.g. `github`, `npm`, `openai`).
    pub id: String,
    /// Canonical HTTPS upstream origin (`https://api.github.com`), validated fail-closed.
    pub upstream_origin: String,
    /// Upstream HTTP header injected by the host (e.g. `Authorization`, `x-api-key`).
    pub auth_header: String,
    /// Prefix prepended before the real secret (e.g. `"Bearer "`, `"Basic "`, or `""`).
    pub auth_prefix: String,
    /// Real secret stored in a zeroizing [`SecretString`] (never exposed to the child process).
    pub secret: SecretString,
    /// Optional additional child environment exports bound to placeholder token / broker URL.
    pub env_exports: Vec<BrokerEnvExport>,
}

impl CredentialRoute {
    /// Create a new host-side credential broker route.
    pub fn new(
        id: impl Into<String>,
        upstream_origin: impl Into<String>,
        auth_header: impl Into<String>,
        auth_prefix: impl Into<String>,
        secret: SecretString,
    ) -> Self {
        Self {
            id: id.into(),
            upstream_origin: upstream_origin.into(),
            auth_header: auth_header.into(),
            auth_prefix: auth_prefix.into(),
            secret,
            env_exports: Vec::new(),
        }
    }

    /// Attach additional child environment variable exports for this route.
    pub fn with_env_exports(mut self, env_exports: Vec<BrokerEnvExport>) -> Self {
        self.env_exports = env_exports;
        self
    }

    /// Convert `self.id` into uppercase env-var suffix (`[A-Z0-9_]`).
    pub fn env_suffix(&self) -> String {
        self.id
            .chars()
            .map(|c| {
                if c == '-' {
                    '_'
                } else {
                    c.to_ascii_uppercase()
                }
            })
            .collect()
    }
}

/// Host egress proxy policy enforced for sandboxed child processes in `LoopbackProxy` mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressProxyPolicy {
    /// Allowed destination domains (exact host or strict `*.domain` subdomain match).
    pub allowed_domains: Vec<String>,
    /// Allowed destination TCP ports (default `[443]`).
    pub allowed_ports: Vec<u16>,
    /// Host-side zero-trust credential injection routes.
    pub credential_routes: Vec<CredentialRoute>,
    /// Maximum concurrent proxied connections (default `64`).
    pub max_concurrency: usize,
    /// Idle timeout in seconds for tunneled streams and upstream calls (default `120`).
    pub idle_timeout_secs: u64,
    /// Maximum incoming HTTP request header block size in bytes (default `16 KiB`).
    pub max_header_bytes: usize,
    /// Maximum buffered broker request/response body bytes (default `16 MiB`).
    pub max_broker_body_bytes: usize,
}

impl Default for EgressProxyPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl EgressProxyPolicy {
    /// Create a default fail-closed egress policy (empty domain allowlist, port `443` only).
    pub fn new() -> Self {
        Self {
            allowed_domains: Vec::new(),
            allowed_ports: vec![443],
            credential_routes: Vec::new(),
            max_concurrency: DEFAULT_PROXY_MAX_CONCURRENCY,
            idle_timeout_secs: DEFAULT_PROXY_IDLE_TIMEOUT_SECS,
            max_header_bytes: DEFAULT_PROXY_MAX_HEADER_BYTES,
            max_broker_body_bytes: DEFAULT_BROKER_MAX_BODY_BYTES,
        }
    }

    /// Append domains to the egress allowlist (deduplicated, normalized lowercase).
    pub fn with_allowed_domains<I, S>(mut self, domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        for domain in domains {
            let d = domain.into().trim().to_ascii_lowercase();
            if !d.is_empty() && !self.allowed_domains.iter().any(|existing| existing == &d) {
                self.allowed_domains.push(d);
            }
        }
        self
    }

    /// Add all domains for a built-in [`CredentialPreset`].
    pub fn with_preset(self, preset: CredentialPreset) -> Self {
        self.with_allowed_domains(preset.domains().iter().copied())
    }

    /// Add all domains for multiple [`CredentialPreset`] values.
    pub fn with_presets<I>(mut self, presets: I) -> Self
    where
        I: IntoIterator<Item = CredentialPreset>,
    {
        for preset in presets {
            self = self.with_preset(preset);
        }
        self
    }

    /// Replace allowed destination ports.
    pub fn with_allowed_ports(mut self, allowed_ports: Vec<u16>) -> Self {
        self.allowed_ports = allowed_ports;
        self
    }

    /// Register one host-side credential broker route.
    pub fn with_credential_route(mut self, route: CredentialRoute) -> Self {
        self.credential_routes.push(route);
        self
    }

    /// Register multiple host-side credential broker routes.
    pub fn with_credential_routes(mut self, routes: Vec<CredentialRoute>) -> Self {
        self.credential_routes.extend(routes);
        self
    }

    /// Override maximum concurrent connection semaphore capacity.
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.max_concurrency = max_concurrency;
        self
    }

    /// Override idle stream/request timeout in seconds.
    pub fn with_idle_timeout_secs(mut self, idle_timeout_secs: u64) -> Self {
        self.idle_timeout_secs = idle_timeout_secs;
        self
    }

    /// Override maximum incoming HTTP header block size in bytes.
    pub fn with_max_header_bytes(mut self, max_header_bytes: usize) -> Self {
        self.max_header_bytes = max_header_bytes;
        self
    }

    /// Override maximum buffered broker request/response body size in bytes.
    pub fn with_max_broker_body_bytes(mut self, max_broker_body_bytes: usize) -> Self {
        self.max_broker_body_bytes = max_broker_body_bytes;
        self
    }

    /// Returns `true` if `host` matches any configured allowlisted domain (exact or `*.domain`).
    pub fn is_domain_allowed(&self, host: &str) -> bool {
        let trimmed = host.trim();
        if trimmed.is_empty() || trimmed.ends_with('.') {
            return false;
        }
        self.allowed_domains
            .iter()
            .any(|allowed| host_matches(trimmed, allowed))
    }

    /// Returns `true` if `port` is non-zero and present in `allowed_ports`.
    pub fn is_port_allowed(&self, port: u16) -> bool {
        port != 0 && self.allowed_ports.contains(&port)
    }

    /// Validate policy bounds and basic invariants fail-closed.
    pub fn validate(&self) -> io::Result<()> {
        if self.max_concurrency == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "egress proxy max_concurrency must be > 0",
            ));
        }
        if self.idle_timeout_secs == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "egress proxy idle_timeout_secs must be > 0",
            ));
        }
        if self.max_header_bytes < 512 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "egress proxy max_header_bytes must be >= 512",
            ));
        }
        if self.max_broker_body_bytes == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "egress proxy max_broker_body_bytes must be > 0",
            ));
        }
        for &port in &self.allowed_ports {
            if port == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "egress proxy allowed_ports must not contain port 0",
                ));
            }
        }
        let mut seen_domains = BTreeSet::new();
        for domain in &self.allowed_domains {
            let trimmed = domain.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('.')
                || trimmed.ends_with('.')
                || trimmed.contains('*')
                || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid egress allowlist domain `{domain}`"),
                ));
            }
            seen_domains.insert(trimmed.to_ascii_lowercase());
        }
        Ok(())
    }
}

/// Snapshot of runtime counters observed by [`crate::HostEgressProxy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyStatsSnapshot {
    pub total_connections: u64,
    pub active_connections: u64,
    pub connect_allowed: u64,
    pub connect_denied_domain: u64,
    pub connect_denied_port: u64,
    pub connect_denied_ssrf: u64,
    pub forward_allowed: u64,
    pub forward_denied: u64,
    pub broker_requests_allowed: u64,
    pub broker_requests_denied: u64,
    pub broker_secrets_redacted: u64,
    pub malformed_requests: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_parse_and_expand_expected_domains() {
        assert_eq!(
            CredentialPreset::parse("rust"),
            Some(CredentialPreset::Rust)
        );
        assert_eq!(
            CredentialPreset::parse("CARGO"),
            Some(CredentialPreset::Rust)
        );
        assert_eq!(
            CredentialPreset::parse("node"),
            Some(CredentialPreset::Node)
        );
        assert_eq!(
            CredentialPreset::parse("pypi"),
            Some(CredentialPreset::Python)
        );
        assert_eq!(
            CredentialPreset::parse("github"),
            Some(CredentialPreset::Github)
        );
        assert_eq!(CredentialPreset::parse("unknown"), None);

        let policy = EgressProxyPolicy::new()
            .with_preset(CredentialPreset::Rust)
            .with_preset(CredentialPreset::Github);
        assert!(policy.is_domain_allowed("crates.io"));
        assert!(policy.is_domain_allowed("sub.crates.io"));
        assert!(policy.is_domain_allowed("api.github.com"));
        assert!(!policy.is_domain_allowed("evil-github.com"));
        assert!(!policy.is_domain_allowed("crates.io."));
        assert!(policy.is_port_allowed(443));
        assert!(!policy.is_port_allowed(80));
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn policy_validation_rejects_zero_bounds_and_wildcard_domains() {
        assert!(EgressProxyPolicy::new()
            .with_max_concurrency(0)
            .validate()
            .is_err());
        assert!(EgressProxyPolicy::new()
            .with_idle_timeout_secs(0)
            .validate()
            .is_err());
        assert!(EgressProxyPolicy::new()
            .with_max_header_bytes(64)
            .validate()
            .is_err());
        assert!(EgressProxyPolicy::new()
            .with_max_broker_body_bytes(0)
            .validate()
            .is_err());
        assert!(EgressProxyPolicy::new()
            .with_allowed_ports(vec![0])
            .validate()
            .is_err());
        assert!(EgressProxyPolicy::new()
            .with_allowed_domains(["*.github.com"])
            .validate()
            .is_err());
    }

    #[test]
    fn credential_route_debug_never_exposes_secret() {
        let route = CredentialPreset::Github
            .default_credential_route(SecretString::new("ghp_super_secret_token_999"));
        let dbg = format!("{route:?}");
        assert!(!dbg.contains("ghp_super_secret_token_999"), "{dbg}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
        assert_eq!(route.env_suffix(), "GITHUB");
    }
}
