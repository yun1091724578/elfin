//! Immutable per-capability origin authorization policy (`DestinationPolicy`).
//!
//! Enforces strict precedence matching iCode: explicit `denied_origins` > scheme check
//! (`https` unless in `http_origins`) > optional `allowed_origins` allowlist.

use crate::error::{WebError, WebResult};
use crate::url_norm::{normalize_origin, url_origin};
use std::collections::BTreeSet;
use url::Url;

/// A single capability's immutable origin grants.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DestinationPolicy {
    pub private_origins: BTreeSet<String>,
    pub http_origins: BTreeSet<String>,
    pub allowed_origins: BTreeSet<String>,
    pub denied_origins: BTreeSet<String>,
}

impl DestinationPolicy {
    pub fn from_raw(
        private_origins: &[String],
        http_origins: &[String],
        allowed_origins: &[String],
        denied_origins: &[String],
    ) -> WebResult<Self> {
        Ok(Self {
            private_origins: parse_origin_set(private_origins)?,
            http_origins: parse_origin_set(http_origins)?,
            allowed_origins: parse_origin_set(allowed_origins)?,
            denied_origins: parse_origin_set(denied_origins)?,
        })
    }

    /// Authorize `url` and return its normalized origin string.
    pub fn check(&self, url: &str) -> WebResult<String> {
        let target = url_origin(url)?;
        if self.denied_origins.contains(&target) {
            return Err(WebError::new("origin_denied"));
        }
        let parsed = Url::parse(url).map_err(|_| WebError::new("invalid_url"))?;
        if parsed.scheme() != "https" && !self.http_origins.contains(&target) {
            return Err(WebError::new("http_not_allowed"));
        }
        if !self.allowed_origins.is_empty() && !self.allowed_origins.contains(&target) {
            return Err(WebError::new("origin_not_allowed"));
        }
        Ok(target)
    }

    /// Returns `true` when `origin` is explicitly allowed to resolve to non-public IP addresses.
    pub fn allows_private(&self, origin: &str) -> bool {
        self.private_origins.contains(origin)
    }
}

pub fn parse_origin_set(entries: &[String]) -> WebResult<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for raw in entries {
        out.insert(normalize_origin(raw)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_beats_allow_and_http_requires_explicit_grant() {
        let policy = DestinationPolicy::from_raw(
            &[],
            &["http://docs.internal".to_string()],
            &[
                "https://allowed.example".to_string(),
                "http://docs.internal".to_string(),
            ],
            &["https://allowed.example".to_string()],
        )
        .unwrap();

        assert_eq!(
            policy
                .check("https://allowed.example/page")
                .unwrap_err()
                .code,
            "origin_denied"
        );
        assert_eq!(
            policy.check("http://other.example/page").unwrap_err().code,
            "http_not_allowed"
        );
        assert_eq!(
            policy.check("https://other.example/page").unwrap_err().code,
            "origin_not_allowed"
        );
        assert_eq!(
            policy.check("http://docs.internal/index").unwrap(),
            "http://docs.internal"
        );
    }
}
