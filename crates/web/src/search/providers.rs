//! Contract between the search coordinator and concrete provider adapters (`exa_mcp`, `keenable`,
//! `tavily`, `brave`, `exa`, `custom_http`).

use crate::egress::WebEgressRuntime;
use crate::error::{WebError, WebResult};
use crate::policy::DestinationPolicy;
use async_trait::async_trait;
use corin::core::CancelToken;
use elfin_ir::WebSearchHit;
use std::time::Duration;

/// Provider-environment failures where another provider in `fallback_chain` may still serve the
/// query. Caller-level validation errors never fall through.
pub const ENVIRONMENT_FAILURE_CODES: &[&str] = &[
    "dns_failure",
    "connection_failed",
    "private_address_blocked",
    "proxy_ipv6_unsupported",
    "redirect_not_allowed",
    "unsupported_content_encoding",
    "response_too_large",
    "request_too_large",
    "search_challenge",
    "search_parse_failed",
    "protocol_error",
];

pub fn is_environment_failure(code: &str) -> bool {
    ENVIRONMENT_FAILURE_CODES.contains(&code)
}

#[derive(Debug, Clone)]
pub struct SearchQuery {
    pub query: String,
    pub allowed_domains: Vec<String>,
    pub blocked_domains: Vec<String>,
    pub limit: usize,
}

#[derive(Debug, Clone)]
pub struct SearchResultSet {
    pub provider_id: String,
    pub hits: Vec<WebSearchHit>,
}

/// Push domain filters into the query string via `site:` / `-site:` for backends without native
/// domain-filter fields (local authoritative filter still runs afterwards).
pub fn site_filtered_query(req: &SearchQuery) -> String {
    if req.allowed_domains.is_empty() && req.blocked_domains.is_empty() {
        return req.query.clone();
    }
    let mut parts = vec![req.query.clone()];
    if !req.allowed_domains.is_empty() {
        let sites: Vec<String> = req
            .allowed_domains
            .iter()
            .map(|d| format!("site:{d}"))
            .collect();
        if sites.len() > 1 {
            parts.push(format!("({})", sites.join(" OR ")));
        } else {
            parts.push(sites[0].clone());
        }
    }
    for blocked in &req.blocked_domains {
        parts.push(format!("-site:{blocked}"));
    }
    parts.join(" ")
}

#[async_trait]
pub trait SearchProvider: Send + Sync {
    fn id(&self) -> &str;
    fn kind(&self) -> &'static str;
    fn endpoint(&self) -> &str;

    async fn search(
        &self,
        req: &SearchQuery,
        runtime: &WebEgressRuntime,
        policy: &DestinationPolicy,
        timeout: Duration,
        cancel: &CancelToken,
    ) -> WebResult<SearchResultSet>;

    /// Whether the next provider in `fallback_chain` may still serve the query after `failure`.
    fn falls_through(&self, failure: &WebError) -> bool;
}
