//! Pure Tier-0 wire DTOs for the `web@1` (`WebContract`) Corin service.
//!
//! Strictly zero async runtime, zero HTTP, zero Corin, and zero external URL dependencies.

use serde::{Deserialize, Serialize};

/// Canonical Corin service key for web search & web fetch (`web@1`).
pub const WEB_SERVICE_KEY: &str = "web@1";

/// Maximum title character count persisted inside structured search result metadata cards.
pub const WEB_SEARCH_TITLE_MAX_CHARS: usize = 200;

/// Secret-free summary of one configured search provider destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebProviderSummary {
    pub id: String,
    pub kind: String,
    pub origin: String,
}

/// Secret-free runtime capabilities reported by `web@1::capabilities`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebCapabilities {
    pub search_enabled: bool,
    pub fetch_enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub search_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fetch_mode: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub search_providers: Vec<WebProviderSummary>,
    #[serde(default)]
    pub search_num_results: usize,
    #[serde(default)]
    pub search_timeout_seconds: u64,
    #[serde(default)]
    pub fetch_max_tokens: usize,
    #[serde(default)]
    pub fetch_timeout_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_proxy_origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_proxy_dns: Option<String>,
}

/// Request payload for `web@1::search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSearchRequest {
    pub query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_domains: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_domains: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub num_results: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
}

/// Single search hit returned by a web search provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSearchHit {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

/// Compact source reference persisted in structured `ToolResultDetails::WebSearch` metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSearchResultRef {
    pub title: String,
    pub url: String,
}

/// Response payload for `web@1::search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSearchResponse {
    pub query: String,
    pub provider: String,
    pub results: Vec<WebSearchHit>,
    #[serde(default)]
    pub filtered_out: usize,
    #[serde(default)]
    pub truncated: bool,
    /// Model-facing JSON payload + untrusted-data citation footer.
    pub rendered_text: String,
}

/// Request payload for `web@1::fetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebFetchRequest {
    pub url: String,
    pub prompt: String,
    #[serde(default)]
    pub max_tokens: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
}

/// Response payload for `web@1::fetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebFetchResponse {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub content_type: String,
    pub bytes: usize,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub cache_hit: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_to: Option<String>,
    /// Model-facing converted page (or cross-site redirect notice) + untrusted-data citation footer.
    pub rendered_text: String,
}
