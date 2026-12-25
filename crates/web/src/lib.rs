#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Tier-1 Corin `"web@1"` plugin providing SSRF-hardened `web_search` and `web_fetch` for `elfin`.

pub mod config;
pub mod convert;
pub mod credentials;
pub mod egress;
mod egress_http1;
pub mod error;
pub mod fetch;
pub mod gzip;
pub mod plugin;
pub mod policy;
pub mod search;
pub mod service;
pub mod text;
pub mod url_norm;

pub use config::{
    validate_config, web_config_schema, CustomAuthLocation, CustomEndpointGrant,
    CustomHttpAuthConfig, CustomHttpMethod, CustomHttpProviderConfig, CustomHttpRequestConfig,
    CustomHttpResponseMapping, ProxyDnsMode, SearchProviderConfig, WebEgressConfig, WebFetchConfig,
    WebFetchMode, WebPluginConfig, WebSearchConfig, WebSearchMode, WEB_VOLATILE_PATHS,
};
pub use credentials::{EnvLookup, ProcessEnvLookup, ResolvedSearchCredentials};
pub use egress::{ProductionDnsResolver, UpstreamResolver, WebEgressRuntime};
pub use error::{WebError, WebResult};
pub use plugin::WebPlugin;
pub use policy::DestinationPolicy;
pub use service::{preflight_web_config, WebService, WEB_SERVICE_KEY};
