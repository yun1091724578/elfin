//! Corin Tier-1 `"web@1"` service implementing [`elfin_contracts::WebContract`].

use crate::config::{validate_config, WebPluginConfig};
use crate::credentials::{EnvLookup, ProcessEnvLookup};
use crate::egress::{ProductionDnsResolver, UpstreamResolver, WebEgressRuntime};
use crate::error::{WebError, WebResult};
use crate::fetch::WebFetchCoordinator;
use crate::search::WebSearchCoordinator;
use corin::core::sync::RwLock;
use corin::core::{CallContext, CancelToken, ErrorPayload};
use elfin_contracts::WebContract;
pub use elfin_ir::WEB_SERVICE_KEY;
use elfin_ir::{
    WebCapabilities, WebFetchRequest, WebFetchResponse, WebSearchRequest, WebSearchResponse,
};
use std::sync::Arc;

struct LiveKnobs {
    config: WebPluginConfig,
}

/// Pre-validate a [`WebPluginConfig`] (including destination grants, env credentials, and custom
/// CA bundle loading) without mounting a plugin. Used by CLI startup to degrade cleanly with a
/// warning while keeping `WebPlugin` and `mount_host_stack` strictly fail-closed.
pub async fn preflight_web_config(config: &WebPluginConfig, cancel: CancelToken) -> WebResult<()> {
    let _ = WebService::build(
        config.clone(),
        Arc::new(ProductionDnsResolver),
        &ProcessEnvLookup,
        cancel,
    )
    .await?;
    Ok(())
}

/// Concrete Tier-1 `web@1` service owning egress runtime, search coordinator, and session-scoped
/// fetch cache.
pub struct WebService {
    knobs: RwLock<LiveKnobs>,
    runtime: WebEgressRuntime,
    search: Option<WebSearchCoordinator>,
    fetch: Option<WebFetchCoordinator>,
}

impl WebService {
    /// Build a validated [`WebService`] from `config`, authorizing all destination grants BEFORE
    /// resolving any search provider credentials and loading custom CA bundles off the Tokio
    /// executor via `corin::core::run_blocking_io`.
    pub async fn build(
        config: WebPluginConfig,
        resolver: Arc<dyn UpstreamResolver>,
        env: &dyn EnvLookup,
        cancel: CancelToken,
    ) -> WebResult<Self> {
        if let Err(issues) = validate_config(&config) {
            return Err(WebError::config(issues.join("; ")));
        }
        let runtime = WebEgressRuntime::build(&config.egress, resolver, cancel).await?;
        let search = WebSearchCoordinator::build(&config.search, env)?;
        let fetch = WebFetchCoordinator::build(&config.fetch)?;
        Ok(Self {
            knobs: RwLock::new(LiveKnobs { config }),
            runtime,
            search,
            fetch,
        })
    }

    pub fn config(&self) -> WebPluginConfig {
        self.knobs.read().config.clone()
    }

    /// Atomically apply validated volatile config updates (numeric search/fetch knobs only).
    pub fn update_config(
        &self,
        f: impl FnOnce(&mut WebPluginConfig) -> WebResult<()>,
    ) -> WebResult<()> {
        let mut guard = self.knobs.write();
        let mut candidate = guard.config.clone();
        f(&mut candidate)?;
        if let Err(issues) = validate_config(&candidate) {
            return Err(WebError::config(issues.join("; ")));
        }
        guard.config = candidate;
        Ok(())
    }

    /// Release all in-memory cache and search budget state on Fiber disposal.
    pub fn shutdown(&self) {
        if let Some(ref s) = self.search {
            s.clear_all();
        }
        if let Some(ref f) = self.fetch {
            f.clear_all();
        }
    }

    pub fn capabilities_snapshot(&self) -> WebCapabilities {
        let cfg = self.knobs.read().config.clone();
        WebCapabilities {
            search_enabled: self.search.is_some(),
            fetch_enabled: self.fetch.is_some(),
            search_mode: cfg.search.mode.as_str().to_string(),
            fetch_mode: cfg.fetch.mode.as_str().to_string(),
            search_providers: self
                .search
                .as_ref()
                .map(WebSearchCoordinator::provider_summaries)
                .unwrap_or_default(),
            search_num_results: cfg.search.num_results,
            search_timeout_seconds: cfg.search.timeout_seconds,
            fetch_max_tokens: cfg.fetch.max_tokens,
            fetch_timeout_seconds: cfg.fetch.timeout_seconds,
            egress_proxy_origin: self.runtime.proxy_origin().map(str::to_string),
            egress_proxy_dns: self
                .runtime
                .proxy_origin()
                .map(|_| self.runtime.proxy_dns().as_str().to_string()),
        }
    }
}

#[corin::service_impl]
impl WebContract for WebService {
    async fn capabilities(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<WebCapabilities, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(WebError::cancelled("web@1::capabilities cancelled").to_error_payload());
        }
        Ok(self.capabilities_snapshot())
    }

    async fn search(
        &self,
        ctx: CallContext,
        req: WebSearchRequest,
    ) -> std::result::Result<WebSearchResponse, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(WebError::cancelled("web@1::search cancelled").to_error_payload());
        }
        let Some(ref coordinator) = self.search else {
            return Err(WebError::new("capability_disabled")
                .with_hint("web_search is disabled by configuration")
                .to_error_payload());
        };
        let (default_num_results, timeout_seconds) = {
            let guard = self.knobs.read();
            (
                guard.config.search.num_results,
                guard.config.search.timeout_seconds,
            )
        };
        coordinator
            .execute(
                req,
                &self.runtime,
                default_num_results,
                timeout_seconds,
                ctx.cancel(),
            )
            .await
            .map_err(|e| e.to_error_payload())
    }

    async fn fetch(
        &self,
        ctx: CallContext,
        req: WebFetchRequest,
    ) -> std::result::Result<WebFetchResponse, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(WebError::cancelled("web@1::fetch cancelled").to_error_payload());
        }
        let Some(ref coordinator) = self.fetch else {
            return Err(WebError::new("capability_disabled")
                .with_hint("web_fetch is disabled by configuration")
                .to_error_payload());
        };
        let (max_tokens, timeout_seconds) = {
            let guard = self.knobs.read();
            (
                guard.config.fetch.max_tokens,
                guard.config.fetch.timeout_seconds,
            )
        };
        coordinator
            .execute(
                req,
                &self.runtime,
                max_tokens,
                timeout_seconds,
                ctx.cancel(),
            )
            .await
            .map_err(|e| e.to_error_payload())
    }

    async fn release_session(
        &self,
        ctx: CallContext,
        session_id: String,
    ) -> std::result::Result<(), ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(WebError::cancelled("web@1::release_session cancelled").to_error_payload());
        }
        if let Some(ref s) = self.search {
            s.release_session(&session_id);
        }
        if let Some(ref f) = self.fetch {
            f.release_session(&session_id);
        }
        Ok(())
    }
}
