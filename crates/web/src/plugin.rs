//! Corin Tier-1 [`WebPlugin`] mounting [`WebService`] on `"web@1"`.
//!
//! Strictly follows Corin ADR 0015:
//! - Fiber owns lifecycle (`apply` builds runtime/coordinators, `ctx.effect` registers LIFO cache
//!   and budget cleanup, `corin::Mounted<WebService>` tracks live generation);
//! - Pure numeric knobs (`search.num_results`, `search.timeout_seconds`, `fetch.max_tokens`,
//!   `fetch.timeout_seconds`) hot-update via `volatile_paths` / `apply_volatile`;
//! - Policy, credential, mode, provider, and egress changes trigger Corin `Fiber::update` full
//!   reload so in-flight calls drain, stale caches purge, and grants re-authorize cleanly.

use crate::config::{validate_config, web_config_schema, WebPluginConfig, WEB_VOLATILE_PATHS};
use crate::credentials::{EnvLookup, ProcessEnvLookup};
use crate::egress::{ProductionDnsResolver, UpstreamResolver};
use crate::error::WebError;
use crate::service::{WebService, WEB_SERVICE_KEY};
use corin::core::{BoxFuture, CancelToken, Config, Ctx, Disposable, Plugin, ValidationError};
use elfin_contracts::WebContractService;
use std::sync::Arc;

/// Corin Tier-1 plugin mounting [`WebService`] on service key `"web@1"`.
pub struct WebPlugin {
    mounted: corin::Mounted<WebService>,
    resolver: Arc<dyn UpstreamResolver>,
    env: Arc<dyn EnvLookup>,
}

impl Default for WebPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl WebPlugin {
    pub fn new() -> Self {
        Self {
            mounted: Default::default(),
            resolver: Arc::new(ProductionDnsResolver),
            env: Arc::new(ProcessEnvLookup),
        }
    }

    /// Inject a custom DNS resolver (for deterministic offline tests).
    pub fn with_resolver(mut self, resolver: Arc<dyn UpstreamResolver>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Inject a custom environment lookup (for deterministic credential tests).
    pub fn with_env_lookup(mut self, env: Arc<dyn EnvLookup>) -> Self {
        self.env = env;
        self
    }

    /// Host-side control-plane handle to the currently mounted [`WebService`].
    pub fn service(&self) -> Option<Arc<WebService>> {
        self.mounted.current()
    }
}

impl Plugin for WebPlugin {
    fn name(&self) -> &str {
        "elfin-web"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn provision(&self) -> Vec<String> {
        vec![WEB_SERVICE_KEY.to_string()]
    }

    fn config_schema(&self) -> Option<String> {
        Some(web_config_schema())
    }

    fn volatile_paths(&self) -> Vec<String> {
        WEB_VOLATILE_PATHS
            .iter()
            .map(|p| (*p).to_string())
            .collect()
    }

    fn apply_volatile(&self, _ctx: &Ctx, values: &[(String, Config)]) -> corin::core::Result<()> {
        let svc = self
            .service()
            .ok_or_else(|| -> corin::core::Error { "elfin-web plugin is not mounted".into() })?;
        svc.update_config(|cfg| {
            elfin_contracts::config::apply_volatile(cfg, values, WEB_VOLATILE_PATHS)
                .map_err(WebError::config)
        })
        .map_err(|e| -> corin::core::Error { Box::new(e) })
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        let parsed: WebPluginConfig = if raw.is_null() {
            WebPluginConfig::default()
        } else {
            serde_json::from_value(raw).map_err(|e| ValidationError {
                issues: vec![format!("config schema error: {e}")],
            })?
        };
        validate_config(&parsed).map_err(|issues| ValidationError { issues })?;
        elfin_contracts::config::resolved(&parsed)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let mounted = self.mounted.clone();
        let resolver = Arc::clone(&self.resolver);
        let env = Arc::clone(&self.env);
        Box::pin(async move {
            let parsed: WebPluginConfig = if config.is_null() {
                WebPluginConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> corin::core::Error {
                    format!("invalid elfin-web config: {e}").into()
                })?
            };
            let service = Arc::new(
                WebService::build(parsed, resolver, env.as_ref(), CancelToken::new())
                    .await
                    .map_err(|e| -> corin::core::Error { Box::new(e) })?,
            );
            WebContractService::provide(&ctx, Arc::clone(&service))?;
            let svc_for_dispose = Arc::clone(&service);
            ctx.effect(move |_| {
                Disposable::sync(move || {
                    svc_for_dispose.shutdown();
                })
            });
            mounted.publish(&ctx, service)?;
            Ok(())
        })
    }
}
