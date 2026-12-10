use crate::config::{validate_config_complete, ProviderPluginConfig};
use crate::service::{ProviderService, PROVIDER_SERVICE_KEY};
use crate::transport::HttpTransport;
use corin::core::sync::RwLock;
use corin::core::{BoxFuture, Config, Ctx, Disposable, Plugin, ValidationError};
use elfin_contracts::ProviderContractService;
use std::sync::{Arc, OnceLock};

/// T1 Corin plugin that mounts [`ProviderService`] on key `"provider@1"` via
/// [`ProviderContractService`].
///
/// Cross-service callers consume `"provider@1"` through [`elfin_contracts::ProviderContractClient`];
/// host-side model/credential hot updates flow through Corin's [`corin::core::Fiber::update`]
/// volatile hot-reload lifecycle (`PROVIDER_VOLATILE_PATHS`), reusing the live [`ProviderService`]
/// and HTTP/2 + TLS connection pool without restarting the fiber.
/// Hot-reloadable top-level config paths supported by [`ProviderPlugin::apply_volatile`]
/// (enabling zero-restart `fiber.update(...)` with HTTP/2 & TLS connection pool reuse).
pub const PROVIDER_VOLATILE_PATHS: &[&str] = &[
    "providers",
    "models",
    "default_model",
    "default_timeouts",
    "default_retry",
    "default_limits",
];

#[derive(Clone, Default)]
pub struct ProviderPlugin {
    transport: Option<Arc<dyn HttpTransport>>,
    default_transport: Arc<OnceLock<Arc<dyn HttpTransport>>>,
    mounted: Arc<RwLock<Option<Arc<ProviderService>>>>,
    last_config: Arc<RwLock<ProviderPluginConfig>>,
}

impl ProviderPlugin {
    pub fn new() -> Self {
        Self {
            transport: None,
            default_transport: Arc::new(OnceLock::new()),
            mounted: Arc::new(RwLock::new(None)),
            last_config: Arc::new(RwLock::new(ProviderPluginConfig::default())),
        }
    }

    /// Inject a custom `HttpTransport` (e.g. `TapeRecorder`, `TapeReplayTransport`, or mock transport).
    pub fn with_transport(transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            transport: Some(transport),
            default_transport: Arc::new(OnceLock::new()),
            mounted: Arc::new(RwLock::new(None)),
            last_config: Arc::new(RwLock::new(ProviderPluginConfig::default())),
        }
    }

    /// Host-side control-plane handle to the currently mounted [`ProviderService`].
    pub fn service(&self) -> Option<Arc<ProviderService>> {
        self.mounted.read().clone()
    }
}

impl Plugin for ProviderPlugin {
    fn name(&self) -> &str {
        "elfin-provider"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn provision(&self) -> Vec<String> {
        vec![PROVIDER_SERVICE_KEY.to_string()]
    }

    fn config_schema(&self) -> Option<String> {
        Some(
            serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "ProviderPluginConfig",
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "providers": { "type": "object" },
                    "models": { "type": "object" },
                    "default_model": { "type": ["string", "null"] },
                    "default_timeouts": { "type": "object" },
                    "default_retry": { "type": "object" },
                    "default_limits": { "type": "object" }
                }
            })
            .to_string(),
        )
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        if raw.is_null() {
            return Ok(raw);
        }
        let parsed: ProviderPluginConfig =
            serde_json::from_value(raw.clone()).map_err(|e| ValidationError {
                issues: vec![format!("config schema error: {e}")],
            })?;
        validate_config_complete(&parsed).map_err(|issues| ValidationError { issues })?;
        Ok(raw)
    }

    fn volatile_paths(&self) -> Vec<String> {
        PROVIDER_VOLATILE_PATHS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    }

    fn apply_volatile(&self, _ctx: &Ctx, values: &[(String, Config)]) -> corin::core::Result<()> {
        let svc = self
            .service()
            .ok_or_else(|| -> corin::core::Error { "elfin-provider is not mounted".into() })?;
        let mut candidate = self.last_config.read().clone();
        for (path, val) in values {
            match path.as_str() {
                "providers" => {
                    candidate.providers = if val.is_null() {
                        Default::default()
                    } else {
                        serde_json::from_value(val.clone()).map_err(|e| {
                            format!("invalid volatile provider config `providers`: {e}")
                        })?
                    };
                }
                "models" => {
                    candidate.models = if val.is_null() {
                        Default::default()
                    } else {
                        serde_json::from_value(val.clone()).map_err(|e| {
                            format!("invalid volatile provider config `models`: {e}")
                        })?
                    };
                }
                "default_model" => {
                    candidate.default_model = if val.is_null() {
                        None
                    } else {
                        serde_json::from_value(val.clone()).map_err(|e| {
                            format!("invalid volatile provider config `default_model`: {e}")
                        })?
                    };
                }
                "default_timeouts" => {
                    candidate.default_timeouts = if val.is_null() {
                        Default::default()
                    } else {
                        serde_json::from_value(val.clone()).map_err(|e| {
                            format!("invalid volatile provider config `default_timeouts`: {e}")
                        })?
                    };
                }
                "default_retry" => {
                    candidate.default_retry = if val.is_null() {
                        Default::default()
                    } else {
                        serde_json::from_value(val.clone()).map_err(|e| {
                            format!("invalid volatile provider config `default_retry`: {e}")
                        })?
                    };
                }
                "default_limits" => {
                    candidate.default_limits = if val.is_null() {
                        Default::default()
                    } else {
                        serde_json::from_value(val.clone()).map_err(|e| {
                            format!("invalid volatile provider config `default_limits`: {e}")
                        })?
                    };
                }
                other => {
                    return Err(format!("unknown volatile provider config path `{other}`").into());
                }
            }
        }
        if let Err(issues) = validate_config_complete(&candidate) {
            return Err(format!("invalid elfin-provider config: {}", issues.join("; ")).into());
        }
        svc.apply_config(&candidate)
            .map_err(|e| -> corin::core::Error { e.to_string().into() })?;
        *self.last_config.write() = candidate;
        Ok(())
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let transport = self.transport.clone();
        let default_transport = Arc::clone(&self.default_transport);
        let mounted = Arc::clone(&self.mounted);
        let last_config = Arc::clone(&self.last_config);
        Box::pin(async move {
            let transport = match transport {
                Some(t) => t,
                None => {
                    if let Some(existing) = default_transport.get() {
                        Arc::clone(existing)
                    } else {
                        let created: Arc<dyn HttpTransport> = Arc::new(
                            crate::transport::ReqwestTransport::new()
                                .map_err(|e| -> corin::core::Error { e.to_string().into() })?,
                        );
                        Arc::clone(default_transport.get_or_init(|| created))
                    }
                }
            };
            let service = Arc::new(ProviderService::with_ctx(&ctx, transport));

            let mut active_cfg = ProviderPluginConfig::default();
            if !config.is_null() {
                let parsed: ProviderPluginConfig =
                    serde_json::from_value(config).map_err(|e| -> corin::core::Error {
                        format!("invalid elfin-provider config: {e}").into()
                    })?;
                service
                    .apply_config(&parsed)
                    .map_err(|e| -> corin::core::Error { e.to_string().into() })?;
                active_cfg = parsed;
            }

            ProviderContractService::provide(&ctx, Arc::clone(&service))?;
            *last_config.write() = active_cfg;
            *mounted.write() = Some(Arc::clone(&service));
            let mounted_clear = Arc::clone(&mounted);
            ctx.effect(move |_| {
                Disposable::sync(move || {
                    let mut slot = mounted_clear.write();
                    if slot.as_ref().is_some_and(|s| Arc::ptr_eq(s, &service)) {
                        *slot = None;
                    }
                })
            });
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corin::core::App;
    use elfin_contracts::ProviderContractClient;
    use serde_json::json;

    #[tokio::test]
    async fn fiber_update_hot_reloads_provider_without_restarting_service() {
        let app = App::new();
        let plugin = ProviderPlugin::new();
        let initial = json!({
            "providers": {
                "openai": {
                    "api": "openai-completions",
                    "base_url": "https://api.openai.com/v1"
                }
            },
            "models": {
                "openai/gpt-4o": {
                    "provider": "openai",
                    "id": "gpt-4o"
                }
            },
            "default_model": "openai/gpt-4o"
        });
        let fiber = app
            .plugin(Arc::new(plugin.clone()), initial)
            .await
            .expect("mount");
        let service_before = plugin.service().expect("mounted service");

        let updated = json!({
            "providers": {
                "openai": {
                    "api": "openai-completions",
                    "base_url": "https://api.openai.com/v1"
                }
            },
            "models": {
                "openai/gpt-4o": {
                    "provider": "openai",
                    "id": "gpt-4o"
                },
                "openai/gpt-4o-mini": {
                    "provider": "openai",
                    "id": "gpt-4o-mini"
                }
            },
            "default_model": "openai/gpt-4o-mini"
        });
        fiber.update(updated).await.expect("volatile fiber.update");

        let service_after = plugin.service().expect("mounted service after update");
        assert!(
            Arc::ptr_eq(&service_before, &service_after),
            "volatile fiber.update should hot-reload in place without restarting ProviderService"
        );

        let client = ProviderContractClient::new(&app.root);
        let models = client.list_models().await.expect("list_models");
        assert_eq!(models.len(), 2);
        assert!(models.iter().any(|m| m.id == "gpt-4o-mini"));

        // Invalid volatile update must fail closed and leave prior valid config intact.
        let invalid = json!({
            "providers": {
                "openai": {
                    "api": "openai-completions",
                    "base_url": "https://api.openai.com/v1"
                }
            },
            "models": {
                "bad/model": {
                    "provider": "missing-provider",
                    "id": "x"
                }
            }
        });
        assert!(
            fiber.update(invalid).await.is_err(),
            "invalid volatile config must fail closed"
        );
        let models_after_err = client
            .list_models()
            .await
            .expect("list_models after failed update");
        assert_eq!(models_after_err.len(), 2);

        app.close().await;
    }
}
