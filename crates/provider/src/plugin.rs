use crate::config::{expand_env_vars, validate_config_complete, ProviderPluginConfig};
use crate::service::{ProviderService, PROVIDER_SERVICE_KEY};
use crate::transport::{resolve_ca_cert_path, HttpTransport, ReqwestTransport};
use corin::core::sync::RwLock;
use corin::core::{BoxFuture, Config, Ctx, Plugin, ValidationError};
use elfin_contracts::ProviderContractService;
use std::sync::Arc;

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
    "extra_headers",
];

type CachedDefaultTransport = Option<(Option<String>, Arc<dyn HttpTransport>)>;

#[derive(Clone, Default)]
pub struct ProviderPlugin {
    transport: Option<Arc<dyn HttpTransport>>,
    default_transport: Arc<RwLock<CachedDefaultTransport>>,
    mounted: corin::Mounted<ProviderService>,
    last_config: Arc<RwLock<ProviderPluginConfig>>,
}

impl ProviderPlugin {
    pub fn new() -> Self {
        Self {
            transport: None,
            default_transport: Arc::new(RwLock::new(None)),
            mounted: Default::default(),
            last_config: Arc::new(RwLock::new(ProviderPluginConfig::default())),
        }
    }

    /// Inject a custom `HttpTransport` (e.g. `TapeRecorder`, `TapeReplayTransport`, or mock transport).
    pub fn with_transport(transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            transport: Some(transport),
            default_transport: Arc::new(RwLock::new(None)),
            mounted: Default::default(),
            last_config: Arc::new(RwLock::new(ProviderPluginConfig::default())),
        }
    }

    /// Host-side control-plane handle to the currently mounted [`ProviderService`].
    pub fn service(&self) -> Option<Arc<ProviderService>> {
        self.mounted.current()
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
                    "default_limits": { "type": "object" },
                    "ca_cert_path": { "type": ["string", "null"] },
                    "extra_headers": { "type": "object" }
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
                "extra_headers" => {
                    candidate.extra_headers = if val.is_null() {
                        Default::default()
                    } else {
                        serde_json::from_value(val.clone()).map_err(|e| {
                            format!("invalid volatile provider config `extra_headers`: {e}")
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
        svc.replace_config(&candidate)
            .map_err(|e| -> corin::core::Error { e.to_string().into() })?;
        *self.last_config.write() = candidate;
        Ok(())
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let transport = self.transport.clone();
        let default_transport = Arc::clone(&self.default_transport);
        let mounted = self.mounted.clone();
        let last_config = Arc::clone(&self.last_config);
        Box::pin(async move {
            let parsed_cfg: Option<ProviderPluginConfig> = if config.is_null() {
                None
            } else {
                Some(
                    serde_json::from_value(config).map_err(|e| -> corin::core::Error {
                        format!("invalid elfin-provider config: {e}").into()
                    })?,
                )
            };

            let transport = match transport {
                Some(t) => t,
                None => {
                    let expanded_ca =
                        match parsed_cfg.as_ref().and_then(|c| c.ca_cert_path.as_deref()) {
                            Some(raw) => Some(
                                expand_env_vars(raw)
                                    .map_err(|e| -> corin::core::Error { e.to_string().into() })?,
                            ),
                            None => None,
                        };
                    let effective_ca = resolve_ca_cert_path(expanded_ca.as_deref());
                    let cached = {
                        let guard = default_transport.read();
                        match guard.as_ref() {
                            Some((key, existing)) if *key == effective_ca => {
                                Some(Arc::clone(existing))
                            }
                            _ => None,
                        }
                    };
                    match cached {
                        Some(existing) => existing,
                        None => {
                            let created: Arc<dyn HttpTransport> = Arc::new(
                                ReqwestTransport::from_optional_ca_cert_path(
                                    expanded_ca.as_deref(),
                                )
                                .await
                                .map_err(|e| -> corin::core::Error { e.to_string().into() })?,
                            );
                            *default_transport.write() = Some((effective_ca, Arc::clone(&created)));
                            created
                        }
                    }
                }
            };
            let service = Arc::new(ProviderService::with_ctx(&ctx, transport));

            let mut active_cfg = ProviderPluginConfig::default();
            if let Some(parsed) = parsed_cfg {
                service
                    .apply_config(&parsed)
                    .map_err(|e| -> corin::core::Error { e.to_string().into() })?;
                active_cfg = parsed;
            }

            ProviderContractService::provide(&ctx, Arc::clone(&service))?;
            *last_config.write() = active_cfg;
            mounted.publish(&ctx, service)?;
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

    #[tokio::test]
    async fn apply_volatile_drops_removed_provider_keys_model_aliases_and_default_model() {
        let app = App::new();
        let plugin = ProviderPlugin::new();
        let initial = json!({
            "providers": {
                "p1": {
                    "api": "openai-completions",
                    "base_url": "https://api.example.com/v1",
                    "api_key": "sk-secret-p1-removed"
                },
                "p2": {
                    "api": "openai-completions",
                    "base_url": "https://api.openai.com/v1",
                    "api_key": "sk-secret-p2-kept"
                }
            },
            "models": {
                "m1": { "provider": "p1", "id": "gpt-4o" },
                "m2": { "provider": "p2", "id": "gpt-4o-mini" }
            },
            "default_model": "m1"
        });
        let fiber = app
            .plugin(Arc::new(plugin.clone()), initial)
            .await
            .expect("mount");
        let svc = plugin.service().expect("mounted service");
        assert!(svc.has_provider("p1"));
        assert!(svc.has_provider_api_key("p1"));
        assert!(svc.has_provider_api_key("p2"));
        assert_eq!(svc.list_models().len(), 2);

        // Remove provider `p1`, model `m1`, and unset `default_model` via volatile hot-reload.
        let shrunk = json!({
            "providers": {
                "p2": {
                    "api": "openai-completions",
                    "base_url": "https://api.openai.com/v1",
                    "api_key": "sk-secret-p2-kept"
                }
            },
            "models": {
                "m2": { "provider": "p2", "id": "gpt-4o-mini" }
            },
            "default_model": null
        });
        fiber.update(shrunk).await.expect("volatile removal update");

        assert!(
            !svc.has_provider("p1"),
            "removed provider entry must be dropped from RegistryState"
        );
        assert!(
            !svc.has_provider_api_key("p1"),
            "removed provider SecretString key must be dropped from memory"
        );
        assert!(svc.has_provider_api_key("p2"));
        assert!(svc.resolve_model(&"m1".into()).is_err());
        assert_eq!(svc.list_models().len(), 1);
        assert_eq!(svc.list_models()[0].0, "m2");

        // `default_model` was cleared so omitted-model wire requests must fail instead of using stale `m1`.
        let client = ProviderContractClient::new(&app.root);
        let models = client.list_models().await.expect("list_models");
        assert_eq!(models.len(), 1);
        assert!(!models[0].is_default);

        app.close().await;
    }
}
