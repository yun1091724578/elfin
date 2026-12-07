use crate::config::{validate_config_complete, ProviderPluginConfig};
use crate::service::{ProviderService, PROVIDER_SERVICE_KEY};
use crate::transport::HttpTransport;
use cordis::core::{BoxFuture, Config, Ctx, Disposable, Plugin, ValidationError};
use elfin_contracts::ProviderContractService;
use std::sync::{Arc, OnceLock, RwLock};

/// T1 Cordis plugin that mounts [`ProviderService`] on key `"provider@1"` via
/// [`ProviderContractService`].
///
/// Cross-service callers consume `"provider@1"` through [`elfin_contracts::ProviderContractClient`];
/// host-side control-plane code (model/credential hot updates) obtains the concrete
/// [`ProviderService`] handle via [`ProviderPlugin::service`].
///
/// When using the default `ReqwestTransport`, the plugin retains a shared lazily initialized
/// transport instance so Cordis `fiber.update()` restarts reuse the HTTP/2 and TLS connection pool.
#[derive(Clone, Default)]
pub struct ProviderPlugin {
    transport: Option<Arc<dyn HttpTransport>>,
    default_transport: Arc<OnceLock<Arc<dyn HttpTransport>>>,
    mounted: Arc<RwLock<Option<Arc<ProviderService>>>>,
}

impl ProviderPlugin {
    pub fn new() -> Self {
        Self {
            transport: None,
            default_transport: Arc::new(OnceLock::new()),
            mounted: Arc::new(RwLock::new(None)),
        }
    }

    /// Inject a custom `HttpTransport` (e.g. `TapeRecorder`, `TapeReplayTransport`, or mock transport).
    pub fn with_transport(transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            transport: Some(transport),
            default_transport: Arc::new(OnceLock::new()),
            mounted: Arc::new(RwLock::new(None)),
        }
    }

    /// Host-side control-plane handle to the currently mounted [`ProviderService`].
    pub fn service(&self) -> Option<Arc<ProviderService>> {
        self.mounted
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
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

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<cordis::core::Result<()>> {
        let transport = self.transport.clone();
        let default_transport = Arc::clone(&self.default_transport);
        let mounted = Arc::clone(&self.mounted);
        Box::pin(async move {
            let transport = match transport {
                Some(t) => t,
                None => {
                    if let Some(existing) = default_transport.get() {
                        Arc::clone(existing)
                    } else {
                        let created: Arc<dyn HttpTransport> = Arc::new(
                            crate::transport::ReqwestTransport::new()
                                .map_err(|e| -> cordis::core::Error { e.to_string().into() })?,
                        );
                        Arc::clone(default_transport.get_or_init(|| created))
                    }
                }
            };
            let service = Arc::new(ProviderService::with_ctx(&ctx, transport));

            if !config.is_null() {
                let parsed: ProviderPluginConfig =
                    serde_json::from_value(config).map_err(|e| -> cordis::core::Error {
                        format!("invalid elfin-provider config: {e}").into()
                    })?;
                service
                    .apply_config(&parsed)
                    .map_err(|e| -> cordis::core::Error { e.to_string().into() })?;
            }

            ProviderContractService::provide(&ctx, Arc::clone(&service))?;
            *mounted.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&service));
            let mounted_clear = Arc::clone(&mounted);
            ctx.effect(move |_| {
                Disposable::sync(move || {
                    let mut slot = mounted_clear.write().unwrap_or_else(|e| e.into_inner());
                    if slot.as_ref().is_some_and(|s| Arc::ptr_eq(s, &service)) {
                        *slot = None;
                    }
                })
            });
            Ok(())
        })
    }
}
