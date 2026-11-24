use crate::config::{validate_config_static, ProviderPluginConfig};
use crate::service::{ProviderService, PROVIDER_SERVICE_KEY};
use crate::transport::HttpTransport;
use cordis::core::{BoxFuture, Config, Ctx, Disposable, Dyn, Plugin, ValidationError};
use std::sync::Arc;

/// T1 Cordis plugin that mounts [`ProviderService`] on key `"provider@1"`.
///
/// Registers a single `Dyn::shared(service).with_adapter(service)` so both:
/// - T1 typed callers (`ProviderService::of(&ctx)?`)
/// - T2 / JSON callers (`ctx.call_iface("provider@1", 1, ...)` / `ctx.call_iface_stream(...)`)
///
/// hit the exact same service instance.
#[derive(Clone, Default)]
pub struct ProviderPlugin {
    transport: Option<Arc<dyn HttpTransport>>,
}

impl ProviderPlugin {
    pub fn new() -> Self {
        Self { transport: None }
    }

    /// Inject a custom `HttpTransport` (e.g. `TapeRecorder`, `TapeReplayTransport`, or mock transport).
    pub fn with_transport(transport: Arc<dyn HttpTransport>) -> Self {
        Self {
            transport: Some(transport),
        }
    }
}

impl Plugin for ProviderPlugin {
    fn name(&self) -> &str {
        "cordis-agent-provider"
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        if raw.is_null() {
            return Ok(raw);
        }
        let parsed: ProviderPluginConfig =
            serde_json::from_value(raw.clone()).map_err(|e| ValidationError {
                issues: vec![format!("config schema error: {e}")],
            })?;
        validate_config_static(&parsed).map_err(|issues| ValidationError { issues })?;
        Ok(raw)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<cordis::core::Result<()>> {
        let transport = self.transport.clone();
        Box::pin(async move {
            let transport = match transport {
                Some(t) => t,
                None => Arc::new(
                    crate::transport::ReqwestTransport::new()
                        .map_err(|e| -> cordis::core::Error { e.to_string().into() })?,
                ),
            };
            let service = Arc::new(ProviderService::with_ctx(&ctx, transport));

            if !config.is_null() {
                let parsed: ProviderPluginConfig =
                    serde_json::from_value(config).map_err(|e| -> cordis::core::Error {
                        format!("invalid cordis-agent-provider config: {e}").into()
                    })?;
                service
                    .apply_config(&parsed)
                    .map_err(|e| -> cordis::core::Error { e.to_string().into() })?;
            }

            let lifecycle = service.lifecycle_token();
            ctx.effect(move |_| {
                Disposable::sync(move || {
                    lifecycle.cancel();
                })
            });

            let dyn_service = Dyn::shared(Arc::clone(&service)).with_adapter(service);
            ctx.provide(PROVIDER_SERVICE_KEY, dyn_service)?;
            Ok(())
        })
    }
}
