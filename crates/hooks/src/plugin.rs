//! Corin T1 plugin mounting [`HooksService`] on `"hooks@1"`.

use crate::config::HooksPluginConfig;
use crate::service::HooksService;
use corin::core::{BoxFuture, Config, Ctx, Disposable, Plugin};
use elfin_contracts::HookContractService;
use elfin_ir::HOOKS_SERVICE_KEY;
use std::sync::Arc;

/// Corin plugin providing the `"hooks@1"` service.
pub struct HooksPlugin {
    config: HooksPluginConfig,
    mounted: corin::Mounted<HooksService>,
}

impl Default for HooksPlugin {
    fn default() -> Self {
        Self::new(HooksPluginConfig::default())
    }
}

impl HooksPlugin {
    pub fn new(config: HooksPluginConfig) -> Self {
        Self {
            config,
            mounted: Default::default(),
        }
    }

    pub fn service(&self) -> Option<Arc<HooksService>> {
        self.mounted.current()
    }
}

impl Plugin for HooksPlugin {
    fn name(&self) -> &str {
        "elfin-hooks"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn provision(&self) -> Vec<String> {
        vec![HOOKS_SERVICE_KEY.to_string()]
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let fallback = self.config.clone();
        let mounted = self.mounted.clone();
        Box::pin(async move {
            let effective = if config.is_null() {
                fallback
            } else {
                serde_json::from_value::<HooksPluginConfig>(config).map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid hooks config: {e}"),
                    )
                })?
            };
            let service = Arc::new(HooksService::new(effective));
            HookContractService::provide(&ctx, Arc::clone(&service))?;
            mounted.publish(&ctx, Arc::clone(&service))?;
            ctx.effect(move |_| Disposable::sync(move || service.close_reaper()));
            Ok(())
        })
    }
}
