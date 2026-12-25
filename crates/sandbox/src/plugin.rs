//! Corin lifecycle plugin (`"elfin-sandbox"`) owning an [`Arc<ToolBoundary>`] and registering
//! cooperative `Disposable::sync` teardown on its own Corin fiber (automatic Corin role 3).

use crate::boundary::ToolBoundary;
use crate::inplace::InPlaceSandboxConfig;
use crate::proxy::EgressProxyPolicy;
use corin::core::{run_blocking_io, BoxFuture, CancelToken, Config, Ctx, Disposable, Plugin};
use elfin_ir::SandboxStatusReport;
use std::sync::Arc;

/// Canonical Corin plugin name for [`SandboxPlugin`].
pub const SANDBOX_PLUGIN_NAME: &str = "elfin-sandbox";

#[derive(Clone)]
enum SandboxSource {
    Preopened(Arc<ToolBoundary>),
    InPlace {
        config: Box<InPlaceSandboxConfig>,
        proxy_policy: Option<Box<EgressProxyPolicy>>,
    },
    Offline {
        root: String,
    },
}

/// Corin lifecycle plugin owning an active [`ToolBoundary`] (OS sandbox + optional host egress
/// proxy) and tearing it down cooperatively via `Disposable::sync` when its Corin fiber closes.
#[derive(Clone)]
pub struct SandboxPlugin {
    source: SandboxSource,
    mounted: corin::Mounted<ToolBoundary>,
}

impl SandboxPlugin {
    /// Wrap an already-opened [`ToolBoundary`] in a fiber-managed Corin plugin.
    pub fn new(boundary: Arc<ToolBoundary>) -> Self {
        Self {
            source: SandboxSource::Preopened(boundary),
            mounted: Default::default(),
        }
    }

    /// Wrap an unconfined [`ToolBoundary`] (no OS process sandbox).
    pub fn unconfined() -> Self {
        Self::new(Arc::new(ToolBoundary::unconfined()))
    }

    /// Open an in-place workspace OS sandbox (with optional fiber-scoped [`crate::HostEgressProxy`])
    /// directly on this plugin's Corin fiber during [`Plugin::apply`].
    pub fn in_place(config: InPlaceSandboxConfig, proxy_policy: Option<EgressProxyPolicy>) -> Self {
        Self {
            source: SandboxSource::InPlace {
                config: Box::new(config),
                proxy_policy: proxy_policy.map(Box::new),
            },
            mounted: Default::default(),
        }
    }

    /// Open a pre-initialized offline snapshot sandbox during [`Plugin::apply`].
    pub fn offline(root: impl Into<String>) -> Self {
        Self {
            source: SandboxSource::Offline { root: root.into() },
            mounted: Default::default(),
        }
    }

    /// Return the active [`Arc<ToolBoundary>`] (for [`Self::new`], available immediately even
    /// before mount; for [`Self::in_place`] / [`Self::offline`], available once mounted).
    pub fn boundary(&self) -> Option<Arc<ToolBoundary>> {
        self.mounted.current().or_else(|| match &self.source {
            SandboxSource::Preopened(b) => Some(Arc::clone(b)),
            SandboxSource::InPlace { .. } | SandboxSource::Offline { .. } => None,
        })
    }

    /// Snapshot the honest [`SandboxStatusReport`] from the active boundary (or unconfined if unmounted).
    pub fn status_report(&self) -> SandboxStatusReport {
        self.boundary()
            .map(|b| b.status_report())
            .unwrap_or_else(SandboxStatusReport::unconfined)
    }
}

impl Plugin for SandboxPlugin {
    fn name(&self) -> &str {
        SANDBOX_PLUGIN_NAME
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let source = self.source.clone();
        let mounted = self.mounted.clone();
        Box::pin(async move {
            let boundary = match source {
                SandboxSource::Preopened(b) => b,
                SandboxSource::InPlace {
                    config,
                    proxy_policy: Some(policy),
                } => Arc::new(
                    ToolBoundary::open_in_place_with_proxy(*config, *policy, ctx.fiber())
                        .await
                        .map_err(|e| -> corin::core::Error { Box::new(e) })?,
                ),
                SandboxSource::InPlace {
                    config,
                    proxy_policy: None,
                } => Arc::new(
                    ToolBoundary::open_in_place(*config)
                        .await
                        .map_err(|e| -> corin::core::Error { Box::new(e) })?,
                ),
                SandboxSource::Offline { root } => Arc::new(
                    ToolBoundary::open_offline(root)
                        .await
                        .map_err(|e| -> corin::core::Error { Box::new(e) })?,
                ),
            };
            let boundary_for_dispose = Arc::clone(&boundary);
            ctx.effect(move |_| {
                Disposable::new(move || {
                    Box::pin(async move {
                        let _ = run_blocking_io(CancelToken::new(), move |_| {
                            boundary_for_dispose.shutdown();
                        })
                        .await;
                    })
                })
            });
            mounted.publish(&ctx, boundary)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corin::core::App;
    use elfin_ir::SandboxEnforcementLevel;

    #[tokio::test]
    async fn sandbox_plugin_mounts_owns_boundary_and_disposes_on_app_close() {
        let app = App::new();
        let plugin = SandboxPlugin::unconfined();
        assert_eq!(plugin.name(), SANDBOX_PLUGIN_NAME);
        assert!(plugin.boundary().is_some());

        let _fiber = app
            .plugin(Arc::new(plugin.clone()), Config::Null)
            .await
            .expect("mount SandboxPlugin");
        assert_eq!(
            plugin.status_report().enforcement,
            SandboxEnforcementLevel::Unconfined
        );

        app.close().await;
    }
}
