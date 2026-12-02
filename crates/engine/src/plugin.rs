use crate::config::{validate_config, EnginePluginConfig};
use crate::loop_runner::PROVIDER_SERVICE_KEY;
use crate::service::{EngineService, ENGINE_SERVICE_KEY};
use crate::session::{
    AtomicRunIdGenerator, Clock, InMemorySessionStore, RunIdGenerator, SessionStore, SystemClock,
};
use cordis::core::{BoxFuture, Config, Ctx, Dyn, Inject, Plugin, ValidationError};
use std::sync::Arc;

/// Cordis T2 plugin mounting [`EngineService`] on service key `"engine@1"`.
///
/// - Declares `"provider@1"` as a required dependency (`Inject::of(&["provider@1"])`) and
///   registers `"tools@1"` as an optional dependency (inside [`EngineService::with_dependencies`])
///   so the engine mounts cleanly without tools (pure chat mode) and resolves `"tools@1"`
///   dynamically via `ctx.call_iface` whenever present.
/// - Note on Cordis lifecycle: because `"provider@1"` is a required dependency, unloading or
///   re-mounting `provider@1` restarts this plugin fiber and clears the default per-mount
///   [`InMemorySessionStore`]. Hosts that want sessions to survive plugin reloads may pass an
///   externally owned store via [`EnginePlugin::with_session_store`].
pub struct EnginePlugin {
    session_store: Option<Arc<dyn SessionStore>>,
    clock: Arc<dyn Clock>,
    run_id_gen: Arc<dyn RunIdGenerator>,
}

impl Default for EnginePlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl EnginePlugin {
    pub fn new() -> Self {
        Self {
            session_store: None,
            clock: Arc::new(SystemClock),
            run_id_gen: Arc::new(AtomicRunIdGenerator::new()),
        }
    }

    /// Inject an externally owned [`SessionStore`] (for cross-reload retention or custom
    /// backends).
    pub fn with_session_store(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.session_store = Some(store);
        self
    }

    /// Inject a custom [`Clock`] (e.g. deterministic clock for Tape replay testing).
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Inject a custom [`RunIdGenerator`] (e.g. deterministic IDs for Tape replay testing).
    pub fn with_run_id_generator(mut self, gen: Arc<dyn RunIdGenerator>) -> Self {
        self.run_id_gen = gen;
        self
    }
}

impl Plugin for EnginePlugin {
    fn name(&self) -> &str {
        "cordis-agent-engine"
    }

    fn inject(&self) -> Inject {
        Inject::of(&[PROVIDER_SERVICE_KEY])
    }

    fn provision(&self) -> Vec<String> {
        vec![ENGINE_SERVICE_KEY.to_string()]
    }

    fn validate(&self, raw: Config) -> std::result::Result<Config, ValidationError> {
        if raw.is_null() {
            return Ok(raw);
        }
        let parsed: EnginePluginConfig =
            serde_json::from_value(raw.clone()).map_err(|e| ValidationError {
                issues: vec![format!("config schema error: {e}")],
            })?;
        validate_config(&parsed).map_err(|issues| ValidationError { issues })?;
        Ok(raw)
    }

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<cordis::core::Result<()>> {
        let external_store = self.session_store.clone();
        let clock = Arc::clone(&self.clock);
        let run_id_gen = Arc::clone(&self.run_id_gen);
        Box::pin(async move {
            let parsed: EnginePluginConfig = if config.is_null() {
                EnginePluginConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> cordis::core::Error {
                    format!("invalid cordis-agent-engine config: {e}").into()
                })?
            };
            if let Err(issues) = validate_config(&parsed) {
                return Err(
                    format!("invalid cordis-agent-engine config: {}", issues.join("; ")).into(),
                );
            }
            let store = external_store.unwrap_or_else(|| Arc::new(InMemorySessionStore::new()));
            let service = Arc::new(
                EngineService::with_dependencies(&ctx, parsed, store, clock, run_id_gen)
                    .map_err(|e| -> cordis::core::Error { e.to_string().into() })?,
            );
            let dyn_service = Dyn::shared(Arc::clone(&service)).with_adapter(service);
            ctx.provide(ENGINE_SERVICE_KEY, dyn_service)?;
            Ok(())
        })
    }
}
