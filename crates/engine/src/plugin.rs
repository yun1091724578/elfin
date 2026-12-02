use crate::config::{validate_config, EnginePluginConfig};
use crate::policy::{ContextPolicy, EnginePolicies, RunObserver, ToolPolicy};
use crate::run::PROVIDER_SERVICE_KEY;
use crate::service::{EngineService, ENGINE_SERVICE_KEY};
use crate::session::{
    AtomicRunIdGenerator, Clock, CordisSessionStore, InMemorySessionStore, RunIdGenerator,
    SessionStore, SystemClock, SESSION_SERVICE_KEY,
};
use crate::tools::TOOLS_SERVICE_KEY;
use cordis::core::{BoxFuture, Config, Ctx, Dyn, Inject, Plugin, ValidationError};
use std::sync::Arc;

/// Cordis T2 plugin mounting [`EngineService`] on service key `"engine@1"`.
///
/// - Statically declares `"provider@1"` as a required dependency (`Plugin::inject`) and `"tools@1"`
///   as an optional dependency (`Plugin::optional_inject`) so pre-mount capability reviews
///   (`Capabilities` / `inspect` / `loader.report` / `MethodAllowList`) see the complete dependency
///   surface before `apply()` runs, while allowing pure-chat activation when `"tools@1"` is absent.
/// - Note on Cordis lifecycle: because `"provider@1"` is a required dependency, unloading or
///   re-mounting `provider@1` restarts this plugin fiber and clears the default per-mount
///   [`InMemorySessionStore`]. Hosts that want sessions to survive plugin reloads may pass an
///   externally owned store via [`EnginePlugin::with_session_store`].
pub struct EnginePlugin {
    session_store: Option<Arc<dyn SessionStore>>,
    clock: Arc<dyn Clock>,
    run_id_gen: Arc<dyn RunIdGenerator>,
    policies: EnginePolicies,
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
            policies: EnginePolicies::default(),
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

    /// Replace the in-process [`ContextPolicy`] (pruning, summarization, overflow recovery).
    pub fn with_context_policy(mut self, policy: Arc<dyn ContextPolicy>) -> Self {
        self.policies.context = policy;
        self
    }

    /// Replace the in-process [`ToolPolicy`] (approval gating, doom-loop guard, output spill).
    pub fn with_tool_policy(mut self, policy: Arc<dyn ToolPolicy>) -> Self {
        self.policies.tool = policy;
        self
    }

    /// Append an additional read-only [`RunObserver`] alongside the default [`CordisEventObserver`].
    pub fn with_observer(mut self, observer: Arc<dyn RunObserver>) -> Self {
        self.policies.observers.push(observer);
        self
    }

    /// Replace the full list of read-only [`RunObserver`]s (pass empty `Vec` to disable Cordis
    /// `agent/*` event emissions).
    pub fn with_observers(mut self, observers: Vec<Arc<dyn RunObserver>>) -> Self {
        self.policies.observers = observers;
        self
    }
}

impl Plugin for EnginePlugin {
    fn name(&self) -> &str {
        "cordis-agent-engine"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn inject(&self) -> Inject {
        Inject::of(&[PROVIDER_SERVICE_KEY])
    }

    fn optional_inject(&self) -> Vec<String> {
        vec![
            TOOLS_SERVICE_KEY.to_string(),
            SESSION_SERVICE_KEY.to_string(),
        ]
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
        let policies = self.policies.clone();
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
            let store: Arc<dyn SessionStore> = if let Some(ext) = external_store {
                ext
            } else if ctx.get(SESSION_SERVICE_KEY).is_some() {
                Arc::new(CordisSessionStore::new(ctx.clone()))
            } else if parsed.require_session_service {
                return Err(
                    "require_session_service is true, but Cordis `session@1` service is not mounted (fail-closed)"
                        .into(),
                );
            } else {
                Arc::new(InMemorySessionStore::new())
            };
            let service = Arc::new(
                EngineService::with_dependencies_and_policies(
                    &ctx, parsed, store, clock, run_id_gen, policies,
                )
                .map_err(|e| -> cordis::core::Error { e.to_string().into() })?,
            );
            let dyn_service = Dyn::shared(Arc::clone(&service)).with_adapter(service);
            ctx.provide(ENGINE_SERVICE_KEY, dyn_service)?;
            Ok(())
        })
    }
}
