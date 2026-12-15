use crate::config::{
    validate_config, EnginePluginConfig, SessionBackendMode, PROVIDER_SERVICE_KEY,
};
use crate::policy::{
    resolve_context_policy, ContextPolicy, CorinEventObserver, EnginePolicies, RunObserver,
    ToolPolicy, CONTEXT_SERVICE_KEY,
};
use crate::service::{EngineService, ENGINE_SERVICE_KEY};
use crate::session::{
    AtomicRunIdGenerator, Clock, CorinSessionStore, InMemorySessionStore, RunIdGenerator,
    SessionStore, SystemClock, SESSION_SERVICE_KEY,
};
use crate::tools::TOOLS_SERVICE_KEY;
use corin::core::{BoxFuture, Config, Ctx, Inject, Plugin, ValidationError};
use elfin_contracts::EngineContractService;
use elfin_ir::{APPROVAL_SERVICE_KEY, MAX_SAFE_TIMEOUT_MS, PERMISSION_SERVICE_KEY};
use std::sync::Arc;

/// Corin T1 plugin mounting [`EngineService`] on service key `"engine@1"`.
///
/// - Statically declares `"provider@1"` as a required dependency (`Plugin::inject`) and
///   `["tools@1", "session@1", "approval@1", "context@1"]` as optional dependencies (`Plugin::optional_inject`) so pre-mount capability reviews
///   (`Capabilities` / `inspect` / `loader.report` / `MethodAllowList`) see the complete dependency
///   surface before `apply()` runs, while allowing pure-chat activation when `"tools@1"` is absent.
/// - Note on Corin lifecycle: because `"provider@1"` is a required dependency, unloading or
///   re-mounting `provider@1` restarts this plugin fiber and clears the default per-mount
///   [`InMemorySessionStore`]. Hosts that want sessions to survive plugin reloads may pass an
///   externally owned store via [`EnginePlugin::with_session_store`].
pub struct EnginePlugin {
    session_store: Option<Arc<dyn SessionStore>>,
    clock: Arc<dyn Clock>,
    run_id_gen: Arc<dyn RunIdGenerator>,
    policies: EnginePolicies,
    run_prompt: Option<crate::RunPrompt>,
    custom_context_policy: bool,
    custom_tool_policy: bool,
    custom_observers: bool,
    emit_corin_events: bool,
    mounted: corin::Mounted<EngineService>,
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
            run_prompt: None,
            custom_context_policy: false,
            custom_tool_policy: false,
            custom_observers: false,
            emit_corin_events: false,
            mounted: Default::default(),
        }
    }

    /// Refresh host-owned environment text at the run boundary. Explicit requests win.
    pub fn with_run_prompt(mut self, resolver: crate::RunPrompt) -> Self {
        self.run_prompt = Some(resolver);
        self
    }

    /// Host-side control-plane handle to the currently mounted [`EngineService`].
    /// Cross-service callers must use [`elfin_contracts::EngineContractClient`].
    pub fn service(&self) -> Option<Arc<EngineService>> {
        self.mounted.current()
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
        self.custom_context_policy = true;
        self
    }

    /// Replace the in-process [`ToolPolicy`] (approval gating, doom-loop guard, output spill).
    pub fn with_tool_policy(mut self, policy: Arc<dyn ToolPolicy>) -> Self {
        self.policies.tool = policy;
        self.custom_tool_policy = true;
        self
    }

    /// Opt in to emitting read-only `agent/*` lifecycle events onto Corin `Ctx::emit` via
    /// [`CorinEventObserver`] (disabled by default to avoid dual-emitting with 0 subscribers).
    pub fn with_corin_events(mut self, enabled: bool) -> Self {
        self.emit_corin_events = enabled;
        self
    }

    /// Append an additional read-only [`RunObserver`].
    pub fn with_observer(mut self, observer: Arc<dyn RunObserver>) -> Self {
        self.policies.observers.push(observer);
        self
    }

    /// Replace the full list of read-only [`RunObserver`]s.
    pub fn with_observers(mut self, observers: Vec<Arc<dyn RunObserver>>) -> Self {
        self.policies.observers = observers;
        self.custom_observers = true;
        self
    }
}

impl Plugin for EnginePlugin {
    fn name(&self) -> &str {
        "elfin-engine"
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
            APPROVAL_SERVICE_KEY.to_string(),
            PERMISSION_SERVICE_KEY.to_string(),
            CONTEXT_SERVICE_KEY.to_string(),
        ]
    }

    fn provision(&self) -> Vec<String> {
        vec![ENGINE_SERVICE_KEY.to_string()]
    }

    fn config_schema(&self) -> Option<String> {
        Some(
            serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": "EnginePluginConfig",
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "default_model": { "type": ["string", "null"] },
                    "default_system_prompt": { "type": ["string", "null"] },
                    "default_budget": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "max_turns": { "type": ["integer", "null"], "minimum": 1 },
                            "max_tool_calls": { "type": ["integer", "null"], "minimum": 1 },
                            "max_wall_time_ms": { "type": ["integer", "null"], "minimum": 1, "maximum": MAX_SAFE_TIMEOUT_MS },
                            "max_cost_usd": { "type": ["number", "null"], "exclusiveMinimum": 0 }
                        }
                    },
                    "max_parallel_tools": { "type": "integer", "minimum": 1 },
                    "max_tool_output_bytes": { "type": "integer", "minimum": 1024 },
                    "max_turn_tool_output_bytes": { "type": "integer", "minimum": 1024 },
                    "max_tool_image_bytes": { "type": "integer", "minimum": 1024 },
                    "default_tool_timeout_ms": { "type": ["integer", "null"], "minimum": 1, "maximum": MAX_SAFE_TIMEOUT_MS },
                    "cancel_grace_ms": { "type": "integer", "minimum": 0, "maximum": MAX_SAFE_TIMEOUT_MS },
                    "max_steer_queue": { "type": "integer", "minimum": 1 },
                    "max_sessions": { "type": "integer", "minimum": 1 },
                    "max_concurrent_runs": { "type": "integer", "minimum": 1 },
                    "store_timeout_ms": { "type": "integer", "minimum": 1, "maximum": MAX_SAFE_TIMEOUT_MS },
                    "session_eviction": { "type": "string", "enum": ["reject", "lru_idle"] },
                    "session_backend": { "type": "string", "enum": ["auto", "memory", "corin_service"] },
                    "event_channel_capacity": { "type": "integer", "minimum": 1 },
                    "require_session_service": { "type": "boolean" },
                    "read_only_mode": { "type": "boolean" },
                    "approval_mode": { "type": "string", "enum": ["auto", "allow_all", "fail_closed_writes"] },
                    "context_backend": { "type": "string", "enum": ["auto", "passthrough", "corin_service"] },
                    "require_context_service": { "type": "boolean" },
                    "enable_soft_budget_notices": { "type": "boolean" },
                    "enable_convergence_notices": { "type": "boolean" },
                    "soft_budget_warn_pct": { "type": "integer", "minimum": 1, "maximum": 99 },
                    "soft_budget_final_pct": { "type": "integer", "minimum": 1, "maximum": 99 },
                    "spill_dir": { "type": ["string", "null"] },
                    "emit_corin_events": { "type": "boolean" }
                }
            })
            .to_string(),
        )
    }

    fn volatile_paths(&self) -> Vec<String> {
        vec![
            "default_budget.max_cost_usd".to_string(),
            "default_budget.max_turns".to_string(),
            "default_budget.max_tool_calls".to_string(),
            "default_budget.max_wall_time_ms".to_string(),
            "default_system_prompt".to_string(),
            "default_tool_timeout_ms".to_string(),
            "enable_convergence_notices".to_string(),
            "enable_soft_budget_notices".to_string(),
            "max_parallel_tools".to_string(),
            "read_only_mode".to_string(),
            "soft_budget_final_pct".to_string(),
            "soft_budget_warn_pct".to_string(),
            "store_timeout_ms".to_string(),
        ]
    }

    fn apply_volatile(&self, _ctx: &Ctx, values: &[(String, Config)]) -> corin::core::Result<()> {
        let svc = self
            .service()
            .ok_or_else(|| -> corin::core::Error { "elfin-engine is not mounted".into() })?;
        svc.update_config(|cfg| {
            for (path, val) in values {
                match path.as_str() {
                    "default_budget.max_turns" => {
                        cfg.default_budget.max_turns = serde_json::from_value(val.clone())
                            .map_err(|e| {
                                crate::error::EngineError::config(format!(
                                    "invalid volatile default_budget.max_turns: {e}"
                                ))
                            })?;
                    }
                    "default_budget.max_tool_calls" => {
                        cfg.default_budget.max_tool_calls = serde_json::from_value(val.clone())
                            .map_err(|e| {
                                crate::error::EngineError::config(format!(
                                    "invalid volatile default_budget.max_tool_calls: {e}"
                                ))
                            })?;
                    }
                    "default_budget.max_wall_time_ms" => {
                        cfg.default_budget.max_wall_time_ms = serde_json::from_value(val.clone())
                            .map_err(|e| {
                            crate::error::EngineError::config(format!(
                                "invalid volatile default_budget.max_wall_time_ms: {e}"
                            ))
                        })?;
                    }
                    "default_budget.max_cost_usd" => {
                        cfg.default_budget.max_cost_usd = serde_json::from_value(val.clone())
                            .map_err(|e| {
                                crate::error::EngineError::config(format!(
                                    "invalid volatile default_budget.max_cost_usd: {e}"
                                ))
                            })?;
                    }
                    "default_system_prompt" => {
                        cfg.default_system_prompt =
                            serde_json::from_value(val.clone()).map_err(|e| {
                                crate::error::EngineError::config(format!(
                                    "invalid volatile default_system_prompt: {e}"
                                ))
                            })?;
                    }
                    "default_tool_timeout_ms" => {
                        cfg.default_tool_timeout_ms =
                            serde_json::from_value(val.clone()).map_err(|e| {
                                crate::error::EngineError::config(format!(
                                    "invalid volatile default_tool_timeout_ms: {e}"
                                ))
                            })?;
                    }
                    "enable_soft_budget_notices" => {
                        cfg.enable_soft_budget_notices = serde_json::from_value(val.clone())
                            .map_err(|e| {
                                crate::error::EngineError::config(format!(
                                    "invalid volatile enable_soft_budget_notices: {e}"
                                ))
                            })?;
                    }
                    "enable_convergence_notices" => {
                        cfg.enable_convergence_notices = serde_json::from_value(val.clone())
                            .map_err(|e| {
                                crate::error::EngineError::config(format!(
                                    "invalid volatile enable_convergence_notices: {e}"
                                ))
                            })?;
                    }
                    "soft_budget_warn_pct" => {
                        cfg.soft_budget_warn_pct =
                            serde_json::from_value(val.clone()).map_err(|e| {
                                crate::error::EngineError::config(format!(
                                    "invalid volatile soft_budget_warn_pct: {e}"
                                ))
                            })?;
                    }
                    "soft_budget_final_pct" => {
                        cfg.soft_budget_final_pct =
                            serde_json::from_value(val.clone()).map_err(|e| {
                                crate::error::EngineError::config(format!(
                                    "invalid volatile soft_budget_final_pct: {e}"
                                ))
                            })?;
                    }
                    "max_parallel_tools" => {
                        cfg.max_parallel_tools =
                            serde_json::from_value(val.clone()).map_err(|e| {
                                crate::error::EngineError::config(format!(
                                    "invalid volatile max_parallel_tools: {e}"
                                ))
                            })?;
                    }
                    "read_only_mode" => {
                        cfg.read_only_mode = serde_json::from_value(val.clone()).map_err(|e| {
                            crate::error::EngineError::config(format!(
                                "invalid volatile read_only_mode: {e}"
                            ))
                        })?;
                    }
                    "store_timeout_ms" => {
                        cfg.store_timeout_ms =
                            serde_json::from_value(val.clone()).map_err(|e| {
                                crate::error::EngineError::config(format!(
                                    "invalid volatile store_timeout_ms: {e}"
                                ))
                            })?;
                    }
                    other => {
                        return Err(crate::error::EngineError::config(format!(
                            "unknown volatile config path `{other}`"
                        )));
                    }
                }
            }
            Ok(())
        })
        .map_err(|e| -> corin::core::Error { e.to_string().into() })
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

    fn apply(&self, ctx: Ctx, config: Config) -> BoxFuture<corin::core::Result<()>> {
        let external_store = self.session_store.clone();
        let clock = Arc::clone(&self.clock);
        let run_id_gen = Arc::clone(&self.run_id_gen);
        let mut policies = self.policies.clone();
        let run_prompt = self.run_prompt.clone();
        let custom_context_policy = self.custom_context_policy;
        let custom_tool_policy = self.custom_tool_policy;
        let custom_observers = self.custom_observers;
        let emit_corin_events = self.emit_corin_events;
        let mounted = self.mounted.clone();
        Box::pin(async move {
            let parsed: EnginePluginConfig = if config.is_null() {
                EnginePluginConfig::default()
            } else {
                serde_json::from_value(config).map_err(|e| -> corin::core::Error {
                    format!("invalid elfin-engine config: {e}").into()
                })?
            };
            if let Err(issues) = validate_config(&parsed) {
                return Err(format!("invalid elfin-engine config: {}", issues.join("; ")).into());
            }
            if !custom_context_policy {
                policies.context = resolve_context_policy(&ctx, &parsed)
                    .map_err(|e| -> corin::core::Error { e.into() })?;
            }
            if !custom_tool_policy {
                policies.tool = crate::policy::build_default_tool_policy(
                    &ctx,
                    parsed.approval_mode,
                    parsed.spill_dir.as_deref(),
                );
            }
            if !custom_observers && (emit_corin_events || parsed.emit_corin_events) {
                policies
                    .observers
                    .insert(0, Arc::new(CorinEventObserver::default()));
            }
            let store: Arc<dyn SessionStore> = if let Some(ext) = external_store {
                ext
            } else {
                let effective_mode = if parsed.require_session_service {
                    SessionBackendMode::CorinService
                } else {
                    parsed.session_backend
                };
                match effective_mode {
                    SessionBackendMode::Memory => Arc::new(InMemorySessionStore::new()),
                    SessionBackendMode::CorinService => {
                        if ctx.get(SESSION_SERVICE_KEY).is_some() {
                            Arc::new(CorinSessionStore::new(ctx.clone()))
                        } else {
                            return Err(
                                "session_backend=corin_service (or require_session_service=true), but Corin `session@1` service is not mounted (fail-closed)"
                                    .into(),
                            );
                        }
                    }
                    SessionBackendMode::Auto => {
                        if ctx.get(SESSION_SERVICE_KEY).is_some() {
                            Arc::new(CorinSessionStore::new(ctx.clone()))
                        } else {
                            Arc::new(InMemorySessionStore::new())
                        }
                    }
                }
            };
            let mut engine = EngineService::with_dependencies_and_policies(
                &ctx, parsed, store, clock, run_id_gen, policies,
            )
            .map_err(|e| -> corin::core::Error { e.to_string().into() })?;
            engine.run_prompt = run_prompt;
            let service = Arc::new(engine);
            EngineContractService::provide(&ctx, Arc::clone(&service))?;
            mounted.publish(&ctx, service)?;
            Ok(())
        })
    }
}
