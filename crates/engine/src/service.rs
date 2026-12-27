use crate::budget::SoftBudgetConfig;
use crate::compaction;
use crate::config::{
    validate_config, validate_run_request, validate_session_id, validate_steer_request,
    EnginePluginConfig,
};
use crate::control;
use crate::error::{EngineError, EngineErrorExt, EngineResult};
use crate::policy::EnginePolicies;
use crate::run::{execute_run, FrozenRunPlan, LoopRuntime};
use crate::session::{
    AcquireRunParams, AtomicRunIdGenerator, Clock, ForkSessionParams, RunIdGenerator,
    SessionCoordinator, SessionStore, StoreCallCtx, SystemClock,
};
pub use crate::stream_bridge::EngineEventStream;
use crate::stream_bridge::{drive_engine_contract_stream, engine_producer};
use corin::core::sync::{Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use corin::core::{
    current_correlation_id, CallContext, CancelToken, Ctx, ErrorPayload, Fiber, SpawnScopedError,
    TypedStreamSink,
};
use elfin_contracts::EngineContract;
use elfin_ir::{
    AgentEvent, AgentEventEnvelope, CancelOutcome, CancelRequest, CompactionStage, RunRequest,
    RunResult, SessionDeleteRequest, SessionDeleteResponse, SessionForkRequest,
    SessionListResponse, SessionRequest, SessionResetResponse, SessionSnapshot, SteerOutcome,
    SteerRequest, Usage, AGENT_EVENT_SCHEMA_VERSION,
};
use std::collections::HashMap;
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

pub const ENGINE_SERVICE_KEY: &str = "engine@1";
const MAX_COMPACTION_USAGE_ENTRIES: usize = 4096;

/// Unified T2 replaceable Agent Engine service exposed on Corin key `"engine@1"`.
///
/// Decoupled from concrete provider and tool crates: collaborates solely via Corin
/// `"provider@1"` (required) and `"tools@1"` (optional) service contracts plus Tier-0
/// `elfin-ir` DTOs.
///
/// ## Value-Face & TraceSink Semantics
/// - Pre-flight rejections (`BadRequest`, `SessionBusy`, `SessionNotFound`, `QueueFull`,
///   `ResourceExhausted`, `LifecycleUnavailable`) return structured ADR 0004 `ErrorPayload`
///   (`Err(...)`).
/// - Once a `run` enters execution, all 4 terminal business outcomes (`Completed`,
///   `BudgetExceeded`, `Cancelled`, `Failed`) settle in-band via [`RunResult`] (including
///   `RunResult.error: Option<EngineError>`, cumulative `usage`, and `unconsumed_steers`).
///   Accordingly, Corin `TraceSink` records `engine@1.run` as `Outcome::Ok` whenever the
///   envelope settles cleanly; callers inspect `RunResult.status` for business outcome.
pub struct EngineService {
    /// Plugin-bound Corin context (`Context.fiber` holds `Weak<Fiber>`, so storing `Ctx` never
    /// creates a `Fiber <-> Service` cycle while preserving `Inject` & `caller_uid` identity).
    ctx: Ctx,
    owner_fiber: Weak<Fiber>,
    lifecycle_cancel: CancelToken,
    config: Arc<RwLock<EnginePluginConfig>>,
    store: Arc<dyn SessionStore>,
    coordinator: Arc<SessionCoordinator>,
    clock: Arc<dyn Clock>,
    run_id_gen: Arc<dyn RunIdGenerator>,
    policies: EnginePolicies,
    compaction_usage: Arc<Mutex<HashMap<String, Usage>>>,
    pub(crate) run_prompt: Option<crate::RunPrompt>,
}

impl EngineService {
    /// Create an [`EngineService`] bound to `ctx` with the configured session backend,
    /// system clock, and atomic `run-{n}` ID generator.
    pub fn with_ctx(ctx: &Ctx, config: EnginePluginConfig) -> EngineResult<Self> {
        if let Err(issues) = validate_config(&config) {
            return Err(EngineError::config(format!(
                "invalid engine config: {}",
                issues.join("; ")
            )));
        }
        let store = crate::session::resolve_session_store(ctx, &config)?;
        Self::with_dependencies(
            ctx,
            config,
            store,
            Arc::new(SystemClock),
            Arc::new(AtomicRunIdGenerator::new()),
        )
    }

    /// Create an [`EngineService`] with caller-supplied [`SessionStore`], [`Clock`], and
    /// [`RunIdGenerator`] (used both for cross-reload session retention and deterministic Tape
    /// replay tests).
    ///
    /// Note: Corin seals fiber `inject` / `optional_inject` sets before `Plugin::apply()` runs;
    /// custom wrapper plugins hosting `EngineService::with_ctx` on a non-root fiber must declare
    /// `"provider@1"` in `Plugin::inject()` and declare the same optional services as [`crate::EnginePlugin`].
    pub fn with_dependencies(
        ctx: &Ctx,
        config: EnginePluginConfig,
        store: Arc<dyn SessionStore>,
        clock: Arc<dyn Clock>,
        run_id_gen: Arc<dyn RunIdGenerator>,
    ) -> EngineResult<Self> {
        let mut policies = EnginePolicies {
            tool: crate::policy::build_default_tool_policy(
                ctx,
                config.approval_mode,
                config.spill_dir.as_deref(),
            ),
            context: crate::policy::resolve_context_policy(ctx, &config)
                .map_err(EngineError::config)?,
            observers: Vec::new(),
        };
        if config.emit_corin_events {
            policies
                .observers
                .push(Arc::new(crate::policy::CorinEventObserver::default()));
        }
        Self::with_dependencies_and_policies(ctx, config, store, clock, run_id_gen, policies)
    }

    /// Create an [`EngineService`] with custom dependencies and in-process [`EnginePolicies`]
    /// (`ContextPolicy`, `ToolPolicy`, and read-only `RunObserver`s).
    pub fn with_dependencies_and_policies(
        ctx: &Ctx,
        config: EnginePluginConfig,
        store: Arc<dyn SessionStore>,
        clock: Arc<dyn Clock>,
        run_id_gen: Arc<dyn RunIdGenerator>,
        policies: EnginePolicies,
    ) -> EngineResult<Self> {
        if let Err(issues) = validate_config(&config) {
            return Err(EngineError::config(format!(
                "invalid engine config: {}",
                issues.join("; ")
            )));
        }
        let lifecycle_cancel = ctx.generation_cancel_token();
        let owner_fiber = ctx
            .fiber_opt()
            .map(|fiber| Arc::downgrade(&fiber))
            .unwrap_or_default();
        let compaction_usage = Arc::new(Mutex::new(HashMap::new()));
        let compaction_usage_for_release = Arc::clone(&compaction_usage);
        Ok(Self {
            ctx: ctx.clone(),
            owner_fiber,
            lifecycle_cancel,
            config: Arc::new(RwLock::new(config)),
            store,
            coordinator: Arc::new(SessionCoordinator::new({
                let host = ctx.clone();
                Arc::new(move |id, store| {
                    let host = host.clone();
                    let compaction_usage = Arc::clone(&compaction_usage_for_release);
                    Box::pin(async move {
                        let res =
                            crate::session_cleanup::release_session_resources(&host, &id, &store)
                                .await;
                        if res.is_ok() {
                            compaction_usage.lock().remove(&id);
                        }
                        res
                    })
                })
            })),
            clock,
            run_id_gen,
            policies,
            compaction_usage,
            run_prompt: None,
        })
    }

    /// Cumulative token/cost usage billed by manual `/compact` summarizer calls for `session_id`.
    pub fn session_compaction_usage(&self, session_id: &str) -> Usage {
        self.compaction_usage
            .lock()
            .get(session_id)
            .cloned()
            .unwrap_or_default()
    }

    fn read_cfg(&self) -> RwLockReadGuard<'_, EnginePluginConfig> {
        self.config.read()
    }

    fn write_cfg(&self) -> RwLockWriteGuard<'_, EnginePluginConfig> {
        self.config.write()
    }

    /// Generation-scoped lifecycle cancel token tied to the owning Corin fiber.
    pub fn lifecycle_token(&self) -> CancelToken {
        self.lifecycle_cancel.clone()
    }

    /// Point-in-time check for a host that already excludes competing admissions.
    pub fn controlled_host_idle(&self) -> bool {
        self.store.supports_control()
            && !self.lifecycle_cancel.is_cancelled()
            && self.coordinator.completely_idle()
    }

    /// Returns `true` when this engine is backed by a persistent [`SessionStore`] (e.g. Corin
    /// `"session@1"`).
    pub fn is_persistent_session_store(&self) -> bool {
        self.store.is_persistent()
    }

    fn store_call_ctx(&self, external_cancel: Option<&CancelToken>) -> StoreCallCtx {
        let timeout = Some(Duration::from_millis(self.read_cfg().store_timeout_ms));
        let cancel = match external_cancel {
            Some(ext) => CancelToken::link_all([&self.lifecycle_cancel, ext]),
            None => self.lifecycle_cancel.clone(),
        };
        StoreCallCtx::new(cancel, timeout)
    }

    /// Returns a cloned snapshot of the current runtime configuration.
    pub fn config(&self) -> EnginePluginConfig {
        self.read_cfg().clone()
    }

    /// Atomically validate and update runtime configuration (including `max_sessions`,
    /// enforced centrally by `SessionCoordinator` without store-side split-brain).
    pub fn apply_config(&self, config: EnginePluginConfig) -> EngineResult<()> {
        self.update_config(|cfg| {
            *cfg = config;
            Ok(())
        })
    }

    pub(crate) fn update_config<F>(&self, update: F) -> EngineResult<()>
    where
        F: FnOnce(&mut EnginePluginConfig) -> EngineResult<()>,
    {
        let mut guard = self.write_cfg();
        let mut next = guard.clone();
        update(&mut next)?;
        if next.session_backend != guard.session_backend
            || next.require_session_service != guard.require_session_service
            || next.context_backend != guard.context_backend
            || next.require_context_service != guard.require_context_service
            || next.event_channel_capacity != guard.event_channel_capacity
            || next.provide_review_intent != guard.provide_review_intent
            || next.approval_mode != guard.approval_mode
            || next.emit_corin_events != guard.emit_corin_events
        {
            return Err(EngineError::config(
                "session_backend, require_session_service, context_backend, require_context_service, event_channel_capacity, approval_mode, provide_review_intent, and emit_corin_events are immutable at runtime",
            ));
        }
        if let Err(issues) = validate_config(&next) {
            return Err(EngineError::config(format!(
                "invalid engine config: {}",
                issues.join("; ")
            )));
        }
        *guard = next;
        Ok(())
    }

    /// Start a streaming agent run for `req`, with an optional caller-supplied [`CancelToken`].
    pub async fn run_stream(
        &self,
        req: RunRequest,
        external_cancel: Option<CancelToken>,
    ) -> EngineResult<EngineEventStream> {
        self.open_run(req, external_cancel, None)
            .await?
            .map_err(|_| EngineError::protocol("unexpected ordinary admission refusal"))
    }

    async fn open_run(
        &self,
        mut req: RunRequest,
        external_cancel: Option<CancelToken>,
        opening: Option<control::Opening>,
    ) -> EngineResult<Result<EngineEventStream, elfin_ir::goal::AdmissionRefusal>> {
        validate_run_request(&req)?;
        if self.lifecycle_cancel.is_cancelled() {
            return Err(EngineError::cancelled(
                "engine service lifecycle is closed or unloading",
            ));
        }
        if external_cancel
            .as_ref()
            .is_some_and(CancelToken::is_cancelled)
        {
            return Err(EngineError::cancelled("run cancelled before start"));
        }

        let cfg = self.read_cfg().clone();
        let owner_fiber = self.owner_fiber.upgrade().ok_or_else(|| {
            EngineError::lifecycle_unavailable(
                "engine service has no active Corin fiber to host scoped run tasks",
            )
        })?;

        let run_cancel = CancelToken::new();
        let store_timeout = Duration::from_millis(cfg.store_timeout_ms);
        let acquire_ctx = self.store_call_ctx(external_cancel.as_ref());

        // Atomically acquire per-session run slot BEFORE spawning so concurrent calls on the
        // same session fail closed upfront with `SessionBusy`. Persistent stores enforce
        // `max_concurrent_runs` in O(1) without holding a global lock across storage RPCs.
        let guard = self
            .coordinator
            .try_acquire_run(AcquireRunParams {
                owner: opening.as_ref().map(|o| o.owner.clone()),
                session_id: &req.session_id,
                may_create: !req.input.is_empty(),
                run_cancel: run_cancel.clone(),
                max_steer_queue: cfg.max_steer_queue,
                store: self.store.as_ref(),
                max_sessions: cfg.max_sessions,
                max_concurrent_runs: cfg.max_concurrent_runs,
                eviction: cfg.session_eviction,
                store_ctx: &acquire_ctx,
            })
            .await?;

        let controlled = if let Some(opening) = opening {
            match self
                .access()
                .admit_run(&mut req, opening, cfg.default_budget)
                .await?
            {
                Ok(run) => Some(run),
                Err(reason) => return Ok(Err(reason)),
            }
        } else {
            self.store
                .check_ordinary(&req.session_id, &acquire_ctx)
                .await?;
            None
        };

        // Two-level correlation ID precedence matching `provider@1`:
        // 1. Active Corin host scope (`current_correlation_id()`)
        // 2. Explicit `req.provider_options.correlation_id`
        let correlation_id = current_correlation_id()
            .map(|cid| cid.to_string())
            .or_else(|| req.provider_options.correlation_id.clone());

        let effective_model = req.model.or(cfg.default_model);
        if let Some(ref model_alias) = effective_model {
            self.coordinator
                .record_session_model(&req.session_id, model_alias);
        }
        let effective_budget = req.budget.unwrap_or(cfg.default_budget);
        let effective_tool_timeout = req
            .tool_timeout_ms
            .or(cfg.default_tool_timeout_ms)
            .map(Duration::from_millis);
        let mut provider_options = req.provider_options;
        if provider_options.cache_key.is_none() {
            provider_options.cache_key = Some(elfin_ir::opaque_session_cache_key(&req.session_id));
        }

        let plan = FrozenRunPlan {
            session_id: req.session_id,
            run_id: self.run_id_gen.next_run_id(),
            client_run_id: req.client_run_id,
            parent_run_id: req.parent_run_id,
            provide_review_intent: cfg.provide_review_intent,
            initial_input: req.input,
            resume: req.resume,
            read_only_mode: req.read_only_mode || cfg.read_only_mode,
            model_alias: effective_model,
            requested_system_prompt: req.system_prompt,
            run_prompt: self.run_prompt.clone(),
            default_system_prompt: cfg.default_system_prompt,
            tool_choice: req.tool_choice,
            provider_options,
            correlation_id,
            budget: effective_budget,
            tool_timeout: effective_tool_timeout,
            store_timeout,
            cancel_grace: Duration::from_millis(cfg.cancel_grace_ms),
            max_parallel_tools: cfg.max_parallel_tools,
            max_tool_output_bytes: cfg.max_tool_output_bytes,
            max_turn_tool_output_bytes: cfg.max_turn_tool_output_bytes,
            max_tool_image_bytes: cfg.max_tool_image_bytes,
            soft_budget: SoftBudgetConfig {
                enabled: cfg.enable_soft_budget_notices,
                warn_pct: cfg.soft_budget_warn_pct,
                final_pct: cfg.soft_budget_final_pct,
            },
            enable_convergence_notices: cfg.enable_convergence_notices,
            restore_skills_after_compaction: cfg.restore_skills_after_compaction,
        };

        let (event_tx, event_rx) = mpsc::channel(cfg.event_channel_capacity);
        let (terminal_event_tx, terminal_event_rx) = oneshot::channel();
        let (terminal_result_tx, terminal_result_rx) = oneshot::channel();

        let lifecycle_cancel = self.lifecycle_cancel.clone();
        let task_run_cancel = run_cancel.clone();
        let ctx = self.ctx.clone();
        let store = Arc::clone(&self.store);
        let coordinator = Arc::clone(&self.coordinator);
        let clock = Arc::clone(&self.clock);
        let policies = self.policies.clone();

        owner_fiber
            .spawn_scoped(move |scoped_cancel| {
                let mut parents: Vec<&CancelToken> =
                    vec![&lifecycle_cancel, &scoped_cancel, &task_run_cancel];
                if let Some(ext) = external_cancel.as_ref() {
                    parents.push(ext);
                }
                let linked_cancel = CancelToken::link_all(parents);
                let terminal_flush_cancel =
                    CancelToken::link_all([&lifecycle_cancel, &scoped_cancel]);
                let runtime = LoopRuntime {
                    controlled,
                    ctx,
                    store,
                    coordinator,
                    clock,
                    policies,
                    cancel: linked_cancel,
                    lifecycle_cancel: terminal_flush_cancel,
                    event_tx,
                    terminal_event_tx,
                    terminal_result_tx,
                };
                execute_run(plan, guard, runtime)
            })
            .map_err(|err| match err {
                SpawnScopedError::NoRuntime => EngineError::lifecycle_unavailable(
                    "engine run requires an active Tokio runtime",
                ),
                SpawnScopedError::InactiveFiber => {
                    EngineError::cancelled("engine fiber is closed, unloading, or disposed")
                }
                other => EngineError::lifecycle_unavailable(other.to_string()),
            })?;

        Ok(Ok(EngineEventStream::new(
            event_rx,
            terminal_event_rx,
            terminal_result_rx,
            run_cancel,
        )))
    }

    /// Convenience non-streaming entry point collecting the run into its final [`RunResult`].
    pub async fn run(
        &self,
        req: RunRequest,
        external_cancel: Option<CancelToken>,
    ) -> EngineResult<RunResult> {
        let mut stream = self.run_stream(req, external_cancel).await?;
        stream.result().await
    }

    /// Enqueue a safe-boundary `steer` message for an active session run.
    pub fn steer(&self, req: SteerRequest) -> EngineResult<SteerOutcome> {
        validate_steer_request(&req)?;
        self.coordinator.enqueue_steer(&req.session_id, req.content)
    }

    /// Idempotently cancel the active run on `session_id`.
    pub fn cancel(&self, session_id: &str) -> EngineResult<CancelOutcome> {
        validate_session_id(session_id)?;
        Ok(self.coordinator.cancel_session(session_id))
    }

    /// Cancel all currently active runs on this engine instance.
    pub fn cancel_all(&self) {
        self.coordinator.cancel_all();
    }

    /// Inspect the authoritative stored state and active flag of `session_id`.
    pub async fn get_session(&self, session_id: &str) -> EngineResult<SessionSnapshot> {
        self.get_session_with_cancel(session_id, None).await
    }

    pub async fn get_session_with_cancel(
        &self,
        session_id: &str,
        external_cancel: Option<&CancelToken>,
    ) -> EngineResult<SessionSnapshot> {
        validate_session_id(session_id)?;
        let store_ctx = self.store_call_ctx(external_cancel);
        self.coordinator
            .snapshot(session_id, self.store.as_ref(), &store_ctx)
            .await
    }

    /// Compact an idle session's history via the configured `ContextPolicy` and persist the
    /// resulting `CompactionCheckpoint`.
    pub async fn compact_session(&self, session_id: &str) -> EngineResult<String> {
        self.compact_session_with_cancel(session_id, None).await
    }

    pub async fn compact_session_with_cancel(
        &self,
        session_id: &str,
        external_cancel: Option<&CancelToken>,
    ) -> EngineResult<String> {
        validate_session_id(session_id)?;
        let store_ctx = self.store_call_ctx(external_cancel);
        let _maint = self
            .coordinator
            .acquire_maintenance_guard(session_id, self.store.as_ref(), &store_ctx)
            .await?;
        self.store.check_ordinary(session_id, &store_ctx).await?;
        let Some(record) = self.store.load_with_ctx(session_id, &store_ctx).await? else {
            return Ok(format!("session `{session_id}` is empty"));
        };
        if record.messages.is_empty() {
            return Ok(format!("session `{session_id}` is empty"));
        }
        let cfg = self.config();
        let resolved_model = compaction::resolve_compaction_model(
            &self.ctx,
            &self.coordinator,
            session_id,
            &record,
            &cfg,
            &store_ctx.cancel,
        )
        .await;
        let catalog = match crate::tools::snapshot_tool_catalog(
            &self.ctx,
            &store_ctx.cancel,
            cfg.read_only_mode,
        )
        .await
        {
            Ok(cat) => cat,
            Err(err) if err.kind == crate::error::EngineErrorKind::Cancelled => return Err(err),
            Err(_) => crate::tools::FrozenToolCatalog::empty(false),
        };
        let (strip_images, strip_reasoning) =
            resolved_model
                .model_key
                .as_deref()
                .map_or((false, false), |key| {
                    (
                        record.recovery.should_strip_images(key),
                        record.recovery.should_strip_reasoning(key),
                    )
                });
        let view = crate::policy::ContextView {
            session_id,
            run_id: "manual-compact",
            turn: 1,
            model_alias: resolved_model.alias.as_deref(),
            model_context_window: resolved_model.context_window,
            model_max_output_tokens: resolved_model.max_output_tokens,
            model_reasoning: resolved_model.reasoning,
            summarizer_model: None,
            system_prompt: record.system_prompt.as_deref(),
            messages: &record.messages,
            compaction_checkpoint: record.compaction.as_ref(),
            tools: &catalog.definitions,
            tool_choice: None,
            compaction_level: 0,
            usage_checkpoint: record.usage_checkpoint.as_ref(),
            strip_images,
            strip_reasoning,
            live_wire_profile: None,
            checkpoint_overlay: None,
            boundary_compaction: false,
            ctx: &self.ctx,
            cancel: &store_ctx.cancel,
        };
        if let Some(prepared) = self.policies.context.compact_context(view).await? {
            if let Some(usage) = &prepared.summarizer_usage {
                let mut map = self.compaction_usage.lock();
                record_bounded_compaction_usage(&mut map, session_id, usage);
            }
            let summarizer_degraded = prepared.summarizer_degraded();
            let compaction_event = (prepared.decision.stage != CompactionStage::None
                || prepared.new_checkpoint.is_some())
            .then(|| AgentEventEnvelope {
                v: AGENT_EVENT_SCHEMA_VERSION,
                seq: 1,
                ts_ms: self.clock.now_ms(),
                session_id: session_id.to_string(),
                run_id: "manual-compact".to_string(),
                event: AgentEvent::ContextCompacted {
                    turn: 1,
                    stage: prepared.decision.stage,
                    cut_at: prepared.decision.cut_at,
                    tokens_before: prepared.decision.tokens_before,
                    tokens_after: prepared.decision.tokens_after,
                    compaction_level: prepared.decision.compaction_level,
                    summarizer_degraded,
                },
            });
            if let Some(cp) = prepared.new_checkpoint {
                let mut next_recovery = record.recovery.clone();
                let cleared_boundary = next_recovery.clear_boundary_compaction();
                let delta = elfin_ir::SessionAppend {
                    instance: record.instance,
                    set_system_prompt: None,
                    messages: Vec::new(),
                    set_compaction: Some(Some(cp.clone())),
                    set_usage_checkpoint: Some(None),
                    set_recovery: cleared_boundary.then_some(next_recovery),
                };
                let _ = self
                    .store
                    .append_with_ctx(session_id, record.version, delta, &store_ctx)
                    .await?;
                if let Some(env) = compaction_event.as_ref() {
                    self.notify_compaction_observers(env).await;
                }
                let degraded_note = if summarizer_degraded {
                    ", summarizer degraded"
                } else {
                    ""
                };
                let usage_note = prepared
                    .summarizer_usage
                    .as_ref()
                    .filter(|u| u.prompt_tokens() > 0 || u.output > 0 || u.cost.is_some())
                    .map(|u| match u.cost.as_ref() {
                        Some(c) if c.total.is_finite() && c.total > 0.0 => format!(
                            ", summarizer {}in/{}out tok (${:.4})",
                            u.prompt_tokens(),
                            u.output,
                            c.total
                        ),
                        _ => format!(", summarizer {}in/{}out tok", u.prompt_tokens(), u.output),
                    })
                    .unwrap_or_default();
                return Ok(format!(
                    "compacted `{session_id}`: {} -> {} tok (covered {} msgs{degraded_note}{usage_note})",
                    prepared.decision.tokens_before,
                    prepared.decision.tokens_after,
                    cp.covered_until
                ));
            }
            if let Some(env) = compaction_event.as_ref() {
                self.notify_compaction_observers(env).await;
            }
        }
        Ok(format!(
            "session `{session_id}` already compact ({} msgs)",
            record.messages.len()
        ))
    }

    async fn notify_compaction_observers(&self, env: &AgentEventEnvelope) {
        const COMPACT_OBSERVER_TIMEOUT: Duration = Duration::from_millis(250);
        for (idx, obs) in self.policies.observers.iter().enumerate() {
            if tokio::time::timeout(COMPACT_OBSERVER_TIMEOUT, obs.on_event(&self.ctx, env))
                .await
                .is_err()
            {
                self.ctx.log(
                    corin::core::Level::Warn,
                    &format!(
                        "observer[{idx}] timed out after {}ms during manual compaction (session_id={})",
                        COMPACT_OBSERVER_TIMEOUT.as_millis(),
                        env.session_id,
                    ),
                );
            }
        }
    }

    /// Clear stored history for an idle `session_id` (fails closed with `SessionBusy` if running).
    pub async fn reset_session(&self, session_id: &str) -> EngineResult<()> {
        self.reset_session_with_cancel(session_id, None).await
    }

    pub async fn reset_session_with_cancel(
        &self,
        session_id: &str,
        external_cancel: Option<&CancelToken>,
    ) -> EngineResult<()> {
        validate_session_id(session_id)?;
        let store_ctx = self.store_call_ctx(external_cancel);
        let _maint = self
            .coordinator
            .acquire_maintenance_guard(session_id, self.store.as_ref(), &store_ctx)
            .await?;
        self.store.check_ordinary(session_id, &store_ctx).await?;
        self.coordinator
            .release_resources(session_id, &store_ctx)
            .await?;
        self.coordinator.clear_session_model(session_id);
        self.compaction_usage.lock().remove(session_id);
        self.store.reset_with_ctx(session_id, &store_ctx).await
    }

    pub async fn list_sessions(&self) -> EngineResult<Vec<String>> {
        self.list_sessions_with_cancel(None).await
    }

    pub async fn list_sessions_with_cancel(
        &self,
        external_cancel: Option<&CancelToken>,
    ) -> EngineResult<Vec<String>> {
        let store_ctx = self.store_call_ctx(external_cancel);
        self.store.list_sessions_with_ctx(&store_ctx).await
    }

    pub async fn delete_session(&self, session_id: &str) -> EngineResult<bool> {
        self.delete_session_with_cancel(session_id, None).await
    }

    pub async fn delete_session_with_cancel(
        &self,
        session_id: &str,
        external_cancel: Option<&CancelToken>,
    ) -> EngineResult<bool> {
        validate_session_id(session_id)?;
        let store_ctx = self.store_call_ctx(external_cancel);
        let _maint = self
            .coordinator
            .acquire_maintenance_guard(session_id, self.store.as_ref(), &store_ctx)
            .await?;
        self.store.check_ordinary(session_id, &store_ctx).await?;
        self.coordinator
            .release_resources(session_id, &store_ctx)
            .await?;
        self.coordinator.clear_session_model(session_id);
        self.compaction_usage.lock().remove(session_id);
        self.store.delete_with_ctx(session_id, &store_ctx).await
    }

    pub async fn fork_session(
        &self,
        source_session_id: &str,
        target_session_id: &str,
        up_to_message_count: Option<usize>,
    ) -> EngineResult<elfin_ir::SessionForkResponse> {
        self.fork_session_with_cancel(
            source_session_id,
            target_session_id,
            up_to_message_count,
            None,
        )
        .await
    }

    pub async fn fork_session_with_cancel(
        &self,
        source_session_id: &str,
        target_session_id: &str,
        up_to_message_count: Option<usize>,
        external_cancel: Option<&CancelToken>,
    ) -> EngineResult<elfin_ir::SessionForkResponse> {
        validate_session_id(source_session_id)?;
        validate_session_id(target_session_id)?;
        let (max_sessions, eviction) = {
            let cfg = self.read_cfg();
            (cfg.max_sessions, cfg.session_eviction)
        };
        let store_ctx = self.store_call_ctx(external_cancel);
        self.coordinator
            .fork_if_idle(ForkSessionParams {
                source_session_id,
                target_session_id,
                up_to_message_count,
                store: self.store.as_ref(),
                max_sessions,
                eviction,
                store_ctx: &store_ctx,
            })
            .await
    }
}

#[corin::service_impl]
impl EngineContract for EngineService {
    async fn run(
        &self,
        call_ctx: CallContext,
        req: RunRequest,
    ) -> std::result::Result<RunResult, ErrorPayload> {
        self.run(req, Some(call_ctx.cancel().clone()))
            .await
            .map_err(|e| e.to_abi_error_payload())
    }

    async fn steer(
        &self,
        _call_ctx: CallContext,
        req: SteerRequest,
    ) -> std::result::Result<SteerOutcome, ErrorPayload> {
        self.steer(req).map_err(|e| e.to_abi_error_payload())
    }

    async fn cancel(
        &self,
        _call_ctx: CallContext,
        req: CancelRequest,
    ) -> std::result::Result<CancelOutcome, ErrorPayload> {
        self.cancel(&req.session_id)
            .map_err(|e| e.to_abi_error_payload())
    }

    async fn get_session(
        &self,
        call_ctx: CallContext,
        req: SessionRequest,
    ) -> std::result::Result<SessionSnapshot, ErrorPayload> {
        self.get_session_with_cancel(&req.session_id, Some(call_ctx.cancel()))
            .await
            .map_err(|e| e.to_abi_error_payload())
    }

    async fn reset_session(
        &self,
        call_ctx: CallContext,
        req: SessionRequest,
    ) -> std::result::Result<SessionResetResponse, ErrorPayload> {
        self.reset_session_with_cancel(&req.session_id, Some(call_ctx.cancel()))
            .await
            .map_err(|e| e.to_abi_error_payload())?;
        Ok(SessionResetResponse { reset: true })
    }

    async fn list_sessions(
        &self,
        call_ctx: CallContext,
    ) -> std::result::Result<SessionListResponse, ErrorPayload> {
        self.store
            .directory_with_ctx(&self.store_call_ctx(Some(call_ctx.cancel())))
            .await
            .map_err(|e| e.to_abi_error_payload())
    }

    async fn delete_session(
        &self,
        call_ctx: CallContext,
        req: SessionDeleteRequest,
    ) -> std::result::Result<SessionDeleteResponse, ErrorPayload> {
        let deleted = self
            .delete_session_with_cancel(&req.session_id, Some(call_ctx.cancel()))
            .await
            .map_err(|e| e.to_abi_error_payload())?;
        Ok(SessionDeleteResponse { deleted })
    }

    async fn fork_session(
        &self,
        call_ctx: CallContext,
        req: SessionForkRequest,
    ) -> std::result::Result<elfin_ir::SessionForkResponse, ErrorPayload> {
        self.fork_session_with_cancel(
            &req.source_session_id,
            &req.target_session_id,
            req.up_to_message_count,
            Some(call_ctx.cancel()),
        )
        .await
        .map_err(|e| e.to_abi_error_payload())
    }

    async fn compact_session(
        &self,
        call_ctx: CallContext,
        req: SessionRequest,
    ) -> std::result::Result<String, ErrorPayload> {
        self.compact_session_with_cancel(&req.session_id, Some(call_ctx.cancel()))
            .await
            .map_err(|e| e.to_abi_error_payload())
    }

    async fn run_stream(
        &self,
        call_ctx: CallContext,
        req: RunRequest,
        sink: TypedStreamSink<AgentEventEnvelope>,
    ) -> std::result::Result<(), ErrorPayload> {
        let fallback_session_id = req.session_id.clone();
        let fallback_client_run_id = req.client_run_id.clone();
        let fallback_parent_run_id = req.parent_run_id.clone();
        let stream = match self.run_stream(req, Some(call_ctx.cancel().clone())).await {
            Ok(stream) => stream,
            Err(err) => {
                let payload = err.to_abi_error_payload();
                sink.fail_error_payload(payload.clone());
                return Err(payload);
            }
        };
        let Some(owner_fiber) = self.owner_fiber.upgrade() else {
            let payload = EngineError::lifecycle_unavailable(
                "engine service has no active Corin fiber to host the event stream",
            )
            .to_abi_error_payload();
            sink.fail_error_payload(payload.clone());
            return Err(payload);
        };
        let clock = Arc::clone(&self.clock);
        let task_sink = sink.clone();
        if let Err(err) = owner_fiber.spawn_scoped(move |scoped_cancel| {
            // Take ownership before polling so cancellation also settles an unpolled driver.
            let task_sink = engine_producer(task_sink);
            async move {
                let driver = drive_engine_contract_stream(
                    stream,
                    task_sink,
                    fallback_session_id,
                    fallback_client_run_id,
                    fallback_parent_run_id,
                    clock,
                );
                tokio::select! {
                    biased;
                    _ = scoped_cancel.cancelled() => {}
                    () = driver => {}
                }
            }
        }) {
            let engine_err = match err {
                SpawnScopedError::NoRuntime => {
                    EngineError::lifecycle_unavailable("engine stream requires a Tokio runtime")
                }
                SpawnScopedError::InactiveFiber => {
                    EngineError::cancelled("engine fiber is closed, unloading, or disposed")
                }
                other => EngineError::lifecycle_unavailable(other.to_string()),
            };
            let payload = engine_err.to_abi_error_payload();
            sink.fail_error_payload(payload.clone());
            return Err(payload);
        }
        Ok(())
    }
}

use control::{authorize, forward, Opening};
use elfin_contracts::EngineControl;
use elfin_ir::goal::*;
#[corin::service_impl]
impl EngineControl for EngineService {
    async fn check_history(
        &self,
        ctx: CallContext,
        req: ControlledRead,
    ) -> Result<HistoryCheck, ErrorPayload> {
        self.access().check_history(ctx, req).await.map_err(|e| *e)
    }
    async fn confirm_effect(
        &self,
        ctx: CallContext,
        req: ConfirmEffect,
    ) -> Result<elfin_ir::SessionAppendResponse, ErrorPayload> {
        self.access().confirm_effect(ctx, req).await.map_err(|e| *e)
    }
    async fn cancel_attempt(
        &self,
        ctx: CallContext,
        req: Owner,
    ) -> Result<CancelOutcome, ErrorPayload> {
        authorize(&ctx, false).map_err(|e| *e)?;
        Ok(self.coordinator.cancel_attempt(&req))
    }
    async fn run_stream(
        &self,
        ctx: CallContext,
        req: ControlledRun,
        sink: TypedStreamSink<ControlledEvent>,
    ) -> Result<(), ErrorPayload> {
        let result = self
            .start_controlled(ctx, req, sink.clone())
            .await
            .map_err(|e| *e);
        if let Err(ref e) = result {
            sink.fail_error_payload(e.clone());
        }
        result
    }
}

impl EngineService {
    fn access(&self) -> control::Access<'_> {
        control::Access {
            ctx: &self.ctx,
            lifecycle_cancel: &self.lifecycle_cancel,
            coordinator: &self.coordinator,
            store: self.store.as_ref(),
            timeout: Duration::from_millis(self.read_cfg().store_timeout_ms),
        }
    }
    async fn start_controlled(
        &self,
        ctx: CallContext,
        req: ControlledRun,
        sink: TypedStreamSink<ControlledEvent>,
    ) -> Result<(), Box<ErrorPayload>> {
        authorize(&ctx, false)?;
        if req.owner.session_id != req.request.session_id {
            return Err(EngineError::bad_request("controlled session mismatch")
                .to_abi_error_payload()
                .into());
        }
        let (tx, rx) = oneshot::channel();
        let owner = req.owner;
        let cancel = ctx.cancel().clone();
        let opening = Opening {
            owner: owner.clone(),
            version: req.version,
            ctx,
            evidence: tx,
        };
        let opened = match self
            .open_run(req.request, Some(cancel.clone()), Some(opening))
            .await
        {
            Ok(result) => result,
            Err(e)
                if e.kind == crate::error::EngineErrorKind::SessionBusy && e.remote.is_none() =>
            {
                Err(AdmissionRefusal::SessionBusy)
            }
            Err(e) => return Err(e.to_abi_error_payload().into()),
        };
        let fiber = self.owner_fiber.upgrade().ok_or_else(|| {
            EngineError::lifecycle_unavailable("Engine unloaded").to_abi_error_payload()
        })?;
        fiber
            .spawn_scoped(move |scope| {
                let sink = engine_producer(sink);
                async move {
                    tokio::select! {biased;
                        _=scope.cancelled()=>{},
                        _=cancel.cancelled()=>{},
                        ()=forward(opened,owner,rx,sink)=>{},
                    }
                }
            })
            .map_err(|e| {
                EngineError::lifecycle_unavailable(e.to_string()).to_abi_error_payload()
            })?;
        Ok(())
    }
}

fn record_bounded_compaction_usage(
    map: &mut HashMap<String, Usage>,
    session_id: &str,
    usage: &Usage,
) {
    if map.len() >= MAX_COMPACTION_USAGE_ENTRIES && !map.contains_key(session_id) {
        if let Some(victim) = map.keys().next().cloned() {
            map.remove(&victim);
        }
    }
    map.entry(session_id.to_string())
        .or_default()
        .saturating_add_assign(usage);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compaction_usage_map_stays_bounded_at_4096_entries() {
        let mut map = HashMap::new();
        let u = Usage {
            input: 10,
            output: 5,
            ..Default::default()
        };
        for i in 0..(MAX_COMPACTION_USAGE_ENTRIES + 256) {
            record_bounded_compaction_usage(&mut map, &format!("s-{i}"), &u);
        }
        assert_eq!(map.len(), MAX_COMPACTION_USAGE_ENTRIES);
        let latest = format!("s-{}", MAX_COMPACTION_USAGE_ENTRIES + 255);
        record_bounded_compaction_usage(&mut map, &latest, &u);
        assert_eq!(map.len(), MAX_COMPACTION_USAGE_ENTRIES);
        assert_eq!(map.get(&latest).map(|v| v.input), Some(20));
    }
}
