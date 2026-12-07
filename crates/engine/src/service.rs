use crate::config::{
    validate_config, validate_run_request, validate_session_id, validate_steer_request,
    EnginePluginConfig,
};
use crate::error::{EngineError, EngineErrorExt, EngineErrorKind, EngineResult};
use crate::event::TerminalEventBundle;
use crate::policy::EnginePolicies;
use crate::run::budget::SoftBudgetConfig;
use crate::run::{execute_run, FrozenRunPlan, LoopRuntime};
use crate::session::{
    AtomicRunIdGenerator, Clock, InMemorySessionStore, RunIdGenerator, SessionCoordinator,
    SessionStore, StoreCallCtx, SystemClock,
};
use cordis::core::{
    current_correlation_id, BoxFuture, CallContext, CallOptions, CancelToken, Config, Ctx,
    ErrorPayload, ExternService, Fiber, PushOutcome, ResolveError, SpawnScopedError, StreamSink,
};
use elfin_ir::{
    AgentEvent, AgentEventEnvelope, CancelOutcome, CancelRequest, RunRequest, RunResult, RunStatus,
    SessionDeleteRequest, SessionDeleteResponse, SessionForkRequest, SessionListResponse,
    SessionRequest, SessionSnapshot, SteerOutcome, SteerRequest, Usage, AGENT_EVENT_SCHEMA_VERSION,
    APPROVAL_SERVICE_KEY,
};
use serde_json::Value;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

pub const ENGINE_SERVICE_KEY: &str = "engine@1";

/// Cancel-safe streaming handle for an active `engine@1::run`.
///
/// Guarantees (matching `elfin-provider`'s `AssistantMessageEventStream`):
/// - Dropping an unfinished [`EngineEventStream`] immediately fires `run_cancel`, letting the
///   scoped loop task abort in-flight work, persist transactional history (`<turn_aborted>`),
///   and release the session lock cleanly.
/// - Non-terminal events travel on a bounded `mpsc` channel, while the unique terminal
///   [`AgentEvent`] and [`RunResult`] travel on dedicated non-blocking `oneshot` channels so
///   `App::close()`, `cancel()`, and slow consumers NEVER deadlock and NEVER lose the terminal
///   settlement event.
/// - [`EngineEventStream::result`] is idempotent and cancel-safe across `tokio::select!`.
pub struct EngineEventStream {
    events: mpsc::Receiver<AgentEventEnvelope>,
    terminal_event_rx: Option<oneshot::Receiver<TerminalEventBundle>>,
    deferred_terminal: Option<AgentEventEnvelope>,
    terminal_result_rx: Option<oneshot::Receiver<RunResult>>,
    final_result: Option<RunResult>,
    run_cancel: CancelToken,
    finished: bool,
}

impl EngineEventStream {
    /// Receive the next [`AgentEventEnvelope`], draining buffered non-terminal events (plus any
    /// lossless overflow coalesced delta) before delivering the single terminal `Run*` envelope.
    /// Cancel-safe across `tokio::select!`.
    pub async fn next(&mut self) -> Option<AgentEventEnvelope> {
        if let Some(ev) = self.events.recv().await {
            return Some(ev);
        }
        if let Some(term) = self.deferred_terminal.take() {
            self.finished = true;
            return Some(term);
        }
        if let Some(rx) = self.terminal_event_rx.as_mut() {
            let bundle = rx.await.ok();
            self.terminal_event_rx = None;
            if let Some(bundle) = bundle {
                if let Some(delta) = bundle.flushed_delta {
                    self.deferred_terminal = Some(bundle.terminal);
                    return Some(delta);
                }
                self.finished = true;
                return Some(bundle.terminal);
            }
        }
        self.finished = true;
        None
    }

    /// Drain remaining events and resolve to the final [`RunResult`]. Idempotent and
    /// cancel-safe across `tokio::select!`.
    pub async fn result(&mut self) -> EngineResult<RunResult> {
        if let Some(cached) = &self.final_result {
            return Ok(cached.clone());
        }
        while self.next().await.is_some() {}
        self.finished = true;
        let res = if let Some(rx) = self.terminal_result_rx.as_mut() {
            let out = rx.await.map_err(|_| {
                EngineError::protocol("engine run stream closed without a terminal result")
            });
            self.terminal_result_rx = None;
            out?
        } else {
            return Err(EngineError::protocol("engine run result already consumed"));
        };
        self.final_result = Some(res.clone());
        Ok(res)
    }

    /// Explicitly cancel this active run.
    pub fn cancel(&self) {
        self.run_cancel.cancel();
    }
}

impl Drop for EngineEventStream {
    fn drop(&mut self) {
        if !self.finished {
            self.run_cancel.cancel();
        }
    }
}

/// Unified T2 replaceable Agent Engine service exposed on Cordis key `"engine@1"`.
///
/// Decoupled from concrete provider and tool crates: collaborates solely via Cordis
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
///   Accordingly, Cordis `TraceSink` records `engine@1.run` as `Outcome::Ok` whenever the
///   envelope settles cleanly; callers inspect `RunResult.status` for business outcome.
pub struct EngineService {
    /// Plugin-bound Cordis context (`Context.fiber` holds `Weak<Fiber>`, so storing `Ctx` never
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
}

impl EngineService {
    /// Create an [`EngineService`] bound to `ctx` with default in-memory session storage,
    /// system clock, and atomic `run-{n}` ID generator.
    pub fn with_ctx(ctx: &Ctx, config: EnginePluginConfig) -> EngineResult<Self> {
        if let Err(issues) = validate_config(&config) {
            return Err(EngineError::config(format!(
                "invalid engine config: {}",
                issues.join("; ")
            )));
        }
        let store: Arc<dyn SessionStore> = Arc::new(InMemorySessionStore::new());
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
    /// Note: Cordis seals fiber `inject` / `optional_inject` sets before `Plugin::apply()` runs;
    /// custom wrapper plugins hosting `EngineService::with_ctx` on a non-root fiber must declare
    /// `"provider@1"` in `Plugin::inject()` and `"tools@1"` in `Plugin::optional_inject()`.
    pub fn with_dependencies(
        ctx: &Ctx,
        config: EnginePluginConfig,
        store: Arc<dyn SessionStore>,
        clock: Arc<dyn Clock>,
        run_id_gen: Arc<dyn RunIdGenerator>,
    ) -> EngineResult<Self> {
        let policies = EnginePolicies {
            tool: crate::policy::build_default_tool_policy(
                ctx,
                config.approval_mode,
                config.spill_dir.as_deref(),
            ),
            context: crate::policy::resolve_context_policy(ctx, &config)
                .map_err(EngineError::config)?,
            ..EnginePolicies::default()
        };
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
        Ok(Self {
            ctx: ctx.clone(),
            owner_fiber,
            lifecycle_cancel,
            config: Arc::new(RwLock::new(config)),
            store,
            coordinator: Arc::new(SessionCoordinator::new()),
            clock,
            run_id_gen,
            policies,
        })
    }

    fn clone_handle(&self) -> Self {
        Self {
            ctx: self.ctx.clone(),
            owner_fiber: Weak::clone(&self.owner_fiber),
            lifecycle_cancel: self.lifecycle_cancel.clone(),
            config: Arc::clone(&self.config),
            store: Arc::clone(&self.store),
            coordinator: Arc::clone(&self.coordinator),
            clock: Arc::clone(&self.clock),
            run_id_gen: Arc::clone(&self.run_id_gen),
            policies: self.policies.clone(),
        }
    }

    fn read_cfg(&self) -> RwLockReadGuard<'_, EnginePluginConfig> {
        self.config.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_cfg(&self) -> RwLockWriteGuard<'_, EnginePluginConfig> {
        self.config.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Retrieve the T1 typed [`EngineService`] from a Cordis `Ctx`.
    pub fn of(ctx: &Ctx) -> std::result::Result<Arc<Self>, ResolveError> {
        ctx.require_as::<Self>(ENGINE_SERVICE_KEY)
    }

    /// Generation-scoped lifecycle cancel token tied to the owning Cordis fiber.
    pub fn lifecycle_token(&self) -> CancelToken {
        self.lifecycle_cancel.clone()
    }

    /// Returns `true` when this engine is backed by a persistent [`SessionStore`] (e.g. Cordis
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
            || next.approval_mode != guard.approval_mode
        {
            return Err(EngineError::config(
                "session_backend, require_session_service, context_backend, require_context_service, event_channel_capacity, and approval_mode are immutable at runtime",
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
                "engine service has no active Cordis fiber to host scoped run tasks",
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
            .try_acquire_run(
                &req.session_id,
                run_cancel.clone(),
                cfg.max_steer_queue,
                self.store.as_ref(),
                cfg.max_sessions,
                cfg.max_concurrent_runs,
                cfg.session_eviction,
                &acquire_ctx,
            )
            .await?;

        // Two-level correlation ID precedence matching `provider@1`:
        // 1. Active Cordis host scope (`current_correlation_id()`)
        // 2. Explicit `req.provider_options.correlation_id`
        let correlation_id = current_correlation_id()
            .map(|cid| cid.to_string())
            .or_else(|| req.provider_options.correlation_id.clone());

        let effective_model = req.model.or(cfg.default_model);
        let effective_budget = req.budget.unwrap_or(cfg.default_budget);
        let effective_tool_timeout = req
            .tool_timeout_ms
            .or(cfg.default_tool_timeout_ms)
            .map(Duration::from_millis);
        let mut provider_options = req.provider_options;
        if provider_options.cache_key.is_none() {
            provider_options.cache_key = Some(req.session_id.clone());
        }

        let plan = FrozenRunPlan {
            session_id: req.session_id,
            run_id: self.run_id_gen.next_run_id(),
            client_run_id: req.client_run_id,
            parent_run_id: req.parent_run_id,
            initial_input: req.input,
            resume: req.resume,
            read_only_mode: req.read_only_mode || cfg.read_only_mode,
            model_alias: effective_model,
            requested_system_prompt: req.system_prompt,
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

        Ok(EngineEventStream {
            events: event_rx,
            terminal_event_rx: Some(terminal_event_rx),
            deferred_terminal: None,
            terminal_result_rx: Some(terminal_result_rx),
            final_result: None,
            run_cancel,
            finished: false,
        })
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

    async fn clear_session_approval_rules_best_effort(
        &self,
        session_id: &str,
        store_ctx: &StoreCallCtx,
    ) {
        let supports_clear = self
            .ctx
            .get(APPROVAL_SERVICE_KEY)
            .and_then(|d| d.adapter())
            .is_some_and(|iface| iface.has_method("clear_session_rules"));
        if !supports_clear {
            return;
        }
        let client = crate::policy::ApprovalContractClient::new(&self.ctx)
            .with_options(CallOptions::new().with_cancel(store_ctx.cancel.clone()));
        let call_fut = client.clear_session_rules(session_id.to_string());
        let timeout_dur = store_ctx.timeout.unwrap_or(Duration::from_secs(5));
        let _ = tokio::time::timeout(timeout_dur, call_fut).await;
    }

    /// Compact an idle session's history via the configured `ContextPolicy` and persist the
    /// resulting `CompactionCheckpoint`.
    pub async fn compact_session(&self, session_id: &str) -> EngineResult<String> {
        validate_session_id(session_id)?;
        let store_ctx = self.store_call_ctx(None);
        let snap = self
            .coordinator
            .snapshot(session_id, self.store.as_ref(), &store_ctx)
            .await?;
        if snap.is_running {
            return Err(EngineError::session_busy(session_id));
        }
        let Some(record) = self.store.load_with_ctx(session_id, &store_ctx).await? else {
            return Ok(format!("session `{session_id}` is empty"));
        };
        if record.messages.is_empty() {
            return Ok(format!("session `{session_id}` is empty"));
        }
        let cfg = self.config();
        let view = crate::policy::ContextView {
            session_id,
            run_id: "manual-compact",
            turn: 1,
            model_alias: cfg.default_model.as_deref(),
            model_context_window: None,
            model_max_output_tokens: None,
            system_prompt: record.system_prompt.as_deref(),
            messages: &record.messages,
            compaction_checkpoint: record.compaction.as_ref(),
            tools: &[],
            tool_choice: None,
            compaction_level: 1,
            usage_checkpoint: None,
            ctx: &self.ctx,
            cancel: &store_ctx.cancel,
        };
        if let Some(prepared) = self.policies.context.on_context_overflow(view, 1).await? {
            if let Some(cp) = prepared.new_checkpoint {
                let delta = elfin_ir::SessionAppend {
                    set_system_prompt: None,
                    messages: Vec::new(),
                    set_compaction: Some(Some(cp.clone())),
                };
                let _ = self
                    .store
                    .append_with_ctx(session_id, record.version, delta, &store_ctx)
                    .await?;
                return Ok(format!(
                    "compacted `{session_id}`: {} -> {} tok (covered {} msgs)",
                    prepared.decision.tokens_before,
                    prepared.decision.tokens_after,
                    cp.covered_until
                ));
            }
        }
        Ok(format!(
            "session `{session_id}` already compact ({} msgs)",
            record.messages.len()
        ))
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
        self.coordinator
            .reset_if_idle(session_id, self.store.as_ref(), &store_ctx)
            .await?;
        self.clear_session_approval_rules_best_effort(session_id, &store_ctx)
            .await;
        Ok(())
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
        let deleted = self
            .coordinator
            .delete_if_idle(session_id, self.store.as_ref(), &store_ctx)
            .await?;
        self.clear_session_approval_rules_best_effort(session_id, &store_ctx)
            .await;
        Ok(deleted)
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
            .fork_if_idle(
                source_session_id,
                target_session_id,
                up_to_message_count,
                self.store.as_ref(),
                max_sessions,
                eviction,
                &store_ctx,
            )
            .await
    }
}

fn parse_wire<T: serde::de::DeserializeOwned>(args: Value, label: &str) -> EngineResult<T> {
    serde_json::from_value(args)
        .map_err(|e| EngineError::bad_request(format!("invalid engine {label} request: {e}")))
}

impl ExternService for EngineService {
    fn service(&self) -> &str {
        "engine"
    }

    fn version(&self) -> u32 {
        1
    }

    fn methods(&self) -> Vec<String> {
        vec![
            "run".to_string(),
            "steer".to_string(),
            "cancel".to_string(),
            "get_session".to_string(),
            "reset_session".to_string(),
            "list_sessions".to_string(),
            "delete_session".to_string(),
            "fork_session".to_string(),
        ]
    }

    fn has_method(&self, method: &str) -> bool {
        matches!(
            method,
            "run"
                | "steer"
                | "cancel"
                | "get_session"
                | "reset_session"
                | "list_sessions"
                | "delete_session"
                | "fork_session"
        )
    }

    fn stream_window(&self) -> usize {
        64
    }

    fn is_async_stream(&self) -> bool {
        true
    }

    fn trace_native_calls(&self) -> bool {
        true
    }

    fn call(
        &self,
        call_ctx: CallContext,
        method: String,
        args: Config,
    ) -> BoxFuture<cordis::core::Result<Config>> {
        let svc = self.clone_handle();
        match method.as_str() {
            "run" => match parse_wire::<RunRequest>(args, "run") {
                Ok(req) => Box::pin(async move {
                    let result = svc
                        .run(req, Some(call_ctx.cancel().clone()))
                        .await
                        .map_err(|e| Box::new(e.to_abi_error_payload()) as cordis::core::Error)?;
                    serde_json::to_value(&result).map_err(|e| {
                        Box::new(
                            EngineError::protocol(format!("failed to serialize run result: {e}"))
                                .to_abi_error_payload(),
                        ) as cordis::core::Error
                    })
                }),
                Err(e) => Box::pin(async move {
                    Err(Box::new(e.to_abi_error_payload()) as cordis::core::Error)
                }),
            },
            "steer" => {
                let res = parse_wire::<SteerRequest>(args, "steer").and_then(|r| svc.steer(r));
                Box::pin(async move {
                    let out =
                        res.map_err(|e| Box::new(e.to_abi_error_payload()) as cordis::core::Error)?;
                    serde_json::to_value(out).map_err(|e| {
                        Box::new(
                            EngineError::protocol(format!(
                                "failed to serialize steer outcome: {e}"
                            ))
                            .to_abi_error_payload(),
                        ) as cordis::core::Error
                    })
                })
            }
            "cancel" => {
                let res = parse_wire::<CancelRequest>(args, "cancel")
                    .and_then(|r| svc.cancel(&r.session_id));
                Box::pin(async move {
                    let out =
                        res.map_err(|e| Box::new(e.to_abi_error_payload()) as cordis::core::Error)?;
                    serde_json::to_value(out).map_err(|e| {
                        Box::new(
                            EngineError::protocol(format!(
                                "failed to serialize cancel outcome: {e}"
                            ))
                            .to_abi_error_payload(),
                        ) as cordis::core::Error
                    })
                })
            }
            "get_session" => match parse_wire::<SessionRequest>(args, "get_session") {
                Ok(r) => Box::pin(async move {
                    let snap = svc
                        .get_session_with_cancel(&r.session_id, Some(call_ctx.cancel()))
                        .await
                        .map_err(|e| Box::new(e.to_abi_error_payload()) as cordis::core::Error)?;
                    serde_json::to_value(&snap).map_err(|e| {
                        Box::new(
                            EngineError::protocol(format!(
                                "failed to serialize session snapshot: {e}"
                            ))
                            .to_abi_error_payload(),
                        ) as cordis::core::Error
                    })
                }),
                Err(e) => Box::pin(async move {
                    Err(Box::new(e.to_abi_error_payload()) as cordis::core::Error)
                }),
            },
            "reset_session" => match parse_wire::<SessionRequest>(args, "reset_session") {
                Ok(r) => Box::pin(async move {
                    svc.reset_session_with_cancel(&r.session_id, Some(call_ctx.cancel()))
                        .await
                        .map_err(|e| Box::new(e.to_abi_error_payload()) as cordis::core::Error)?;
                    Ok(serde_json::json!({ "reset": true }))
                }),
                Err(e) => Box::pin(async move {
                    Err(Box::new(e.to_abi_error_payload()) as cordis::core::Error)
                }),
            },
            "list_sessions" => Box::pin(async move {
                let session_ids = svc
                    .list_sessions_with_cancel(Some(call_ctx.cancel()))
                    .await
                    .map_err(|e| Box::new(e.to_abi_error_payload()) as cordis::core::Error)?;
                serde_json::to_value(SessionListResponse { session_ids }).map_err(|e| {
                    Box::new(
                        EngineError::protocol(format!("failed to serialize session list: {e}"))
                            .to_abi_error_payload(),
                    ) as cordis::core::Error
                })
            }),
            "delete_session" => match parse_wire::<SessionDeleteRequest>(args, "delete_session") {
                Ok(r) => Box::pin(async move {
                    let deleted = svc
                        .delete_session_with_cancel(&r.session_id, Some(call_ctx.cancel()))
                        .await
                        .map_err(|e| Box::new(e.to_abi_error_payload()) as cordis::core::Error)?;
                    serde_json::to_value(SessionDeleteResponse { deleted }).map_err(|e| {
                        Box::new(
                            EngineError::protocol(format!(
                                "failed to serialize session delete response: {e}"
                            ))
                            .to_abi_error_payload(),
                        ) as cordis::core::Error
                    })
                }),
                Err(e) => Box::pin(async move {
                    Err(Box::new(e.to_abi_error_payload()) as cordis::core::Error)
                }),
            },
            "fork_session" => match parse_wire::<SessionForkRequest>(args, "fork_session") {
                Ok(r) => Box::pin(async move {
                    let resp = svc
                        .fork_session_with_cancel(
                            &r.source_session_id,
                            &r.target_session_id,
                            r.up_to_message_count,
                            Some(call_ctx.cancel()),
                        )
                        .await
                        .map_err(|e| Box::new(e.to_abi_error_payload()) as cordis::core::Error)?;
                    serde_json::to_value(resp).map_err(|e| {
                        Box::new(
                            EngineError::protocol(format!(
                                "failed to serialize session fork response: {e}"
                            ))
                            .to_abi_error_payload(),
                        ) as cordis::core::Error
                    })
                }),
                Err(e) => Box::pin(async move {
                    Err(Box::new(e.to_abi_error_payload()) as cordis::core::Error)
                }),
            },
            other => {
                let payload = EngineError::bad_request(format!("engine@1 has no method `{other}`"))
                    .to_abi_error_payload();
                Box::pin(async move { Err(Box::new(payload) as cordis::core::Error) })
            }
        }
    }

    fn call_stream(
        &self,
        call_ctx: CallContext,
        method: String,
        args: Config,
        sink: StreamSink,
    ) -> BoxFuture<cordis::core::Result<()>> {
        match method.as_str() {
            "run" => {
                let svc = self.clone_handle();
                match parse_wire::<RunRequest>(args, "run") {
                    Ok(req) => {
                        let fallback_session_id = req.session_id.clone();
                        let fallback_client_run_id = req.client_run_id.clone();
                        let fallback_parent_run_id = req.parent_run_id.clone();
                        Box::pin(async move {
                            let mut stream =
                                match svc.run_stream(req, Some(call_ctx.cancel().clone())).await {
                                    Ok(s) => s,
                                    Err(e) => {
                                        let payload = e.to_abi_error_payload();
                                        sink.fail_error(payload.clone());
                                        return Err(Box::new(payload) as cordis::core::Error);
                                    }
                                };
                            let mut saw_terminal = false;
                            while let Some(ev) = stream.next().await {
                                if ev.is_terminal() {
                                    saw_terminal = true;
                                }
                                let val = match serde_json::to_value(&ev) {
                                    Ok(v) => v,
                                    Err(err) => {
                                        let payload = EngineError::protocol(format!(
                                            "failed to serialize agent event: {err}"
                                        ))
                                        .to_abi_error_payload();
                                        sink.fail_after_drain_payload(payload.clone());
                                        return Err(Box::new(payload) as cordis::core::Error);
                                    }
                                };
                                if sink.send(val).await != PushOutcome::Sent {
                                    // Consumer dropped AsyncStream: dropping `stream` immediately
                                    // fires `run_cancel` so the scoped task settles cleanly.
                                    return Ok(());
                                }
                            }
                            if !saw_terminal {
                                let err = EngineError::protocol(
                                    "engine run stream ended without a terminal event",
                                );
                                let fallback = AgentEventEnvelope {
                                    v: AGENT_EVENT_SCHEMA_VERSION,
                                    seq: 1,
                                    ts_ms: svc.clock.now_ms(),
                                    session_id: fallback_session_id.clone(),
                                    run_id: String::new(),
                                    event: AgentEvent::RunFailed {
                                        error: err.clone(),
                                        partial: None,
                                        result: RunResult {
                                            session_id: fallback_session_id,
                                            run_id: String::new(),
                                            client_run_id: fallback_client_run_id,
                                            parent_run_id: fallback_parent_run_id,
                                            status: RunStatus::Failed,
                                            stop_reason: None,
                                            budget_reason: None,
                                            error: Some(err),
                                            final_message: None,
                                            turns: 0,
                                            tool_calls: 0,
                                            usage: Usage::default(),
                                            unconsumed_steers: Vec::new(),
                                            event_seq_start: 1,
                                            event_seq_end: 1,
                                        },
                                    },
                                };
                                if let Ok(v) = serde_json::to_value(&fallback) {
                                    let _ = sink.send(v).await;
                                }
                            }
                            sink.close();
                            Ok(())
                        })
                    }
                    Err(e) => Box::pin(async move {
                        let payload = e.to_abi_error_payload();
                        sink.fail_error(payload.clone());
                        Err(Box::new(payload) as cordis::core::Error)
                    }),
                }
            }
            other if self.has_method(other) => {
                let fut = self.call(call_ctx, method, args);
                Box::pin(async move {
                    match fut.await {
                        Ok(val) => {
                            let _ = sink.send(val).await;
                            sink.close();
                            Ok(())
                        }
                        Err(e) => {
                            if let Some(payload) = e.downcast_ref::<ErrorPayload>() {
                                sink.fail_error(payload.clone());
                                Err(e)
                            } else {
                                let payload =
                                    EngineError::new(EngineErrorKind::Protocol, e.to_string())
                                        .to_abi_error_payload();
                                sink.fail_error(payload.clone());
                                Err(Box::new(payload) as cordis::core::Error)
                            }
                        }
                    }
                })
            }
            other => {
                let payload = EngineError::bad_request(format!("engine@1 has no method `{other}`"))
                    .to_abi_error_payload();
                Box::pin(async move {
                    sink.fail_error(payload.clone());
                    Err(Box::new(payload) as cordis::core::Error)
                })
            }
        }
    }
}
