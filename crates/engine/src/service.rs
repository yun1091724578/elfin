use crate::config::{
    validate_config, validate_run_request, validate_session_id, validate_steer_request,
    EnginePluginConfig,
};
use crate::error::{preserve_remote_error, EngineError, EngineErrorExt, EngineResult};
use crate::policy::EnginePolicies;
use crate::run::budget::SoftBudgetConfig;
use crate::run::{execute_run, FrozenRunPlan, LoopRuntime};
use crate::session::{
    AcquireRunParams, AtomicRunIdGenerator, Clock, ForkSessionParams, InMemorySessionStore,
    RunIdGenerator, SessionCoordinator, SessionStore, StoreCallCtx, SystemClock,
};
pub use crate::stream_bridge::EngineEventStream;
use crate::stream_bridge::{drive_engine_contract_stream, EngineStreamDropGuard};
use corin::core::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use corin::core::{
    current_correlation_id, CallContext, CallOptions, CancelToken, Ctx, ErrorPayload, Fiber,
    SpawnScopedError, StreamSink,
};
use elfin_contracts::{EngineContract, PermissionContractClient};
use elfin_ir::{
    CancelOutcome, CancelRequest, ClearSessionRulesRequest, RunRequest, RunResult,
    SessionDeleteRequest, SessionDeleteResponse, SessionForkRequest, SessionListResponse,
    SessionRequest, SessionResetResponse, SessionSnapshot, SteerOutcome, SteerRequest,
    APPROVAL_SERVICE_KEY, PERMISSION_SERVICE_KEY,
};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

pub const ENGINE_SERVICE_KEY: &str = "engine@1";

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
    pub(crate) run_prompt: Option<crate::RunPrompt>,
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
    /// Note: Corin seals fiber `inject` / `optional_inject` sets before `Plugin::apply()` runs;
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
            run_prompt: None,
        })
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
                session_id: &req.session_id,
                run_cancel: run_cancel.clone(),
                max_steer_queue: cfg.max_steer_queue,
                store: self.store.as_ref(),
                max_sessions: cfg.max_sessions,
                max_concurrent_runs: cfg.max_concurrent_runs,
                eviction: cfg.session_eviction,
                store_ctx: &acquire_ctx,
            })
            .await?;

        // Two-level correlation ID precedence matching `provider@1`:
        // 1. Active Corin host scope (`current_correlation_id()`)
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

        Ok(EngineEventStream::new(
            event_rx,
            terminal_event_rx,
            terminal_result_rx,
            run_cancel,
        ))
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

    /// Clear session-scoped authorization rules across both `permission@1` and `approval@1`
    /// while the caller still holds `SessionMaintenanceGuard`.
    ///
    /// Fails loudly (and logs via `ctx.log`) if a mounted service fails or times out so stale
    /// session grants are never silently left behind for a reused `session_id`.
    async fn clear_session_authorization_rules(
        &self,
        session_id: &str,
        store_ctx: &StoreCallCtx,
    ) -> EngineResult<()> {
        let timeout_dur = store_ctx.timeout.unwrap_or(Duration::from_secs(5));
        let mut first_err: Option<EngineError> = None;

        let perm_supports_clear = self
            .ctx
            .get(PERMISSION_SERVICE_KEY)
            .and_then(|d| d.adapter())
            .is_some_and(|iface| iface.has_method("clear_session_rules"));
        if perm_supports_clear {
            let client = PermissionContractClient::new(&self.ctx)
                .with_options(CallOptions::new().with_cancel(store_ctx.cancel.clone()));
            let call_fut = client.clear_session_rules(ClearSessionRulesRequest {
                session_id: session_id.to_string(),
            });
            match tokio::time::timeout(timeout_dur, call_fut).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    self.ctx.log(
                        corin::core::Level::Warn,
                        &format!(
                            "failed to clear permission@1 session rules for `{session_id}`: {err}"
                        ),
                    );
                    let mapped = if store_ctx.cancel.is_cancelled() {
                        EngineError::cancelled(format!(
                            "cancelled clearing permission@1 session rules for `{session_id}`"
                        ))
                    } else {
                        preserve_remote_error(
                            EngineError::protocol(format!(
                                "failed to clear permission@1 session rules for `{session_id}`: {err}"
                            )),
                            &corin::core::to_error_payload(err.as_ref()),
                        )
                    };
                    first_err = Some(mapped);
                }
                Err(_) => {
                    self.ctx.log(
                        corin::core::Level::Warn,
                        &format!(
                            "timed out clearing permission@1 session rules for `{session_id}`"
                        ),
                    );
                    first_err = Some(EngineError::protocol(format!(
                        "timed out clearing permission@1 session rules for `{session_id}`"
                    )));
                }
            }
        }

        let approval_supports_clear = self
            .ctx
            .get(APPROVAL_SERVICE_KEY)
            .and_then(|d| d.adapter())
            .is_some_and(|iface| iface.has_method("clear_session_rules"));
        if approval_supports_clear {
            let client = crate::policy::ApprovalContractClient::new(&self.ctx)
                .with_options(CallOptions::new().with_cancel(store_ctx.cancel.clone()));
            let call_fut = client.clear_session_rules(session_id.to_string());
            match tokio::time::timeout(timeout_dur, call_fut).await {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    self.ctx.log(
                        corin::core::Level::Warn,
                        &format!(
                            "failed to clear approval@1 session rules for `{session_id}`: {err}"
                        ),
                    );
                    if first_err.is_none() {
                        first_err = Some(if store_ctx.cancel.is_cancelled() {
                            EngineError::cancelled(format!(
                                "cancelled clearing approval@1 session rules for `{session_id}`"
                            ))
                        } else {
                            preserve_remote_error(
                                EngineError::protocol(format!(
                                    "failed to clear approval@1 session rules for `{session_id}`: {err}"
                                )),
                                &corin::core::to_error_payload(err.as_ref()),
                            )
                        });
                    }
                }
                Err(_) => {
                    self.ctx.log(
                        corin::core::Level::Warn,
                        &format!("timed out clearing approval@1 session rules for `{session_id}`"),
                    );
                    if first_err.is_none() {
                        first_err = Some(EngineError::protocol(format!(
                            "timed out clearing approval@1 session rules for `{session_id}`"
                        )));
                    }
                }
            }
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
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
                    set_usage_checkpoint: Some(None),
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
        let _maint = self
            .coordinator
            .acquire_maintenance_guard(session_id, self.store.as_ref(), &store_ctx)
            .await?;
        self.store.reset_with_ctx(session_id, &store_ctx).await?;
        self.clear_session_authorization_rules(session_id, &store_ctx)
            .await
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
        let deleted = self.store.delete_with_ctx(session_id, &store_ctx).await?;
        self.clear_session_authorization_rules(session_id, &store_ctx)
            .await?;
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
        let session_ids = self
            .list_sessions_with_cancel(Some(call_ctx.cancel()))
            .await
            .map_err(|e| e.to_abi_error_payload())?;
        Ok(SessionListResponse { session_ids })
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
        sink: StreamSink,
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
            // Construct the drop guard synchronously before the spawned future is ever polled so
            // cancellation/close racing ahead of the first poll still settles `task_sink` with
            // structured `engine.cancelled` (instead of dropping an unpolled future silently).
            let guard = EngineStreamDropGuard::new(task_sink.clone());
            async move {
                let driver = drive_engine_contract_stream(
                    stream,
                    task_sink,
                    guard,
                    fallback_session_id,
                    fallback_client_run_id,
                    fallback_parent_run_id,
                    clock,
                );
                tokio::select! {
                    biased;
                    _ = scoped_cancel.cancelled() => {
                        // Dropping `driver` drops the already-constructed `EngineStreamDropGuard`
                        // (even if `driver` was never polled), settling the sink with structured
                        // `engine.cancelled` and dropping `EngineEventStream` to cancel the run.
                    }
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
