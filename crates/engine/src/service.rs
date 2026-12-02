use crate::config::{
    validate_config, validate_run_request, validate_session_id, validate_steer_request,
    EnginePluginConfig,
};
use crate::error::{EngineError, EngineErrorExt, EngineErrorKind, EngineResult};
use crate::loop_runner::{execute_run, FrozenRunPlan, LoopRuntime};
use crate::session::{
    AtomicRunIdGenerator, Clock, InMemorySessionStore, RunIdGenerator, SessionCoordinator,
    SessionStore, SystemClock,
};
use crate::tools::TOOLS_SERVICE_KEY;
use cordis::core::{
    current_correlation_id, BoxFuture, CancelToken, Config, Ctx, ExternService, Fiber, PushOutcome,
    ResolveError, SpawnScopedError, StreamSink,
};
use cordis_agent_ir::{
    AgentEvent, CancelOutcome, CancelRequest, RunRequest, RunResult, RunStatus, SessionRequest,
    SessionSnapshot, SteerOutcome, SteerRequest, Usage,
};
use serde_json::Value;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

pub const ENGINE_SERVICE_KEY: &str = "engine@1";

/// Cancel-safe streaming handle for an active `engine@1::run`.
///
/// Guarantees (matching `cordis-agent-provider`'s `AssistantMessageEventStream`):
/// - Dropping an unfinished [`EngineEventStream`] immediately fires `run_cancel`, letting the
///   scoped loop task abort in-flight work, persist transactional history (`<turn_aborted>`),
///   and release the session lock cleanly.
/// - Non-terminal events travel on a bounded `mpsc` channel, while the unique terminal
///   [`AgentEvent`] and [`RunResult`] travel on dedicated non-blocking `oneshot` channels so
///   `App::close()`, `cancel()`, and slow consumers NEVER deadlock and NEVER lose the terminal
///   settlement event.
/// - [`EngineEventStream::result`] is idempotent and cancel-safe across `tokio::select!`.
pub struct EngineEventStream {
    events: mpsc::Receiver<AgentEvent>,
    terminal_event_rx: Option<oneshot::Receiver<AgentEvent>>,
    terminal_result_rx: Option<oneshot::Receiver<RunResult>>,
    final_result: Option<RunResult>,
    run_cancel: CancelToken,
    finished: bool,
}

impl EngineEventStream {
    /// Receive the next [`AgentEvent`], draining buffered non-terminal events before delivering
    /// the single terminal `Run*` event. Cancel-safe across `tokio::select!`.
    pub async fn next(&mut self) -> Option<AgentEvent> {
        if let Some(ev) = self.events.recv().await {
            return Some(ev);
        }
        if let Some(rx) = self.terminal_event_rx.as_mut() {
            let res = rx.await.ok();
            self.terminal_event_rx = None;
            self.finished = true;
            return res;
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
/// `cordis-agent-ir` DTOs.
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
    pub fn with_dependencies(
        ctx: &Ctx,
        config: EnginePluginConfig,
        store: Arc<dyn SessionStore>,
        clock: Arc<dyn Clock>,
        run_id_gen: Arc<dyn RunIdGenerator>,
    ) -> EngineResult<Self> {
        if let Err(issues) = validate_config(&config) {
            return Err(EngineError::config(format!(
                "invalid engine config: {}",
                issues.join("; ")
            )));
        }
        let lifecycle_cancel = ctx.generation_cancel_token();
        let owner_fiber = if let Some(fiber) = ctx.fiber_opt() {
            // Ensure `"tools@1"` optional injection is registered consistently whether
            // constructed via `EnginePlugin::apply` or directly via `EngineService::with_ctx`.
            fiber.add_optional_inject(TOOLS_SERVICE_KEY);
            Arc::downgrade(&fiber)
        } else {
            Weak::new()
        };
        Ok(Self {
            ctx: ctx.clone(),
            owner_fiber,
            lifecycle_cancel,
            config: Arc::new(RwLock::new(config)),
            store,
            coordinator: Arc::new(SessionCoordinator::new()),
            clock,
            run_id_gen,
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

    /// Atomically validate and update runtime configuration (including `max_sessions`,
    /// enforced centrally by `SessionCoordinator` without store-side split-brain).
    pub fn apply_config(&self, config: EnginePluginConfig) -> EngineResult<()> {
        if let Err(issues) = validate_config(&config) {
            return Err(EngineError::config(format!(
                "invalid engine config: {}",
                issues.join("; ")
            )));
        }
        *self.write_cfg() = config;
        Ok(())
    }

    /// Start a streaming agent run for `req`, with an optional caller-supplied [`CancelToken`].
    pub fn run_stream(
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

        let cfg = self.read_cfg().clone();
        let owner_fiber = self.owner_fiber.upgrade().ok_or_else(|| {
            EngineError::lifecycle_unavailable(
                "engine service has no active Cordis fiber to host scoped run tasks",
            )
        })?;

        let run_cancel = CancelToken::new();

        // Atomically acquire per-session run slot BEFORE spawning so concurrent calls on the
        // same session fail closed synchronously with `SessionBusy`.
        let guard = self.coordinator.try_acquire_run(
            &req.session_id,
            run_cancel.clone(),
            cfg.max_steer_queue,
            self.store.as_ref(),
            cfg.max_sessions,
        )?;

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

        let plan = FrozenRunPlan {
            session_id: req.session_id,
            run_id: self.run_id_gen.next_run_id(),
            initial_input: req.input,
            model_alias: effective_model,
            requested_system_prompt: req.system_prompt,
            default_system_prompt: cfg.default_system_prompt,
            tool_choice: req.tool_choice,
            provider_options: req.provider_options,
            correlation_id,
            budget: effective_budget,
            tool_timeout: effective_tool_timeout,
            max_parallel_tools: cfg.max_parallel_tools,
            max_tool_output_bytes: cfg.max_tool_output_bytes,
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

        owner_fiber
            .spawn_scoped(move |scoped_cancel| {
                let mut parents: Vec<&CancelToken> =
                    vec![&lifecycle_cancel, &scoped_cancel, &task_run_cancel];
                if let Some(ext) = external_cancel.as_ref() {
                    parents.push(ext);
                }
                let linked_cancel = CancelToken::link_all(parents);
                let runtime = LoopRuntime {
                    ctx,
                    store,
                    coordinator,
                    clock,
                    cancel: linked_cancel,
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
        let mut stream = self.run_stream(req, external_cancel)?;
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
    pub fn get_session(&self, session_id: &str) -> EngineResult<SessionSnapshot> {
        validate_session_id(session_id)?;
        self.coordinator.snapshot(session_id, self.store.as_ref())
    }

    /// Clear stored history for an idle `session_id` (fails closed with `SessionBusy` if running).
    pub fn reset_session(&self, session_id: &str) -> EngineResult<()> {
        validate_session_id(session_id)?;
        self.coordinator
            .reset_if_idle(session_id, self.store.as_ref())
    }
}

fn unwrap_wire_args(args: Value) -> Value {
    match args {
        Value::Array(mut arr) if arr.len() == 1 => arr.remove(0),
        other => other,
    }
}

fn parse_wire<T: serde::de::DeserializeOwned>(args: Value, label: &str) -> EngineResult<T> {
    serde_json::from_value(unwrap_wire_args(args))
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
        ]
    }

    fn has_method(&self, method: &str) -> bool {
        matches!(
            method,
            "run" | "steer" | "cancel" | "get_session" | "reset_session"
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
        _caller_meta: Option<Config>,
        method: String,
        args: Config,
    ) -> BoxFuture<cordis::core::Result<Config>> {
        let svc = self.clone_handle();
        match method.as_str() {
            "run" => match parse_wire::<RunRequest>(args, "run") {
                Ok(req) => Box::pin(async move {
                    let result = svc
                        .run(req, None)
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
            "get_session" => {
                let res = parse_wire::<SessionRequest>(args, "get_session")
                    .and_then(|r| svc.get_session(&r.session_id));
                Box::pin(async move {
                    let snap =
                        res.map_err(|e| Box::new(e.to_abi_error_payload()) as cordis::core::Error)?;
                    serde_json::to_value(&snap).map_err(|e| {
                        Box::new(
                            EngineError::protocol(format!(
                                "failed to serialize session snapshot: {e}"
                            ))
                            .to_abi_error_payload(),
                        ) as cordis::core::Error
                    })
                })
            }
            "reset_session" => {
                let res = parse_wire::<SessionRequest>(args, "reset_session")
                    .and_then(|r| svc.reset_session(&r.session_id));
                Box::pin(async move {
                    res.map_err(|e| Box::new(e.to_abi_error_payload()) as cordis::core::Error)?;
                    Ok(serde_json::json!({ "reset": true }))
                })
            }
            other => {
                let payload = EngineError::bad_request(format!("engine@1 has no method `{other}`"))
                    .to_abi_error_payload();
                Box::pin(async move { Err(Box::new(payload) as cordis::core::Error) })
            }
        }
    }

    fn call_stream(
        &self,
        caller_meta: Option<Config>,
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
                        Box::pin(async move {
                            let mut stream = match svc.run_stream(req, None) {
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
                                        sink.fail_after_drain(payload.clone());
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
                                let fallback = AgentEvent::RunFailed {
                                    error: err.clone(),
                                    partial: None,
                                    result: RunResult {
                                        session_id: fallback_session_id,
                                        run_id: String::new(),
                                        status: RunStatus::Failed,
                                        stop_reason: None,
                                        budget_reason: None,
                                        error: Some(err),
                                        final_message: None,
                                        turns: 0,
                                        tool_calls: 0,
                                        usage: Usage::default(),
                                        unconsumed_steers: Vec::new(),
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
            "steer" | "cancel" | "get_session" | "reset_session" => {
                let fut = self.call(caller_meta, method, args);
                Box::pin(async move {
                    match fut.await {
                        Ok(val) => {
                            let _ = sink.send(val).await;
                            sink.close();
                            Ok(())
                        }
                        Err(e) => {
                            if let Some(payload) = e.downcast_ref::<cordis::abi::ErrorPayload>() {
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
