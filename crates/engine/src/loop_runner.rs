use crate::error::{classify_provider_call_error, EngineError, EngineErrorKind, EngineResult};
use crate::session::{Clock, SessionCoordinator, SessionRecord, SessionRunGuard, SessionStore};
use crate::tools::{
    execute_single_tool, make_not_started_result, make_outcome_unknown_result,
    partition_barrier_segments, snapshot_tool_catalog, FrozenToolCatalog, PendingCall,
};
use cordis::core::{scope_correlation, CancelToken, Ctx};
use cordis_agent_ir::{
    AgentEvent, AssistantMessage, AssistantMessageEvent, BudgetExceededReason, ContentBlock,
    Context, Message, ModelRef, ProviderCallRequest, ProviderErrorKind, RunResult, RunStatus,
    StopReason, ToolChoice, ToolResultMessage, TurnBudget, Usage, UserContent, WireStreamOptions,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};

pub const PROVIDER_SERVICE_KEY: &str = "provider@1";

/// Immutable, frozen execution plan for a single run (ADR 0001 §2 Decision 1).
pub(crate) struct FrozenRunPlan {
    pub(crate) session_id: String,
    pub(crate) run_id: String,
    pub(crate) initial_input: Vec<UserContent>,
    pub(crate) model_alias: Option<String>,
    pub(crate) requested_system_prompt: Option<String>,
    pub(crate) default_system_prompt: Option<String>,
    pub(crate) tool_choice: Option<ToolChoice>,
    pub(crate) provider_options: WireStreamOptions,
    pub(crate) correlation_id: Option<String>,
    pub(crate) budget: TurnBudget,
    pub(crate) tool_timeout: Option<Duration>,
    pub(crate) max_parallel_tools: usize,
    pub(crate) max_tool_output_bytes: usize,
}

pub(crate) struct LoopRuntime {
    pub(crate) ctx: Ctx,
    pub(crate) store: Arc<dyn SessionStore>,
    pub(crate) coordinator: Arc<SessionCoordinator>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) cancel: CancelToken,
    pub(crate) event_tx: mpsc::Sender<AgentEvent>,
    pub(crate) terminal_event_tx: oneshot::Sender<AgentEvent>,
    pub(crate) terminal_result_tx: oneshot::Sender<RunResult>,
}

enum ProviderStreamOutcome {
    Done(AssistantMessage),
    ProviderError {
        kind: ProviderErrorKind,
        message: String,
        partial: Option<AssistantMessage>,
    },
    Cancelled {
        partial: Option<AssistantMessage>,
    },
    WallTimeExceeded,
}

enum ToolInterrupt {
    Steer,
    Cancelled,
    WallTime,
}

/// Phase-2 `on_turn_end` routing decision produced after consuming a `Done` assistant message.
enum TurnDirective {
    Continue,
    Complete {
        stop_reason: StopReason,
        final_message: AssistantMessage,
    },
    BudgetExceeded(BudgetExceededReason),
    Cancelled,
    Failed {
        error: EngineError,
        partial: Option<AssistantMessage>,
    },
}

/// Encapsulated per-run state machine owning session history, budget counters, frozen tool
/// catalog, cancellation/deadline tracking, and single-exit terminal settlement.
struct RunExecution {
    plan: FrozenRunPlan,
    guard: SessionRunGuard,
    ctx: Ctx,
    store: Arc<dyn SessionStore>,
    coordinator: Arc<SessionCoordinator>,
    clock: Arc<dyn Clock>,
    cancel: CancelToken,
    event_tx: Option<mpsc::Sender<AgentEvent>>,
    terminal_event_tx: Option<oneshot::Sender<AgentEvent>>,
    terminal_result_tx: Option<oneshot::Sender<RunResult>>,
    wall_deadline: Option<Instant>,
    effective_system_prompt: Option<String>,
    catalog: FrozenToolCatalog,
    record: SessionRecord,
    rollback_len: usize,
    prev_system_prompt: Option<String>,
    turns: u32,
    tool_calls_executed: u32,
    cumulative_usage: Usage,
    any_assistant_committed: bool,
    last_committed_assistant: Option<AssistantMessage>,
}

pub(crate) async fn execute_run(plan: FrozenRunPlan, guard: SessionRunGuard, rt: LoopRuntime) {
    let wall_deadline = match plan.budget.max_wall_time_ms {
        Some(ms) => match Instant::now().checked_add(Duration::from_millis(ms)) {
            Some(deadline) => Some(deadline),
            None => {
                let exec = RunExecution::new(plan, guard, rt, None);
                exec.finish_failed(
                    EngineError::bad_request(
                        "budget.max_wall_time_ms exceeds Instant range on this platform",
                    ),
                    None,
                    false,
                );
                return;
            }
        },
        None => None,
    };

    let exec = RunExecution::new(plan, guard, rt, wall_deadline);
    exec.run().await;
}

impl RunExecution {
    fn new(
        plan: FrozenRunPlan,
        guard: SessionRunGuard,
        rt: LoopRuntime,
        wall_deadline: Option<Instant>,
    ) -> Self {
        Self {
            plan,
            guard,
            ctx: rt.ctx,
            store: rt.store,
            coordinator: rt.coordinator,
            clock: rt.clock,
            cancel: rt.cancel,
            event_tx: Some(rt.event_tx),
            terminal_event_tx: Some(rt.terminal_event_tx),
            terminal_result_tx: Some(rt.terminal_result_tx),
            wall_deadline,
            effective_system_prompt: None,
            catalog: FrozenToolCatalog::empty(false),
            record: SessionRecord::default(),
            rollback_len: 0,
            prev_system_prompt: None,
            turns: 0,
            tool_calls_executed: 0,
            cumulative_usage: Usage::default(),
            any_assistant_committed: false,
            last_committed_assistant: None,
        }
    }

    async fn run(mut self) {
        // 1. Load session state & freeze per-run system prompt.
        let loaded = match self.store.load(&self.plan.session_id) {
            Ok(Some(rec)) => rec,
            Ok(None) => SessionRecord::default(),
            Err(err) => {
                self.finish_failed(
                    EngineError::new(err.kind, format!("failed to load session: {}", err.message)),
                    None,
                    false,
                );
                return;
            }
        };
        self.rollback_len = loaded.messages.len();
        self.prev_system_prompt = loaded.system_prompt.clone();
        self.effective_system_prompt = self
            .plan
            .requested_system_prompt
            .clone()
            .or_else(|| loaded.system_prompt.clone())
            .or_else(|| self.plan.default_system_prompt.clone());
        self.record = loaded;
        self.record.system_prompt = self.effective_system_prompt.clone();

        // 2. Snapshot tools@1::list ONCE for the entire run, raced against cancel & wall deadline.
        let catalog_res = tokio::select! {
            biased;
            _ = self.cancel.cancelled() => {
                self.finish_cancelled(None, false);
                return;
            }
            _ = wait_until_deadline(self.wall_deadline) => {
                self.finish_budget_exceeded(BudgetExceededReason::WallTime, false);
                return;
            }
            res = run_with_correlation(
                self.plan.correlation_id.as_deref(),
                snapshot_tool_catalog(&self.ctx),
            ) => res,
        };
        match catalog_res {
            Ok(cat) => self.catalog = cat,
            Err(err) => {
                self.finish_failed(err, None, false);
                return;
            }
        }

        // 3. Append initial User message and persist live session state.
        self.record.messages.push(Message::User {
            content: self.plan.initial_input.clone(),
            timestamp: self.clock.now_ms(),
        });
        if let Err(err) = self.persist() {
            self.finish_failed(err, None, false);
            return;
        }

        self.emit(AgentEvent::RunStarted {
            session_id: self.plan.session_id.clone(),
            run_id: self.plan.run_id.clone(),
        })
        .await;

        // 4. Main ReAct loop.
        loop {
            if self.cancel.is_cancelled() {
                self.append_turn_aborted_best_effort("cancelled");
                self.finish_cancelled(None, false);
                return;
            }
            if is_wall_time_expired(self.wall_deadline) {
                self.append_turn_aborted_best_effort("wall_time_budget_exceeded");
                self.finish_budget_exceeded(BudgetExceededReason::WallTime, false);
                return;
            }
            if self.turns >= self.plan.budget.max_turns {
                let rollback = !self.any_assistant_committed;
                self.finish_budget_exceeded(BudgetExceededReason::MaxTurns, rollback);
                return;
            }

            let turn = self.turns + 1;
            self.emit(AgentEvent::TurnStarted { turn }).await;

            let context = self.assemble_context();
            let provider_outcome = self.call_provider_turn(turn, context).await;

            match provider_outcome {
                ProviderStreamOutcome::Cancelled { partial } => {
                    self.append_turn_aborted_best_effort("cancelled");
                    self.finish_cancelled(partial, false);
                    return;
                }
                ProviderStreamOutcome::WallTimeExceeded => {
                    self.append_turn_aborted_best_effort("wall_time_budget_exceeded");
                    self.finish_budget_exceeded(BudgetExceededReason::WallTime, false);
                    return;
                }
                ProviderStreamOutcome::ProviderError {
                    kind,
                    message,
                    partial,
                } => {
                    let rollback = !self.any_assistant_committed;
                    self.finish_failed(
                        EngineError::from_provider(kind, message),
                        partial,
                        rollback,
                    );
                    return;
                }
                ProviderStreamOutcome::Done(assistant_msg) => {
                    self.turns += 1;
                    match self.on_turn_end(turn, assistant_msg).await {
                        TurnDirective::Continue => continue,
                        TurnDirective::Complete {
                            stop_reason,
                            final_message,
                        } => {
                            self.finish_completed(stop_reason, final_message);
                            return;
                        }
                        TurnDirective::BudgetExceeded(reason) => {
                            let rollback = !self.any_assistant_committed
                                && reason != BudgetExceededReason::WallTime;
                            self.finish_budget_exceeded(reason, rollback);
                            return;
                        }
                        TurnDirective::Cancelled => {
                            self.finish_cancelled(None, false);
                            return;
                        }
                        TurnDirective::Failed { error, partial } => {
                            let rollback = !self.any_assistant_committed;
                            self.finish_failed(error, partial, rollback);
                            return;
                        }
                    }
                }
            }
        }
    }

    /// Phase-2 `assemble_context` hook seam: builds a prefix-stable [`Context`] using the frozen
    /// `system_prompt` and sorted `tools` snapshot.
    fn assemble_context(&self) -> Context {
        Context {
            system_prompt: self.effective_system_prompt.clone(),
            messages: self.record.messages.clone(),
            tools: self.catalog.definitions.clone(),
            tool_choice: self.plan.tool_choice.clone(),
        }
    }

    async fn call_provider_turn(&mut self, turn: u32, context: Context) -> ProviderStreamOutcome {
        let call_req = ProviderCallRequest {
            model: self.plan.model_alias.clone().map(ModelRef::Alias),
            context,
            options: self.plan.provider_options.clone(),
        };
        let req_val = match serde_json::to_value(&call_req) {
            Ok(v) => v,
            Err(err) => {
                return ProviderStreamOutcome::ProviderError {
                    kind: ProviderErrorKind::Protocol,
                    message: format!("failed to serialize provider@1 request: {err}"),
                    partial: None,
                };
            }
        };

        let open_res = match self.plan.correlation_id.as_deref() {
            Some(cid) => {
                let _guard = cordis::core::enter_correlation(Some(Arc::from(cid)));
                self.ctx
                    .call_iface_stream(PROVIDER_SERVICE_KEY, 1, "stream", req_val)
            }
            None => self
                .ctx
                .call_iface_stream(PROVIDER_SERVICE_KEY, 1, "stream", req_val),
        };
        let mut provider_stream = match open_res {
            Ok(stream) => stream,
            Err(err) => {
                if self.cancel.is_cancelled() {
                    return ProviderStreamOutcome::Cancelled { partial: None };
                }
                let (kind, msg) = classify_provider_call_error(&err);
                return ProviderStreamOutcome::ProviderError {
                    kind,
                    message: msg,
                    partial: None,
                };
            }
        };

        let mut last_partial: Option<AssistantMessage> = None;

        loop {
            let next_item = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    drop(provider_stream);
                    self.add_partial_usage(&last_partial);
                    return ProviderStreamOutcome::Cancelled { partial: last_partial };
                }
                _ = wait_until_deadline(self.wall_deadline) => {
                    drop(provider_stream);
                    self.add_partial_usage(&last_partial);
                    return ProviderStreamOutcome::WallTimeExceeded;
                }
                item = provider_stream.next() => item,
            };

            match next_item {
                Ok(Some(val)) => {
                    let ev: AssistantMessageEvent = match serde_json::from_value(val) {
                        Ok(e) => e,
                        Err(err) => {
                            drop(provider_stream);
                            self.add_partial_usage(&last_partial);
                            return ProviderStreamOutcome::ProviderError {
                                kind: ProviderErrorKind::Protocol,
                                message: format!(
                                    "provider@1::stream emitted invalid AssistantMessageEvent: {err}"
                                ),
                                partial: last_partial,
                            };
                        }
                    };
                    match &ev {
                        AssistantMessageEvent::Start { partial }
                        | AssistantMessageEvent::Error { partial, .. } => {
                            last_partial = Some(partial.clone());
                        }
                        _ => {}
                    }
                    self.emit(AgentEvent::ModelEvent {
                        turn,
                        event: ev.clone(),
                    })
                    .await;

                    match ev {
                        AssistantMessageEvent::Done { message, .. } => {
                            self.cumulative_usage.saturating_add_assign(&message.usage);
                            return ProviderStreamOutcome::Done(message);
                        }
                        AssistantMessageEvent::Error {
                            error,
                            message,
                            partial,
                            ..
                        } => {
                            self.cumulative_usage.saturating_add_assign(&partial.usage);
                            return ProviderStreamOutcome::ProviderError {
                                kind: error,
                                message,
                                partial: Some(partial),
                            };
                        }
                        _ => {}
                    }
                }
                Ok(None) => {
                    self.add_partial_usage(&last_partial);
                    return ProviderStreamOutcome::ProviderError {
                        kind: ProviderErrorKind::Protocol,
                        message: "provider@1 stream ended (EOF) without terminal Done/Error event"
                            .to_string(),
                        partial: last_partial,
                    };
                }
                Err(err) => {
                    self.add_partial_usage(&last_partial);
                    if self.cancel.is_cancelled() {
                        return ProviderStreamOutcome::Cancelled {
                            partial: last_partial,
                        };
                    }
                    let (kind, msg) = classify_provider_call_error(&err);
                    return ProviderStreamOutcome::ProviderError {
                        kind,
                        message: msg,
                        partial: last_partial,
                    };
                }
            }
        }
    }

    /// Phase-2 `on_turn_end` seam implementing the complete 8-variant `StopReason` × `ToolCall`
    /// routing matrix, `TurnBudget` enforcement, barrier-partitioned tool execution, and atomic
    /// `steer` checkpoint (ADR 0001 §2 Decisions 4, 5, 6).
    async fn on_turn_end(
        &mut self,
        turn: u32,
        mut assistant_msg: AssistantMessage,
    ) -> TurnDirective {
        let (complete_calls, incomplete_names) = extract_tool_calls(&assistant_msg);

        match assistant_msg.stop_reason {
            StopReason::Error | StopReason::Aborted => TurnDirective::Failed {
                error: EngineError::from_provider(
                    ProviderErrorKind::Protocol,
                    format!(
                        "provider@1 returned Done event with abnormal stop_reason `{:?}`",
                        assistant_msg.stop_reason
                    ),
                ),
                partial: Some(assistant_msg),
            },

            StopReason::Refusal | StopReason::ContentFilter => {
                strip_all_tool_calls(&mut assistant_msg);
                if !assistant_msg.content.is_empty() {
                    if let Err(error) = self.commit_and_persist_assistant(assistant_msg.clone()) {
                        return TurnDirective::Failed {
                            error,
                            partial: Some(assistant_msg),
                        };
                    }
                }
                TurnDirective::Complete {
                    stop_reason: assistant_msg.stop_reason,
                    final_message: assistant_msg,
                }
            }

            StopReason::Length => {
                if complete_calls.is_empty() && incomplete_names.is_empty() {
                    if let Err(error) = self.commit_and_persist_assistant(assistant_msg.clone()) {
                        return TurnDirective::Failed {
                            error,
                            partial: Some(assistant_msg),
                        };
                    }
                    return TurnDirective::Complete {
                        stop_reason: StopReason::Length,
                        final_message: assistant_msg,
                    };
                }
                self.handle_truncated_tool_recovery(
                    turn,
                    assistant_msg,
                    &complete_calls,
                    &incomplete_names,
                )
                .await
            }

            StopReason::Stop | StopReason::ToolUse | StopReason::PauseTurn => {
                if !complete_calls.is_empty() {
                    return self
                        .run_tool_phase(turn, assistant_msg, complete_calls)
                        .await;
                }

                if !incomplete_names.is_empty() {
                    if assistant_msg.stop_reason == StopReason::ToolUse {
                        return TurnDirective::Failed {
                            error: EngineError::from_provider(
                                ProviderErrorKind::Protocol,
                                "provider@1 returned StopReason::ToolUse with only incomplete tool calls",
                            ),
                            partial: Some(assistant_msg),
                        };
                    }
                    return self
                        .handle_truncated_tool_recovery(
                            turn,
                            assistant_msg,
                            &complete_calls,
                            &incomplete_names,
                        )
                        .await;
                }

                match assistant_msg.stop_reason {
                    StopReason::ToolUse => TurnDirective::Failed {
                        error: EngineError::from_provider(
                            ProviderErrorKind::Protocol,
                            "provider@1 returned StopReason::ToolUse with zero tool calls",
                        ),
                        partial: Some(assistant_msg),
                    },
                    StopReason::PauseTurn => {
                        if let Err(error) = self.commit_and_persist_assistant(assistant_msg.clone())
                        {
                            return TurnDirective::Failed {
                                error,
                                partial: Some(assistant_msg),
                            };
                        }
                        TurnDirective::Complete {
                            stop_reason: StopReason::PauseTurn,
                            final_message: assistant_msg,
                        }
                    }
                    StopReason::Stop => {
                        if let Err(error) = self.commit_and_persist_assistant(assistant_msg.clone())
                        {
                            return TurnDirective::Failed {
                                error,
                                partial: Some(assistant_msg),
                            };
                        }
                        // Atomic exit checkpoint: inspect steer queue and release active run slot
                        // under the same mutex so no steer can be accepted and then silently lost.
                        if let Some(steers) =
                            self.coordinator.try_finish_or_drain_steers(&mut self.guard)
                        {
                            if let Err(error) = self.apply_steers(turn, steers).await {
                                return TurnDirective::Failed {
                                    error,
                                    partial: None,
                                };
                            }
                            TurnDirective::Continue
                        } else {
                            TurnDirective::Complete {
                                stop_reason: StopReason::Stop,
                                final_message: assistant_msg,
                            }
                        }
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    async fn handle_truncated_tool_recovery(
        &mut self,
        turn: u32,
        mut assistant_msg: AssistantMessage,
        complete_calls: &[PendingCall],
        incomplete_names: &[String],
    ) -> TurnDirective {
        if self.turns >= self.plan.budget.max_turns {
            return TurnDirective::BudgetExceeded(BudgetExceededReason::MaxTurns);
        }

        strip_incomplete_tool_calls(&mut assistant_msg);
        if !assistant_msg.content.is_empty() {
            self.commit_assistant(assistant_msg);
        }

        for call in complete_calls {
            let res = make_not_started_result(
                call,
                "response truncated by max_tokens (StopReason::Length); split or shorten tool calls and retry",
                self.clock.as_ref(),
            );
            self.emit(AgentEvent::ToolCallFinished {
                turn,
                result: res.clone(),
            })
            .await;
            self.record.messages.push(Message::ToolResult(res));
        }

        if !incomplete_names.is_empty() {
            let names_joined = incomplete_names.join(", ");
            self.record.messages.push(Message::User {
                content: vec![UserContent::text(format!(
                    "<tool_call_truncated>Your previous output hit max_tokens and truncated tool call(s): {names_joined}. No truncated tools were executed. Please split or shorten your arguments and retry.</tool_call_truncated>"
                ))],
                timestamp: self.clock.now_ms(),
            });
        }

        let steers = self.coordinator.drain_steers(&self.plan.session_id);
        let save_res = if !steers.is_empty() {
            self.apply_steers(turn, steers).await
        } else {
            self.persist()
        };
        if let Err(error) = save_res {
            return TurnDirective::Failed {
                error,
                partial: None,
            };
        }
        TurnDirective::Continue
    }

    async fn run_tool_phase(
        &mut self,
        turn: u32,
        mut assistant_msg: AssistantMessage,
        complete_calls: Vec<PendingCall>,
    ) -> TurnDirective {
        if self.turns >= self.plan.budget.max_turns {
            return TurnDirective::BudgetExceeded(BudgetExceededReason::MaxTurns);
        }
        if self
            .tool_calls_executed
            .saturating_add(complete_calls.len() as u32)
            > self.plan.budget.max_tool_calls
        {
            return TurnDirective::BudgetExceeded(BudgetExceededReason::MaxToolCalls);
        }

        strip_incomplete_tool_calls(&mut assistant_msg);
        if let Err(error) = self.commit_and_persist_assistant(assistant_msg) {
            return TurnDirective::Failed {
                error,
                partial: None,
            };
        }

        // If steer arrived during LLM streaming, skip ALL unstarted tools cleanly at this boundary.
        if self.coordinator.has_pending_steer(&self.plan.session_id) {
            for call in &complete_calls {
                let res = make_not_started_result(
                    call,
                    "interrupted by user steer before tool execution",
                    self.clock.as_ref(),
                );
                self.emit(AgentEvent::ToolCallFinished {
                    turn,
                    result: res.clone(),
                })
                .await;
                self.record.messages.push(Message::ToolResult(res));
            }
            let steers = self.coordinator.drain_steers(&self.plan.session_id);
            if let Err(error) = self.apply_steers(turn, steers).await {
                return TurnDirective::Failed {
                    error,
                    partial: None,
                };
            }
            return TurnDirective::Continue;
        }

        let segments = partition_barrier_segments(&complete_calls, &self.catalog);
        let mut results: Vec<Option<ToolResultMessage>> = vec![None; complete_calls.len()];
        let mut started_at: Vec<Option<Instant>> = vec![None; complete_calls.len()];
        let mut interrupted: Option<ToolInterrupt> = None;

        for seg in &segments {
            if self.cancel.is_cancelled() {
                interrupted = Some(ToolInterrupt::Cancelled);
                break;
            }
            if is_wall_time_expired(self.wall_deadline) {
                interrupted = Some(ToolInterrupt::WallTime);
                break;
            }
            if self.coordinator.has_pending_steer(&self.plan.session_id) {
                interrupted = Some(ToolInterrupt::Steer);
                break;
            }

            let concurrency_limit = if seg.parallel {
                self.plan.max_parallel_tools.max(1)
            } else {
                1
            };

            type ToolFut<'a> =
                Pin<Box<dyn Future<Output = (usize, ToolResultMessage)> + Send + 'a>>;
            let mut in_flight: FuturesUnordered<ToolFut<'_>> = FuturesUnordered::new();
            let mut next_idx = 0usize;

            while next_idx < seg.calls.len() || !in_flight.is_empty() {
                while next_idx < seg.calls.len()
                    && in_flight.len() < concurrency_limit
                    && !self.cancel.is_cancelled()
                    && !is_wall_time_expired(self.wall_deadline)
                    && !self.coordinator.has_pending_steer(&self.plan.session_id)
                {
                    let call = &seg.calls[next_idx];
                    next_idx += 1;
                    started_at[call.index] = Some(Instant::now());
                    self.tool_calls_executed = self.tool_calls_executed.saturating_add(1);
                    self.emit(AgentEvent::ToolCallStarted {
                        turn,
                        tool_call_id: call.id.clone(),
                        name: call.name.clone(),
                    })
                    .await;

                    let eff_timeout =
                        effective_tool_timeout(self.plan.tool_timeout, self.wall_deadline);
                    let idx = call.index;
                    let corr = self.plan.correlation_id.clone();
                    let ctx = self.ctx.clone();
                    let catalog = self.catalog.clone();
                    let clock = Arc::clone(&self.clock);
                    let max_bytes = self.plan.max_tool_output_bytes;
                    let fut: ToolFut<'_> = Box::pin(async move {
                        let res = run_with_correlation(
                            corr.as_deref(),
                            execute_single_tool(
                                &ctx,
                                call,
                                &catalog,
                                eff_timeout,
                                max_bytes,
                                clock.as_ref(),
                            ),
                        )
                        .await;
                        (idx, res)
                    });
                    in_flight.push(fut);
                }

                if in_flight.is_empty() {
                    if self.cancel.is_cancelled() {
                        interrupted = Some(ToolInterrupt::Cancelled);
                    } else if is_wall_time_expired(self.wall_deadline) {
                        interrupted = Some(ToolInterrupt::WallTime);
                    } else if self.coordinator.has_pending_steer(&self.plan.session_id) {
                        interrupted = Some(ToolInterrupt::Steer);
                    }
                    break;
                }

                // Race in-flight tool completions against hard cancel and wall-time deadline.
                // Steer intentionally lets already in-flight calls in the active barrier segment
                // settle without tearing half-executed side effects.
                let selected = tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => Err(ToolInterrupt::Cancelled),
                    _ = wait_until_deadline(self.wall_deadline) => Err(ToolInterrupt::WallTime),
                    item = in_flight.next() => Ok(item),
                };
                match selected {
                    Err(reason) => {
                        drop(in_flight);
                        interrupted = Some(reason);
                        break;
                    }
                    Ok(Some((idx, res))) => {
                        self.emit(AgentEvent::ToolCallFinished {
                            turn,
                            result: res.clone(),
                        })
                        .await;
                        results[idx] = Some(res);
                    }
                    Ok(None) => {}
                }
            }

            if interrupted.is_some() {
                break;
            }
        }

        // Fill every unfinished slot with the exact three-state synthetic result.
        let reason_label = match interrupted {
            Some(ToolInterrupt::Steer) => "interrupted by user steer",
            Some(ToolInterrupt::Cancelled) => "run cancelled",
            Some(ToolInterrupt::WallTime) => "run wall time budget exceeded",
            None => "skipped",
        };
        for call in &complete_calls {
            if results[call.index].is_none() {
                let synthetic = if let Some(t0) = started_at[call.index] {
                    make_outcome_unknown_result(
                        call,
                        t0.elapsed(),
                        reason_label,
                        self.clock.as_ref(),
                    )
                } else {
                    make_not_started_result(call, reason_label, self.clock.as_ref())
                };
                self.emit(AgentEvent::ToolCallFinished {
                    turn,
                    result: synthetic.clone(),
                })
                .await;
                results[call.index] = Some(synthetic);
            }
        }

        // Commit ALL tool results strictly in original model call order `0..complete_calls.len()`.
        for res in results.into_iter().flatten() {
            self.record.messages.push(Message::ToolResult(res));
        }

        match interrupted {
            Some(ToolInterrupt::Cancelled) => {
                self.append_turn_aborted_best_effort("cancelled");
                TurnDirective::Cancelled
            }
            Some(ToolInterrupt::WallTime) => {
                self.append_turn_aborted_best_effort("wall_time_budget_exceeded");
                TurnDirective::BudgetExceeded(BudgetExceededReason::WallTime)
            }
            Some(ToolInterrupt::Steer) => {
                let steers = self.coordinator.drain_steers(&self.plan.session_id);
                if let Err(error) = self.apply_steers(turn, steers).await {
                    return TurnDirective::Failed {
                        error,
                        partial: None,
                    };
                }
                TurnDirective::Continue
            }
            None => {
                let steers = self.coordinator.drain_steers(&self.plan.session_id);
                let save_res = if !steers.is_empty() {
                    self.apply_steers(turn, steers).await
                } else {
                    self.persist()
                };
                if let Err(error) = save_res {
                    return TurnDirective::Failed {
                        error,
                        partial: None,
                    };
                }
                TurnDirective::Continue
            }
        }
    }

    // ------------------------------------------------------------------------
    // Unified Persistence, Event Emission & Single-Exit Terminal Settlement
    // ------------------------------------------------------------------------

    fn persist(&self) -> EngineResult<()> {
        self.store
            .save(&self.plan.session_id, self.record.clone())
            .map_err(|err| {
                EngineError::new(
                    err.kind,
                    format!("failed to persist session state: {}", err.message),
                )
            })
    }

    fn commit_assistant(&mut self, msg: AssistantMessage) {
        self.any_assistant_committed = true;
        self.last_committed_assistant = Some(msg.clone());
        self.record.messages.push(Message::Assistant(msg));
    }

    fn commit_and_persist_assistant(&mut self, msg: AssistantMessage) -> EngineResult<()> {
        let prev_len = self.record.messages.len();
        let prev_committed = self.any_assistant_committed;
        let prev_last = self.last_committed_assistant.clone();
        self.commit_assistant(msg);
        if let Err(err) = self.persist() {
            self.record.messages.truncate(prev_len);
            self.any_assistant_committed = prev_committed;
            self.last_committed_assistant = prev_last;
            return Err(err);
        }
        Ok(())
    }

    fn rollback_initial_turn_best_effort(&mut self) {
        self.record.messages.truncate(self.rollback_len);
        self.record.system_prompt = self.prev_system_prompt.clone();
        if self.rollback_len == 0 && self.record.system_prompt.is_none() {
            let _ = self.store.reset(&self.plan.session_id);
        } else {
            let _ = self.store.save(&self.plan.session_id, self.record.clone());
        }
    }

    fn append_turn_aborted_best_effort(&mut self, reason: &str) {
        self.record.messages.push(Message::User {
            content: vec![UserContent::text(format!(
                "<turn_aborted reason=\"{reason}\">Previous turn was interrupted before completion. Any tool marked TOOL_OUTCOME_UNKNOWN may have partially executed; verify current state before continuing.</turn_aborted>"
            ))],
            timestamp: self.clock.now_ms(),
        });
        let _ = self.store.save(&self.plan.session_id, self.record.clone());
    }

    async fn apply_steers(&mut self, turn: u32, steers: Vec<Vec<UserContent>>) -> EngineResult<()> {
        if steers.is_empty() {
            return self.persist();
        }
        let mut appended = Vec::with_capacity(steers.len());
        for content in steers {
            let msg = Message::User {
                content,
                timestamp: self.clock.now_ms(),
            };
            self.record.messages.push(msg.clone());
            appended.push(msg);
        }
        self.persist()?;
        self.emit(AgentEvent::SteerApplied {
            turn,
            messages: appended,
        })
        .await;
        Ok(())
    }

    fn add_partial_usage(&mut self, partial: &Option<AssistantMessage>) {
        if let Some(p) = partial {
            self.cumulative_usage.saturating_add_assign(&p.usage);
        }
    }

    /// Emit a non-terminal event on the bounded `mpsc` channel, bounded by both `cancel` and
    /// `wall_deadline` so a slow consumer never hangs cancellation or hard wall-time budgets.
    async fn emit(&self, event: AgentEvent) {
        let Some(tx) = self.event_tx.as_ref() else {
            return;
        };
        if self.cancel.is_cancelled() || is_wall_time_expired(self.wall_deadline) {
            let _ = tx.try_send(event);
            return;
        }
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => {
                let _ = tx.try_send(event);
            }
            _ = wait_until_deadline(self.wall_deadline) => {
                let _ = tx.try_send(event);
            }
            permit = tx.reserve() => {
                if let Ok(permit) = permit {
                    permit.send(event);
                }
            }
        }
    }

    fn finish_completed(self, stop_reason: StopReason, final_message: AssistantMessage) {
        self.settle(Settlement {
            status: RunStatus::Completed,
            stop_reason: Some(stop_reason),
            budget_reason: None,
            error: None,
            final_message: Some(final_message),
            partial: None,
            rollback_turn1: false,
        });
    }

    fn finish_budget_exceeded(self, reason: BudgetExceededReason, rollback: bool) {
        let final_message = self.last_committed_assistant.clone();
        self.settle(Settlement {
            status: RunStatus::BudgetExceeded,
            stop_reason: None,
            budget_reason: Some(reason),
            error: None,
            final_message,
            partial: None,
            rollback_turn1: rollback,
        });
    }

    fn finish_cancelled(self, partial: Option<AssistantMessage>, rollback: bool) {
        let final_message = self.last_committed_assistant.clone();
        self.settle(Settlement {
            status: RunStatus::Cancelled,
            stop_reason: None,
            budget_reason: None,
            error: None,
            final_message,
            partial,
            rollback_turn1: rollback,
        });
    }

    fn finish_failed(self, error: EngineError, partial: Option<AssistantMessage>, rollback: bool) {
        let final_message = self.last_committed_assistant.clone();
        self.settle(Settlement {
            status: RunStatus::Failed,
            stop_reason: None,
            budget_reason: None,
            error: Some(error),
            final_message,
            partial,
            rollback_turn1: rollback,
        });
    }

    /// Single non-blocking terminal settlement exit for all 4 run outcomes:
    /// 1. Optionally rolls back unresponded Turn-1 input;
    /// 2. Atomically releases `SessionRunGuard` and retrieves `unconsumed_steers`;
    /// 3. Closes `event_tx` (`mpsc`) BEFORE delivering the terminal `AgentEvent` and `RunResult`
    ///    on dedicated non-blocking `oneshot` channels — guaranteeing zero `App::close()` deadlock
    ///    under slow consumers and zero dropped terminal events.
    fn settle(mut self, settlement: Settlement) {
        if settlement.rollback_turn1 {
            self.rollback_initial_turn_best_effort();
        }
        let unconsumed_steers = self.coordinator.finish_and_take_unconsumed(&mut self.guard);
        let result = RunResult {
            session_id: self.plan.session_id.clone(),
            run_id: self.plan.run_id.clone(),
            status: settlement.status,
            stop_reason: settlement.stop_reason,
            budget_reason: settlement.budget_reason,
            error: settlement.error.clone(),
            final_message: settlement.final_message,
            turns: self.turns,
            tool_calls: self.tool_calls_executed,
            usage: self.cumulative_usage.clone(),
            unconsumed_steers,
        };
        let terminal_event = match settlement.status {
            RunStatus::Completed => AgentEvent::RunCompleted {
                result: result.clone(),
            },
            RunStatus::BudgetExceeded => AgentEvent::RunBudgetExceeded {
                reason: settlement
                    .budget_reason
                    .unwrap_or(BudgetExceededReason::MaxTurns),
                result: result.clone(),
            },
            RunStatus::Cancelled => AgentEvent::RunCancelled {
                partial: settlement.partial,
                result: result.clone(),
            },
            RunStatus::Failed => AgentEvent::RunFailed {
                error: settlement.error.unwrap_or_else(|| {
                    EngineError::new(EngineErrorKind::Protocol, "engine run failed")
                }),
                partial: settlement.partial,
                result: result.clone(),
            },
        };

        // Close non-terminal event stream first so consumers drain buffered events and then
        // observe the guaranteed non-blocking terminal oneshot event.
        drop(self.event_tx.take());
        if let Some(tx) = self.terminal_event_tx.take() {
            let _ = tx.send(terminal_event);
        }
        if let Some(tx) = self.terminal_result_tx.take() {
            let _ = tx.send(result);
        }
    }
}

struct Settlement {
    status: RunStatus,
    stop_reason: Option<StopReason>,
    budget_reason: Option<BudgetExceededReason>,
    error: Option<EngineError>,
    final_message: Option<AssistantMessage>,
    partial: Option<AssistantMessage>,
    rollback_turn1: bool,
}

fn extract_tool_calls(msg: &AssistantMessage) -> (Vec<PendingCall>, Vec<String>) {
    let mut complete = Vec::new();
    let mut incomplete_names = Vec::new();
    for block in &msg.content {
        if let ContentBlock::ToolCall {
            id,
            name,
            arguments,
            parse_error,
            incomplete,
            ..
        } = block
        {
            if *incomplete {
                incomplete_names.push(name.clone());
            } else {
                let idx = complete.len();
                complete.push(PendingCall {
                    index: idx,
                    id: id.clone(),
                    name: name.clone(),
                    arguments: arguments.clone(),
                    parse_error: parse_error.clone(),
                });
            }
        }
    }
    (complete, incomplete_names)
}

fn strip_incomplete_tool_calls(msg: &mut AssistantMessage) {
    msg.content.retain(|b| {
        !matches!(
            b,
            ContentBlock::ToolCall {
                incomplete: true,
                ..
            }
        )
    });
}

fn strip_all_tool_calls(msg: &mut AssistantMessage) {
    msg.content
        .retain(|b| !matches!(b, ContentBlock::ToolCall { .. }));
}

fn is_wall_time_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d)
}

async fn wait_until_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(d) => {
            let remaining = d.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                tokio::time::sleep(remaining).await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

fn effective_tool_timeout(
    tool_timeout: Option<Duration>,
    wall_deadline: Option<Instant>,
) -> Option<Duration> {
    let remaining_wall = wall_deadline.map(|d| d.saturating_duration_since(Instant::now()));
    match (tool_timeout, remaining_wall) {
        (Some(t), Some(w)) => Some(t.min(w)),
        (Some(t), None) => Some(t),
        (None, Some(w)) => Some(w),
        (None, None) => None,
    }
}

async fn run_with_correlation<F, T>(correlation_id: Option<&str>, fut: F) -> T
where
    F: Future<Output = T>,
{
    match correlation_id {
        Some(cid) => scope_correlation(cid, fut).await,
        None => fut.await,
    }
}
