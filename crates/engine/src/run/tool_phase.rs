//! Barrier-partitioned, fiber-scoped tool execution phase (ADR 0001 §2 Decisions 5–6 +
//! ADR 0002 §3 `tool_phase.rs`).

use crate::budget::{AbortReason, BudgetGuard};
use crate::policy::{
    count_consecutive_identical_calls_with_meta, EnginePolicies, TOOL_DENIED_PREFIX,
};
use crate::run::route::strip_incomplete_tool_calls;
use crate::run::settle::TurnDirective;
use crate::run::state::{run_with_correlation, FrozenRunPlan, RunState};
use crate::session::{Clock, SessionCoordinator};
use crate::tools::{
    enforce_turn_tool_output_budget, execute_single_tool_with_deltas, make_not_started_result,
    make_outcome_unknown_result, partition_barrier_segments, BarrierSegment, ExecutedToolResult,
    FrozenToolCatalog, PendingCall, ToolDeltaTx, ToolExecEnv, ToolInvocationMeta,
    TOOL_NOT_STARTED_PREFIX,
};
use corin::core::{CancelToken, Ctx, SpawnScopedError};
use elfin_ir::{
    AgentEvent, AssistantMessage, BudgetExceededReason, ToolOutputStreamKind, ToolResultMessage,
    UserContent,
};
use futures_util::stream::{FuturesUnordered, StreamExt};
use futures_util::FutureExt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolInterrupt {
    Steer,
    Cancelled,
    WallTime,
}

impl From<AbortReason> for ToolInterrupt {
    fn from(reason: AbortReason) -> Self {
        match reason {
            AbortReason::Cancelled => Self::Cancelled,
            AbortReason::WallTime => Self::WallTime,
        }
    }
}

pub(crate) struct ToolPhaseConfig<'a> {
    pub scope: Arc<elfin_ir::ToolExecutionScope>,
    pub repeat_window_start: usize,
    pub(crate) session_id: &'a str,
    pub(crate) run_id: &'a str,
    pub(crate) correlation_id: Option<&'a str>,
    pub(crate) tool_timeout: Option<Duration>,
    pub(crate) cancel_grace: Duration,
    pub(crate) max_parallel_tools: usize,
    pub(crate) max_tool_output_bytes: usize,
    pub(crate) max_turn_tool_output_bytes: usize,
    pub(crate) max_tool_image_bytes: usize,
    pub(crate) enable_convergence_notices: bool,
}

impl<'a> ToolPhaseConfig<'a> {
    pub(crate) fn from_plan(plan: &'a FrozenRunPlan) -> Self {
        Self {
            scope: Arc::default(),
            repeat_window_start: 0,
            session_id: &plan.session_id,
            run_id: &plan.run_id,
            correlation_id: plan.correlation_id.as_deref(),
            tool_timeout: plan.tool_timeout,
            cancel_grace: plan.cancel_grace,
            max_parallel_tools: plan.max_parallel_tools,
            max_tool_output_bytes: plan.max_tool_output_bytes,
            max_turn_tool_output_bytes: plan.max_turn_tool_output_bytes,
            max_tool_image_bytes: plan.max_tool_image_bytes,
            enable_convergence_notices: plan.enable_convergence_notices,
        }
    }
}

pub(crate) struct ToolPhaseContext<'a> {
    pub(crate) ctx: &'a Ctx,
    pub(crate) catalog: &'a FrozenToolCatalog,
    pub(crate) coordinator: &'a SessionCoordinator,
    pub(crate) clock: &'a Arc<dyn Clock>,
    pub(crate) policies: &'a EnginePolicies,
    pub(crate) cfg: ToolPhaseConfig<'a>,
}

struct ToolPhaseOutcome {
    ordered_results: Vec<ToolResultMessage>,
    interrupted: Option<ToolInterrupt>,
}

/// Handle to a fiber-scoped in-flight tool call (`Ctx::spawn_scoped`), decoupling concurrent
/// tool progress from `mpsc` event channel backpressure and cancelling the child token on drop.
struct InFlightTool {
    idx: usize,
    steer_interruptible: bool,
    cancel: CancelToken,
    rx: oneshot::Receiver<(usize, Option<ExecutedToolResult>)>,
    completed: bool,
}

impl Future for InFlightTool {
    type Output = (usize, Option<ExecutedToolResult>);

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match Pin::new(&mut this.rx).poll(cx) {
            Poll::Ready(Ok((idx, res))) => {
                this.completed = true;
                Poll::Ready((idx, res))
            }
            Poll::Ready(Err(_)) => {
                this.completed = true;
                Poll::Ready((this.idx, None))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for InFlightTool {
    fn drop(&mut self) {
        if !self.completed {
            self.cancel.cancel();
        }
    }
}

/// Recover from a `max_tokens`-truncated tool turn without executing any tools: strips incomplete
/// tool calls, commits `[TOOL_NOT_STARTED]` results + `<tool_call_truncated>` + steers atomically.
pub(crate) async fn recover_truncated_tools(
    env: &ToolPhaseContext<'_>,
    turn: u32,
    assistant_msg: AssistantMessage,
    complete_calls: &[PendingCall],
    incomplete_names: &[String],
    state: &mut RunState,
) -> TurnDirective {
    if let Some(abort) = state.budget.check_abort() {
        state.journal.flush_delta_terminal_best_effort().await;
        state
            .journal
            .append_turn_aborted_best_effort(abort.turn_aborted_label(), env.clock.as_ref())
            .await;
        return TurnDirective::from_abort(abort, None);
    }
    if !state.budget.can_continue_turn() {
        state.journal.flush_delta_terminal_best_effort().await;
        let reason = if !state.budget.has_remaining_turn_budget() {
            BudgetExceededReason::MaxTurns
        } else {
            BudgetExceededReason::MaxCostUsd
        };
        return TurnDirective::BudgetExceeded(reason);
    }
    let steers = env.coordinator.drain_steers(env.cfg.session_id);
    let (synthetic_results, appended_steers) = match state
        .journal
        .commit_truncated_recovery(
            assistant_msg,
            complete_calls,
            incomplete_names,
            steers,
            env.clock.as_ref(),
            &state.budget,
        )
        .await
    {
        Ok(out) => out,
        Err(error) => {
            return state
                .settle_journal_error(error, None, env.clock.as_ref())
                .await;
        }
    };
    for result in synthetic_results {
        state
            .sink
            .emit(
                AgentEvent::ToolCallFinished {
                    turn,
                    result,
                    metadata: None,
                },
                &state.budget,
            )
            .await;
    }
    if !appended_steers.is_empty() {
        state
            .sink
            .emit(
                AgentEvent::SteerApplied {
                    turn,
                    messages: appended_steers,
                },
                &state.budget,
            )
            .await;
    }
    TurnDirective::Continue
}

/// Full tool-execution phase: checks batch budgets, commits the assistant tool-call turn,
/// executes barrier segments, stages three-state results, and commits `<turn_aborted>` or steers.
pub(crate) async fn run_tool_phase(
    env: &ToolPhaseContext<'_>,
    turn: u32,
    mut assistant_msg: AssistantMessage,
    complete_calls: Vec<PendingCall>,
    state: &mut RunState,
) -> TurnDirective {
    if let Some(reason) = state.budget.check_tool_batch(complete_calls.len()) {
        for call in &complete_calls {
            state
                .sink
                .emit(
                    AgentEvent::ToolCallStarted {
                        turn,
                        tool_call_id: call.id.clone(),
                        name: call.name.clone(),
                    },
                    &state.budget,
                )
                .await;
            let rejected = ToolResultMessage::new(
                call.id.clone(),
                call.name.clone(),
                vec![UserContent::text(format!(
                    "[TOOL_BUDGET_REJECTED] tool `{}` was not executed because batch exceeded run budget ({reason:?})",
                    call.name
                ))],
                true,
                env.clock.now_ms(),
            );
            state
                .sink
                .emit(
                    AgentEvent::ToolCallFinished {
                        turn,
                        result: rejected,
                        metadata: serde_json::to_value(elfin_ir::ToolResultDetails::BudgetRejected)
                            .ok(),
                    },
                    &state.budget,
                )
                .await;
        }
        state.journal.flush_delta_terminal_best_effort().await;
        return TurnDirective::BudgetExceeded(reason);
    }
    strip_incomplete_tool_calls(&mut assistant_msg);
    if let Err(error) = state
        .journal
        .commit_and_persist_assistant(assistant_msg, &state.budget)
        .await
    {
        return state
            .settle_journal_error(error, None, env.clock.as_ref())
            .await;
    }

    let outcome = execute_tool_phase(env, turn, &complete_calls, state).await;
    let unknown =
        state.journal.controlled.is_some() && outcome.ordered_results.iter().any(is_unknown);
    state.journal.stage_tool_results(outcome.ordered_results);
    if unknown && outcome.interrupted.is_none() {
        state.journal.flush_delta_terminal_best_effort().await;
        return TurnDirective::Failed {
            error: crate::error::EngineError::protocol("tool outcome requires verification"),
            partial: None,
        };
    }

    match outcome.interrupted {
        Some(ToolInterrupt::Cancelled) => {
            state
                .journal
                .append_turn_aborted_best_effort(
                    AbortReason::Cancelled.turn_aborted_label(),
                    env.clock.as_ref(),
                )
                .await;
            TurnDirective::Cancelled { partial: None }
        }
        Some(ToolInterrupt::WallTime) => {
            state
                .journal
                .append_turn_aborted_best_effort(
                    AbortReason::WallTime.turn_aborted_label(),
                    env.clock.as_ref(),
                )
                .await;
            TurnDirective::BudgetExceeded(BudgetExceededReason::WallTime)
        }
        Some(ToolInterrupt::Steer) | None => {
            if let Some(abort) = state.budget.check_abort() {
                state
                    .journal
                    .append_turn_aborted_best_effort(abort.turn_aborted_label(), env.clock.as_ref())
                    .await;
                return TurnDirective::from_abort(abort, None);
            }
            // The final tool batch still commits, but without another model turn the
            // queued input belongs to RunResult::unconsumed_steers, not the journal.
            let can_continue = state.budget.can_continue_turn();
            let steers = if can_continue {
                env.coordinator.drain_steers(env.cfg.session_id)
            } else {
                Vec::new()
            };
            if can_continue && steers.is_empty() {
                // Single authoritative attachment point for runtime notices: attach directly to
                // the trailing uncommitted `ToolResult.context_blocks` BEFORE `apply_steers`
                // flushes to `session@1`, so mid-loop notices NEVER emit wire `role: "user"`
                // messages (which would strip reasoning_content and break provider KV-Cache).
                if let Some(budget_notice) = state.budget.next_soft_budget_notice() {
                    let _ = state
                        .journal
                        .append_context_block_to_staged_tool_result(budget_notice);
                }
                if env.cfg.enable_convergence_notices {
                    if let Some(sig) =
                        crate::policy::detect_convergence_signal(state.journal.messages(), |name| {
                            env.catalog
                                .get(name)
                                .map(crate::policy::ConvergenceToolMeta::from)
                                .unwrap_or_else(crate::policy::ConvergenceToolMeta::open_world_exec)
                        })
                    {
                        let _ = state
                            .journal
                            .append_context_block_to_staged_tool_result(sig.message);
                    }
                }
            }
            match state
                .journal
                .apply_steers(steers, env.clock.as_ref(), &state.budget)
                .await
            {
                Ok(appended) => {
                    if !appended.is_empty() {
                        state.book_boundary_compaction_if_needed();
                        state
                            .sink
                            .emit(
                                AgentEvent::SteerApplied {
                                    turn,
                                    messages: appended,
                                },
                                &state.budget,
                            )
                            .await;
                    }
                    TurnDirective::Continue
                }
                Err(error) => {
                    state
                        .settle_journal_error(error, None, env.clock.as_ref())
                        .await
                }
            }
        }
    }
}

/// Execute all closed tool calls in `complete_calls` across barrier-partitioned segments,
/// filling unfinished slots with exact three-state results (`[TOOL_NOT_STARTED]` vs
/// `[TOOL_OUTCOME_UNKNOWN]`) and applying the deterministic per-turn output byte budget.
async fn execute_tool_phase(
    env: &ToolPhaseContext<'_>,
    turn: u32,
    complete_calls: &[PendingCall],
    state: &mut RunState,
) -> ToolPhaseOutcome {
    let mut results: Vec<Option<ToolResultMessage>> = vec![None; complete_calls.len()];
    let mut started_at: Vec<Option<Instant>> = vec![None; complete_calls.len()];

    // Check interrupt in strict priority (`Cancelled > WallTime > Steer`); if steer arrived during
    // LLM streaming (without hard abort), skip ALL unstarted tools cleanly at this boundary.
    let mut interrupted =
        if let Some(int) = check_interrupt(&state.budget, env.coordinator, env.cfg.session_id) {
            Some(int)
        } else {
            let segments = partition_barrier_segments(complete_calls, env.catalog);
            let mut interrupt: Option<ToolInterrupt> = None;
            for seg in &segments {
                interrupt = execute_barrier_segment(
                    env,
                    turn,
                    seg,
                    complete_calls,
                    &mut results,
                    &mut started_at,
                    state,
                )
                .await;
                if interrupt.is_some() || hold_dispatch(state, &results) {
                    break;
                }
            }
            interrupt
        };

    // Re-check hard abort in case cancel/wall-time fired during the final event flush or
    // concurrently with a steer (hard abort ALWAYS overrides Steer).
    if matches!(interrupted, None | Some(ToolInterrupt::Steer)) {
        if let Some(abort) = state.budget.check_abort() {
            interrupted = Some(abort.into());
        }
    }

    // Fill every unfinished slot with the exact three-state synthetic result.
    let reason_label = match interrupted {
        Some(ToolInterrupt::Steer) => "interrupted by user steer",
        Some(ToolInterrupt::Cancelled) => "run cancelled",
        Some(ToolInterrupt::WallTime) => "run wall time budget exceeded",
        None => "skipped",
    };
    for call in complete_calls {
        if results[call.index].is_none() {
            let synthetic = if let Some(t0) = started_at[call.index] {
                make_outcome_unknown_result(call, t0.elapsed(), reason_label, env.clock.as_ref())
            } else {
                make_not_started_result(call, reason_label, env.clock.as_ref())
            };
            state
                .sink
                .emit(
                    AgentEvent::ToolCallFinished {
                        turn,
                        result: synthetic.clone(),
                        metadata: None,
                    },
                    &state.budget,
                )
                .await;
            results[call.index] = Some(synthetic);
        }
    }

    let mut ordered_results: Vec<ToolResultMessage> = results.into_iter().flatten().collect();
    enforce_turn_tool_output_budget(&mut ordered_results, env.cfg.max_turn_tool_output_bytes);
    ToolPhaseOutcome {
        ordered_results,
        interrupted,
    }
}

async fn execute_barrier_segment(
    env: &ToolPhaseContext<'_>,
    turn: u32,
    seg: &BarrierSegment,
    complete_calls: &[PendingCall],
    results: &mut [Option<ToolResultMessage>],
    started_at: &mut [Option<Instant>],
    state: &mut RunState,
) -> Option<ToolInterrupt> {
    if let Some(reason) = check_interrupt(&state.budget, env.coordinator, env.cfg.session_id) {
        return Some(reason);
    }

    let concurrency_limit = if seg.parallel {
        env.cfg.max_parallel_tools.max(1)
    } else {
        1
    };

    let mut in_flight: FuturesUnordered<InFlightTool> = FuturesUnordered::new();
    let (delta_tx, mut delta_rx) =
        tokio::sync::mpsc::channel::<(String, String, ToolOutputStreamKind, String)>(128);
    let mut next_idx = 0usize;
    let mut interrupted: Option<ToolInterrupt> = None;
    let mut steer_woken: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let steer_notify = env.coordinator.steer_notify(env.cfg.session_id);

    while next_idx < seg.calls.len() || !in_flight.is_empty() {
        // Drain already launched peers. No further tool may start after an
        // unknown effect, including a later segment in this same model turn.
        if !hold_dispatch(state, results) {
            fill_dispatch_window(
                env,
                turn,
                seg,
                concurrency_limit,
                &mut DispatchWindowState {
                    next_idx: &mut next_idx,
                    in_flight: &mut in_flight,
                    started_at,
                    interrupted: &mut interrupted,
                },
                state,
                Some(&delta_tx),
            )
            .await;
        }

        if matches!(
            interrupted,
            Some(ToolInterrupt::Cancelled | ToolInterrupt::WallTime)
        ) {
            drain_in_flight_on_abort(&mut in_flight, env.cfg.cancel_grace, turn, results, state)
                .await;
            return interrupted;
        }

        if in_flight.is_empty() {
            while let Ok((tool_call_id, name, stream, delta)) = delta_rx.try_recv() {
                state
                    .sink
                    .emit(
                        AgentEvent::ToolCallOutputDelta {
                            turn,
                            tool_call_id,
                            name,
                            stream,
                            delta,
                        },
                        &state.budget,
                    )
                    .await;
            }
            if interrupted.is_none() {
                interrupted = check_interrupt(&state.budget, env.coordinator, env.cfg.session_id);
            }
            break;
        }

        // Race in-flight tool completions against live tool output deltas, hard cancel, wall-time
        // deadline, and (ONLY when at least one in-flight tool is `steer_interruptible`) live
        // user steer wakeups. Non-interruptible tools always settle without tearing side effects.
        let watch_steer = in_flight
            .iter()
            .any(|t| t.steer_interruptible && !steer_woken.contains(&t.idx));
        let steer_notified = watch_steer
            .then(|| steer_notify.as_ref().map(|n| n.notified()))
            .flatten();
        tokio::pin!(steer_notified);
        if let Some(n) = steer_notified.as_mut().as_pin_mut() {
            n.enable();
        }
        if watch_steer
            && !state.budget.is_aborted()
            && env.coordinator.has_pending_steer(env.cfg.session_id)
        {
            interrupted = Some(ToolInterrupt::Steer);
            for tool in in_flight.iter() {
                if tool.steer_interruptible && steer_woken.insert(tool.idx) {
                    tool.cancel.cancel();
                }
            }
        }
        let still_watching_steer = in_flight
            .iter()
            .any(|t| t.steer_interruptible && !steer_woken.contains(&t.idx));

        enum SegmentSelect {
            Abort(ToolInterrupt),
            SteerWake,
            Delta(Option<(String, String, ToolOutputStreamKind, String)>),
            Done(Option<(usize, Option<ExecutedToolResult>)>),
        }
        let selected = tokio::select! {
            biased;
            _ = state.budget.cancelled() => SegmentSelect::Abort(ToolInterrupt::Cancelled),
            _ = state.budget.wait_wall_deadline() => SegmentSelect::Abort(ToolInterrupt::WallTime),
            _ = async {
                if still_watching_steer {
                    if let Some(n) = steer_notified.as_mut().as_pin_mut() {
                        n.await;
                        return;
                    }
                }
                std::future::pending::<()>().await
            } => SegmentSelect::SteerWake,
            maybe_delta = delta_rx.recv() => SegmentSelect::Delta(maybe_delta),
            item = in_flight.next() => SegmentSelect::Done(item),
        };
        let mapped = match selected {
            SegmentSelect::SteerWake => {
                if !state.budget.is_aborted()
                    && env.coordinator.has_pending_steer(env.cfg.session_id)
                {
                    interrupted = Some(ToolInterrupt::Steer);
                    for tool in in_flight.iter() {
                        if tool.steer_interruptible && steer_woken.insert(tool.idx) {
                            tool.cancel.cancel();
                        }
                    }
                }
                continue;
            }
            SegmentSelect::Delta(Some((tool_call_id, name, stream, delta))) => {
                state
                    .sink
                    .emit(
                        AgentEvent::ToolCallOutputDelta {
                            turn,
                            tool_call_id,
                            name,
                            stream,
                            delta,
                        },
                        &state.budget,
                    )
                    .await;
                continue;
            }
            SegmentSelect::Delta(None) => continue,
            SegmentSelect::Abort(r) => Err(r),
            SegmentSelect::Done(item) => {
                while let Ok((tool_call_id, name, stream, delta)) = delta_rx.try_recv() {
                    state
                        .sink
                        .emit(
                            AgentEvent::ToolCallOutputDelta {
                                turn,
                                tool_call_id,
                                name,
                                stream,
                                delta,
                            },
                            &state.budget,
                        )
                        .await;
                }
                Ok(item)
            }
        };
        if let Some(abort_interrupt) = handle_segment_selection(
            env,
            turn,
            mapped,
            &mut SegmentRunState {
                complete_calls,
                in_flight: &mut in_flight,
                results,
                steer_woken: &steer_woken,
            },
            state,
        )
        .await
        {
            return Some(abort_interrupt);
        }
    }

    interrupted
}

struct DispatchWindowState<'a> {
    next_idx: &'a mut usize,
    in_flight: &'a mut FuturesUnordered<InFlightTool>,
    started_at: &'a mut [Option<Instant>],
    interrupted: &'a mut Option<ToolInterrupt>,
}

async fn fill_dispatch_window(
    env: &ToolPhaseContext<'_>,
    turn: u32,
    seg: &BarrierSegment,
    concurrency_limit: usize,
    win: &mut DispatchWindowState<'_>,
    state: &mut RunState,
    delta_tx: Option<&ToolDeltaTx>,
) {
    let next_idx = &mut *win.next_idx;
    let in_flight = &mut *win.in_flight;
    let started_at = &mut *win.started_at;
    let interrupted = &mut *win.interrupted;
    while interrupted.is_none()
        && *next_idx < seg.calls.len()
        && in_flight.len() < concurrency_limit
        && check_interrupt(&state.budget, env.coordinator, env.cfg.session_id).is_none()
    {
        let call = &seg.calls[*next_idx];
        let idx = call.index;

        // Emit ToolCallStarted BEFORE marking `started_at` or spawning so if cancel or
        // wall-time expires during event backpressure, the unstarted tool is settled as
        // TOOL_NOT_STARTED rather than TOOL_OUTCOME_UNKNOWN.
        state
            .sink
            .emit(
                AgentEvent::ToolCallStarted {
                    turn,
                    tool_call_id: call.id.clone(),
                    name: call.name.clone(),
                },
                &state.budget,
            )
            .await;

        if let Some(reason) = check_interrupt(&state.budget, env.coordinator, env.cfg.session_id) {
            *interrupted = Some(reason);
            break;
        }

        *next_idx += 1;
        let consecutive = count_consecutive_identical_calls_with_meta(
            &state.journal.messages()[env.cfg.repeat_window_start..],
            &call.id,
            &call.name,
            &call.arguments,
            |name| env.catalog.get(name).is_some_and(|spec| spec.read_only),
        );
        match spawn_tool_call(env, turn, call, consecutive, state, delta_tx.cloned()) {
            Ok(handle) => {
                started_at[idx] = Some(Instant::now());
                in_flight.push(handle);
            }
            Err(_) => {
                *interrupted = Some(ToolInterrupt::Cancelled);
                break;
            }
        }
    }
}

struct SegmentRunState<'a> {
    complete_calls: &'a [PendingCall],
    in_flight: &'a mut FuturesUnordered<InFlightTool>,
    results: &'a mut [Option<ToolResultMessage>],
    steer_woken: &'a std::collections::HashSet<usize>,
}

fn make_steer_wait_interrupted_result(call: &PendingCall, clock: &dyn Clock) -> ToolResultMessage {
    ToolResultMessage::new(
        call.id.clone(),
        call.name.clone(),
        vec![UserContent::text(
            "[wait interrupted early by new user message; any background process remains running — read and respond to the user's message directly before resuming polling]",
        )],
        false,
        clock.now_ms(),
    )
}

async fn handle_segment_selection(
    env: &ToolPhaseContext<'_>,
    turn: u32,
    selected: std::result::Result<Option<(usize, Option<ExecutedToolResult>)>, ToolInterrupt>,
    seg_state: &mut SegmentRunState<'_>,
    state: &mut RunState,
) -> Option<ToolInterrupt> {
    let SegmentRunState {
        complete_calls,
        in_flight,
        results,
        steer_woken,
    } = seg_state;
    match selected {
        Err(reason) => {
            drain_in_flight_on_abort(in_flight, env.cfg.cancel_grace, turn, results, state).await;
            Some(reason)
        }
        Ok(Some((idx, Some(mut exec)))) => {
            if exec.cancelled && steer_woken.contains(&idx) && !state.budget.is_aborted() {
                exec.message =
                    make_steer_wait_interrupted_result(&complete_calls[idx], env.clock.as_ref());
                exec.metadata = None;
            }
            let is_context_required = matches!(
                elfin_ir::ToolResultDetails::from_metadata(exec.metadata.as_ref()),
                Some(elfin_ir::ToolResultDetails::ContextRequired)
            );
            if exec.dispatched && !is_context_required {
                state.budget.record_tool_dispatched();
                state.budget.record_tool_duration_ms(exec.duration_ms);
                state.budget.record_tool_outcome(
                    env.catalog
                        .get(&exec.message.tool_name)
                        .is_some_and(|spec| !spec.read_only),
                    exec.message.is_error,
                );
            }
            let _publish = crate::tools::timing::ShellStage::start(
                &exec.message.tool_name,
                env.cfg.run_id,
                &exec.message.tool_call_id,
                "publish",
            );
            state
                .sink
                .emit_hook_records(exec.hook_records, &state.budget)
                .await;
            state
                .sink
                .emit(
                    AgentEvent::ToolCallFinished {
                        turn,
                        result: exec.message.clone(),
                        metadata: exec.metadata,
                    },
                    &state.budget,
                )
                .await;
            results[idx] = Some(exec.message);
            None
        }
        Ok(Some((idx, None))) => {
            if let Some(abort) = state.budget.check_abort() {
                drain_in_flight_on_abort(in_flight, env.cfg.cancel_grace, turn, results, state)
                    .await;
                return Some(abort.into());
            }
            let call = &complete_calls[idx];
            let fallback = if steer_woken.contains(&idx) {
                make_steer_wait_interrupted_result(call, env.clock.as_ref())
            } else {
                lost_result(call, env.clock.as_ref())
            };
            state
                .sink
                .emit(
                    AgentEvent::ToolCallFinished {
                        turn,
                        result: fallback.clone(),
                        metadata: None,
                    },
                    &state.budget,
                )
                .await;
            results[idx] = Some(fallback);
            None
        }
        Ok(None) => None,
    }
}

fn is_unknown(result: &ToolResultMessage) -> bool {
    result.error_kind == Some(elfin_ir::ToolErrorKind::OutcomeUnknown)
}
fn hold_dispatch(state: &RunState, results: &[Option<ToolResultMessage>]) -> bool {
    state.journal.controlled.is_some() && results.iter().flatten().any(is_unknown)
}
fn lost_result(call: &PendingCall, clock: &dyn Clock) -> ToolResultMessage {
    make_outcome_unknown_result(
        call,
        Duration::ZERO,
        "execution task terminated without a result",
        clock,
    )
}
fn retain_grace_result(exec: &ExecutedToolResult) -> bool {
    if !exec.cancelled {
        return true;
    }
    matches!(
        exec.message.content.first(),
        Some(UserContent::Text { text })
            if text.starts_with(TOOL_NOT_STARTED_PREFIX) || text.starts_with(TOOL_DENIED_PREFIX)
    )
}

fn check_interrupt(
    budget: &BudgetGuard,
    coordinator: &SessionCoordinator,
    session_id: &str,
) -> Option<ToolInterrupt> {
    if let Some(abort) = budget.check_abort() {
        return Some(abort.into());
    }
    if coordinator.has_pending_steer(session_id) {
        return Some(ToolInterrupt::Steer);
    }
    None
}

fn spawn_tool_call(
    env: &ToolPhaseContext<'_>,
    turn: u32,
    call: &PendingCall,
    consecutive_identical_calls: u32,
    state: &RunState,
    delta_tx: Option<ToolDeltaTx>,
) -> std::result::Result<InFlightTool, SpawnScopedError> {
    let budget = &state.budget;
    let review_intent = state.journal.review_intent.clone();
    let idx = call.index;
    let tool_timeout = env.cfg.tool_timeout;
    let wall_deadline = budget.wall_deadline();
    let cancel_grace = env.cfg.cancel_grace;
    let queue =
        crate::tools::timing::ShellStage::start(&call.name, env.cfg.run_id, &call.id, "queue");
    let call_owned = call.clone();
    let scope = Arc::clone(&env.cfg.scope);
    let meta = ToolInvocationMeta {
        session_id: env.cfg.session_id.to_string(),
        run_id: env.cfg.run_id.to_string(),
        turn,
        consecutive_identical_calls,
    };
    let corr = env.cfg.correlation_id.map(str::to_string);
    let ctx = env.ctx.clone();
    let catalog = env.catalog.clone();
    let tool_policy = Arc::clone(&env.policies.tool);
    let clock = Arc::clone(env.clock);
    let max_bytes = env.cfg.max_tool_output_bytes;
    let max_image_bytes = env.cfg.max_tool_image_bytes;
    let run_cancel = budget.cancel_token().clone();
    let tool_cancel = budget.child_cancel();
    let task_tool_cancel = tool_cancel.clone();
    let (res_tx, res_rx) = oneshot::channel();

    // Spawn each tool call onto its own fiber-scoped task (`Ctx::spawn_scoped`) so slow
    // event-channel consumers NEVER starve concurrent tools, and cancelled tools receive a
    // bounded `cancel_grace` cleanup window before their future is dropped.
    env.ctx.spawn_scoped(move |scoped_cancel| {
        let linked_tool_cancel = CancelToken::link_all([&task_tool_cancel, &scoped_cancel]);
        async move {
            drop(queue);
            let tool_env = ToolExecEnv {
                scope: &scope,
                ctx: &ctx,
                catalog: &catalog,
                tool_policy: tool_policy.as_ref(),
                effective_timeout: tool_timeout,
                wall_deadline,
                max_output_bytes: max_bytes,
                max_image_bytes,
                review_intent,
                scoped_cancel: &linked_tool_cancel,
                run_cancel: &run_cancel,
                clock: clock.as_ref(),
            };
            let fut = run_with_correlation(
                corr.as_deref(),
                execute_single_tool_with_deltas(&tool_env, &call_owned, meta, delta_tx),
            );
            tokio::pin!(fut);
            tokio::select! {
                biased;
                res = &mut fut => {
                    let _ = res_tx.send((idx, Some(res)));
                }
                _ = linked_tool_cancel.cancelled() => {
                    // Retain real successful results completed inside the cooperative grace window
                    // so finished side effects are never misreported as TOOL_OUTCOME_UNKNOWN.
                    let grace_res = if !cancel_grace.is_zero() {
                        match tokio::time::timeout(cancel_grace, &mut fut).await {
                            Ok(exec) if retain_grace_result(&exec) => Some(exec),
                            _ => None,
                        }
                    } else {
                        None
                    };
                    let _ = res_tx.send((idx, grace_res));
                }
            }
        }
    })?;

    let steer_interruptible = env
        .catalog
        .get(&call.name)
        .is_some_and(elfin_ir::ToolSpec::is_steer_interruptible);

    Ok(InFlightTool {
        idx,
        steer_interruptible,
        cancel: tool_cancel,
        rx: res_rx,
        completed: false,
    })
}

/// Propagate cancellation to every in-flight tool and wait up to `grace` for cooperative tool
/// cleanup (e.g. subprocess SIGTERM/reap) before dropping handles and releasing `SessionRunGuard`.
/// Any tool that returns a real completed result within `grace` is recorded verbatim.
async fn drain_in_flight_on_abort(
    in_flight: &mut FuturesUnordered<InFlightTool>,
    grace: Duration,
    turn: u32,
    results: &mut [Option<ToolResultMessage>],
    state: &mut RunState,
) {
    if in_flight.is_empty() {
        return;
    }
    for tool in in_flight.iter() {
        tool.cancel.cancel();
    }
    if grace.is_zero() {
        while let Some(Some((idx, maybe_exec))) = in_flight.next().now_or_never() {
            if let Some(exec) = maybe_exec.filter(retain_grace_result) {
                let is_context_required = matches!(
                    elfin_ir::ToolResultDetails::from_metadata(exec.metadata.as_ref()),
                    Some(elfin_ir::ToolResultDetails::ContextRequired)
                );
                if exec.dispatched && !is_context_required {
                    state.budget.record_tool_dispatched();
                }
                results[idx] = Some(exec.message.clone());
                state
                    .sink
                    .emit_hook_records(exec.hook_records, &state.budget)
                    .await;
                state
                    .sink
                    .emit(
                        AgentEvent::ToolCallFinished {
                            turn,
                            result: exec.message,
                            metadata: exec.metadata,
                        },
                        &state.budget,
                    )
                    .await;
            }
        }
    } else {
        let _ = tokio::time::timeout(grace, async {
            while let Some((idx, maybe_exec)) = in_flight.next().await {
                if let Some(exec) = maybe_exec.filter(retain_grace_result) {
                    let is_context_required = matches!(
                        elfin_ir::ToolResultDetails::from_metadata(exec.metadata.as_ref()),
                        Some(elfin_ir::ToolResultDetails::ContextRequired)
                    );
                    if exec.dispatched && !is_context_required {
                        state.budget.record_tool_dispatched();
                    }
                    results[idx] = Some(exec.message.clone());
                    state
                        .sink
                        .emit_hook_records(exec.hook_records, &state.budget)
                        .await;
                    state
                        .sink
                        .emit(
                            AgentEvent::ToolCallFinished {
                                turn,
                                result: exec.message,
                                metadata: exec.metadata,
                            },
                            &state.budget,
                        )
                        .await;
                }
            }
        })
        .await;
    }
    in_flight.clear();
}

#[cfg(test)]
#[tokio::test]
async fn dropped_tool_sender_is_not_an_ordinary_failure() {
    let (tx, rx) = oneshot::channel();
    let tool = InFlightTool {
        idx: 0,
        steer_interruptible: false,
        cancel: CancelToken::new(),
        rx,
        completed: false,
    };
    drop(tx);
    let (idx, result) = tool.await;
    assert!(result.is_none());
    let call = PendingCall {
        index: idx,
        id: "write1".into(),
        name: "write".into(),
        arguments: serde_json::json!({}),
        parse_error: None,
    };
    let result = lost_result(&call, &crate::session::SystemClock);
    assert!(is_unknown(&result));
    assert_eq!(result.tool_call_id, "write1");
}
