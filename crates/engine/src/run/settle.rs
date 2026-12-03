//! Single non-blocking terminal settlement exit for all 4 run outcomes (`Completed`,
//! `BudgetExceeded`, `Cancelled`, `Failed`).

use crate::error::{EngineError, EngineErrorKind};
use crate::event::EventSink;
use crate::run::budget::AbortReason;
use crate::session::{SessionCoordinator, SessionRunGuard};
use cordis_agent_ir::{
    AgentEvent, AssistantMessage, BudgetExceededReason, RunResult, RunStatus, StopReason, Usage,
    UserContent,
};

pub(crate) enum TurnDirective {
    Continue,
    Complete {
        stop_reason: StopReason,
        final_message: AssistantMessage,
    },
    BudgetExceeded(BudgetExceededReason),
    Cancelled {
        partial: Option<AssistantMessage>,
    },
    Failed {
        error: EngineError,
        partial: Option<AssistantMessage>,
    },
}

impl TurnDirective {
    pub(crate) fn from_abort(abort: AbortReason, partial: Option<AssistantMessage>) -> Self {
        match abort {
            AbortReason::Cancelled => Self::Cancelled { partial },
            AbortReason::WallTime => Self::BudgetExceeded(BudgetExceededReason::WallTime),
        }
    }
}

pub(crate) struct Settlement {
    pub(crate) status: RunStatus,
    pub(crate) stop_reason: Option<StopReason>,
    pub(crate) budget_reason: Option<BudgetExceededReason>,
    pub(crate) error: Option<EngineError>,
    pub(crate) final_message: Option<AssistantMessage>,
    pub(crate) partial: Option<AssistantMessage>,
}

impl Settlement {
    pub(crate) fn completed(stop_reason: StopReason, final_message: AssistantMessage) -> Self {
        Self {
            status: RunStatus::Completed,
            stop_reason: Some(stop_reason),
            budget_reason: None,
            error: None,
            final_message: Some(final_message),
            partial: None,
        }
    }

    pub(crate) fn budget_exceeded(
        reason: BudgetExceededReason,
        last_committed: Option<AssistantMessage>,
    ) -> Self {
        Self {
            status: RunStatus::BudgetExceeded,
            stop_reason: None,
            budget_reason: Some(reason),
            error: None,
            final_message: last_committed,
            partial: None,
        }
    }

    pub(crate) fn cancelled(
        last_committed: Option<AssistantMessage>,
        partial: Option<AssistantMessage>,
    ) -> Self {
        Self {
            status: RunStatus::Cancelled,
            stop_reason: None,
            budget_reason: None,
            error: None,
            final_message: last_committed,
            partial,
        }
    }

    pub(crate) fn from_abort(abort: AbortReason, last_committed: Option<AssistantMessage>) -> Self {
        match abort {
            AbortReason::Cancelled => Self::cancelled(last_committed, None),
            AbortReason::WallTime => {
                Self::budget_exceeded(BudgetExceededReason::WallTime, last_committed)
            }
        }
    }

    pub(crate) fn from_directive(
        directive: TurnDirective,
        last_committed: Option<AssistantMessage>,
    ) -> Option<Self> {
        match directive {
            TurnDirective::Continue => None,
            TurnDirective::Complete {
                stop_reason,
                final_message,
            } => Some(Self::completed(stop_reason, final_message)),
            TurnDirective::BudgetExceeded(reason) => {
                Some(Self::budget_exceeded(reason, last_committed))
            }
            TurnDirective::Cancelled { partial } => Some(Self::cancelled(last_committed, partial)),
            TurnDirective::Failed { error, partial } => {
                Some(Self::failed(error, last_committed, partial))
            }
        }
    }

    pub(crate) fn failed(
        error: EngineError,
        last_committed: Option<AssistantMessage>,
        partial: Option<AssistantMessage>,
    ) -> Self {
        Self {
            status: RunStatus::Failed,
            stop_reason: None,
            budget_reason: None,
            error: Some(error),
            final_message: last_committed,
            partial,
        }
    }
}

pub(crate) struct RunCounters {
    pub(crate) session_id: String,
    pub(crate) run_id: String,
    pub(crate) client_run_id: Option<String>,
    pub(crate) parent_run_id: Option<String>,
    pub(crate) turns: u32,
    pub(crate) tool_calls: u32,
    pub(crate) usage: Usage,
}

/// Atomically transition the session slot to `Closing` (blocking new `steer`s and new runs),
/// collect unconsumed steers, notify observers within a bounded timeout, release `SessionRunGuard`,
/// and finally deliver the terminal event and result on non-blocking `oneshot` channels.
pub(crate) async fn settle_run(
    counters: RunCounters,
    mut failed_steers: Vec<Vec<UserContent>>,
    coordinator: &SessionCoordinator,
    guard: &mut SessionRunGuard,
    sink: EventSink,
    settlement: Settlement,
) {
    failed_steers.extend(coordinator.begin_closing_and_take_unconsumed(guard));
    let result = RunResult {
        session_id: counters.session_id,
        run_id: counters.run_id,
        client_run_id: counters.client_run_id,
        parent_run_id: counters.parent_run_id,
        status: settlement.status,
        stop_reason: settlement.stop_reason,
        budget_reason: settlement.budget_reason,
        error: settlement.error.clone(),
        final_message: settlement.final_message,
        turns: counters.turns,
        tool_calls: counters.tool_calls,
        usage: counters.usage,
        unconsumed_steers: failed_steers,
        event_seq_start: 0,
        event_seq_end: 0,
    };
    let status = settlement.status;
    let budget_reason = settlement.budget_reason;
    let error = settlement.error;
    let partial = settlement.partial;

    let delivery = sink
        .prepare_terminal_and_notify_observers(result, move |final_result| {
            build_terminal_event(status, budget_reason, error, partial, final_result)
        })
        .await;
    coordinator.release_guard(guard);
    delivery.deliver();
}

pub(crate) fn build_terminal_event(
    status: RunStatus,
    budget_reason: Option<BudgetExceededReason>,
    error: Option<EngineError>,
    partial: Option<AssistantMessage>,
    result: RunResult,
) -> AgentEvent {
    match status {
        RunStatus::Completed => AgentEvent::RunCompleted { result },
        RunStatus::BudgetExceeded => AgentEvent::RunBudgetExceeded {
            reason: budget_reason.unwrap_or(BudgetExceededReason::MaxTurns),
            result,
        },
        RunStatus::Cancelled => AgentEvent::RunCancelled { partial, result },
        RunStatus::Failed => AgentEvent::RunFailed {
            error: error.unwrap_or_else(|| {
                EngineError::new(EngineErrorKind::Protocol, "engine run failed")
            }),
            partial,
            result,
        },
    }
}
