//! Single source of truth for run-level cancellation, wall-clock deadline, turn budget, and
//! tool-call budget checks (ADR 0002 §3 `BudgetGuard`).

use crate::error::{EngineError, EngineResult};
use cordis::core::CancelToken;
use cordis_agent_ir::{BudgetExceededReason, TurnBudget};
use std::time::Duration;
use tokio::time::Instant;

/// Abort reason reported when cancellation or hard wall-time deadline fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AbortReason {
    Cancelled,
    WallTime,
}

impl AbortReason {
    pub(crate) fn turn_aborted_label(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::WallTime => "wall_time_budget_exceeded",
        }
    }
}

/// Consolidates cancellation, wall-clock deadline, turn count, and tool call count into one
/// owner so budget invariants are enforced consistently across streaming, routing, and tools.
pub(crate) struct BudgetGuard {
    limits: TurnBudget,
    cancel: CancelToken,
    wall_deadline: Option<Instant>,
    turns: u32,
    tool_calls_executed: u32,
}

impl BudgetGuard {
    pub(crate) fn resolve_wall_deadline(
        max_wall_time_ms: Option<u64>,
    ) -> EngineResult<Option<Instant>> {
        match max_wall_time_ms {
            Some(ms) => Instant::now()
                .checked_add(Duration::from_millis(ms))
                .map(Some)
                .ok_or_else(|| {
                    EngineError::bad_request(
                        "budget.max_wall_time_ms exceeds Instant range on this platform",
                    )
                }),
            None => Ok(None),
        }
    }

    pub(crate) fn new(
        limits: TurnBudget,
        cancel: CancelToken,
        wall_deadline: Option<Instant>,
    ) -> Self {
        Self {
            limits,
            cancel,
            wall_deadline,
            turns: 0,
            tool_calls_executed: 0,
        }
    }

    pub(crate) fn cancel_token(&self) -> &CancelToken {
        &self.cancel
    }

    pub(crate) fn child_cancel(&self) -> CancelToken {
        self.cancel.child()
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub(crate) fn is_wall_time_expired(&self) -> bool {
        self.wall_deadline.is_some_and(|d| Instant::now() >= d)
    }

    pub(crate) fn is_aborted(&self) -> bool {
        self.is_cancelled() || self.is_wall_time_expired()
    }

    /// Check hard abort conditions in strict priority order: explicit cancel before wall-time.
    pub(crate) fn check_abort(&self) -> Option<AbortReason> {
        if self.is_cancelled() {
            Some(AbortReason::Cancelled)
        } else if self.is_wall_time_expired() {
            Some(AbortReason::WallTime)
        } else {
            None
        }
    }

    pub(crate) async fn cancelled(&self) {
        self.cancel.cancelled().await;
    }

    pub(crate) async fn wait_wall_deadline(&self) {
        match self.wall_deadline {
            Some(d) => tokio::time::sleep_until(d).await,
            None => std::future::pending::<()>().await,
        }
    }

    pub(crate) fn turns(&self) -> u32 {
        self.turns
    }

    pub(crate) fn record_turn_completed(&mut self) {
        self.turns = self.turns.saturating_add(1);
    }

    pub(crate) fn has_remaining_turn_budget(&self) -> bool {
        self.turns < self.limits.max_turns
    }

    pub(crate) fn tool_calls_executed(&self) -> u32 {
        self.tool_calls_executed
    }

    pub(crate) fn record_tool_dispatched(&mut self) {
        self.tool_calls_executed = self.tool_calls_executed.saturating_add(1);
    }

    /// Verify both turn and tool-call budgets before committing a tool batch (zero half-batches).
    pub(crate) fn check_tool_batch(&self, batch_len: usize) -> Option<BudgetExceededReason> {
        if !self.has_remaining_turn_budget() {
            return Some(BudgetExceededReason::MaxTurns);
        }
        let executed = u64::from(self.tool_calls_executed);
        let batch = u64::try_from(batch_len).unwrap_or(u64::MAX);
        if executed.saturating_add(batch) > u64::from(self.limits.max_tool_calls) {
            return Some(BudgetExceededReason::MaxToolCalls);
        }
        None
    }

    /// Effective per-tool timeout bounded by remaining run wall-time budget.
    pub(crate) fn effective_tool_timeout(
        &self,
        tool_timeout: Option<Duration>,
    ) -> Option<Duration> {
        let remaining_wall = self
            .wall_deadline
            .map(|d| d.saturating_duration_since(Instant::now()));
        match (tool_timeout, remaining_wall) {
            (Some(t), Some(w)) => Some(t.min(w)),
            (Some(t), None) => Some(t),
            (None, Some(w)) => Some(w),
            (None, None) => None,
        }
    }

    /// Effective session store timeout bounded by remaining run wall-time budget.
    pub(crate) fn effective_store_timeout(&self, store_timeout: Duration) -> Duration {
        match self.wall_deadline {
            Some(d) => store_timeout.min(d.saturating_duration_since(Instant::now())),
            None => store_timeout,
        }
    }
}
