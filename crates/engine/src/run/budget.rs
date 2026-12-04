//! Single source of truth for run-level cancellation, wall-clock deadline, turn budget, and
//! tool-call budget checks (ADR 0002 §3 `BudgetGuard`).

use crate::error::{EngineError, EngineResult};
use cordis::core::CancelToken;
use elfin_ir::{BudgetExceededReason, TurnBudget};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct SoftBudgetConfig {
    pub(crate) enabled: bool,
    pub(crate) warn_pct: u8,
    pub(crate) final_pct: u8,
}

/// Consolidates cancellation, wall-clock deadline, turn count, and tool call count into one
/// owner so budget invariants are enforced consistently across streaming, routing, and tools.
pub(crate) struct BudgetGuard {
    limits: TurnBudget,
    cancel: CancelToken,
    started_at: Instant,
    wall_deadline: Option<Instant>,
    turns: u32,
    tool_calls_executed: u32,
    soft_budget: SoftBudgetConfig,
    warned_soft: bool,
    warned_final: bool,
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
        soft_budget: SoftBudgetConfig,
    ) -> Self {
        Self {
            limits,
            cancel,
            started_at: Instant::now(),
            wall_deadline,
            turns: 0,
            tool_calls_executed: 0,
            soft_budget,
            warned_soft: false,
            warned_final: false,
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

    /// Emit at most one `warn` and one `final` synthetic wrap-up notice when turn, tool-call, or
    /// wall-time consumption crosses configured thresholds.
    pub(crate) fn next_soft_budget_notice(&mut self) -> Option<String> {
        if !self.soft_budget.enabled || self.turns == 0 {
            return None;
        }
        let turn_pct = (u64::from(self.turns) * 100) / u64::from(self.limits.max_turns.max(1));
        let tool_pct = (u64::from(self.tool_calls_executed) * 100)
            / u64::from(self.limits.max_tool_calls.max(1));
        let wall_pct = match (self.wall_deadline, self.limits.max_wall_time_ms) {
            (Some(_), Some(max_ms)) if max_ms > 0 => {
                let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
                ((elapsed_ms * 100) / max_ms).min(100)
            }
            _ => 0,
        };
        let max_pct = turn_pct.max(tool_pct).max(wall_pct);
        let rem_turns = self.limits.max_turns.saturating_sub(self.turns);
        let rem_tools = self
            .limits
            .max_tool_calls
            .saturating_sub(self.tool_calls_executed);

        if !self.warned_final && max_pct >= u64::from(self.soft_budget.final_pct) {
            self.warned_soft = true;
            self.warned_final = true;
            return Some(format!(
                "<budget_notice level=\"final\">Budget ~{max_pct}% consumed (remaining: {rem_turns} turns, {rem_tools} tool calls). Stop opening new investigations: finalize minimal edits, run verification tests, remove any temporary files, and deliver your final response.</budget_notice>"
            ));
        }
        if !self.warned_soft && max_pct >= u64::from(self.soft_budget.warn_pct) {
            self.warned_soft = true;
            return Some(format!(
                "<budget_notice level=\"warn\">Budget ~{max_pct}% consumed (turns {}/{}, tool calls {}/{}). Transition from exploration to targeted implementation and test verification.</budget_notice>",
                self.turns, self.limits.max_turns, self.tool_calls_executed, self.limits.max_tool_calls
            ));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soft_budget_notices_fire_once_per_threshold() {
        let mut guard = BudgetGuard::new(
            TurnBudget {
                max_turns: 10,
                max_tool_calls: 20,
                max_wall_time_ms: None,
            },
            CancelToken::new(),
            None,
            SoftBudgetConfig {
                enabled: true,
                warn_pct: 75,
                final_pct: 90,
            },
        );
        assert!(guard.next_soft_budget_notice().is_none());
        for _ in 0..7 {
            guard.record_turn_completed();
        }
        assert!(guard.next_soft_budget_notice().is_none());
        guard.record_turn_completed(); // 8/10 = 80% >= 75%
        let warn = guard.next_soft_budget_notice().expect("warn notice at 80%");
        assert!(warn.contains("level=\"warn\""), "{warn}");
        assert!(guard.next_soft_budget_notice().is_none());

        guard.record_turn_completed(); // 9/10 = 90% >= 90%
        let final_notice = guard
            .next_soft_budget_notice()
            .expect("final notice at 90%");
        assert!(final_notice.contains("level=\"final\""), "{final_notice}");
        assert!(guard.next_soft_budget_notice().is_none());
    }
}
