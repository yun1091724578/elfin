//! Single source of truth for run-level cancellation, wall-clock deadline, turn budget, and
//! tool-call budget checks (ADR 0002 §3 `BudgetGuard`).

use crate::error::{EngineError, EngineResult};
use corin::core::CancelToken;
use elfin_ir::{BudgetExceededReason, TurnBudget, Usage};
use std::collections::VecDeque;
use std::time::Duration;
use tokio::time::Instant;

const RECENT_LATENCY_WINDOW: usize = 8;
const MIN_LATENCY_AWARE_WALL_MS: u64 = 10_000;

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
    spent_cost_usd: f64,
    missing_metering: bool,
    pub(crate) cost_incomplete: bool,
    pub(crate) tokens_missing: bool,
    soft_budget: SoftBudgetConfig,
    warned_soft: bool,
    warned_final: bool,
    warned_finalize: bool,
    non_read_only_calls: u32,
    failed_tool_calls: u32,
    recent_tool_ms: VecDeque<u64>,
    recent_turn_ms: VecDeque<u64>,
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
            spent_cost_usd: 0.0,
            missing_metering: false,
            cost_incomplete: false,
            tokens_missing: false,
            soft_budget,
            warned_soft: false,
            warned_final: false,
            warned_finalize: false,
            non_read_only_calls: 0,
            failed_tool_calls: 0,
            recent_tool_ms: VecDeque::with_capacity(RECENT_LATENCY_WINDOW),
            recent_turn_ms: VecDeque::with_capacity(RECENT_LATENCY_WINDOW),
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

    pub(crate) fn wall_deadline(&self) -> Option<Instant> {
        self.wall_deadline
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
        self.limits.max_turns.is_none_or(|limit| self.turns < limit)
    }

    pub(crate) fn tool_calls_executed(&self) -> u32 {
        self.tool_calls_executed
    }

    pub(crate) fn record_tool_dispatched(&mut self) {
        self.tool_calls_executed = self.tool_calls_executed.saturating_add(1);
    }

    pub(crate) fn record_usage_cost(&mut self, usage: &Usage) {
        self.record_usage_cost_inner(usage, false);
    }

    pub(crate) fn record_partial_usage_cost(&mut self, usage: &Usage) {
        self.record_usage_cost_inner(usage, true);
    }

    fn record_usage_cost_inner(&mut self, usage: &Usage, allow_pre_output: bool) {
        let missing_tokens = usage.prompt_tokens() == 0 || (!allow_pre_output && usage.output == 0);
        self.tokens_missing |= missing_tokens;
        self.cost_incomplete |= missing_tokens
            || !usage
                .cost
                .is_some_and(|cost| cost.total.is_finite() && cost.total > 0.0);
        if self.limits.max_cost_usd.is_some()
            && (missing_tokens
                || !usage
                    .cost
                    .is_some_and(|cost| cost.total.is_finite() && cost.total > 0.0))
        {
            self.missing_metering = true;
        }
        let Some(cost) = usage.cost else {
            return;
        };
        if cost.total.is_finite() && cost.total >= 0.0 {
            let next = self.spent_cost_usd + cost.total;
            self.spent_cost_usd = if next.is_finite() { next } else { f64::MAX };
        }
    }

    /// An opened request ended without any accounting. Missing cost alone is
    /// allowed without a cost limit, but never represents a free request.
    pub(crate) fn mark_unmetered(&mut self) {
        self.cost_incomplete = true;
        self.missing_metering |= self.limits.max_cost_usd.is_some();
    }

    pub(crate) fn missing_metering(&self) -> bool {
        self.missing_metering
    }

    pub(crate) fn has_remaining_cost_budget(&self) -> bool {
        !self.missing_metering
            && self
                .limits
                .max_cost_usd
                .is_none_or(|limit| self.spent_cost_usd < limit)
    }

    pub(crate) fn can_continue_turn(&self) -> bool {
        !self.is_aborted() && self.has_remaining_turn_budget() && self.has_remaining_cost_budget()
    }

    /// Whether another LLM turn can start *after* the currently executing turn finishes.
    pub(crate) fn can_continue_after_current_turn(&self) -> bool {
        let next_turns = self.turns.saturating_add(1);
        let turn_ok = self.limits.max_turns.is_none_or(|max| next_turns < max);
        turn_ok && self.has_remaining_cost_budget() && !self.is_aborted()
    }

    /// Record strictly observable, domain-agnostic tool execution facts (`non_read_only_calls`
    /// and `failed_tool_calls`). Never infers domain-specific verification semantics (e.g., an
    /// arbitrary `shell` exit code 0 is not assumed to verify prior edits).
    pub(crate) fn record_tool_outcome(&mut self, non_read_only: bool, is_error: bool) {
        if is_error {
            self.failed_tool_calls = self.failed_tool_calls.saturating_add(1);
        } else if non_read_only {
            self.non_read_only_calls = self.non_read_only_calls.saturating_add(1);
        }
    }

    /// Record observed wall duration of a dispatched tool execution for latency-aware wrap-up
    /// budgeting. Strictly domain-agnostic (depends only on observed milliseconds).
    pub(crate) fn record_tool_duration_ms(&mut self, duration_ms: u64) {
        if self.recent_tool_ms.len() >= RECENT_LATENCY_WINDOW {
            self.recent_tool_ms.pop_front();
        }
        self.recent_tool_ms.push_back(duration_ms);
    }

    /// Record observed wall duration of a completed model turn for final-reply reserve sizing.
    pub(crate) fn record_turn_duration_ms(&mut self, duration_ms: u64) {
        if self.recent_turn_ms.len() >= RECENT_LATENCY_WINDOW {
            self.recent_turn_ms.pop_front();
        }
        self.recent_turn_ms.push_back(duration_ms);
    }

    pub(crate) fn remaining_wall_ms(&self) -> Option<u64> {
        self.wall_deadline
            .map(|d| d.saturating_duration_since(Instant::now()).as_millis() as u64)
    }

    /// Estimate wrap-up reserve from observed slow tool + turn latency when a realistic wall-time
    /// budget is configured. Returns `None` when no non-zero tool latency has been observed.
    pub(crate) fn estimated_wrapup_reserve_ms(&self) -> Option<u64> {
        let max_wall_ms = self
            .limits
            .max_wall_time_ms
            .filter(|&ms| ms >= MIN_LATENCY_AWARE_WALL_MS)?;
        self.wall_deadline?;
        let max_tool = self.recent_tool_ms.iter().copied().max().unwrap_or(0);
        if max_tool == 0 {
            return None;
        }
        let max_turn = self
            .recent_turn_ms
            .iter()
            .copied()
            .max()
            .unwrap_or(3_000)
            .min(max_wall_ms / 10);
        let cycle = max_tool.saturating_add(max_turn);
        let min_reserve = (max_wall_ms / 10).min(30_000);
        let max_reserve = max_wall_ms / 3;
        Some(cycle.saturating_mul(2).clamp(min_reserve, max_reserve))
    }

    /// Critical reserve window needed to deliver a single final assistant summary turn without
    /// launching additional tool calls.
    pub(crate) fn critical_reply_reserve_ms(&self) -> Option<u64> {
        if !self.soft_budget.enabled || self.turns == 0 {
            return None;
        }
        let max_wall_ms = self
            .limits
            .max_wall_time_ms
            .filter(|&ms| ms >= MIN_LATENCY_AWARE_WALL_MS)?;
        self.wall_deadline?;
        let max_turn = self.recent_turn_ms.iter().copied().max().unwrap_or(5_000);
        let min_reply = 10_000u64.min(max_wall_ms / 10);
        let max_reply = (max_wall_ms / 15).max(min_reply);
        Some(
            max_turn
                .max(5_000)
                .saturating_mul(3)
                .clamp(min_reply, max_reply),
        )
    }

    /// True when remaining wall-time is inside the critical final-reply reserve (too short for
    /// another tool cycle, still enough for one final text summary before hard wall-time cutoff).
    pub(crate) fn in_wall_time_finalize_window(&self) -> bool {
        if self.is_aborted() {
            return false;
        }
        matches!(
            (self.remaining_wall_ms(), self.critical_reply_reserve_ms()),
            (Some(rem), Some(reserve)) if rem <= reserve
        )
    }

    /// Emit the one-shot critical `<budget_notice level="finalize">` if we entered the final-reply
    /// window outside `run_tool_phase` (e.g. after compaction or steer).
    pub(crate) fn next_finalize_notice_if_critical(&mut self) -> Option<String> {
        if self.warned_finalize || !self.in_wall_time_finalize_window() {
            return None;
        }
        let rem_secs = self.remaining_wall_ms().unwrap_or(0) / 1000;
        let max_tool_s = self.recent_tool_ms.iter().copied().max().unwrap_or(0) / 1000;
        let max_turn_s = self.recent_turn_ms.iter().copied().max().unwrap_or(0) / 1000;
        self.warned_soft = true;
        self.warned_final = true;
        self.warned_finalize = true;
        Some(format!(
            "<budget_notice level=\"finalize\">Critical wall-time reserve (~{rem_secs}s left; recent max tool ~{max_tool_s}s, turn ~{max_turn_s}s). Do not start slow or exploratory tool calls — finish only an essential fast write/commit if needed, or deliver your concise final status and summary immediately.</budget_notice>"
        ))
    }

    /// Verify tool-call batch budget before committing a tool batch (zero half-batches).
    ///
    /// Turn and cost limits govern whether a *new* LLM turn may start (`can_continue_turn`), so
    /// tools emitted by an already-approved turn still execute as long as tool-call and abort
    /// budgets allow.
    pub(crate) fn check_tool_batch(&self, batch_len: usize) -> Option<BudgetExceededReason> {
        if let Some(max_tools) = self.limits.max_tool_calls {
            let executed = u64::from(self.tool_calls_executed);
            let batch = u64::try_from(batch_len).unwrap_or(u64::MAX);
            if executed.saturating_add(batch) > u64::from(max_tools) {
                return Some(BudgetExceededReason::MaxToolCalls);
            }
        }
        None
    }

    /// Effective session store timeout bounded by remaining run wall-time budget.
    pub(crate) fn effective_store_timeout(&self, store_timeout: Duration) -> Duration {
        match self.wall_deadline {
            Some(d) => store_timeout.min(d.saturating_duration_since(Instant::now())),
            None => store_timeout,
        }
    }

    /// Emit at most one `warn` and one `final` synthetic wrap-up notice when turn, tool-call,
    /// wall-time, or cost consumption crosses configured thresholds.
    pub(crate) fn next_soft_budget_notice(&mut self) -> Option<String> {
        if !self.soft_budget.enabled || self.turns == 0 {
            return None;
        }
        let turn_pct = self.limits.max_turns.map_or(0, |limit| {
            (u64::from(self.turns) * 100) / u64::from(limit.max(1))
        });
        let tool_pct = self.limits.max_tool_calls.map_or(0, |limit| {
            (u64::from(self.tool_calls_executed) * 100) / u64::from(limit.max(1))
        });
        let wall_pct = match (self.wall_deadline, self.limits.max_wall_time_ms) {
            (Some(_), Some(max_ms)) if max_ms > 0 => {
                let elapsed_ms = self.started_at.elapsed().as_millis() as u64;
                (elapsed_ms.saturating_mul(100) / max_ms).min(100)
            }
            _ => 0,
        };
        let cost_pct = match self.limits.max_cost_usd {
            Some(limit) if limit > 0.0 && limit.is_finite() => {
                ((self.spent_cost_usd / limit) * 100.0)
                    .floor()
                    .clamp(0.0, 100.0) as u64
            }
            _ => 0,
        };
        let max_pct = turn_pct.max(tool_pct).max(wall_pct).max(cost_pct);
        if max_pct == 0 {
            return None;
        }
        let rem_turns = self
            .limits
            .max_turns
            .map(|limit| format!("{} turns", limit.saturating_sub(self.turns)))
            .unwrap_or_else(|| "unlimited turns".to_string());
        let rem_tools = self
            .limits
            .max_tool_calls
            .map(|limit| {
                format!(
                    "{} tool calls",
                    limit.saturating_sub(self.tool_calls_executed)
                )
            })
            .unwrap_or_else(|| "unlimited tool calls".to_string());
        let cost_suffix = match self.limits.max_cost_usd {
            Some(limit) if limit > 0.0 && limit.is_finite() => {
                format!(", cost ${:.4}/${:.4}", self.spent_cost_usd, limit)
            }
            _ => String::new(),
        };

        let wall_suffix = match self.wall_deadline {
            Some(deadline) => {
                let rem_secs = deadline.saturating_duration_since(Instant::now()).as_secs();
                format!(", wall ~{rem_secs}s left")
            }
            None => String::new(),
        };

        let mut facts_suffix = String::new();
        if self.non_read_only_calls > 0 {
            facts_suffix.push_str(&format!(
                ", non-read-only calls {}",
                self.non_read_only_calls
            ));
        }
        if self.failed_tool_calls > 0 {
            facts_suffix.push_str(&format!(", tool errors {}", self.failed_tool_calls));
        }

        if let Some(notice) = self.next_finalize_notice_if_critical() {
            return Some(notice);
        }

        let latency_final_due = matches!(
            (self.remaining_wall_ms(), self.estimated_wrapup_reserve_ms()),
            (Some(rem), Some(reserve)) if rem <= reserve
        );

        if !self.warned_final
            && (max_pct >= u64::from(self.soft_budget.final_pct) || latency_final_due)
        {
            self.warned_soft = true;
            self.warned_final = true;
            let latency_suffix = if latency_final_due {
                let max_tool_s = self.recent_tool_ms.iter().copied().max().unwrap_or(0) / 1000;
                format!(", recent max tool ~{max_tool_s}s")
            } else {
                String::new()
            };
            return Some(format!(
                "<budget_notice level=\"final\">Budget ~{max_pct}% consumed (remaining: {rem_turns}, {rem_tools}{wall_suffix}{latency_suffix}{cost_suffix}{facts_suffix}). Wrap up immediately, avoid launching long-running commands, and deliver your final response once the requested work is complete.</budget_notice>"
            ));
        }
        if !self.warned_soft && max_pct >= u64::from(self.soft_budget.warn_pct) {
            self.warned_soft = true;
            let turns_usage = self
                .limits
                .max_turns
                .map(|limit| format!("{}/{}", self.turns, limit))
                .unwrap_or_else(|| format!("{}/unlimited", self.turns));
            let tools_usage = self
                .limits
                .max_tool_calls
                .map(|limit| format!("{}/{}", self.tool_calls_executed, limit))
                .unwrap_or_else(|| format!("{}/unlimited", self.tool_calls_executed));
            return Some(format!(
                "<budget_notice level=\"warn\">Budget ~{max_pct}% consumed (turns {turns_usage}, tool calls {tools_usage}{wall_suffix}{cost_suffix}{facts_suffix}). Prioritize essential remaining work and avoid redundant exploration.</budget_notice>"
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
                max_turns: Some(10),
                max_tool_calls: Some(20),
                max_wall_time_ms: None,
                max_cost_usd: None,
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

    #[test]
    fn unmetered_dispatch_stays_incomplete_after_later_costs() {
        for cap in [None, Some(1.0)] {
            let mut guard = BudgetGuard::new(
                TurnBudget {
                    max_cost_usd: cap,
                    ..Default::default()
                },
                CancelToken::new(),
                None,
                SoftBudgetConfig {
                    enabled: false,
                    warn_pct: 75,
                    final_pct: 90,
                },
            );
            assert!(!guard.cost_incomplete);
            for total in [Some(0.03), None, Some(0.02)] {
                if let Some(total) = total {
                    guard.record_usage_cost(&Usage {
                        input: 1,
                        output: 1,
                        cost: Some(elfin_ir::UsageCost {
                            total,
                            ..Default::default()
                        }),
                        ..Default::default()
                    });
                } else {
                    guard.mark_unmetered();
                }
            }
            assert!((guard.spent_cost_usd - 0.05).abs() < 1e-10);
            assert!(guard.cost_incomplete);
            assert_eq!(guard.missing_metering(), cap.is_some());
            assert_eq!(guard.has_remaining_cost_budget(), cap.is_none());
        }
    }

    #[test]
    fn soft_budget_notices_track_usd_cost_thresholds() {
        let mut guard = BudgetGuard::new(
            TurnBudget {
                max_turns: Some(100),
                max_tool_calls: Some(200),
                max_wall_time_ms: None,
                max_cost_usd: Some(1.00),
            },
            CancelToken::new(),
            None,
            SoftBudgetConfig {
                enabled: true,
                warn_pct: 75,
                final_pct: 90,
            },
        );
        guard.record_turn_completed();
        guard.record_usage_cost(&Usage {
            input: 1,
            output: 1,
            cost: Some(elfin_ir::UsageCost {
                total: 0.76,
                ..Default::default()
            }),
            ..Default::default()
        });
        let warn = guard
            .next_soft_budget_notice()
            .expect("warn notice at 76% USD");
        assert!(warn.contains("level=\"warn\""), "{warn}");
        assert!(warn.contains("cost $0.7600/$1.0000"), "{warn}");

        guard.record_usage_cost(&Usage {
            input: 1,
            output: 1,
            cost: Some(elfin_ir::UsageCost {
                total: 0.16,
                ..Default::default()
            }),
            ..Default::default()
        });
        let final_notice = guard
            .next_soft_budget_notice()
            .expect("final notice at 92% USD");
        assert!(final_notice.contains("level=\"final\""), "{final_notice}");
        assert!(
            final_notice.contains("cost $0.9200/$1.0000"),
            "{final_notice}"
        );
    }

    #[test]
    fn budget_guard_records_facts_without_domain_assumptions_and_allows_final_turn_batch() {
        let mut guard = BudgetGuard::new(
            TurnBudget {
                max_turns: Some(10),
                max_tool_calls: Some(20),
                max_wall_time_ms: None,
                max_cost_usd: None,
            },
            CancelToken::new(),
            None,
            SoftBudgetConfig {
                enabled: true,
                warn_pct: 75,
                final_pct: 90,
            },
        );
        guard.record_turn_completed();
        for _ in 0..3 {
            guard.record_tool_outcome(true, false);
        }
        // A tool returning successfully cannot imply completion or erase prior observations.
        assert!(guard.next_soft_budget_notice().is_none());
        guard.record_tool_outcome(false, false);
        assert_eq!(guard.non_read_only_calls, 3);
        guard.record_tool_outcome(true, true);
        assert_eq!(guard.failed_tool_calls, 1);

        // At warn threshold, notice reports objective facts without coding-specific directives.
        for _ in 0..7 {
            guard.record_turn_completed();
        }
        let warn = guard.next_soft_budget_notice().expect("warn notice at 80%");
        assert!(warn.contains("non-read-only calls 3"), "{warn}");
        assert!(warn.contains("tool errors 1"), "{warn}");
        assert!(
            !warn.contains("verify") && !warn.contains("reserve"),
            "{warn}"
        );

        // Exhausting turn budget still permits the final approved turn's own tool batch,
        // while rejecting batches that exceed max_tool_calls.
        for _ in 0..2 {
            guard.record_turn_completed();
        }
        assert!(!guard.has_remaining_turn_budget());
        assert_eq!(guard.check_tool_batch(2), None);
        assert_eq!(
            guard.check_tool_batch(21),
            Some(BudgetExceededReason::MaxToolCalls)
        );
    }

    #[test]
    fn soft_budget_notices_include_wall_time_remaining() {
        let now = Instant::now();
        let mut guard = BudgetGuard::new(
            TurnBudget {
                max_turns: Some(10),
                max_tool_calls: Some(20),
                max_wall_time_ms: Some(60_000),
                max_cost_usd: None,
            },
            CancelToken::new(),
            Some(now + Duration::from_secs(60)),
            SoftBudgetConfig {
                enabled: true,
                warn_pct: 75,
                final_pct: 90,
            },
        );
        for _ in 0..8 {
            guard.record_turn_completed();
        }
        let warn = guard.next_soft_budget_notice().expect("warn notice");
        assert!(warn.contains("wall ~"), "{warn}");
    }

    #[test]
    fn unbounded_budget_allows_turns_and_emits_no_soft_notices() {
        let mut guard = BudgetGuard::new(
            TurnBudget::default(),
            CancelToken::new(),
            None,
            SoftBudgetConfig {
                enabled: true,
                warn_pct: 75,
                final_pct: 90,
            },
        );
        for _ in 0..500 {
            guard.record_turn_completed();
            guard.record_tool_dispatched();
            assert!(guard.has_remaining_turn_budget());
            assert_eq!(guard.check_tool_batch(10), None);
            assert_eq!(guard.next_soft_budget_notice(), None);
        }
    }

    #[test]
    fn soft_budget_notices_track_wall_time_thresholds() {
        let now = Instant::now();
        let mut guard = BudgetGuard::new(
            TurnBudget {
                max_turns: None,
                max_tool_calls: None,
                max_wall_time_ms: Some(1_000),
                max_cost_usd: None,
            },
            CancelToken::new(),
            Some(now + Duration::from_millis(200)),
            SoftBudgetConfig {
                enabled: true,
                warn_pct: 75,
                final_pct: 90,
            },
        );
        guard.started_at = now - Duration::from_millis(800);
        guard.record_turn_completed();
        let warn = guard
            .next_soft_budget_notice()
            .expect("warn notice at 80% wall time");
        assert!(warn.contains("level=\"warn\""), "{warn}");
        assert!(warn.contains("wall ~"), "{warn}");

        guard.started_at = now - Duration::from_millis(920);
        guard.wall_deadline = Some(now + Duration::from_millis(80));
        let final_notice = guard
            .next_soft_budget_notice()
            .expect("final notice at 92% wall time");
        assert!(final_notice.contains("level=\"final\""), "{final_notice}");
        assert!(final_notice.contains("wall ~"), "{final_notice}");
    }
}
