//! Shared run-scoped execution plan, mutable run state, and correlation scoping helper
//! (kept below `turn.rs`, `tool_phase.rs`, and `run/mod.rs` to preserve a strict intra-crate DAG).

use crate::budget::{BudgetGuard, SoftBudgetConfig};
use crate::error::EngineError;
use crate::event::EventSink;
use crate::policy::UsageCheckpoint;
use crate::run::cache_telemetry::PromptCacheTelemetry;
use crate::run::journal::SessionJournal;
use crate::run::settle::TurnDirective;
use crate::session::Clock;
use corin::core::scope_correlation;
use elfin_ir::{AssistantMessage, ToolChoice, TurnBudget, Usage, UserContent, WireStreamOptions};
use std::future::Future;
use std::time::Duration;

/// Immutable, frozen execution plan for a single run (ADR 0001 §2 Decision 1).
pub(crate) struct FrozenRunPlan {
    pub(crate) session_id: String,
    pub(crate) run_id: String,
    pub(crate) client_run_id: Option<String>,
    pub(crate) parent_run_id: Option<String>,
    pub(crate) provide_review_intent: bool,
    pub(crate) initial_input: Vec<UserContent>,
    pub(crate) resume: bool,
    pub(crate) read_only_mode: bool,
    pub(crate) model_alias: Option<String>,
    pub(crate) run_prompt: Option<crate::RunPrompt>,
    pub(crate) requested_system_prompt: Option<String>,
    pub(crate) default_system_prompt: Option<String>,
    pub(crate) tool_choice: Option<ToolChoice>,
    pub(crate) provider_options: WireStreamOptions,
    pub(crate) correlation_id: Option<String>,
    pub(crate) budget: TurnBudget,
    pub(crate) tool_timeout: Option<Duration>,
    pub(crate) store_timeout: Duration,
    pub(crate) cancel_grace: Duration,
    pub(crate) max_parallel_tools: usize,
    pub(crate) max_tool_output_bytes: usize,
    pub(crate) max_turn_tool_output_bytes: usize,
    pub(crate) max_tool_image_bytes: usize,
    pub(crate) soft_budget: SoftBudgetConfig,
    pub(crate) enable_convergence_notices: bool,
}

pub(crate) struct RunState {
    pub(crate) budget: BudgetGuard,
    pub(crate) journal: SessionJournal,
    pub(crate) sink: EventSink,
    pub(crate) cumulative_usage: Usage,
    pub(crate) compaction_level: u32,
    pub(crate) model_context_window: Option<u32>,
    pub(crate) model_max_output_tokens: Option<u32>,
    pub(crate) model_reasoning: bool,
    pub(crate) active_model_key: Option<String>,
    pub(crate) cached_request_fingerprint: Option<u64>,
    pub(crate) strip_images: bool,
    pub(crate) strip_reasoning: bool,
    pub(crate) usage_checkpoint: Option<UsageCheckpoint>,
    pub(crate) cache_telemetry: PromptCacheTelemetry,
    pub(crate) consecutive_thinking_truncations: u32,
    pub(crate) pending_thinking_truncation_hint: Option<String>,
}

impl RunState {
    /// Classify a `SessionJournal` persistence failure uniformly: if the run was aborted
    /// (`Cancelled` or `WallTime`), append `<turn_aborted>` and flush any staged deltas
    /// (including completed `ToolResult`s) via `lifecycle_cancel` so no dangling `ToolCall`
    /// can ever remain, then return the corresponding abort `TurnDirective`. Otherwise return
    /// `TurnDirective::Failed`.
    pub(crate) async fn settle_journal_error(
        &mut self,
        error: EngineError,
        partial: Option<AssistantMessage>,
        clock: &dyn Clock,
    ) -> TurnDirective {
        if let Some(abort) = self.budget.check_abort() {
            self.journal
                .append_turn_aborted_best_effort(abort.turn_aborted_label(), clock)
                .await;
            return TurnDirective::from_abort(abort, partial);
        }
        TurnDirective::Failed { error, partial }
    }
}

pub(crate) async fn run_with_correlation<F, T>(correlation_id: Option<&str>, fut: F) -> T
where
    F: Future<Output = T>,
{
    match correlation_id {
        Some(cid) => scope_correlation(cid, fut).await,
        None => fut.await,
    }
}
