//! Shared run-scoped execution plan, mutable run state, and correlation scoping helper
//! (kept below `turn.rs`, `tool_phase.rs`, and `run/mod.rs` to preserve a strict intra-crate DAG).

use crate::event::EventSink;
use crate::run::budget::BudgetGuard;
use crate::run::journal::SessionJournal;
use cordis::core::scope_correlation;
use cordis_agent_ir::{ToolChoice, TurnBudget, Usage, UserContent, WireStreamOptions};
use std::future::Future;
use std::time::Duration;

/// Immutable, frozen execution plan for a single run (ADR 0001 §2 Decision 1).
pub(crate) struct FrozenRunPlan {
    pub(crate) session_id: String,
    pub(crate) run_id: String,
    pub(crate) client_run_id: Option<String>,
    pub(crate) parent_run_id: Option<String>,
    pub(crate) initial_input: Vec<UserContent>,
    pub(crate) resume: bool,
    pub(crate) read_only_mode: bool,
    pub(crate) model_alias: Option<String>,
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
}

pub(crate) struct RunState {
    pub(crate) budget: BudgetGuard,
    pub(crate) journal: SessionJournal,
    pub(crate) sink: EventSink,
    pub(crate) cumulative_usage: Usage,
    pub(crate) compaction_level: u32,
    pub(crate) model_context_window: Option<u32>,
    pub(crate) model_max_output_tokens: Option<u32>,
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
