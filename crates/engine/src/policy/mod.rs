//! In-process decision policy plane & read-only Corin observation plane (ADR 0002 D1 & Step C):
//! - [`context`]: [`ContextPolicy`] ([`CorinContextPolicy`] bridging `"context@1"` +
//!   [`PassThroughContextPolicy`] fallback + `ContextLengthExceeded` recovery);
//! - [`tool`]: [`ToolPolicy`] + fail-closed [`ApprovalProvider`] + [`GovernedToolPolicy`]
//!   (approval gating by `ToolSpec.read_only`, doom-loop detection, large-output spill-to-disk);
//! - [`observer`]: [`RunObserver`] + [`CorinEventObserver`] (emits read-only `agent/*`
//!   lifecycle events onto Corin `Ctx::emit` without blocking hot token streams).

pub mod approval;
pub mod context;
mod convergence;
mod doom_loop;
pub mod hooks;
pub mod observer;
pub mod skills;
pub mod tool;

pub use approval::{
    build_default_tool_policy, ApprovalContract, ApprovalContractClient, ApprovalContractService,
    CorinApprovalProvider, SessionApprovalPlugin, SessionApprovalService,
};

pub(crate) use context::resolve_context_policy;
pub use context::{
    CompactionDecision, CompactionStage, ContextPolicy, ContextView, CorinContextPolicy,
    PassThroughContextPolicy, PreparedContext, UsageCheckpoint, CONTEXT_SERVICE_KEY,
};
pub use convergence::{
    detect_convergence_signal, ConvergenceSignal, ConvergenceSignalKind, ConvergenceToolMeta,
    CONVERGENCE_NOTICE_PREFIX,
};
pub use hooks::MAX_STOP_HOOK_BLOCKS;
pub use observer::{
    CorinEventObserver, RunObserver, EVENT_AGENT_ANY, EVENT_AGENT_COMPACTION_THRASH,
    EVENT_AGENT_CONTEXT_COMPACTED, EVENT_AGENT_CONTEXT_OVERFLOW_RETRY, EVENT_AGENT_HOOK_EXECUTED,
    EVENT_AGENT_MODEL_EVENT, EVENT_AGENT_PROMPT_CACHE_MISS, EVENT_AGENT_RUN_FINISHED,
    EVENT_AGENT_RUN_STARTED, EVENT_AGENT_STEER_APPLIED, EVENT_AGENT_TOOL_DELTA,
    EVENT_AGENT_TOOL_FINISHED, EVENT_AGENT_TOOL_STARTED, EVENT_AGENT_TURN_STARTED,
    EVENT_AGENT_TURN_WITHDRAWN,
};
pub use tool::{
    canonical_json_string, count_consecutive_identical_calls,
    count_consecutive_identical_calls_with_meta, AllowAllToolPolicy, ApprovalDecision,
    ApprovalProvider, GovernedToolPolicy, ToolCallContext, ToolDecision, ToolPolicy,
    TOOL_DENIED_PREFIX,
};

use std::sync::Arc;

/// Host projection over the frozen, permission-filtered catalog. Called on the blocking
/// pool once per run. The host cannot dispatch tools through this interface.
pub type RunPrompt = Arc<dyn Fn(Vec<elfin_ir::ToolSpec>, bool) -> String + Send + Sync>;

/// Bundled in-process policy & observer handles attached to an `EngineService` instance.
#[derive(Clone)]
pub struct EnginePolicies {
    pub context: Arc<dyn ContextPolicy>,
    pub tool: Arc<dyn ToolPolicy>,
    pub observers: Vec<Arc<dyn RunObserver>>,
}

impl Default for EnginePolicies {
    fn default() -> Self {
        Self {
            context: Arc::new(PassThroughContextPolicy),
            tool: Arc::new(AllowAllToolPolicy),
            observers: Vec::new(),
        }
    }
}
