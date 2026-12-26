#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Tier-2 replaceable Corin agent main-loop plugin (`engine@1`) for `corin`.
//!
//! Strictly decoupled from concrete provider, tool, and persistence crates:
//! collaborates exclusively via Corin `"provider@1"` (required) and `"tools@1"` (optional)
//! service contracts plus Tier-0 `elfin-ir` DTOs.

mod budget;
mod compaction;
pub mod config;
mod control;
pub mod error;
mod event;
pub mod plugin;
pub mod policy;
mod run;
pub mod service;
pub mod session;
mod session_cleanup;
mod stream_bridge;
pub mod tools;

pub use config::{
    validate_config, ApprovalMode, ContextBackendMode, EnginePluginConfig, EvictionPolicy,
    SessionBackendMode, PROVIDER_SERVICE_KEY,
};
pub use error::{
    to_abi_error_payload, EngineError, EngineErrorExt, EngineErrorKind, EngineRemoteError,
    EngineResult,
};
pub use plugin::EnginePlugin;
pub use policy::RunPrompt;
pub use policy::{
    build_default_tool_policy, detect_convergence_signal, AllowAllToolPolicy, ApprovalContract,
    ApprovalContractClient, ApprovalContractService, ApprovalDecision, ApprovalProvider,
    CompactionDecision, CompactionStage, ContextPolicy, ContextView, ConvergenceSignal,
    ConvergenceSignalKind, ConvergenceToolMeta, CorinApprovalProvider, CorinContextPolicy,
    CorinEventObserver, EnginePolicies, GovernedToolPolicy, PassThroughContextPolicy,
    PreparedContext, RunObserver, SessionApprovalPlugin, SessionApprovalService, ToolCallContext,
    ToolDecision, ToolPolicy, UsageCheckpoint, CONTEXT_SERVICE_KEY, CONVERGENCE_NOTICE_PREFIX,
    EVENT_AGENT_ANY, EVENT_AGENT_COMPACTION_THRASH, EVENT_AGENT_CONTEXT_COMPACTED,
    EVENT_AGENT_CONTEXT_OVERFLOW_RETRY, EVENT_AGENT_MODEL_EVENT, EVENT_AGENT_PROMPT_CACHE_MISS,
    EVENT_AGENT_RUN_FINISHED, EVENT_AGENT_RUN_STARTED, EVENT_AGENT_STEER_APPLIED,
    EVENT_AGENT_TOOL_DELTA, EVENT_AGENT_TOOL_FINISHED, EVENT_AGENT_TOOL_STARTED,
    EVENT_AGENT_TURN_STARTED, EVENT_AGENT_TURN_WITHDRAWN, TOOL_DENIED_PREFIX,
};
pub use service::{EngineEventStream, EngineService, ENGINE_SERVICE_KEY};
pub use session::{
    AtomicRunIdGenerator, Clock, CorinSessionStore, InMemorySessionStore, RunIdGenerator,
    SessionAppend, SessionRecord, SessionStore, StoreCallCtx, SystemClock, SESSION_SERVICE_KEY,
};
pub use tools::{
    TOOLS_SERVICE_KEY, TOOL_ARGS_REWRITTEN_NOTICE, TOOL_NOT_STARTED_PREFIX,
    TOOL_OUTCOME_UNKNOWN_PREFIX,
};

pub use elfin_ir::{
    AgentEvent, AgentEventEnvelope, ApprovalRequest, ApprovalResponse, AssistantMessage,
    AssistantMessageEvent, BudgetExceededReason, CancelOutcome, CancelRequest,
    CompactionCheckpoint, ContentBlock, Context, Message, ProviderCallRequest, ProviderErrorKind,
    RunRequest, RunResult, RunStatus, SessionDeleteRequest, SessionDeleteResponse,
    SessionForkRequest, SessionForkResponse, SessionRepairResponse, SessionRequest,
    SessionSlotState, SessionSnapshot, SteerOutcome, SteerRequest, StopReason, ToolChoice,
    ToolDefinition, ToolExecutionOutput, ToolExecutionRequest, ToolOutputStreamKind,
    ToolResultMessage, ToolSpec, ToolStreamFrame, TurnBudget, Usage, UserContent,
    WireStreamOptions, AGENT_EVENT_SCHEMA_VERSION, APPROVAL_SERVICE_KEY, MAX_SAFE_TIMEOUT_MS,
};
