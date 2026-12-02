//! Tier-2 replaceable Cordis agent main-loop plugin (`engine@1`) for `rust-cordis` (`0.1.9`).
//!
//! Strictly decoupled from concrete provider, tool, and persistence crates:
//! collaborates exclusively via Cordis `"provider@1"` (required) and `"tools@1"` (optional)
//! service contracts plus Tier-0 `cordis-agent-ir` DTOs.

pub mod config;
pub mod error;
mod event;
pub mod plugin;
pub mod policy;
mod run;
pub mod service;
pub mod session;
pub mod tools;

pub use config::{validate_config, EnginePluginConfig, EvictionPolicy};
pub use error::{to_abi_error_payload, EngineError, EngineErrorExt, EngineErrorKind, EngineResult};
pub use plugin::EnginePlugin;
pub use policy::{
    AllowAllToolPolicy, ApprovalDecision, ApprovalProvider, ContextPolicy, ContextPolicyConfig,
    ContextSummarizer, ContextView, CordisEventObserver, DefaultContextPolicy, EnginePolicies,
    GovernedToolPolicy, ProviderContextSummarizer, RunObserver, SummarizeRequest, ToolCallContext,
    ToolDecision, ToolPolicy, EVENT_AGENT_ANY, EVENT_AGENT_RUN_FINISHED, EVENT_AGENT_RUN_STARTED,
    EVENT_AGENT_STEER_APPLIED, EVENT_AGENT_TOOL_FINISHED, EVENT_AGENT_TOOL_STARTED,
    EVENT_AGENT_TURN_STARTED, TOOL_DENIED_PREFIX,
};
pub use run::PROVIDER_SERVICE_KEY;
pub use service::{EngineEventStream, EngineService, ENGINE_SERVICE_KEY};
pub use session::{
    AtomicRunIdGenerator, Clock, CordisSessionStore, InMemorySessionStore, RunIdGenerator,
    SessionAppend, SessionRecord, SessionStore, SystemClock, SESSION_SERVICE_KEY,
};
pub use tools::{TOOLS_SERVICE_KEY, TOOL_NOT_STARTED_PREFIX, TOOL_OUTCOME_UNKNOWN_PREFIX};

pub use cordis_agent_ir::{
    AgentEvent, AgentEventEnvelope, AssistantMessage, AssistantMessageEvent, BudgetExceededReason,
    CancelOutcome, CancelRequest, ContentBlock, Context, Message, ProviderCallRequest,
    ProviderErrorKind, RunRequest, RunResult, RunStatus, SessionRequest, SessionSnapshot,
    SteerOutcome, SteerRequest, StopReason, ToolChoice, ToolDefinition, ToolExecutionOutput,
    ToolExecutionRequest, ToolResultMessage, ToolSpec, TurnBudget, Usage, UserContent,
    WireStreamOptions, AGENT_EVENT_SCHEMA_VERSION, MAX_SAFE_TIMEOUT_MS,
};
