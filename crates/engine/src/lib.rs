//! Tier-2 replaceable Cordis agent main-loop plugin (`engine@1`) for `rust-cordis` (`0.1.8`).
//!
//! Strictly decoupled from concrete provider, tool, and persistence crates:
//! collaborates exclusively via Cordis `"provider@1"` (required) and `"tools@1"` (optional)
//! service contracts plus Tier-0 `cordis-agent-ir` DTOs.

pub mod config;
pub mod error;
mod loop_runner;
pub mod plugin;
pub mod service;
pub mod session;
pub mod tools;

pub use config::{validate_config, EnginePluginConfig};
pub use error::{to_abi_error_payload, EngineError, EngineErrorExt, EngineErrorKind, EngineResult};
pub use loop_runner::PROVIDER_SERVICE_KEY;
pub use plugin::EnginePlugin;
pub use service::{EngineEventStream, EngineService, ENGINE_SERVICE_KEY};
pub use session::{
    AtomicRunIdGenerator, Clock, InMemorySessionStore, RunIdGenerator, SessionRecord, SessionStore,
    SystemClock,
};
pub use tools::{TOOLS_SERVICE_KEY, TOOL_NOT_STARTED_PREFIX, TOOL_OUTCOME_UNKNOWN_PREFIX};

pub use cordis_agent_ir::{
    AgentEvent, AssistantMessage, AssistantMessageEvent, BudgetExceededReason, CancelOutcome,
    CancelRequest, ContentBlock, Context, Message, ProviderCallRequest, ProviderErrorKind,
    RunRequest, RunResult, RunStatus, SessionRequest, SessionSnapshot, SteerOutcome, SteerRequest,
    StopReason, ToolChoice, ToolDefinition, ToolExecutionOutput, ToolExecutionRequest,
    ToolResultMessage, ToolSpec, TurnBudget, Usage, UserContent, WireStreamOptions,
    MAX_SAFE_TIMEOUT_MS,
};
