//! Core Tier-0 provider/tools contract DTOs, execution budgets, and engine error taxonomy.

pub use crate::context::{CompactionCheckpoint, CompactionStage};
use crate::error::ProviderErrorKind;
pub use crate::tool_result::{
    ToolExecutionOutput, ToolExecutionScope, ToolOutputStreamKind, ToolStreamFrame,
};
use crate::types::{Context, ModelRef, ToolDefinition, WireStreamOptions};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

/// Canonical Corin service key for LLM provider services (`provider@1`).
pub const PROVIDER_SERVICE_KEY: &str = "provider@1";

/// Canonical Corin service key for tool execution services (`tools@1`).
pub const TOOLS_SERVICE_KEY: &str = "tools@1";

/// Canonical Corin service key for agent execution engine services (`engine@1`).
pub const ENGINE_SERVICE_KEY: &str = "engine@1";

/// Maximum single artifact size accepted by `session@1::put_artifact` (16 MiB).
/// Shared across Tier-1 `session@1` and `context@1` so `context@1` never emits dangling
/// `-> artifact:` pointers for oversized payloads that `session@1` would reject.
pub const MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;

/// Shared wire envelope accepted by `provider@1::complete` and `provider@1::stream`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCallRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelRef>,
    pub context: Context,
    #[serde(default)]
    pub options: WireStreamOptions,
}

// ============================================================================
// Tool Service Contract (`tools@1`)
// ============================================================================

/// Extended governance & provenance annotations shared across `ToolSpec`, `ToolCallContext`,
/// `ApprovalRequest`, and future `permission@1` checks without field-mirroring duplication.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolAnnotations {
    /// Whether this tool may perform destructive mutations (e.g. `delete_file`, `shell`).
    #[serde(default)]
    pub destructive: bool,
    /// Whether repeating the exact same invocation produces no additional side effects.
    #[serde(default)]
    pub idempotent: bool,
    /// Whether this tool interacts with external systems/network outside the local workspace.
    #[serde(default)]
    pub open_world: bool,
    /// Whether an in-flight call to this read-only waiting tool (e.g. `proc_poll`) may be
    /// gracefully woken early when a Live Steer arrives, without tearing side-effecting tools.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub steer_interruptible: bool,
    /// Logical origin of this tool (e.g. `"builtin"`, `"mcp:<server>"`, `"subagent"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Tool descriptor returned by `tools@1::list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    pub definition: ToolDefinition,
    /// Whether consecutive calls to this tool may run concurrently with other `parallel_safe`
    /// tools inside the same barrier segment. Defaults to `false` (conservative serial barrier).
    #[serde(default)]
    pub parallel_safe: bool,
    /// Whether this tool has no external/workspace write side effects (e.g. file read/search).
    /// Defaults to `false` (conservative side-effecting tool for approval/policy gating).
    #[serde(default)]
    pub read_only: bool,
    /// Extended governance annotations flattened on the wire for backward-compatible JSON.
    #[serde(default, flatten)]
    pub annotations: ToolAnnotations,
    /// Optional concise usage guideline contributed by this tool for host system-prompt `<rules>`
    /// aggregation (never serialized inside `ToolDefinition`, keeping provider tool schemas minimal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_hint: Option<String>,
}

impl ToolSpec {
    pub fn serial(definition: ToolDefinition) -> Self {
        Self {
            definition,
            parallel_safe: false,
            read_only: false,
            annotations: ToolAnnotations::default(),
            usage_hint: None,
        }
    }

    pub fn parallel(definition: ToolDefinition) -> Self {
        Self {
            definition,
            parallel_safe: true,
            read_only: false,
            annotations: ToolAnnotations::default(),
            usage_hint: None,
        }
    }

    pub fn read_only_parallel(definition: ToolDefinition) -> Self {
        Self {
            definition,
            parallel_safe: true,
            read_only: true,
            annotations: ToolAnnotations {
                idempotent: true,
                ..ToolAnnotations::default()
            },
            usage_hint: None,
        }
    }

    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    pub fn with_destructive(mut self, destructive: bool) -> Self {
        self.annotations.destructive = destructive;
        self
    }

    pub fn with_idempotent(mut self, idempotent: bool) -> Self {
        self.annotations.idempotent = idempotent;
        self
    }

    pub fn with_usage_hint(mut self, hint: impl Into<String>) -> Self {
        self.usage_hint = Some(hint.into());
        self
    }

    pub fn with_open_world(mut self, open_world: bool) -> Self {
        self.annotations.open_world = open_world;
        self
    }

    pub fn with_source(mut self, source: impl Into<String>) -> Self {
        self.annotations.source = Some(source.into());
        self
    }

    pub fn with_steer_interruptible(mut self, steer_interruptible: bool) -> Self {
        self.annotations.steer_interruptible = steer_interruptible;
        self
    }

    pub fn is_steer_interruptible(&self) -> bool {
        self.read_only && self.annotations.steer_interruptible
    }
}

/// Request payload sent to `tools@1::execute`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolExecutionRequest {
    /// Host facts, separate from model-supplied arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<ToolExecutionScope>,
    pub tool_call_id: String,
    pub name: String,
    pub arguments: Value,
    /// Effective deadline hint for this invocation (minimum of per-tool timeout and remaining
    /// run wall-time budget), enabling T1/T2 tool providers to bound subprocesses cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Optional owning session ID for per-session state isolation in stateful tool services.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Optional owning run ID for correlation and scoped resource tracking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
}

// ============================================================================
// Turn Budget & Error Taxonomy
// ============================================================================

/// Maximum safe timeout duration (365 days in milliseconds) matching `provider` timeout bounds
/// so `Instant::now().checked_add(Duration::from_millis(ms))` never overflows on any platform.
pub const MAX_SAFE_TIMEOUT_MS: u64 = 365 * 24 * 3600 * 1000;

/// Execution circuit-breaker limits for a single agent run.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TurnBudget {
    /// Optional maximum LLM turns executed in a single run (`Some(0)` rejected; `None` = unbounded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_turns: Option<u32>,
    /// Optional maximum tool executions allowed across a single run (`Some(0)` rejected; `None` = unbounded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tool_calls: Option<u32>,
    /// Optional wall-clock hard deadline for the entire run in milliseconds (`Some(0)` and
    /// values above [`MAX_SAFE_TIMEOUT_MS`] rejected).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wall_time_ms: Option<u64>,
    /// Optional cumulative USD spend limit across the run (must be finite and `> 0.0` when set).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cost_usd: Option<f64>,
}

impl Default for TurnBudget {
    fn default() -> Self {
        Self::unbounded()
    }
}

impl TurnBudget {
    /// Returns an unbounded [`TurnBudget`] with no turn, tool-call, wall-time, or cost caps.
    pub const fn unbounded() -> Self {
        Self {
            max_turns: None,
            max_tool_calls: None,
            max_wall_time_ms: None,
            max_cost_usd: None,
        }
    }

    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.max_turns == Some(0) {
            return Err("budget.max_turns must be >= 1 when set".to_string());
        }
        if self.max_tool_calls == Some(0) {
            return Err("budget.max_tool_calls must be >= 1 when set".to_string());
        }
        if let Some(ms) = self.max_wall_time_ms {
            if ms == 0 {
                return Err("budget.max_wall_time_ms must be >= 1 when set".to_string());
            }
            if ms > MAX_SAFE_TIMEOUT_MS {
                return Err(format!(
                    "budget.max_wall_time_ms exceeds maximum supported duration ({MAX_SAFE_TIMEOUT_MS}ms)"
                ));
            }
        }
        if let Some(usd) = self.max_cost_usd {
            if !usd.is_finite() || usd <= 0.0 {
                return Err("budget.max_cost_usd must be finite and > 0.0 when set".to_string());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BudgetExceededReason {
    MaxTurns,
    MaxToolCalls,
    WallTime,
    MaxCostUsd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineErrorKind {
    BadRequest,
    Config,
    SessionBusy,
    SessionNotFound,
    QueueFull,
    ResourceExhausted,
    Cancelled,
    ProviderError,
    Protocol,
    LifecycleUnavailable,
}

/// Structured failure received from another Corin service. Kept runtime-free so `EngineError`
/// can carry it through persisted/streamed domain results without depending on Corin types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineRemoteError {
    pub code: String,
    pub category: String,
    pub certainty: String,
    pub retry: String,
    pub error: String,
    pub detail: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineError {
    pub kind: EngineErrorKind,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_kind: Option<ProviderErrorKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<Box<EngineRemoteError>>,
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{:?}] {}", self.kind, self.message)
    }
}

impl std::error::Error for EngineError {}

impl EngineError {
    pub fn new(kind: EngineErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            provider_kind: None,
            remote: None,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(EngineErrorKind::BadRequest, message)
    }

    pub fn config(message: impl Into<String>) -> Self {
        Self::new(EngineErrorKind::Config, message)
    }

    pub fn session_busy(session_id: &str) -> Self {
        Self::new(
            EngineErrorKind::SessionBusy,
            format!("session `{session_id}` already has an active run"),
        )
    }

    pub fn session_not_found(session_id: &str) -> Self {
        Self::new(
            EngineErrorKind::SessionNotFound,
            format!("session `{session_id}` has no active run"),
        )
    }

    pub fn queue_full(session_id: &str, cap: usize) -> Self {
        Self::new(
            EngineErrorKind::QueueFull,
            format!("session `{session_id}` steer queue is full (capacity {cap})"),
        )
    }

    pub fn resource_exhausted(message: impl Into<String>) -> Self {
        Self::new(EngineErrorKind::ResourceExhausted, message)
    }

    pub fn cancelled(message: impl Into<String>) -> Self {
        Self::new(EngineErrorKind::Cancelled, message)
    }

    pub fn protocol(message: impl Into<String>) -> Self {
        Self::new(EngineErrorKind::Protocol, message)
    }

    pub fn lifecycle_unavailable(message: impl Into<String>) -> Self {
        Self::new(EngineErrorKind::LifecycleUnavailable, message)
    }

    pub fn from_provider(kind: ProviderErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind: EngineErrorKind::ProviderError,
            message: message.into(),
            provider_kind: Some(kind),
            remote: None,
        }
    }
}

pub type EngineResult<T> = std::result::Result<T, EngineError>;
