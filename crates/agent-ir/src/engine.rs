//! Pure Tier-0 engine, tool-dispatch, budget, and session contract DTOs.
//!
//! Shared across `elfin-provider`, `elfin-engine`, and any T1/T2 `tools@1`
//! provider without introducing runtime or crate-level coupling.

pub use crate::context::{CompactionCheckpoint, CompactionStage};
use crate::error::ProviderErrorKind;
pub use crate::tool_result::{
    ToolExecutionOutput, ToolExecutionScope, ToolOutputStreamKind, ToolStreamFrame,
};
use crate::types::{
    AssistantMessage, AssistantMessageEvent, ContentBlock, Context, Message, ModelRef, StopReason,
    ToolChoice, ToolDefinition, ToolResultMessage, Usage, UserContent, WireStreamOptions,
};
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

// ============================================================================
// Session Store Service Contract (`session@1`)
// ============================================================================

/// Canonical Corin service key for persistent/replaceable session storage (`session@1`).
pub const SESSION_SERVICE_KEY: &str = "session@1";

/// Per-session provider-recovery flags persisted across turns/runs and scoped to the active
/// `provider:model` key so switching models automatically resets stale workarounds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionRecoveryState {
    /// Active `provider:model` key for which image inputs were rejected and must be stripped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strip_images_for: Option<String>,
    /// Active `provider:model` key for which reasoning replay/parameters were rejected and must
    /// be suppressed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strip_reasoning_for: Option<String>,
}

impl SessionRecoveryState {
    pub fn is_empty(&self) -> bool {
        self.strip_images_for.is_none() && self.strip_reasoning_for.is_none()
    }

    pub fn model_key(provider: &str, model_id: &str) -> String {
        format!("{}:{}", provider.trim(), model_id.trim())
    }

    pub fn should_strip_images(&self, model_key: &str) -> bool {
        !model_key.is_empty() && self.strip_images_for.as_deref() == Some(model_key)
    }

    pub fn should_strip_reasoning(&self, model_key: &str) -> bool {
        !model_key.is_empty() && self.strip_reasoning_for.as_deref() == Some(model_key)
    }

    pub fn mark_strip_images(&mut self, model_key: impl Into<String>) {
        let key = model_key.into();
        if !key.is_empty() {
            self.strip_images_for = Some(key);
        }
    }

    pub fn mark_strip_reasoning(&mut self, model_key: impl Into<String>) {
        let key = model_key.into();
        if !key.is_empty() {
            self.strip_reasoning_for = Some(key);
        }
    }

    /// Clear any recovery flag recorded for a different `provider:model` key.
    /// Returns `true` if at least one stale flag was cleared.
    pub fn clear_if_model_changed(&mut self, active_model_key: &str) -> bool {
        let mut changed = false;
        if self
            .strip_images_for
            .as_deref()
            .is_some_and(|k| k != active_model_key)
        {
            self.strip_images_for = None;
            changed = true;
        }
        if self
            .strip_reasoning_for
            .as_deref()
            .is_some_and(|k| k != active_model_key)
        {
            self.strip_reasoning_for = None;
            changed = true;
        }
        changed
    }
}

/// Persisted state of a single agent session, versioned for optimistic concurrency control (CAS).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// Storage incarnation, independent of the reusable user-facing session ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<u64>,
    /// Monotonic revision bumped on every committed mutation (`0` for a brand-new/empty session).
    #[serde(default)]
    pub version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    #[serde(default)]
    pub messages: Vec<Message>,
    /// Optional persisted compaction checkpoint freezing the summarized prefix across turns & runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction: Option<CompactionCheckpoint>,
    /// Optional persisted token-calibration checkpoint anchored by the latest upstream `Usage`,
    /// preserving calibrated context estimates immediately on Turn 1 of a resumed session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_checkpoint: Option<crate::context::UsageCheckpoint>,
    /// Optional persisted provider-recovery flags keyed by active `provider:model`, surviving
    /// across turns/runs and auto-resetting cleanly on model switches.
    #[serde(default, skip_serializing_if = "SessionRecoveryState::is_empty")]
    pub recovery: SessionRecoveryState,
}

impl SessionRecord {
    pub fn new_instance() -> u64 {
        use std::hash::BuildHasher;
        std::collections::hash_map::RandomState::new().hash_one(std::process::id())
    }
}

fn deserialize_explicit_option<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Incremental append delta written to `SessionStore::append` / `session@1::append` (O(delta)).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionAppend {
    /// Proposed on creation, then checked together with expected_version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<u64>,
    /// When `Some(prompt)`, updates the stored session `system_prompt` (`Some(None)` explicitly
    /// clears it, `Some(Some(s))` sets it); `None` (field omitted on wire) leaves it unchanged.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_explicit_option"
    )]
    pub set_system_prompt: Option<Option<String>>,
    /// New messages appended strictly in order.
    #[serde(default)]
    pub messages: Vec<Message>,
    /// When `Some(cp)`, updates the stored compaction checkpoint (`Some(None)` clears it,
    /// `Some(Some(cp))` persists/advances it); `None` leaves the existing checkpoint untouched.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_explicit_option"
    )]
    pub set_compaction: Option<Option<CompactionCheckpoint>>,
    /// When `Some(uc)`, updates the persisted usage calibration checkpoint (`Some(None)` clears
    /// it, `Some(Some(uc))` persists it); `None` leaves the existing value untouched.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_explicit_option"
    )]
    pub set_usage_checkpoint: Option<Option<crate::context::UsageCheckpoint>>,
    /// When `Some(state)`, replaces the persisted provider-recovery state (`Some(Default)` clears
    /// it); `None` (field omitted on wire) leaves the existing state untouched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set_recovery: Option<SessionRecoveryState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionLoadRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionAppendRequest {
    pub session_id: String,
    pub expected_version: u64,
    pub delta: SessionAppend,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAppendResponse {
    pub version: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionResetRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionResetResponse {
    pub reset: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionContainsRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionContainsResponse {
    pub exists: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCountResponse {
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionListResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    pub session_ids: Vec<String>,
    /// Recency-sorted session summaries (newest first). Backward-compatible default empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub summaries: Vec<crate::SessionSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionEvictIdleRequest {
    #[serde(default)]
    pub protected_ids: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEvictIdleResponse {
    pub evicted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRepairRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRepairResponse {
    pub existed: bool,
    pub repaired: bool,
    pub recovered_version: u64,
    pub truncated_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionDeleteRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDeleteResponse {
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionForkRequest {
    pub source_session_id: String,
    pub target_session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_to_message_count: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionForkResponse {
    pub version: u64,
    pub message_count: usize,
}

/// Request payload for `session@1::put_artifact` (content-addressed per-session artifact spill).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionPutArtifactRequest {
    pub session_id: String,
    pub tool_name: String,
    pub content: String,
}

/// Response payload for `session@1::put_artifact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPutArtifactResponse {
    pub artifact_id: String,
    pub bytes: usize,
}

/// Request payload for `session@1::read_artifact` (UTF-8 bounded paginated read).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionReadArtifactRequest {
    pub session_id: String,
    pub artifact_id: String,
    #[serde(default)]
    pub offset_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<usize>,
}

/// Response payload for `session@1::read_artifact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReadArtifactResponse {
    pub found: bool,
    pub content: String,
    pub total_bytes: usize,
    pub truncated: bool,
}

// ============================================================================
// Engine Service Contract (`engine@1`)
// ============================================================================

/// Request payload for `engine@1::run`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunRequest {
    pub session_id: String,
    /// User input for this run. Must be non-empty unless `resume == true` (which continues an
    /// existing non-empty session without appending a new user turn).
    #[serde(default)]
    pub input: Vec<UserContent>,
    /// Explicitly continue/resume an existing non-empty session when `input` is empty.
    #[serde(default)]
    pub resume: bool,
    /// Optional caller-supplied run identifier for request deduplication / correlation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_run_id: Option<String>,
    /// Optional parent run identifier linking sub-agent runs to their spawning parent run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_run_id: Option<String>,
    /// Registered model alias (inline models with arbitrary `base_url` are intentionally
    /// unsupported over `engine@1` to preserve `provider@1` credential-isolation guarantees).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<ToolChoice>,
    #[serde(default)]
    pub provider_options: WireStreamOptions,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<TurnBudget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_timeout_ms: Option<u64>,
    /// When `true`, filters out all non-`read_only` tools from the model's tool catalog and
    /// enforces fail-closed read-only execution for this run (Plan / inspection mode).
    #[serde(default)]
    pub read_only_mode: bool,
}

impl RunRequest {
    pub fn user_text(session_id: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            input: vec![UserContent::text(text)],
            resume: false,
            client_run_id: None,
            parent_run_id: None,
            model: None,
            system_prompt: None,
            tool_choice: None,
            provider_options: WireStreamOptions::default(),
            budget: None,
            tool_timeout_ms: None,
            read_only_mode: false,
        }
    }

    pub fn resume(session_id: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            input: Vec::new(),
            resume: true,
            client_run_id: None,
            parent_run_id: None,
            model: None,
            system_prompt: None,
            tool_choice: None,
            provider_options: WireStreamOptions::default(),
            budget: None,
            tool_timeout_ms: None,
            read_only_mode: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteerRequest {
    pub session_id: String,
    pub content: Vec<UserContent>,
}

impl SteerRequest {
    pub fn user_text(session_id: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            session_id: session_id.into(),
            content: vec![UserContent::text(text)],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteerOutcome {
    pub accepted: bool,
    pub queued: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelRequest {
    pub session_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelOutcome {
    pub cancelled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRequest {
    pub session_id: String,
}

/// External visibility of a session's concurrency slot in `engine@1`.
///
/// Distinguishes actively running turns from brief terminal settlement (`Settling`) and
/// maintenance (`Resetting`) windows that still occupy the slot and reject concurrent runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionSlotState {
    #[default]
    Idle,
    Running,
    Settling,
    Resetting,
}

impl SessionSlotState {
    /// Returns `true` when no run, settlement, or reset currently occupies this session slot.
    pub fn can_accept_run(self) -> bool {
        matches!(self, Self::Idle)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_prompt: Option<String>,
    pub messages: Vec<Message>,
    pub is_running: bool,
    #[serde(default)]
    pub slot_state: SessionSlotState,
}

impl SessionSnapshot {
    /// Returns `true` when the session slot is `Idle` and ready to accept a new run or reset.
    pub fn can_accept_run(&self) -> bool {
        self.slot_state.can_accept_run() && !self.is_running
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Completed,
    BudgetExceeded,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunResult {
    pub session_id: String,
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_run_id: Option<String>,
    pub status: RunStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<StopReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_reason: Option<BudgetExceededReason>,
    /// Populated when `status == RunStatus::Failed`, carrying the exact engine/provider failure
    /// classification and human-readable message for both value-face and stream-face callers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<EngineError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_message: Option<AssistantMessage>,
    pub turns: u32,
    pub tool_calls: u32,
    pub usage: Usage,
    /// Queued steer inputs that were not consumed before the run terminated (e.g. on
    /// cancellation, failure, or budget exhaustion), returned verbatim so callers can restore
    /// them to the user input box without losing user text.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unconsumed_steers: Vec<Vec<UserContent>>,
    /// First event envelope sequence number emitted for this run (`1` when started, `0` if none).
    #[serde(default)]
    pub event_seq_start: u64,
    /// Last (terminal) event envelope sequence number emitted for this run.
    #[serde(default)]
    pub event_seq_end: u64,
}

/// Wire schema version for [`AgentEventEnvelope`].
pub const AGENT_EVENT_SCHEMA_VERSION: u16 = 1;

/// Versioned, strictly ordered event envelope emitted by `engine@1::run` streaming surfaces.
///
/// Every streamed event (non-terminal and terminal alike) carries a stable schema version `v`,
/// strictly monotonic per-run `seq` (`1..=result.event_seq_end`), timestamp `ts_ms`,
/// `session_id`, and `run_id` without repeating routing metadata inside every enum variant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentEventEnvelope {
    pub v: u16,
    pub seq: u64,
    pub ts_ms: u64,
    pub session_id: String,
    pub run_id: String,
    pub event: AgentEvent,
}

impl AgentEventEnvelope {
    pub fn is_terminal(&self) -> bool {
        self.event.is_terminal()
    }

    pub fn terminal_result(&self) -> Option<&RunResult> {
        self.event.terminal_result()
    }
}

/// Minimal streaming lifecycle events emitted by `engine@1::run` inside [`AgentEventEnvelope`].
///
/// Note: `ModelEvent` forwards raw `provider@1` events (including provider-level `Done`/`Error`),
/// which are **not** terminal engine events. Callers determine run settlement exclusively from
/// the single terminal `RunCompleted` / `RunBudgetExceeded` / `RunCancelled` / `RunFailed` event.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentEvent {
    RunStarted {
        session_id: String,
        run_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_run_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent_run_id: Option<String>,
    },
    TurnStarted {
        turn: u32,
    },
    ModelEvent {
        turn: u32,
        event: AssistantMessageEvent,
    },
    ToolCallStarted {
        turn: u32,
        tool_call_id: String,
        name: String,
    },
    ToolCallOutputDelta {
        turn: u32,
        tool_call_id: String,
        name: String,
        stream: ToolOutputStreamKind,
        delta: String,
    },
    ToolCallFinished {
        turn: u32,
        result: ToolResultMessage,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        metadata: Option<Value>,
    },
    SteerApplied {
        turn: u32,
        messages: Vec<Message>,
    },
    ContextCompacted {
        turn: u32,
        stage: CompactionStage,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cut_at: Option<usize>,
        tokens_before: usize,
        tokens_after: usize,
        compaction_level: u32,
        /// `true` when LLM compaction summarization failed/returned empty and fell back to the
        /// deterministic prefix digest.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        summarizer_degraded: bool,
    },
    /// Emitted when an in-flight turn's unpersisted streamed text is discarded (e.g. due to
    /// cancellation or mid-stream steer), allowing UIs/observers to retract tentative output.
    TurnWithdrawn {
        turn: u32,
        reason: String,
        #[serde(default)]
        withdrawn_chars: usize,
    },
    ContextOverflowRetry {
        turn: u32,
        attempt: u32,
        compaction_level: u32,
    },
    /// Emitted when consecutive turns experience a prompt KV-cache shortfall above threshold,
    /// attributed to compaction/recovery, idle TTL expiry, or an unexpected (`Unknown`) drift.
    PromptCacheMiss {
        turn: u32,
        cause: crate::context::PromptCacheMissCause,
        missed_tokens: u64,
        prompt_tokens: u64,
        previous_prompt_tokens: u64,
        cache_read_tokens: u64,
    },
    /// Emitted when prefix-rewriting compaction fires repeatedly within a short sliding window.
    CompactionThrash {
        turn: u32,
        rewrite_turns: Vec<u32>,
    },
    /// Emitted after a user hook rule runs (read-only observation).
    HookExecuted {
        event: crate::hooks::HookEvent,
        scope: crate::hooks::HookScope,
        id: String,
        status: String,
        elapsed_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<String>,
    },
    RunCompleted {
        result: RunResult,
    },
    RunBudgetExceeded {
        reason: BudgetExceededReason,
        result: RunResult,
    },
    RunCancelled {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        partial: Option<AssistantMessage>,
        result: RunResult,
    },
    RunFailed {
        error: EngineError,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        partial: Option<AssistantMessage>,
        result: RunResult,
    },
    /// Forward-compatibility fallback for event variants added by newer `engine@1` producers.
    #[serde(other)]
    Unknown,
}

impl AgentEvent {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::RunCompleted { .. }
                | Self::RunBudgetExceeded { .. }
                | Self::RunCancelled { .. }
                | Self::RunFailed { .. }
        )
    }

    pub fn terminal_result(&self) -> Option<&RunResult> {
        match self {
            Self::RunCompleted { result }
            | Self::RunBudgetExceeded { result, .. }
            | Self::RunCancelled { result, .. }
            | Self::RunFailed { result, .. } => Some(result),
            _ => None,
        }
    }
}

/// Validate that a session message prefix never splits a `ToolCall` from its matching
/// `ToolResult`(s), preserving the invariant required by all LLM adapters across `fork`.
pub fn validate_safe_session_prefix(messages: &[Message]) -> std::result::Result<(), String> {
    let mut pending_ids: Vec<String> = Vec::new();
    for msg in messages {
        match msg {
            Message::ToolResult(tr) => {
                let Some(pos) = pending_ids.iter().position(|id| id == &tr.tool_call_id) else {
                    return Err(format!(
                        "unsafe prefix cut: orphan tool_result `{}` without preceding tool_call",
                        tr.tool_call_id
                    ));
                };
                pending_ids.remove(pos);
            }
            other => {
                if !pending_ids.is_empty() {
                    return Err(format!(
                        "unsafe prefix cut leaves {} dangling tool_call(s) without matching tool_result(s)",
                        pending_ids.len()
                    ));
                }
                if let Message::Assistant(assistant) = other {
                    for block in &assistant.content {
                        if let ContentBlock::ToolCall {
                            id,
                            incomplete: false,
                            ..
                        } = block
                        {
                            pending_ids.push(id.clone());
                        }
                    }
                }
            }
        }
    }
    if !pending_ids.is_empty() {
        return Err(format!(
            "unsafe prefix cut leaves {} dangling tool_call(s) without matching tool_result(s)",
            pending_ids.len()
        ));
    }
    Ok(())
}
