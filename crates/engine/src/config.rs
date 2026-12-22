use crate::error::{EngineError, EngineResult};
use elfin_ir::{RunRequest, SteerRequest, TurnBudget, MAX_SAFE_TIMEOUT_MS};
use serde::{Deserialize, Serialize};

pub const PROVIDER_SERVICE_KEY: &str = "provider@1";
pub const DEFAULT_MAX_PARALLEL_TOOLS: usize = 8;
pub const DEFAULT_MAX_TOOL_OUTPUT_BYTES: usize = 32 * 1024;
pub const DEFAULT_MAX_TURN_TOOL_OUTPUT_BYTES: usize = 128 * 1024;
pub const DEFAULT_MAX_TOOL_IMAGE_BYTES: usize = 4 * 1024 * 1024;
pub const MIN_MAX_TOOL_OUTPUT_BYTES: usize = 1024;
pub const MIN_MAX_TOOL_IMAGE_BYTES: usize = 1024;
pub const DEFAULT_TOOL_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_CANCEL_GRACE_MS: u64 = 200;
pub const DEFAULT_MAX_STEER_QUEUE: usize = 16;
pub const DEFAULT_MAX_SESSIONS: usize = 1024;
pub const DEFAULT_MAX_CONCURRENT_RUNS: usize = 64;
pub const DEFAULT_STORE_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 64;
pub const MAX_SESSION_ID_BYTES: usize = 256;
pub const DEFAULT_SOFT_BUDGET_WARN_PCT: u8 = 75;
pub const DEFAULT_SOFT_BUDGET_FINAL_PCT: u8 = 90;

/// Policy applied when admitting a new session at `max_sessions` capacity (ephemeral in-memory
/// stores only; persistent stores bound concurrency via `max_concurrent_runs` instead of rejecting
/// or deleting user history on disk).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvictionPolicy {
    /// Fail closed with `engine.resource_exhausted` once `max_sessions` is reached.
    #[default]
    Reject,
    /// Evict least-recently-used idle sessions (never active runs) to make room for new sessions.
    LruIdle,
}

/// Explicit selection of the session storage backend resolved during `EnginePlugin::apply()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionBackendMode {
    /// Use Corin `"session@1"` if mounted at `apply()` time, otherwise fall back to
    /// [`crate::InMemorySessionStore`] (unless `require_session_service` is `true`).
    #[default]
    Auto,
    /// Explicitly stay on [`crate::InMemorySessionStore`] even if `"session@1"` is mounted.
    Memory,
    /// Require Corin `"session@1"` (or an explicitly injected external `SessionStore`), failing
    /// closed at `apply()` if unavailable.
    CorinService,
}

/// Explicit selection of the context projection backend resolved during `EnginePlugin::apply()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextBackendMode {
    /// Use Corin `"context@1"` if mounted at `apply()` time, otherwise fall back to
    /// [`crate::PassThroughContextPolicy`] (unless `require_context_service` is `true`).
    #[default]
    Auto,
    /// Explicitly stay on [`crate::PassThroughContextPolicy`] even if `"context@1"` is mounted.
    Passthrough,
    /// Require Corin `"context@1"`, failing closed at `apply()` if unavailable.
    CorinService,
}

/// Default write-tool approval governance mode assembled by [`crate::EnginePlugin`] when no
/// custom [`crate::ToolPolicy`] was injected via `EnginePlugin::with_tool_policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    /// Require approval for non-`read_only` tools whenever Corin `"approval@1"` is mounted;
    /// allow direct execution when no approval service is mounted (explicit opt-in).
    Auto,
    /// Never require approval for tool calls (even if `"approval@1"` is mounted; explicit dev opt-in).
    AllowAll,
    /// Strictly require approval for all non-`read_only` tools; fails closed if `"approval@1"`
    /// is absent, errors, or denies (default).
    #[default]
    FailClosedWrites,
}

/// Configuration schema for [`crate::EnginePlugin`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EnginePluginConfig {
    /// Default registered model alias passed to `provider@1` when `RunRequest::model` is `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_model: Option<String>,
    /// Default session system prompt applied when neither the session nor `RunRequest` specifies one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_system_prompt: Option<String>,
    /// Default per-run circuit-breaker budget.
    pub default_budget: TurnBudget,
    /// Maximum concurrent tool calls within a single `parallel_safe == true` barrier segment.
    pub max_parallel_tools: usize,
    /// Maximum UTF-8 byte size retained per tool execution output before head+tail truncation.
    pub max_tool_output_bytes: usize,
    /// Maximum combined UTF-8 text byte size retained across all tool outputs in a single turn
    /// (deterministically water-filled across the turn's tool results in model order).
    pub max_turn_tool_output_bytes: usize,
    /// Maximum combined image payload bytes retained per tool execution output before omitting
    /// oversized images with a deterministic placeholder notice.
    pub max_tool_image_bytes: usize,
    /// Default per-tool timeout in milliseconds (`None` disables per-tool timeout unless
    /// overridden by `RunRequest::tool_timeout_ms` or `TurnBudget::max_wall_time_ms`).
    pub default_tool_timeout_ms: Option<u64>,
    /// Bounded grace window (in milliseconds) to wait for cancelled/timed-out in-flight tools to
    /// finish cooperative cleanup before dropping their futures and releasing the session lock
    /// (`0` disables grace waiting).
    pub cancel_grace_ms: u64,
    /// Maximum number of queued steer messages per active session run.
    pub max_steer_queue: usize,
    /// Maximum number of stored sessions admitted by an ephemeral in-memory store.
    pub max_sessions: usize,
    /// Maximum number of simultaneously active agent runs admitted across all sessions.
    pub max_concurrent_runs: usize,
    /// Per-operation timeout in milliseconds for `SessionStore` / `session@1` calls (default: 10s).
    pub store_timeout_ms: u64,
    /// Admission policy when `max_sessions` is reached on ephemeral in-memory stores (`reject` by
    /// default; `lru_idle` evicts least-recently-used idle sessions).
    pub session_eviction: EvictionPolicy,
    /// Explicit session backend selection (`auto` by default; `corin_service` fails closed if
    /// `"session@1"` is absent at `apply()`; `memory` forces in-memory storage).
    pub session_backend: SessionBackendMode,
    /// Bounded non-terminal event channel capacity between the scoped loop task and consumers.
    pub event_channel_capacity: usize,
    /// When `true`, `EnginePlugin::apply()` fails closed unless either an external `SessionStore`
    /// was injected or Corin `"session@1"` is mounted (never silently falling back to memory).
    pub require_session_service: bool,
    /// When `true`, hides all non-`read_only` tools from the model catalog and enforces read-only
    /// execution for every run on this engine (can also be enabled per-run via `RunRequest`).
    pub read_only_mode: bool,
    /// Write-tool approval mode used by the default [`crate::GovernedToolPolicy`]
    /// (`fail_closed_writes` by default: denies non-`read_only` tools unless `"approval@1"`
    /// explicitly approves; `auto` and `allow_all` are explicit opt-ins).
    pub approval_mode: ApprovalMode,
    /// Supply the current top-level user request to permission@1 for an additional
    /// authorization check. Opt-in at boot, never populated from model output.
    pub provide_review_intent: bool,
    /// Explicit context policy backend selection (`auto` by default; `corin_service` fails
    /// closed if `"context@1"` is absent at `apply()`; `passthrough` skips compaction).
    pub context_backend: ContextBackendMode,
    /// When `true`, `EnginePlugin::apply()` fails closed unless either a custom `ContextPolicy`
    /// was injected via `EnginePlugin::with_context_policy` or Corin `"context@1"` is mounted.
    pub require_context_service: bool,
    /// When `true`, injects one-shot `<budget_notice>` wrap-up reminders onto the trailing staged
    /// `ToolResult.context_blocks` (preserving reasoning KV-Cache prefixes) when turn, tool-call,
    /// wall-time, or cost usage crosses `soft_budget_warn_pct` and `soft_budget_final_pct`
    /// (default: `true`; no notices are ever emitted when no budget limits are configured).
    pub enable_soft_budget_notices: bool,
    /// When `true`, injects rate-limited `<convergence_notice>` reminders onto the trailing staged
    /// `ToolResult.context_blocks` when repeated overlapping target re-reads or post-mutation
    /// trailing all-green spinning is detected (default: `true`).
    pub enable_convergence_notices: bool,
    /// When `true` (default), restores bounded MRU active skill bodies from `skills@1` at
    /// `HardCompact` checkpoint boundaries while verifying live trust state.
    pub restore_skills_after_compaction: bool,
    /// First soft-budget threshold percentage (`1..=99`, strictly less than
    /// `soft_budget_final_pct`, default: `75`).
    pub soft_budget_warn_pct: u8,
    /// Final soft-budget threshold percentage (`1..=99`, strictly greater than
    /// `soft_budget_warn_pct`, default: `90`).
    pub soft_budget_final_pct: u8,
    /// Optional directory for spilling oversized tool outputs (`GovernedToolPolicy::with_spill`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spill_dir: Option<String>,
    /// When `true`, attaches the built-in [`crate::CorinEventObserver`] so lifecycle `agent/*`
    /// events are emitted onto Corin `Ctx::emit` (default: `false` so production runs do not
    /// dual-emit every lifecycle event when no bus subscribers are attached).
    pub emit_corin_events: bool,
}

impl Default for EnginePluginConfig {
    fn default() -> Self {
        Self {
            default_model: None,
            default_system_prompt: None,
            default_budget: TurnBudget::default(),
            max_parallel_tools: DEFAULT_MAX_PARALLEL_TOOLS,
            max_tool_output_bytes: DEFAULT_MAX_TOOL_OUTPUT_BYTES,
            max_turn_tool_output_bytes: DEFAULT_MAX_TURN_TOOL_OUTPUT_BYTES,
            max_tool_image_bytes: DEFAULT_MAX_TOOL_IMAGE_BYTES,
            default_tool_timeout_ms: Some(DEFAULT_TOOL_TIMEOUT_MS),
            cancel_grace_ms: DEFAULT_CANCEL_GRACE_MS,
            max_steer_queue: DEFAULT_MAX_STEER_QUEUE,
            max_sessions: DEFAULT_MAX_SESSIONS,
            max_concurrent_runs: DEFAULT_MAX_CONCURRENT_RUNS,
            store_timeout_ms: DEFAULT_STORE_TIMEOUT_MS,
            session_eviction: EvictionPolicy::Reject,
            session_backend: SessionBackendMode::Auto,
            event_channel_capacity: DEFAULT_EVENT_CHANNEL_CAPACITY,
            require_session_service: false,
            read_only_mode: false,
            approval_mode: ApprovalMode::FailClosedWrites,
            provide_review_intent: false,
            context_backend: ContextBackendMode::Auto,
            require_context_service: false,
            enable_soft_budget_notices: true,
            enable_convergence_notices: true,
            restore_skills_after_compaction: true,
            soft_budget_warn_pct: DEFAULT_SOFT_BUDGET_WARN_PCT,
            soft_budget_final_pct: DEFAULT_SOFT_BUDGET_FINAL_PCT,
            spill_dir: None,
            emit_corin_events: false,
        }
    }
}

fn validate_timeout_ms(field: &str, ms: u64) -> std::result::Result<(), String> {
    if ms == 0 {
        return Err(format!("{field} must be >= 1 when set"));
    }
    if ms > MAX_SAFE_TIMEOUT_MS {
        return Err(format!(
            "{field} exceeds maximum supported duration ({MAX_SAFE_TIMEOUT_MS}ms)"
        ));
    }
    Ok(())
}

/// Pure static validation of [`EnginePluginConfig`] (called from `Plugin::validate` and
/// `EngineService::apply_config`).
pub fn validate_config(cfg: &EnginePluginConfig) -> std::result::Result<(), Vec<String>> {
    let mut issues = Vec::new();
    if let Some(model) = &cfg.default_model {
        if model.trim().is_empty() {
            issues.push("default_model must not be empty when set".to_string());
        }
    }
    if let Err(err) = cfg.default_budget.validate() {
        issues.push(format!("default_budget: {err}"));
    }
    if cfg.max_parallel_tools == 0 {
        issues.push("max_parallel_tools must be >= 1".to_string());
    }
    if cfg.max_tool_output_bytes < MIN_MAX_TOOL_OUTPUT_BYTES {
        issues.push(format!(
            "max_tool_output_bytes must be >= {MIN_MAX_TOOL_OUTPUT_BYTES}"
        ));
    }
    if cfg.max_turn_tool_output_bytes < MIN_MAX_TOOL_OUTPUT_BYTES {
        issues.push(format!(
            "max_turn_tool_output_bytes must be >= {MIN_MAX_TOOL_OUTPUT_BYTES}"
        ));
    }
    if cfg.max_tool_image_bytes < MIN_MAX_TOOL_IMAGE_BYTES {
        issues.push(format!(
            "max_tool_image_bytes must be >= {MIN_MAX_TOOL_IMAGE_BYTES}"
        ));
    }
    if let Some(ms) = cfg.default_tool_timeout_ms {
        if let Err(err) = validate_timeout_ms("default_tool_timeout_ms", ms) {
            issues.push(err);
        }
    }
    if cfg.cancel_grace_ms > MAX_SAFE_TIMEOUT_MS {
        issues.push(format!(
            "cancel_grace_ms exceeds maximum supported duration ({MAX_SAFE_TIMEOUT_MS}ms)"
        ));
    }
    if cfg.max_steer_queue == 0 {
        issues.push("max_steer_queue must be >= 1".to_string());
    }
    if cfg.max_sessions == 0 {
        issues.push("max_sessions must be >= 1".to_string());
    }
    if cfg.max_concurrent_runs == 0 {
        issues.push("max_concurrent_runs must be >= 1".to_string());
    }
    if let Err(err) = validate_timeout_ms("store_timeout_ms", cfg.store_timeout_ms) {
        issues.push(err);
    }
    if cfg.session_backend == SessionBackendMode::Memory && cfg.require_session_service {
        issues.push("session_backend=memory contradicts require_session_service=true".to_string());
    }
    if cfg.context_backend == ContextBackendMode::Passthrough && cfg.require_context_service {
        issues.push(
            "context_backend=passthrough contradicts require_context_service=true".to_string(),
        );
    }
    if cfg.event_channel_capacity == 0 {
        issues.push("event_channel_capacity must be >= 1".to_string());
    }
    if !(1..=99).contains(&cfg.soft_budget_warn_pct) {
        issues.push("soft_budget_warn_pct must be between 1 and 99".to_string());
    }
    if !(1..=99).contains(&cfg.soft_budget_final_pct) {
        issues.push("soft_budget_final_pct must be between 1 and 99".to_string());
    }
    if cfg.soft_budget_warn_pct >= cfg.soft_budget_final_pct {
        issues.push("soft_budget_warn_pct must be < soft_budget_final_pct".to_string());
    }
    if let Some(dir) = cfg.spill_dir.as_deref() {
        if dir.trim().is_empty() || dir.contains('\0') {
            issues.push("spill_dir must be non-empty and free of NUL bytes when set".to_string());
        }
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

/// Largest UTF-8 character boundary byte index `<= max_byte`.
pub(crate) fn floor_char_boundary(s: &str, max_byte: usize) -> usize {
    if max_byte >= s.len() {
        return s.len();
    }
    let mut idx = max_byte;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

/// Smallest UTF-8 character boundary byte index `>= min_byte`.
pub(crate) fn ceil_char_boundary(s: &str, min_byte: usize) -> usize {
    if min_byte >= s.len() {
        return s.len();
    }
    let mut idx = min_byte;
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

pub(crate) fn validate_session_id(session_id: &str) -> EngineResult<()> {
    if session_id.trim().is_empty() {
        return Err(EngineError::bad_request("session_id must not be empty"));
    }
    if session_id.len() > MAX_SESSION_ID_BYTES {
        return Err(EngineError::bad_request(format!(
            "session_id exceeds maximum length of {MAX_SESSION_ID_BYTES} bytes"
        )));
    }
    Ok(())
}

pub(crate) fn validate_run_request(req: &RunRequest) -> EngineResult<()> {
    validate_session_id(&req.session_id)?;
    if !req.resume && req.input.is_empty() {
        return Err(EngineError::bad_request(
            "run input must not be empty unless resume is true",
        ));
    }
    if let Some(cid) = &req.client_run_id {
        if cid.trim().is_empty() || cid.len() > MAX_SESSION_ID_BYTES {
            return Err(EngineError::bad_request(
                "client_run_id must be non-empty and <= 256 bytes when set",
            ));
        }
    }
    if let Some(pid) = &req.parent_run_id {
        if pid.trim().is_empty() || pid.len() > MAX_SESSION_ID_BYTES {
            return Err(EngineError::bad_request(
                "parent_run_id must be non-empty and <= 256 bytes when set",
            ));
        }
    }
    if let Some(model) = &req.model {
        if model.trim().is_empty() {
            return Err(EngineError::bad_request(
                "model alias must not be empty when set",
            ));
        }
    }
    if let Some(budget) = req.budget {
        budget.validate().map_err(EngineError::bad_request)?;
    }
    if let Some(ms) = req.tool_timeout_ms {
        validate_timeout_ms("tool_timeout_ms", ms).map_err(EngineError::bad_request)?;
    }
    Ok(())
}

pub(crate) fn validate_steer_request(req: &SteerRequest) -> EngineResult<()> {
    validate_session_id(&req.session_id)?;
    if req.content.is_empty() {
        return Err(EngineError::bad_request("steer content must not be empty"));
    }
    Ok(())
}
