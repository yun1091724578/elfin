use crate::error::{EngineError, EngineResult};
use cordis_agent_ir::{RunRequest, SteerRequest, TurnBudget, MAX_SAFE_TIMEOUT_MS};
use serde::{Deserialize, Serialize};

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
pub const DEFAULT_EVENT_CHANNEL_CAPACITY: usize = 64;
pub const MAX_SESSION_ID_BYTES: usize = 256;

/// Policy applied when admitting a new session at `max_sessions` capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvictionPolicy {
    /// Fail closed with `engine.resource_exhausted` once `max_sessions` is reached.
    #[default]
    Reject,
    /// Evict least-recently-used idle sessions (never active runs) to make room for new sessions.
    LruIdle,
}

/// Configuration schema for [`crate::EnginePlugin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_tool_timeout_ms: Option<u64>,
    /// Bounded grace window (in milliseconds) to wait for cancelled/timed-out in-flight tools to
    /// finish cooperative cleanup before dropping their futures and releasing the session lock
    /// (`0` disables grace waiting).
    pub cancel_grace_ms: u64,
    /// Maximum number of queued steer messages per active session run.
    pub max_steer_queue: usize,
    /// Maximum number of concurrent/stored sessions admitted by this engine instance.
    pub max_sessions: usize,
    /// Admission policy when `max_sessions` is reached (`reject` by default; `lru_idle` evicts
    /// least-recently-used idle sessions).
    pub session_eviction: EvictionPolicy,
    /// Bounded non-terminal event channel capacity between the scoped loop task and consumers.
    pub event_channel_capacity: usize,
    /// When `true`, `EnginePlugin::apply()` fails closed unless either an external `SessionStore`
    /// was injected or Cordis `"session@1"` is mounted (never silently falling back to memory).
    pub require_session_service: bool,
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
            session_eviction: EvictionPolicy::Reject,
            event_channel_capacity: DEFAULT_EVENT_CHANNEL_CAPACITY,
            require_session_service: false,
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
    if cfg.event_channel_capacity == 0 {
        issues.push("event_channel_capacity must be >= 1".to_string());
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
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
