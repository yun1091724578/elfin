//! Pure Tier-0 User Hooks DTOs shared across `elfin-hooks`, `elfin-engine`, `elfin-host`, and
//! `elfin-cli` (`hooks@1`).
//!
//! Strictly zero runtime, filesystem, or `corin-*` dependencies.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Canonical Corin service key for user hooks services (`hooks@1`).
pub const HOOKS_SERVICE_KEY: &str = "hooks@1";

/// Supported Elfin business-lifecycle hook events (Phase 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookEvent {
    SessionStart,
    PreToolUse,
    PostToolUse,
    Stop,
}

impl HookEvent {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SessionStart => "session_start",
            Self::PreToolUse => "pre_tool_use",
            Self::PostToolUse => "post_tool_use",
            Self::Stop => "stop",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::SessionStart => "SessionStart",
            Self::PreToolUse => "PreToolUse",
            Self::PostToolUse => "PostToolUse",
            Self::Stop => "Stop",
        }
    }

    /// Default failure policy per event:
    /// - `PreToolUse` defaults to `FailClosed` (guardrail safety);
    /// - `SessionStart`, `PostToolUse`, `Stop` default to `FailOpen` (automation resilience).
    pub fn default_failure_policy(self) -> HookFailurePolicy {
        match self {
            Self::PreToolUse => HookFailurePolicy::FailClosed,
            Self::SessionStart | Self::PostToolUse | Self::Stop => HookFailurePolicy::FailOpen,
        }
    }
}

/// Behavior when a hook fails unexpectedly (non-zero exit != 2, timeout, spawn error, bad JSON).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookFailurePolicy {
    FailOpen,
    FailClosed,
}

/// Origin scope of a configured hook file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookScope {
    User,
    Project,
}

/// Final aggregated decision returned by `hooks@1::run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookDecision {
    Allow,
    Deny,
    Block,
}

/// Request payload dispatched to `hooks@1::run`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookRunRequest {
    pub event: HookEvent,
    pub session_id: String,
    pub run_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_input: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_output: Option<String>,
    #[serde(default)]
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    #[serde(default)]
    pub stop_hook_active: bool,
}

/// Observation summary of a single executed hook rule (bounded & secret-free).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookExecutionRecord {
    pub event: HookEvent,
    pub scope: HookScope,
    pub id: String,
    pub status: String,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
}

/// Aggregated result returned by `hooks@1::run`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HookRunOutcome {
    pub decision: HookDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_input: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_context: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<HookExecutionRecord>,
}

impl HookRunOutcome {
    pub fn allow() -> Self {
        Self {
            decision: HookDecision::Allow,
            reason: None,
            updated_input: None,
            additional_context: Vec::new(),
            records: Vec::new(),
        }
    }
}

/// Summary of one loaded hook rule returned by `hooks@1::status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookRuleSummary {
    pub event: HookEvent,
    pub scope: HookScope,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matcher: Option<String>,
    pub command_preview: String,
    pub timeout_ms: u64,
    pub failure_policy: HookFailurePolicy,
    pub trusted: bool,
    /// `true` when the hook requests full host environment inheritance (secret-exposure surface).
    #[serde(default)]
    pub inherit_all_env: bool,
    /// Custom environment variable keys configured on the rule (keys only; values are omitted).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_keys: Vec<String>,
}

/// Full status snapshot returned by `hooks@1::status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookStatus {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_sha256: Option<String>,
    pub project_trusted: bool,
    pub rules: Vec<HookRuleSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Response returned by `hooks@1::trust_project` / `hooks@1::revoke_project`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookTrustResult {
    pub trusted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub message: String,
}
