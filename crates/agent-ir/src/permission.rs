//! Pure Tier-0 permission policy DTOs for `"permission@1"` (ADR 0005).

use crate::engine::ToolAnnotations;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Canonical Corin service key for Tier-1 permission policy services (`permission@1`).
pub const PERMISSION_SERVICE_KEY: &str = "permission@1";

/// Runtime permission posture controlling how non-read-only tool calls are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionMode {
    /// Block all non-read-only tool calls unconditionally.
    ReadOnly,
    /// Allow read-only calls; require explicit rule or interactive `approval@1` for writes.
    #[default]
    ApproveWrites,
    /// Allow non-hard-denied calls automatically without interactive prompting.
    AutoApprove,
    /// Evaluate explicit rule table only; unmatched writes prompt via `approval@1` (fail-closed).
    Custom,
}

impl PermissionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::ApproveWrites => "approve_writes",
            Self::AutoApprove => "auto_approve",
            Self::Custom => "custom",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::ApproveWrites => "approve-writes",
            Self::AutoApprove => "auto-approve",
            Self::Custom => "custom",
        }
    }
}

/// Lifetime scope of a granted permission rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionScope {
    Once,
    #[default]
    Session,
    Workspace,
    User,
}

/// Effect of a configured or granted permission rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionRuleEffect {
    Allow,
    Deny,
    Ask,
}

/// Declarative rule matching tool name, optional path glob, or optional shell command prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRule {
    pub id: String,
    pub effect: PermissionRuleEffect,
    #[serde(default)]
    pub scope: PermissionScope,
    /// Exact tool name or `*` wildcard pattern (e.g. `"edit_file"`, `"mcp__*"`, `"*"`).
    pub tool_pattern: String,
    /// Optional normalized path glob matched against `path` / `cwd` arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_glob: Option<String>,
    /// Optional lexical shell command prefix (matched against each compound sub-command).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Wire request sent to `permission@1::evaluate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PermissionCheckRequest {
    pub session_id: String,
    pub run_id: String,
    pub turn: u32,
    pub tool_call_id: String,
    pub tool_name: String,
    pub arguments: Value,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub parallel_safe: bool,
    #[serde(default, flatten)]
    pub annotations: ToolAnnotations,
    #[serde(default)]
    pub consecutive_identical_calls: u32,
}

/// Wire decision returned by `permission@1::evaluate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum PermissionDecision {
    Allow {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<String>,
        /// Single-use, argument-bound token consumed by L2 `PermissionCallInterceptor`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decision_token: Option<String>,
    },
    AllowWithArgs {
        rewritten_args: Value,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        decision_token: Option<String>,
    },
    Deny {
        code: String,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<String>,
    },
}

/// Wire request sent to `permission@1::grant_rule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRuleRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub rule: PermissionRule,
}

/// Wire request sent to `permission@1::clear_session_rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearSessionRulesRequest {
    pub session_id: String,
}

/// Read-only summary returned by `permission@1::list_rules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionRuleSummary {
    pub id: String,
    pub effect: PermissionRuleEffect,
    pub scope: PermissionScope,
    pub tool_pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_glob: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_prefix: Option<String>,
}
