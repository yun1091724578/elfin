//! Configuration, schema, and Corin `volatile_paths` handling for `elfin-permission`.

use elfin_ir::{PermissionMode, PermissionRule, PermissionScope};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Hot-reloadable fields supported by `PermissionPlugin` via [`corin::core::Plugin::apply_volatile`].
pub const PERMISSION_VOLATILE_PATHS: &[&str] = &[
    "mode",
    "auto_allow_readonly_shell",
    "doom_loop_threshold",
    "classifier_model",
    "classifier_timeout_ms",
];

fn default_true() -> bool {
    true
}

fn default_doom_loop_threshold() -> u32 {
    4
}

fn default_classifier_timeout_ms() -> u64 {
    15_000
}

/// Configuration for [`crate::PermissionPlugin`] / [`crate::PermissionService`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PermissionPluginConfig {
    pub mode: PermissionMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<String>,
    #[serde(default)]
    pub rules: Vec<PermissionRule>,
    /// Additional sensitive path globs denied unconditionally (merged with built-in hard denies).
    #[serde(default)]
    pub hard_deny_paths: Vec<String>,
    /// Optional append-only JSONL audit log path (written off the Tokio executor via `run_blocking_io`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_jsonl_path: Option<String>,
    /// When `true` (default), direct `argv` read-only commands (`git status`, `git diff`,
    /// `cargo fmt --check`, `rg`, `ls`, etc. with zero OS shell interpreter) are auto-allowed at
    /// L0 (0ms, 0 tokens). String shell commands always escalate past L0.
    #[serde(default = "default_true")]
    pub auto_allow_readonly_shell: bool,
    /// Consecutive identical non-read-only tool calls at or above which `permission@1` forces
    /// interactive confirmation to break doom loops in `auto` / `accept_edits` modes. `0` disables.
    #[serde(default = "default_doom_loop_threshold")]
    pub doom_loop_threshold: u32,
    /// Optional model alias for the Auto Mode L1 semantic risk classifier (`None` = use the
    /// active default model on `provider@1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classifier_model: Option<String>,
    /// Hard wall-clock timeout in milliseconds for each Auto Mode L1 classifier call (default 15000ms).
    #[serde(default = "default_classifier_timeout_ms")]
    pub classifier_timeout_ms: u64,
}

impl Default for PermissionPluginConfig {
    fn default() -> Self {
        Self {
            mode: PermissionMode::Auto,
            workspace_root: None,
            rules: Vec::new(),
            hard_deny_paths: Vec::new(),
            audit_jsonl_path: None,
            auto_allow_readonly_shell: true,
            doom_loop_threshold: default_doom_loop_threshold(),
            classifier_model: None,
            classifier_timeout_ms: default_classifier_timeout_ms(),
        }
    }
}

pub fn validate_config(cfg: &PermissionPluginConfig) -> Result<(), Vec<String>> {
    let mut issues = Vec::new();
    for rule in &cfg.rules {
        if rule.id.trim().is_empty() {
            issues.push("permission rule `id` must not be empty".to_string());
        }
        if rule.tool_pattern.trim().is_empty() {
            issues.push(format!(
                "permission rule `{}` `tool_pattern` must not be empty",
                rule.id
            ));
        }
        // Static rules apply to every session. Single-use (`once`) and per-session (`session`)
        // grants need a session owner and are only accepted via `permission@1::grant_rule` with a
        // `session_id`, where they are stored and consumed in that session's scope.
        if matches!(rule.scope, PermissionScope::Once | PermissionScope::Session) {
            issues.push(format!(
                "permission rule `{}` uses session-owned scope `{:?}`; static rules must use `workspace` or `user` scope",
                rule.id, rule.scope
            ));
        }
    }
    if let Some(path) = cfg.audit_jsonl_path.as_deref() {
        if path.trim().is_empty() {
            issues.push("audit_jsonl_path must not be empty when specified".to_string());
        }
    }
    if issues.is_empty() {
        Ok(())
    } else {
        Err(issues)
    }
}

pub fn permission_config_schema() -> String {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "PermissionPluginConfig",
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "mode": {
                "type": "string",
                "enum": ["auto", "accept_edits", "bypass_permissions"]
            },
            "workspace_root": { "type": ["string", "null"] },
            "rules": { "type": "array" },
            "hard_deny_paths": {
                "type": "array",
                "items": { "type": "string" }
            },
            "audit_jsonl_path": { "type": ["string", "null"] },
            "auto_allow_readonly_shell": { "type": "boolean" },
            "doom_loop_threshold": { "type": "integer", "minimum": 0 },
            "classifier_model": { "type": ["string", "null"] },
            "classifier_timeout_ms": { "type": "integer", "minimum": 500 }
        }
    })
    .to_string()
}

pub(crate) fn apply_volatile_permission_config(
    cfg: &mut PermissionPluginConfig,
    values: &[(String, corin::core::Config)],
) -> corin::core::Result<()> {
    for (path, val) in values {
        match path.as_str() {
            "mode" => {
                cfg.mode = serde_json::from_value(val.clone())
                    .map_err(|e| format!("invalid volatile permission mode: {e}"))?;
            }
            "auto_allow_readonly_shell" => {
                cfg.auto_allow_readonly_shell = serde_json::from_value(val.clone())
                    .map_err(|e| format!("invalid volatile auto_allow_readonly_shell: {e}"))?;
            }
            "doom_loop_threshold" => {
                cfg.doom_loop_threshold = serde_json::from_value(val.clone())
                    .map_err(|e| format!("invalid volatile doom_loop_threshold: {e}"))?;
            }
            "classifier_model" => {
                cfg.classifier_model = serde_json::from_value(val.clone())
                    .map_err(|e| format!("invalid volatile classifier_model: {e}"))?;
            }
            "classifier_timeout_ms" => {
                cfg.classifier_timeout_ms = serde_json::from_value(val.clone())
                    .map_err(|e| format!("invalid volatile classifier_timeout_ms: {e}"))?;
            }
            other => {
                return Err(format!("unknown volatile permission config path `{other}`").into());
            }
        }
    }
    Ok(())
}
