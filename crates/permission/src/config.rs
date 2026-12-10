//! Configuration, schema, and Corin `volatile_paths` handling for `elfin-permission`.

use elfin_ir::{PermissionMode, PermissionRule};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Hot-reloadable fields supported by [`crate::PermissionPlugin::apply_volatile`].
pub const PERMISSION_VOLATILE_PATHS: &[&str] = &["mode"];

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
}

impl Default for PermissionPluginConfig {
    fn default() -> Self {
        Self {
            mode: PermissionMode::ApproveWrites,
            workspace_root: None,
            rules: Vec::new(),
            hard_deny_paths: Vec::new(),
            audit_jsonl_path: None,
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
                "enum": ["read_only", "approve_writes", "auto_approve", "custom"]
            },
            "workspace_root": { "type": ["string", "null"] },
            "rules": { "type": "array" },
            "hard_deny_paths": {
                "type": "array",
                "items": { "type": "string" }
            },
            "audit_jsonl_path": { "type": ["string", "null"] }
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
            other => {
                return Err(format!("unknown volatile permission config path `{other}`").into());
            }
        }
    }
    Ok(())
}
