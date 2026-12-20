//! Prompt routing is independent of the tool policy and OS sandbox.
use elfin_ir::{
    PermissionCheckRequest, PermissionMode, PermissionRule, PermissionRuleEffect, PermissionScope,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalPolicy {
    #[default]
    OnRequest,
    Never,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalsReviewer {
    #[default]
    User,
    AutoReview,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    Sandbox,
    Rule,
    Mcp,
    Network,
    Tool,
}

/// Explicit routing is opt-in. Missing routing preserves the existing Auto classifier
/// followed by a human fallback. Explicit auto-review has no human fallback.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ApprovalRouting {
    pub policy: ApprovalPolicy,
    pub reviewer: ApprovalsReviewer,
    pub deny: Vec<ApprovalKind>,
}

impl ApprovalRouting {
    pub fn validate(&self, mode: PermissionMode) -> Result<(), String> {
        if mode == PermissionMode::BypassPermissions {
            return Err("explicit approval settings cannot be combined with bypass".into());
        }
        if self.reviewer == ApprovalsReviewer::AutoReview
            && (self.policy == ApprovalPolicy::Never || mode != PermissionMode::Auto)
        {
            return Err("auto_review requires on-request and permission mode auto".into());
        }
        Ok(())
    }

    /// Only reached after hard/explicit denials and deterministic admission.
    pub(crate) fn rejection(
        &self,
        req: &PermissionCheckRequest,
        rule: bool,
    ) -> Option<&'static str> {
        if self.policy == ApprovalPolicy::Never {
            return Some("approval.policy.never");
        }
        let source = req.annotations.source.as_deref().unwrap_or_default();
        let sandbox = req.sandbox_escalation.is_some();
        let mcp = source.starts_with("mcp:") || req.tool_name.starts_with("mcp__");
        let network = req.annotations.open_world
            || source == "web"
            || matches!(req.tool_name.as_str(), "web_fetch" | "web_search")
            || req
                .sandbox_escalation
                .as_ref()
                .is_some_and(|s| matches!(s.kind, elfin_ir::SandboxBlockedKind::Network));
        for kind in &self.deny {
            match kind {
                ApprovalKind::Sandbox if sandbox => return Some("approval.policy.sandbox"),
                ApprovalKind::Rule if rule => return Some("approval.policy.rule"),
                ApprovalKind::Mcp if mcp => return Some("approval.policy.mcp"),
                ApprovalKind::Network if network => return Some("approval.policy.network"),
                ApprovalKind::Tool if !sandbox => return Some("approval.policy.tool"),
                _ => {}
            }
        }
        None
    }
}

pub fn allows_blanket_session_tool_grant(
    name: &str,
    annotations: &elfin_ir::ToolAnnotations,
) -> bool {
    !matches!(name, "shell" | "proc_start" | "delete_file")
        && !annotations.destructive
        && !annotations.open_world
        && !name.starts_with("mcp__")
        && annotations.source.as_deref().is_none_or(|s| s == "builtin")
}

/// Only offer repeatable, bounded scopes. Do not turn a model-provided interpreter,
/// network destination or wildcard into a reusable session permission.
pub(crate) fn bounded_suggestion(req: &PermissionCheckRequest, rule: &PermissionRule) -> bool {
    if req.tool_name == "web_fetch"
        && req.annotations.source.as_deref() == Some("web")
        && !req.annotations.destructive
    {
        return rule
            .domain_glob
            .as_deref()
            .is_some_and(|origin| origin.contains("://") && !origin.contains(['*', '?']));
    }
    if (req.annotations.open_world || req.annotations.destructive)
        && !matches!(req.tool_name.as_str(), "shell" | "proc_start")
        || req
            .annotations
            .source
            .as_deref()
            .is_some_and(|s| s != "builtin")
        || req.tool_name.contains(['*', '?'])
        || req.tool_name.starts_with("mcp__")
    {
        return false;
    }
    if let Some(prefix) = &rule.command_prefix {
        return matches!(
            prefix.as_str(),
            "cargo test"
                | "cargo check"
                | "cargo fmt"
                | "cargo clippy"
                | "go test"
                | "git status"
                | "git diff"
                | "git log"
        );
    }
    rule.path_glob
        .as_deref()
        .is_some_and(|p| !p.is_empty() && !p.contains(['*', '?', '[', ']']))
}

pub(crate) fn valid_response(
    req: &PermissionCheckRequest,
    resp: &elfin_ir::ApprovalResponse,
    proposed: &[PermissionRule],
    switchable: &[PermissionMode],
    managed: bool,
) -> bool {
    if !resp.approved || req.sandbox_escalation.is_some() {
        return resp.switch_mode.is_none() && resp.granted_rule.is_none();
    }
    if let Some(mode) = resp.switch_mode {
        return resp.granted_rule.is_none() && switchable.contains(&mode);
    }
    let Some(rule) = &resp.granted_rule else {
        return true;
    };
    if req.session_id.trim().is_empty()
        || rule.effect != PermissionRuleEffect::Allow
        || !matches!(rule.scope, PermissionScope::Session | PermissionScope::Once)
        || req.tool_name.contains(['*', '?'])
        || rule.tool_pattern != req.tool_name
    {
        return false;
    }
    let mut normalized = rule.clone();
    normalized.scope = PermissionScope::Session;
    proposed.contains(&normalized)
        || (!managed
            && allows_blanket_session_tool_grant(&req.tool_name, &req.annotations)
            && rule.id == format!("session.tool.{}", req.tool_name)
            && rule.path_glob.is_none()
            && rule.command_prefix.is_none()
            && rule.source_pattern.is_none()
            && rule.domain_glob.is_none())
}
