use crate::config::PermissionPluginConfig;
use crate::rules::{
    all_targets_stay_in_workspace, check_hard_deny_with_workspace, is_safe_auto_web_search,
    is_safe_readonly_shell_command_with_workspace, is_workspace_edit_only_with_workspace,
    rule_matches_with_context, suggest_least_privilege_rules,
};
use corin::core::{run_blocking_io, BlockingError, CancelToken, ErrorPayload};
use elfin_ir::{
    PermissionMode, PermissionRule, PermissionRuleEffect, PermissionScope, ToolAnnotations,
};
use serde_json::Value;
pub(crate) fn cancel_payload(msg: &str) -> ErrorPayload {
    ErrorPayload::new(msg)
        .with_code("host_cancel")
        .with_category("cancel")
        .with_certainty("not_executed")
        .with_retry("safe")
}

pub(crate) struct PolicyInput<'a> {
    pub(crate) tool_name: &'a str,
    pub(crate) arguments: &'a Value,
    pub(crate) read_only: bool,
    pub(crate) annotations: &'a ToolAnnotations,
    pub(crate) consecutive_identical_calls: u32,
}

impl PolicyInput<'_> {
    pub(crate) fn requires_confirmation(&self) -> bool {
        self.annotations.destructive
            && (self.read_only
                || self.tool_name.starts_with("mcp__")
                || self
                    .annotations
                    .source
                    .as_deref()
                    .is_some_and(|s| s.starts_with("mcp:")))
    }
}

/// Filesystem-dependent policy facts computed outside `session_rules.lock()` (and off the Tokio
/// worker via `corin::core::run_blocking_io` whenever `workspace_root` is configured).
pub(crate) struct WorkspacePolicyFacts {
    hard_deny: Option<(String, String)>,
    safe_readonly_shell: bool,
    workspace_edit_only: bool,
    targets_stay_in_workspace: bool,
}

fn compute_workspace_policy_facts(
    cfg: &PermissionPluginConfig,
    input: &PolicyInput<'_>,
    has_path_glob_allow_rules: bool,
) -> WorkspacePolicyFacts {
    let ws = cfg.workspace_root.as_deref();
    let hard_deny =
        check_hard_deny_with_workspace(input.tool_name, input.arguments, &cfg.hard_deny_paths, ws);
    // Steps 1–6 of `evaluate_policy` (Hard Deny, Explicit Deny, Explicit Ask, clean local
    // read-only, BypassPermissions, and mandatory confirmation gates) never consult the remaining
    // workspace path checks; short-circuiting here skips redundant `std::fs::canonicalize`
    // syscalls while staying 1-to-1 aligned with the pure policy kernel.
    if hard_deny.is_some()
        || (input.read_only && !input.annotations.open_world && !input.annotations.destructive)
        || cfg.mode == PermissionMode::BypassPermissions
        || input.requires_confirmation()
    {
        return WorkspacePolicyFacts {
            hard_deny,
            safe_readonly_shell: false,
            workspace_edit_only: false,
            targets_stay_in_workspace: false,
        };
    }
    let safe_readonly_shell = cfg.auto_allow_readonly_shell
        && input.tool_name == "shell"
        && is_safe_readonly_shell_command_with_workspace(input.arguments, &cfg.hard_deny_paths, ws);
    let workspace_edit_only = matches!(input.tool_name, "edit_file" | "write_file" | "apply_patch")
        && is_workspace_edit_only_with_workspace(
            input.tool_name,
            input.arguments,
            input.annotations,
            ws,
        );
    let targets_stay_in_workspace = has_path_glob_allow_rules
        && all_targets_stay_in_workspace(input.tool_name, input.arguments, ws);
    WorkspacePolicyFacts {
        hard_deny,
        safe_readonly_shell,
        workspace_edit_only,
        targets_stay_in_workspace,
    }
}

pub(crate) async fn resolve_workspace_policy_facts(
    cfg: &PermissionPluginConfig,
    input: &PolicyInput<'_>,
    has_path_glob_allow_rules: bool,
    cancel: &CancelToken,
) -> std::result::Result<WorkspacePolicyFacts, Box<ErrorPayload>> {
    if cfg.workspace_root.is_none() {
        return Ok(compute_workspace_policy_facts(
            cfg,
            input,
            has_path_glob_allow_rules,
        ));
    }
    let (cfg_o, tool_o, args_o, ann_o, ro, consec) = (
        cfg.clone(),
        input.tool_name.to_string(),
        input.arguments.clone(),
        input.annotations.clone(),
        input.read_only,
        input.consecutive_identical_calls,
    );
    match run_blocking_io(cancel.clone(), move |_| {
        let owned_input = PolicyInput {
            tool_name: &tool_o,
            arguments: &args_o,
            read_only: ro,
            annotations: &ann_o,
            consecutive_identical_calls: consec,
        };
        compute_workspace_policy_facts(&cfg_o, &owned_input, has_path_glob_allow_rules)
    })
    .await
    {
        Ok(facts) => Ok(facts),
        Err(BlockingError::CancelledBeforeStart(_) | BlockingError::CancelledInFlight(_)) => {
            Err(Box::new(cancel_payload("permission evaluation cancelled")))
        }
        Err(BlockingError::Failed(msg)) => Ok(WorkspacePolicyFacts {
            hard_deny: Some((
                "hard_deny.fs_check_error".to_string(),
                format!("workspace path verification failed (fail-closed): {msg}"),
            )),
            safe_readonly_shell: false,
            workspace_edit_only: false,
            targets_stay_in_workspace: false,
        }),
    }
}

pub(crate) enum PolicyVerdict {
    Allow {
        rule_id: String,
        consume_once_rule: Option<String>,
    },
    Deny {
        code: &'static str,
        reason: String,
        rule_id: String,
    },
    NeedsApproval {
        explicit_rule: bool,
        suggested_rules: Vec<PermissionRule>,
        risk_reason: Option<String>,
    },
    NeedsAutoClassify {
        suggested_rules: Vec<PermissionRule>,
    },
}

/// Single pure policy kernel shared by `permission@1::evaluate` and L2 `evaluate_non_interactive`
/// so both enforcement layers obey identical precedence with zero drift and zero blocking I/O
/// while holding `session_rules.lock()`.
pub(crate) fn evaluate_policy(
    cfg: &PermissionPluginConfig,
    session_rules: &[PermissionRule],
    input: &PolicyInput<'_>,
    facts: &WorkspacePolicyFacts,
) -> PolicyVerdict {
    // 1. Hard Deny (non-bypassable by ANY mode, including `bypass_permissions` and session rules).
    if let Some((rule_id, reason)) = &facts.hard_deny {
        return PolicyVerdict::Deny {
            code: "permission.hard_deny",
            reason: reason.clone(),
            rule_id: rule_id.clone(),
        };
    }

    // 2. Explicit Deny rules always take precedence over Allow rules & modes.
    for rule in session_rules.iter().chain(cfg.rules.iter()) {
        if rule.effect == PermissionRuleEffect::Deny
            && rule_matches_with_context(rule, input.tool_name, input.arguments, input.annotations)
        {
            let reason = rule
                .reason
                .clone()
                .unwrap_or_else(|| format!("denied by permission rule `{}`", rule.id));
            return PolicyVerdict::Deny {
                code: "permission.rule_denied",
                reason,
                rule_id: rule.id.clone(),
            };
        }
    }

    // 3. Explicit Ask rules take precedence over mode postures (`readonly_shell`, `auto`,
    //    `accept_edits`, `bypass_permissions`) and `Allow` rules, guaranteeing
    //    `Deny > Ask > Mode / Allow`.
    for rule in session_rules.iter().chain(cfg.rules.iter()) {
        if rule.effect == PermissionRuleEffect::Ask
            && rule_matches_with_context(rule, input.tool_name, input.arguments, input.annotations)
        {
            return PolicyVerdict::NeedsApproval {
                explicit_rule: true,
                suggested_rules: Vec::new(),
                risk_reason: Some(
                    rule.reason
                        .clone()
                        .unwrap_or_else(|| "Explicit rule requires review".into()),
                ),
            };
        }
    }

    // 4. Built-in local read-only tools are allowed (after Hard Deny, explicit Deny, and explicit
    //    Ask checks). Open-world network tools (`annotations.open_world == true`, e.g. `web_search`
    //    / `web_fetch`) and conflicting destructive annotations never fast-path here.
    if input.read_only && !input.annotations.open_world && !input.annotations.destructive {
        return PolicyVerdict::Allow {
            rule_id: "builtin.read_only".to_string(),
            consume_once_rule: None,
        };
    }

    // 5. BypassPermissions mode skips all interactive prompts and LLM classification (including
    //    destructive MCP tools and conflicting annotations) while still enforcing Hard Deny,
    //    explicit Deny, and explicit Ask rules above.
    if cfg.mode == PermissionMode::BypassPermissions {
        return PolicyVerdict::Allow {
            rule_id: "mode.bypass_permissions".to_string(),
            consume_once_rule: None,
        };
    }

    // 6. Outside BypassPermissions, a conflicting read-only hint or destructive MCP tool cannot
    //    authorize itself via L0 fast-paths, static/session Allow rules, or classifier admission.
    //    Auto still consults the classifier for a hard rejection, never for admission here.
    if input.requires_confirmation() {
        return match cfg.mode {
            PermissionMode::Auto => PolicyVerdict::NeedsAutoClassify {
                suggested_rules: Vec::new(),
            },
            PermissionMode::AcceptEdits => PolicyVerdict::NeedsApproval {
                explicit_rule: false,
                suggested_rules: Vec::new(),
                risk_reason: Some("Destructive or conflicting tool annotations".into()),
            },
            PermissionMode::BypassPermissions => PolicyVerdict::Allow {
                rule_id: "mode.bypass_permissions".to_string(),
                consume_once_rule: None,
            },
        };
    }

    // 5. Doom-loop circuit breaker: repeated identical mutating calls force interactive review
    //    even under `auto` or `accept_edits`.
    if cfg.doom_loop_threshold > 0 && input.consecutive_identical_calls >= cfg.doom_loop_threshold {
        return PolicyVerdict::NeedsApproval {
            explicit_rule: false,
            suggested_rules: Vec::new(),
            risk_reason: Some(format!(
                "tool `{}` repeated {} identical times (doom-loop threshold {})",
                input.tool_name, input.consecutive_identical_calls, cfg.doom_loop_threshold
            )),
        };
    }

    // 7. Verified direct-`argv` inert probes (zero OS shell interpreter) are auto-allowed
    //    at L0 (0ms, 0 tokens). Arbitrary string shell commands never qualify for L0.
    if facts.safe_readonly_shell {
        return PolicyVerdict::Allow {
            rule_id: "builtin.readonly_shell".to_string(),
            consume_once_rule: None,
        };
    }

    // 8. Non-destructive builtin workspace file edits (`edit_file`, `write_file`, `apply_patch`
    //    without deletions/moves or build/CI trigger files) are auto-allowed at L0.
    if facts.workspace_edit_only {
        return PolicyVerdict::Allow {
            rule_id: match cfg.mode {
                PermissionMode::Auto => "mode.auto.workspace_edit".to_string(),
                PermissionMode::AcceptEdits => "mode.accept_edits".to_string(),
                PermissionMode::BypassPermissions => "mode.bypass_permissions".to_string(),
            },
            consume_once_rule: None,
        };
    }

    // 8b. In `Auto` mode only, short single-line secret-free built-in `web_search` queries
    //     fast-path at L0 (0ms, 0 tokens). `AcceptEdits` still escalates to `approval@1`, and
    //     any suspicious/long/multiline query or `web_fetch` URL still escalates to L1.
    if cfg.mode == PermissionMode::Auto
        && is_safe_auto_web_search(input.tool_name, input.arguments, input.annotations)
    {
        return PolicyVerdict::Allow {
            rule_id: "mode.auto.safe_web_search".to_string(),
            consume_once_rule: None,
        };
    }

    // 9. Matching session / static Allow rules.
    for rule in session_rules.iter().chain(cfg.rules.iter()) {
        if rule.effect == PermissionRuleEffect::Allow
            && (rule.path_glob.is_none() || facts.targets_stay_in_workspace)
            && rule_matches_with_context(rule, input.tool_name, input.arguments, input.annotations)
        {
            let consume_once_rule = (rule.scope == PermissionScope::Once).then(|| rule.id.clone());
            return PolicyVerdict::Allow {
                rule_id: rule.id.clone(),
                consume_once_rule,
            };
        }
    }

    let suggested_rules =
        suggest_least_privilege_rules(input.tool_name, input.arguments, input.annotations);
    match cfg.mode {
        PermissionMode::Auto => PolicyVerdict::NeedsAutoClassify { suggested_rules },
        PermissionMode::AcceptEdits => PolicyVerdict::NeedsApproval {
            explicit_rule: false,
            suggested_rules,
            risk_reason: None,
        },
        PermissionMode::BypassPermissions => PolicyVerdict::Allow {
            rule_id: "mode.bypass_permissions".to_string(),
            consume_once_rule: None,
        },
    }
}
