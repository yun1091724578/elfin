//! Tier-1 Corin `"permission@1"` service with LRU session rules, single-use decision tokens,
//! fail-closed `approval@1` delegation, and optional non-blocking audit JSONL logging.

use crate::classifier::{classify_tool_call, AutoClassifierCache, ClassifierVerdict};
use crate::config::{validate_config, PermissionPluginConfig};
use crate::rules::{
    check_hard_deny, is_safe_readonly_shell_command, is_workspace_edit_only,
    rule_matches_with_context, suggest_least_privilege_rules,
};
use crate::store::{DecisionTokenStore, SessionRuleStore};
use corin::core::sync::{Mutex, RwLock};
use corin::core::{CallOptions, CancelToken, Ctx, ErrorPayload};
use corin::CallContext;
use elfin_contracts::{ApprovalContractClient, PermissionContract};
use elfin_ir::{
    ApprovalRequest, ClearSessionRulesRequest, GrantRuleRequest, PermissionCheckRequest,
    PermissionDecision, PermissionMode, PermissionRule, PermissionRuleEffect,
    PermissionRuleSummary, PermissionScope, ToolAnnotations, APPROVAL_SERVICE_KEY,
};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) type AuditSender = Arc<Mutex<Option<tokio::sync::mpsc::Sender<String>>>>;

/// Generation-tracked handle to the currently active [`PermissionService`] mounted by
/// [`crate::PermissionPlugin`].
///
/// Updates atomically on Fiber `apply` and clears on Fiber `effect` disposal so host-level
/// [`crate::PermissionCallInterceptor`] always verifies tokens against the active generation and
/// fails closed whenever `permission@1` is unmounted.
#[derive(Clone, Default)]
pub struct PermissionServiceHandle {
    inner: Arc<RwLock<Option<Arc<PermissionService>>>>,
}

impl PermissionServiceHandle {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn static_service(service: Arc<PermissionService>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Some(service))),
        }
    }

    pub fn current(&self) -> Option<Arc<PermissionService>> {
        self.inner.read().clone()
    }

    pub(crate) fn set(&self, service: Arc<PermissionService>) {
        *self.inner.write() = Some(service);
    }

    pub(crate) fn clear_if_same(&self, service: &Arc<PermissionService>) {
        let mut guard = self.inner.write();
        if guard.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, service)) {
            *guard = None;
        }
    }
}

struct PolicyInput<'a> {
    tool_name: &'a str,
    arguments: &'a Value,
    read_only: bool,
    annotations: &'a ToolAnnotations,
    consecutive_identical_calls: u32,
}

enum PolicyVerdict {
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
        suggested_rules: Vec<PermissionRule>,
        risk_reason: Option<String>,
    },
    NeedsAutoClassify {
        suggested_rules: Vec<PermissionRule>,
    },
}

/// Single pure policy kernel shared by `permission@1::evaluate` and L2 `evaluate_non_interactive`
/// so both enforcement layers obey identical precedence with zero drift.
fn evaluate_policy(
    cfg: &PermissionPluginConfig,
    session_rules: &[PermissionRule],
    input: &PolicyInput<'_>,
) -> PolicyVerdict {
    // 1. Hard Deny (non-bypassable by ANY mode, including `bypass_permissions` and session rules).
    if let Some((rule_id, reason)) =
        check_hard_deny(input.tool_name, input.arguments, &cfg.hard_deny_paths)
    {
        return PolicyVerdict::Deny {
            code: "permission.hard_deny",
            reason,
            rule_id,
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

    // 3. Built-in read-only tools are allowed (after Hard Deny & explicit Deny checks).
    let direct = input.tool_name == "shell" && input.arguments.get("argv").is_some();
    if input.read_only && !direct {
        return PolicyVerdict::Allow {
            rule_id: "builtin.read_only".to_string(),
            consume_once_rule: None,
        };
    }

    // 4. BypassPermissions mode skips all interactive prompts and LLM classification while still
    //    enforcing Step 1 Hard Deny (catastrophic system destruction) and Step 2 explicit Deny.
    if cfg.mode == PermissionMode::BypassPermissions {
        return PolicyVerdict::Allow {
            rule_id: "mode.bypass_permissions".to_string(),
            consume_once_rule: None,
        };
    }

    // Shell-string allow rules and classifiers cannot authorize a literal argv.
    if direct {
        return PolicyVerdict::NeedsApproval {
            suggested_rules: Vec::new(),
            risk_reason: Some("Direct process execution with literal arguments".into()),
        };
    }

    // 5. Doom-loop circuit breaker: repeated identical mutating calls force interactive review
    //    even under `auto` or `accept_edits`.
    if cfg.doom_loop_threshold > 0 && input.consecutive_identical_calls >= cfg.doom_loop_threshold {
        return PolicyVerdict::NeedsApproval {
            suggested_rules: Vec::new(),
            risk_reason: Some(format!(
                "tool `{}` repeated {} identical times (doom-loop threshold {})",
                input.tool_name, input.consecutive_identical_calls, cfg.doom_loop_threshold
            )),
        };
    }

    // 6. Explicit Ask rules take precedence over mode postures (`readonly_shell`, `auto`,
    //    `accept_edits`) and `Allow` rules, guaranteeing `Deny > Ask > Mode / Allow`.
    for rule in session_rules.iter().chain(cfg.rules.iter()) {
        if rule.effect == PermissionRuleEffect::Ask
            && rule_matches_with_context(rule, input.tool_name, input.arguments, input.annotations)
        {
            return PolicyVerdict::NeedsApproval {
                suggested_rules: suggest_least_privilege_rules(
                    input.tool_name,
                    input.arguments,
                    input.annotations,
                ),
                risk_reason: rule.reason.clone(),
            };
        }
    }

    // 7. Verified read-only shell commands (including `&&` / `||` / `|` compound read-only chains)
    //    are auto-allowed at L0 (0ms, 0 tokens).
    if cfg.auto_allow_readonly_shell
        && input.tool_name == "shell"
        && is_safe_readonly_shell_command(input.arguments, &cfg.hard_deny_paths)
    {
        return PolicyVerdict::Allow {
            rule_id: "builtin.readonly_shell".to_string(),
            consume_once_rule: None,
        };
    }

    // 8. Non-destructive builtin workspace file edits (`edit_file`, `write_file`, `apply_patch`
    //    without deletions) are auto-allowed at L0 in both `auto` and `accept_edits` modes.
    if is_workspace_edit_only(input.tool_name, input.arguments, input.annotations) {
        return PolicyVerdict::Allow {
            rule_id: match cfg.mode {
                PermissionMode::Auto => "mode.auto.workspace_edit".to_string(),
                PermissionMode::AcceptEdits => "mode.accept_edits".to_string(),
                PermissionMode::BypassPermissions => "mode.bypass_permissions".to_string(),
            },
            consume_once_rule: None,
        };
    }

    // 9. Matching session / static Allow rules.
    for rule in session_rules.iter().chain(cfg.rules.iter()) {
        if rule.effect == PermissionRuleEffect::Allow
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
            suggested_rules,
            risk_reason: None,
        },
        PermissionMode::BypassPermissions => PolicyVerdict::Allow {
            rule_id: "mode.bypass_permissions".to_string(),
            consume_once_rule: None,
        },
    }
}

/// Tier-1 `"permission@1"` service owning permission mode state, L0 deterministic guardrails,
/// L1 Auto Mode LLM risk classification, session rules, and fail-closed `approval@1` delegation.
pub struct PermissionService {
    config: RwLock<PermissionPluginConfig>,
    session_rules: Mutex<SessionRuleStore>,
    classifier_cache: Mutex<AutoClassifierCache>,
    tokens: DecisionTokenStore,
    plugin_ctx: Ctx,
    audit_tx: Option<AuditSender>,
    audit_dropped: AtomicU64,
}

impl PermissionService {
    pub(crate) fn new(
        config: PermissionPluginConfig,
        plugin_ctx: Ctx,
        audit_tx: Option<AuditSender>,
    ) -> Self {
        Self {
            config: RwLock::new(config),
            session_rules: Mutex::new(SessionRuleStore::new()),
            classifier_cache: Mutex::new(AutoClassifierCache::default()),
            tokens: DecisionTokenStore::new(),
            plugin_ctx,
            audit_tx,
            audit_dropped: AtomicU64::new(0),
        }
    }

    pub fn config(&self) -> PermissionPluginConfig {
        self.config.read().clone()
    }

    pub fn mode(&self) -> PermissionMode {
        self.config.read().mode
    }

    pub fn set_mode(&self, next: PermissionMode) -> PermissionMode {
        let mut guard = self.config.write();
        guard.mode = next;
        next
    }

    pub fn cycle_mode(&self) -> PermissionMode {
        let mut guard = self.config.write();
        let next = guard.mode.next_in_cycle();
        guard.mode = next;
        next
    }

    pub fn update_config(
        &self,
        f: impl FnOnce(&mut PermissionPluginConfig) -> corin::core::Result<()>,
    ) -> corin::core::Result<()> {
        let mut guard = self.config.write();
        let mut candidate = guard.clone();
        f(&mut candidate)?;
        if let Err(issues) = validate_config(&candidate) {
            return Err(format!(
                "invalid elfin-permission config update: {}",
                issues.join("; ")
            )
            .into());
        }
        *guard = candidate;
        Ok(())
    }

    /// Verify and consume a single-use decision token issued by `evaluate()`.
    pub(crate) fn consume_decision_token(
        &self,
        token: &str,
        session_id: Option<&str>,
        tool_name: &str,
        args: &Value,
    ) -> bool {
        self.tokens.consume(token, session_id, tool_name, args)
    }

    /// Non-interactive policy check used by L2 [`crate::PermissionCallInterceptor`] when a
    /// `tools@1` call arrives without a single-use decision token (or to enforce Hard Deny even
    /// when a token is present).
    pub(crate) fn check_hard_deny_only(
        &self,
        tool_name: &str,
        args: &Value,
    ) -> Option<(String, String)> {
        let cfg = self.config.read();
        check_hard_deny(tool_name, args, &cfg.hard_deny_paths)
    }

    /// Non-interactive fallback policy check for L2 enforcement when no decision token was
    /// presented (never triggers interactive `approval@1` to prevent double prompts).
    pub(crate) fn evaluate_non_interactive(
        &self,
        session_id: Option<&str>,
        tool_name: &str,
        args: &Value,
    ) -> Result<(), (String, String)> {
        let cfg = self.config.read().clone();
        let default_annotations = ToolAnnotations::default();
        let input = PolicyInput {
            tool_name,
            arguments: args,
            read_only: false,
            annotations: &default_annotations,
            consecutive_identical_calls: 0,
        };
        match self.evaluate_and_consume(&cfg, session_id, &input) {
            PolicyVerdict::Allow { .. } => Ok(()),
            PolicyVerdict::Deny { code, reason, .. } => Err((code.to_string(), reason)),
            PolicyVerdict::NeedsApproval { .. } | PolicyVerdict::NeedsAutoClassify { .. } => Err((
                "permission.missing_decision_token".to_string(),
                format!(
                    "tool `{tool_name}` requires permission@1::evaluate approval before tools@1 execution (fail-closed)"
                ),
            )),
        }
    }

    /// Evaluate the policy kernel against a session's rules and, for a matching `Once` rule,
    /// consume it **under the same lock**. Concurrent evaluations can therefore never both be
    /// authorized by one single-use grant: an `Allow` that relies on a `Once` rule is only returned
    /// when this call actually removed that rule.
    fn evaluate_and_consume(
        &self,
        cfg: &PermissionPluginConfig,
        session_id: Option<&str>,
        input: &PolicyInput<'_>,
    ) -> PolicyVerdict {
        let mut store = self.session_rules.lock();
        let session_rules = session_id
            .map(|sid| store.rules_for(sid))
            .unwrap_or_default();
        let verdict = evaluate_policy(cfg, &session_rules, input);
        if let PolicyVerdict::Allow {
            consume_once_rule: Some(rid),
            ..
        } = &verdict
        {
            let consumed = session_id.is_some_and(|sid| store.consume_rule(sid, rid));
            if !consumed {
                return PolicyVerdict::NeedsApproval {
                    suggested_rules: Vec::new(),
                    risk_reason: Some(format!(
                        "single-use permission rule `{rid}` could not be consumed (fail-closed)"
                    )),
                };
            }
        }
        verdict
    }

    fn emit_audit(
        &self,
        session_id: &str,
        tool_name: &str,
        decision: &str,
        rule_id: Option<&str>,
        correlation_id: Option<&str>,
    ) {
        let Some(tx_slot) = &self.audit_tx else {
            return;
        };
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let line = json!({
            "ts_ms": ts_ms,
            "session_id": session_id,
            "tool_name": tool_name,
            "decision": decision,
            "rule_id": rule_id,
            "correlation_id": correlation_id,
        });
        if let Ok(raw) = serde_json::to_string(&line) {
            let guard = tx_slot.lock();
            if let Some(tx) = guard.as_ref() {
                if tx.try_send(raw).is_err() {
                    self.audit_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    async fn evaluate_inner(
        &self,
        cancel: CancelToken,
        correlation_id: Option<&str>,
        req: PermissionCheckRequest,
    ) -> std::result::Result<PermissionDecision, Box<ErrorPayload>> {
        if cancel.is_cancelled() {
            return Err(Box::new(cancel_payload("permission evaluation cancelled")));
        }
        let cfg = self.config.read().clone();
        let input = PolicyInput {
            tool_name: &req.tool_name,
            arguments: &req.arguments,
            read_only: req.read_only,
            annotations: &req.annotations,
            consecutive_identical_calls: req.consecutive_identical_calls,
        };
        let (suggested_rules, risk_reason) =
            match self.evaluate_and_consume(&cfg, Some(&req.session_id), &input) {
                PolicyVerdict::Allow { rule_id, .. } => {
                    let tok = self.tokens.issue(
                        Some(req.session_id.clone()),
                        &req.tool_name,
                        &req.arguments,
                    );
                    self.emit_audit(
                        &req.session_id,
                        &req.tool_name,
                        "allow",
                        Some(&rule_id),
                        correlation_id,
                    );
                    return Ok(PermissionDecision::Allow {
                        rule_id: Some(rule_id),
                        decision_token: Some(tok),
                    });
                }
                PolicyVerdict::Deny {
                    code,
                    reason,
                    rule_id,
                } => {
                    self.emit_audit(
                        &req.session_id,
                        &req.tool_name,
                        "deny",
                        Some(&rule_id),
                        correlation_id,
                    );
                    return Ok(PermissionDecision::Deny {
                        code: code.to_string(),
                        reason,
                        rule_id: Some(rule_id),
                    });
                }
                PolicyVerdict::NeedsApproval {
                    suggested_rules,
                    risk_reason,
                } => (suggested_rules, risk_reason),
                PolicyVerdict::NeedsAutoClassify { suggested_rules } => {
                    // L1 Auto Mode: check session classifier cache first (0ms), then ask provider@1.
                    let cache_key = AutoClassifierCache::cache_key(
                        &req.session_id,
                        &req.tool_name,
                        &req.arguments,
                    );
                    if self.classifier_cache.lock().get(&cache_key).is_some() {
                        let tok = self.tokens.issue(
                            Some(req.session_id.clone()),
                            &req.tool_name,
                            &req.arguments,
                        );
                        self.emit_audit(
                            &req.session_id,
                            &req.tool_name,
                            "allow",
                            Some("auto.classifier.cached"),
                            correlation_id,
                        );
                        return Ok(PermissionDecision::Allow {
                            rule_id: Some("auto.classifier.cached".to_string()),
                            decision_token: Some(tok),
                        });
                    }
                    match classify_tool_call(&self.plugin_ctx, &cfg, &req, &cancel, correlation_id)
                        .await
                    {
                        ClassifierVerdict::Safe { reason } => {
                            self.classifier_cache.lock().insert(cache_key, reason);
                            let tok = self.tokens.issue(
                                Some(req.session_id.clone()),
                                &req.tool_name,
                                &req.arguments,
                            );
                            self.emit_audit(
                                &req.session_id,
                                &req.tool_name,
                                "allow",
                                Some("auto.classifier.safe"),
                                correlation_id,
                            );
                            return Ok(PermissionDecision::Allow {
                                rule_id: Some("auto.classifier.safe".to_string()),
                                decision_token: Some(tok),
                            });
                        }
                        ClassifierVerdict::Deny { reason } => {
                            self.emit_audit(
                                &req.session_id,
                                &req.tool_name,
                                "deny",
                                Some("auto.classifier.deny"),
                                correlation_id,
                            );
                            return Ok(PermissionDecision::Deny {
                                code: "permission.auto_denied".to_string(),
                                reason,
                                rule_id: Some("auto.classifier.deny".to_string()),
                            });
                        }
                        ClassifierVerdict::Cancelled => {
                            return Err(Box::new(cancel_payload(
                                "permission auto classifier cancelled",
                            )));
                        }
                        ClassifierVerdict::Ask { risk, reason } => (
                            suggested_rules,
                            Some(format!("[auto-classifier:{risk}] {reason}")),
                        ),
                        ClassifierVerdict::Unavailable { reason } => (
                            suggested_rules,
                            Some(format!("[auto-classifier fallback] {reason}")),
                        ),
                    }
                }
            };

        // Interactive confirmation via optional `approval@1` (strict fail-closed when unmounted).
        if self.plugin_ctx.get(APPROVAL_SERVICE_KEY).is_none() {
            self.emit_audit(
                &req.session_id,
                &req.tool_name,
                "deny",
                Some("approval.unmounted"),
                correlation_id,
            );
            return Ok(PermissionDecision::Deny {
                code: "permission.approval_unavailable".to_string(),
                reason: format!(
                    "Corin `{APPROVAL_SERVICE_KEY}` service is not mounted (fail-closed)"
                ),
                rule_id: Some("approval.unmounted".to_string()),
            });
        }

        let switchable_modes: Vec<PermissionMode> = PermissionMode::ALL
            .into_iter()
            .filter(|m| *m != cfg.mode)
            .collect();
        let approval_req = ApprovalRequest {
            session_id: req.session_id.clone(),
            run_id: req.run_id,
            turn: req.turn,
            tool_call_id: req.tool_call_id,
            tool_name: req.tool_name.clone(),
            arguments: req.arguments.clone(),
            read_only: req.read_only,
            parallel_safe: req.parallel_safe,
            annotations: req.annotations,
            consecutive_identical_calls: req.consecutive_identical_calls,
            suggested_rules,
            current_mode: Some(cfg.mode),
            risk_reason,
            switchable_modes,
        };
        let mut opts = CallOptions::new().with_cancel(cancel.clone());
        if let Some(cid) = correlation_id {
            opts = opts.with_correlation_id(cid);
        }
        let client = ApprovalContractClient::new(&self.plugin_ctx).with_options(opts);
        match client.decide(approval_req).await {
            Ok(resp) => {
                if let Some(next_mode) = resp.switch_mode {
                    self.set_mode(next_mode);
                    self.emit_audit(
                        &req.session_id,
                        &req.tool_name,
                        "mode_switch",
                        Some(next_mode.as_str()),
                        correlation_id,
                    );
                }
                if resp.approved {
                    let mut granted_rule_id = None;
                    if let Some(rule) = resp.granted_rule {
                        if !rule.id.trim().is_empty()
                            && !rule.tool_pattern.trim().is_empty()
                            && rule.effect == PermissionRuleEffect::Allow
                        {
                            match rule.scope {
                                // The decision token issued below already authorizes exactly this
                                // operation; a `Once` grant is consumed by it and never persisted.
                                PermissionScope::Once => {
                                    granted_rule_id = Some(rule.id.clone());
                                }
                                PermissionScope::Session => {
                                    granted_rule_id = Some(rule.id.clone());
                                    self.session_rules
                                        .lock()
                                        .insert(req.session_id.clone(), rule);
                                }
                                // Interactive approvals never widen to workspace/user scope.
                                PermissionScope::Workspace | PermissionScope::User => {}
                            }
                        }
                    }
                    let tok = self.tokens.issue(
                        Some(req.session_id.clone()),
                        &req.tool_name,
                        &req.arguments,
                    );
                    let audit_rule = granted_rule_id
                        .as_deref()
                        .or_else(|| {
                            resp.switch_mode.map(|m| match m {
                                PermissionMode::Auto => "approval.switch_auto",
                                PermissionMode::AcceptEdits => "approval.switch_accept_edits",
                                PermissionMode::BypassPermissions => "approval.switch_bypass",
                            })
                        })
                        .unwrap_or("approval.granted");
                    self.emit_audit(
                        &req.session_id,
                        &req.tool_name,
                        "allow",
                        Some(audit_rule),
                        correlation_id,
                    );
                    Ok(PermissionDecision::Allow {
                        rule_id: Some(audit_rule.to_string()),
                        decision_token: Some(tok),
                    })
                } else {
                    self.emit_audit(
                        &req.session_id,
                        &req.tool_name,
                        "deny",
                        Some("approval.denied"),
                        correlation_id,
                    );
                    Ok(PermissionDecision::Deny {
                        code: "permission.user_denied".to_string(),
                        reason: resp
                            .reason
                            .unwrap_or_else(|| "denied by approval@1".to_string()),
                        rule_id: Some("approval.denied".to_string()),
                    })
                }
            }
            Err(err) => {
                let payload = corin::core::to_error_payload(err.as_ref());
                if cancel.is_cancelled()
                    || payload.category == "cancel"
                    || payload.code == "host_cancel"
                {
                    return Err(Box::new(cancel_payload("permission approval cancelled")));
                }
                self.emit_audit(
                    &req.session_id,
                    &req.tool_name,
                    "deny",
                    Some("approval.error"),
                    correlation_id,
                );
                Ok(PermissionDecision::Deny {
                    code: "permission.approval_error".to_string(),
                    reason: format!("approval@1 error (fail-closed): {}", payload.error),
                    rule_id: Some("approval.error".to_string()),
                })
            }
        }
    }
}

fn cancel_payload(msg: &str) -> ErrorPayload {
    ErrorPayload::new(msg)
        .with_code("host_cancel")
        .with_category("cancel")
        .with_certainty("not_executed")
        .with_retry("safe")
}

#[corin::service_impl]
impl PermissionContract for PermissionService {
    async fn evaluate(
        &self,
        ctx: CallContext,
        req: PermissionCheckRequest,
    ) -> std::result::Result<PermissionDecision, ErrorPayload> {
        let cancel = ctx.cancel().clone();
        let cid = ctx.correlation_id().map(str::to_string);
        self.evaluate_inner(cancel, cid.as_deref(), req)
            .await
            .map_err(|e| *e)
    }

    async fn get_mode(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<PermissionMode, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(cancel_payload("permission get_mode cancelled"));
        }
        Ok(self.mode())
    }

    async fn set_mode(
        &self,
        ctx: CallContext,
        mode: PermissionMode,
    ) -> std::result::Result<PermissionMode, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(cancel_payload("permission set_mode cancelled"));
        }
        let next = self.set_mode(mode);
        self.emit_audit(
            "",
            "",
            "mode_switch",
            Some(next.as_str()),
            ctx.correlation_id(),
        );
        Ok(next)
    }

    async fn cycle_mode(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<PermissionMode, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(cancel_payload("permission cycle_mode cancelled"));
        }
        let next = self.cycle_mode();
        self.emit_audit(
            "",
            "",
            "mode_switch",
            Some(next.as_str()),
            ctx.correlation_id(),
        );
        Ok(next)
    }

    async fn grant_rule(
        &self,
        ctx: CallContext,
        req: GrantRuleRequest,
    ) -> std::result::Result<String, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(cancel_payload("permission grant_rule cancelled"));
        }
        if req.rule.id.trim().is_empty() || req.rule.tool_pattern.trim().is_empty() {
            return Err(
                ErrorPayload::new("permission rule id and tool_pattern must be non-empty")
                    .with_code("permission.invalid_rule")
                    .with_category("bad_request")
                    .with_certainty("not_executed")
                    .with_retry("never"),
            );
        }
        let id = req.rule.id.clone();
        match req.rule.scope {
            PermissionScope::Session | PermissionScope::Once => {
                let sid = req.session_id.ok_or_else(|| {
                    ErrorPayload::new("session_id is required for session-scoped permission rules")
                        .with_code("permission.invalid_rule")
                        .with_category("bad_request")
                        .with_certainty("not_executed")
                        .with_retry("never")
                })?;
                self.session_rules.lock().insert(sid, req.rule);
            }
            PermissionScope::Workspace | PermissionScope::User => {
                let mut guard = self.config.write();
                let mut candidate = guard.clone();
                if let Some(existing) = candidate.rules.iter_mut().find(|r| r.id == req.rule.id) {
                    *existing = req.rule;
                } else {
                    candidate.rules.push(req.rule);
                }
                validate_config(&candidate).map_err(|issues| {
                    ErrorPayload::new(issues.join("; "))
                        .with_code("permission.invalid_rule")
                        .with_category("bad_request")
                        .with_certainty("not_executed")
                        .with_retry("never")
                })?;
                *guard = candidate;
            }
        }
        Ok(id)
    }

    async fn clear_session_rules(
        &self,
        ctx: CallContext,
        req: ClearSessionRulesRequest,
    ) -> std::result::Result<bool, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(cancel_payload("permission clear_session_rules cancelled"));
        }
        self.classifier_cache.lock().clear_session(&req.session_id);
        Ok(self.session_rules.lock().clear_session(&req.session_id))
    }

    async fn list_rules(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<Vec<PermissionRuleSummary>, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(cancel_payload("permission list_rules cancelled"));
        }
        let mut out: Vec<PermissionRuleSummary> = self
            .config
            .read()
            .rules
            .iter()
            .map(|r| PermissionRuleSummary {
                id: r.id.clone(),
                effect: r.effect,
                scope: r.scope,
                tool_pattern: r.tool_pattern.clone(),
                session_id: None,
                path_glob: r.path_glob.clone(),
                command_prefix: r.command_prefix.clone(),
                source_pattern: r.source_pattern.clone(),
                domain_glob: r.domain_glob.clone(),
            })
            .collect();
        out.extend(self.session_rules.lock().summaries());
        Ok(out)
    }
}
