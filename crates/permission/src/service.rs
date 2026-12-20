//! Tier-1 Corin `"permission@1"` service with LRU session rules, single-use decision tokens,
//! fail-closed `approval@1` delegation, and optional non-blocking audit JSONL logging.

use crate::routing::{bounded_suggestion, valid_response, ApprovalsReviewer};

use crate::classifier::{classify_tool_call, AutoClassifierCache, ClassifierVerdict};
use crate::config::{validate_config, PermissionPluginConfig};
use crate::policy::{
    cancel_payload, evaluate_policy, resolve_workspace_policy_facts, PolicyInput, PolicyVerdict,
    WorkspacePolicyFacts,
};
use crate::rules::check_hard_deny_with_workspace;
use crate::store::{
    emit_audit_record, AuditCounters, AuditEvent, AuditSender, DecisionTokenStore, SessionRuleStore,
};
use corin::core::sync::{Mutex, RwLock};
use corin::core::{run_blocking_io, BlockingError, CancelToken, Ctx, ErrorPayload};
use corin::CallContext;
use elfin_contracts::{ApprovalContractClient, PermissionContract};
use elfin_ir::{
    ApprovalRequest, ClearSessionRulesRequest, GrantRuleRequest, PermissionAuditStatus,
    PermissionCheckRequest, PermissionDecision, PermissionMode, PermissionRuleEffect,
    PermissionRuleSummary, PermissionScope, ToolAnnotations, APPROVAL_SERVICE_KEY,
};
use serde_json::Value;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// Generation-tracked handle to the currently active [`PermissionService`] mounted by
/// [`crate::PermissionPlugin`].
///
/// Updates atomically on Fiber `apply` and clears on Fiber `effect` disposal so host-level
/// [`crate::PermissionCallInterceptor`] always verifies tokens against the active generation and
/// fails closed whenever `permission@1` is unmounted.
#[derive(Clone, Default)]
pub struct PermissionServiceHandle {
    mounted: corin::Mounted<PermissionService>,
    fixed: Option<Arc<PermissionService>>,
}

impl PermissionServiceHandle {
    pub fn empty() -> Self {
        Self::default()
    }
    pub fn static_service(service: Arc<PermissionService>) -> Self {
        Self {
            fixed: Some(service),
            ..Self::default()
        }
    }
    pub fn current(&self) -> Option<Arc<PermissionService>> {
        self.fixed.clone().or_else(|| self.mounted.current())
    }
    pub(crate) fn publish(
        &self,
        ctx: &corin::core::Ctx,
        service: Arc<PermissionService>,
    ) -> corin::core::Result<()> {
        self.mounted.publish(ctx, service)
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
    audit_counters: Arc<AuditCounters>,
}

impl PermissionService {
    pub(crate) fn new(
        config: PermissionPluginConfig,
        plugin_ctx: Ctx,
        audit_tx: Option<AuditSender>,
        audit_counters: Arc<AuditCounters>,
    ) -> Self {
        Self {
            config: RwLock::new(config),
            session_rules: Mutex::new(SessionRuleStore::new()),
            classifier_cache: Mutex::new(AutoClassifierCache::default()),
            tokens: DecisionTokenStore::new(),
            plugin_ctx,
            audit_tx,
            audit_counters,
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
        if guard
            .approval
            .as_ref()
            .is_some_and(|a| a.validate(next).is_err())
        {
            return guard.mode;
        }
        guard.mode = next;
        next
    }

    pub fn cycle_mode(&self) -> PermissionMode {
        let mut guard = self.config.write();
        let next = guard.mode.next_in_cycle();
        if guard
            .approval
            .as_ref()
            .is_some_and(|a| a.validate(next).is_err())
        {
            return guard.mode;
        }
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

    /// Non-interactive Hard Deny check for L2 [`crate::PermissionCallInterceptor`], offloading
    /// canonicalization off Tokio worker threads when `workspace_root` is configured.
    pub(crate) async fn check_hard_deny_only_async(
        &self,
        tool_name: &str,
        args: &Value,
        cancel: &CancelToken,
    ) -> std::result::Result<Option<(String, String)>, Box<ErrorPayload>> {
        let cfg = self.config.read().clone();
        if cfg.workspace_root.is_none() {
            return Ok(check_hard_deny_with_workspace(
                tool_name,
                args,
                &cfg.hard_deny_paths,
                None,
            ));
        }
        let (tool_o, args_o) = (tool_name.to_string(), args.clone());
        match run_blocking_io(cancel.clone(), move |_| {
            check_hard_deny_with_workspace(
                &tool_o,
                &args_o,
                &cfg.hard_deny_paths,
                cfg.workspace_root.as_deref(),
            )
        })
        .await
        {
            Ok(hit) => Ok(hit),
            Err(BlockingError::CancelledBeforeStart(_) | BlockingError::CancelledInFlight(_)) => {
                Err(Box::new(cancel_payload("permission interceptor cancelled")))
            }
            Err(BlockingError::Failed(msg)) => Ok(Some((
                "hard_deny.fs_check_error".to_string(),
                format!("workspace path verification failed (fail-closed): {msg}"),
            ))),
        }
    }

    pub(crate) fn invalidate_classifier_cache(&self, session_id: &str) {
        self.classifier_cache.lock().clear_session(session_id);
    }

    fn has_path_glob_allow_rules(
        &self,
        cfg: &PermissionPluginConfig,
        session_id: Option<&str>,
    ) -> bool {
        if cfg
            .rules
            .iter()
            .any(|r| r.effect == PermissionRuleEffect::Allow && r.path_glob.is_some())
        {
            return true;
        }
        session_id.is_some_and(|sid| {
            self.session_rules
                .lock()
                .rules_for(sid)
                .iter()
                .any(|r| r.effect == PermissionRuleEffect::Allow && r.path_glob.is_some())
        })
    }

    /// Non-interactive fallback policy check for L2 enforcement when no decision token was
    /// presented (never triggers interactive `approval@1` to prevent double prompts).
    pub(crate) async fn evaluate_non_interactive_async(
        &self,
        session_id: Option<&str>,
        tool_name: &str,
        args: &Value,
        cancel: &CancelToken,
    ) -> std::result::Result<Result<(), (String, String)>, Box<ErrorPayload>> {
        let cfg = self.config.read().clone();
        let default_annotations = ToolAnnotations::default();
        let input = PolicyInput {
            tool_name,
            arguments: args,
            read_only: false,
            annotations: &default_annotations,
            consecutive_identical_calls: 0,
        };
        let has_glob_allow = self.has_path_glob_allow_rules(&cfg, session_id);
        let facts = resolve_workspace_policy_facts(&cfg, &input, has_glob_allow, cancel).await?;
        let res = match self.evaluate_and_consume(&cfg, session_id, &input, &facts) {
            PolicyVerdict::Allow { rule_id, .. } => {
                if rule_id != "builtin.readonly_shell" {
                    if let Some(sid) = session_id {
                        self.classifier_cache.lock().clear_session(sid);
                    }
                }
                Ok(())
            }
            PolicyVerdict::Deny { code, reason, .. } => Err((code.to_string(), reason)),
            PolicyVerdict::NeedsApproval { .. } | PolicyVerdict::NeedsAutoClassify { .. } => Err((
                "permission.missing_decision_token".to_string(),
                format!("tool `{tool_name}` requires permission@1::evaluate approval before tools@1 execution (fail-closed)"),
            )),
        };
        Ok(res)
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
        facts: &WorkspacePolicyFacts,
    ) -> PolicyVerdict {
        let mut store = self.session_rules.lock();
        let session_rules = session_id
            .map(|sid| store.rules_for(sid))
            .unwrap_or_default();
        let verdict = evaluate_policy(cfg, &session_rules, input, facts);
        if let PolicyVerdict::Allow {
            consume_once_rule: Some(rid),
            ..
        } = &verdict
        {
            let consumed = session_id.is_some_and(|sid| store.consume_rule(sid, rid));
            if !consumed {
                return PolicyVerdict::NeedsApproval {
                    explicit_rule: false,
                    suggested_rules: Vec::new(),
                    risk_reason: Some(format!(
                        "single-use permission rule `{rid}` could not be consumed (fail-closed)"
                    )),
                };
            }
        }
        verdict
    }

    fn emit_decision_audit(
        &self,
        req: &PermissionCheckRequest,
        cfg: &PermissionPluginConfig,
        decision: &str,
        rule_id: &str,
        correlation_id: Option<&str>,
    ) {
        self.emit_audit(AuditEvent {
            session_id: &req.session_id,
            tool_name: &req.tool_name,
            mode: cfg.mode,
            review: Some((req, cfg.approval.as_ref())),
            decision,
            rule_id: Some(rule_id),
            arguments: Some(&req.arguments),
            correlation_id,
        });
    }

    fn emit_control_audit(
        &self,
        session_id: &str,
        tool_name: &str,
        mode: PermissionMode,
        decision: &str,
        rule_id: &str,
        correlation_id: Option<&str>,
    ) {
        self.emit_audit(AuditEvent {
            session_id,
            review: None,
            tool_name,
            mode,
            decision,
            rule_id: Some(rule_id),
            arguments: None,
            correlation_id,
        });
    }

    fn emit_audit(&self, ev: AuditEvent<'_>) {
        emit_audit_record(self.audit_tx.as_ref(), &self.audit_counters, ev);
    }
}

impl PermissionService {
    fn rejected(
        &self,
        req: &PermissionCheckRequest,
        cfg: &PermissionPluginConfig,
        ctx: &CallContext,
        id: &str,
        reason: &str,
    ) -> PermissionDecision {
        self.emit_decision_audit(req, cfg, "deny", id, ctx.correlation_id());
        PermissionDecision::Deny {
            code: id.to_owned(),
            reason: reason.to_owned(),
            rule_id: Some(id.to_owned()),
        }
    }

    async fn evaluate_inner(
        &self,
        ctx: &CallContext,
        req: PermissionCheckRequest,
    ) -> std::result::Result<PermissionDecision, Box<ErrorPayload>> {
        let cancel = ctx.cancel();
        let correlation_id = ctx.correlation_id();
        if cancel.is_cancelled() {
            return Err(Box::new(cancel_payload("permission evaluation cancelled")));
        }
        let cfg = self.config.read().clone();
        let routing = cfg.approval.as_ref();
        let auto_review = routing.is_some_and(|r| r.reviewer == ApprovalsReviewer::AutoReview);
        let deny = |id: &str, reason: &str| self.rejected(&req, &cfg, ctx, id, reason);
        let input = PolicyInput {
            tool_name: &req.tool_name,
            arguments: &req.arguments,
            read_only: req.read_only,
            annotations: &req.annotations,
            consecutive_identical_calls: req.consecutive_identical_calls,
        };
        let has_glob_allow = self.has_path_glob_allow_rules(&cfg, Some(&req.session_id));
        let facts = resolve_workspace_policy_facts(&cfg, &input, has_glob_allow, cancel).await?;
        if cancel.is_cancelled() {
            return Err(Box::new(cancel_payload("permission evaluation cancelled")));
        }
        let epoch = self.session_rules.lock().review_epoch(&req.session_id);
        let (mut suggested_rules, risk_reason) = if let Some(ref esc) = req.sandbox_escalation {
            // A blocked call needs new consent. A reusable or Once rule does not grant
            // sandbox escalation and must not be consumed by this separate check.
            let rules = self.session_rules.lock().rules_for(&req.session_id);
            let verdict = evaluate_policy(&cfg, &rules, &input, &facts);
            let explicit_rule = matches!(
                verdict,
                PolicyVerdict::NeedsApproval {
                    explicit_rule: true,
                    ..
                }
            );
            if let PolicyVerdict::Deny {
                code,
                reason,
                rule_id,
            } = verdict
            {
                self.emit_decision_audit(&req, &cfg, "deny", &rule_id, correlation_id);
                return Ok(PermissionDecision::Deny {
                    code: code.to_string(),
                    reason,
                    rule_id: Some(rule_id),
                });
            }
            if let Some(id) = routing.and_then(|r| r.rejection(&req, explicit_rule)) {
                return Ok(deny(id, "sandbox approval disabled by policy"));
            }
            (Vec::new(), Some(esc.summary.clone()))
        } else {
            match self.evaluate_and_consume(&cfg, Some(&req.session_id), &input, &facts) {
                PolicyVerdict::Allow { rule_id, .. } => {
                    if !req.read_only && rule_id != "builtin.readonly_shell" {
                        self.classifier_cache.lock().clear_session(&req.session_id);
                    }
                    let tok = self.tokens.issue(
                        Some(req.session_id.clone()),
                        &req.tool_name,
                        &req.arguments,
                    );
                    self.emit_decision_audit(&req, &cfg, "allow", &rule_id, correlation_id);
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
                    self.emit_decision_audit(&req, &cfg, "deny", &rule_id, correlation_id);
                    return Ok(PermissionDecision::Deny {
                        code: code.to_string(),
                        reason,
                        rule_id: Some(rule_id),
                    });
                }
                PolicyVerdict::NeedsApproval {
                    suggested_rules,
                    risk_reason,
                    explicit_rule,
                } => {
                    if let Some(id) = routing.and_then(|r| r.rejection(&req, explicit_rule)) {
                        return Ok(deny(id, "interactive approval disabled by policy"));
                    }
                    (suggested_rules, risk_reason)
                }
                PolicyVerdict::NeedsAutoClassify { suggested_rules } => {
                    if let Some(id) = routing.and_then(|r| r.rejection(&req, false)) {
                        return Ok(deny(id, "tool review disabled by policy"));
                    }
                    if auto_review && input.requires_confirmation() {
                        return Ok(deny(
                            "approval.auto_review.ineligible",
                            "destructive or conflicting tool annotations",
                        ));
                    }
                    // L1 Auto Mode: check session classifier cache first (0ms), then ask provider@1.
                    let cache_key = AutoClassifierCache::cache_key(
                        &req.session_id,
                        &req.tool_name,
                        &req.arguments,
                    );
                    let cached_hit = routing.is_none() && !input.requires_confirmation() && {
                        let mut cache = self.classifier_cache.lock();
                        let hit = cache.get(&cache_key).is_some();
                        if hit && !req.read_only {
                            cache.clear_session(&req.session_id);
                        }
                        hit
                    };
                    if cached_hit {
                        let tok = self.tokens.issue(
                            Some(req.session_id.clone()),
                            &req.tool_name,
                            &req.arguments,
                        );
                        self.emit_decision_audit(
                            &req,
                            &cfg,
                            "allow",
                            "auto.classifier.cached",
                            correlation_id,
                        );
                        return Ok(PermissionDecision::Allow {
                            rule_id: Some("auto.classifier.cached".to_string()),
                            decision_token: Some(tok),
                        });
                    }
                    match classify_tool_call(&self.plugin_ctx, &cfg, &req, ctx).await {
                        ClassifierVerdict::Safe { .. }
                            if input.requires_confirmation()
                                || (routing.is_some() && !auto_review) =>
                        {
                            (
                                suggested_rules,
                                Some("Manual approval required for this action".to_string()),
                            )
                        }
                        ClassifierVerdict::Safe { reason } => {
                            let current = self.config.read();
                            let rules = self.session_rules.lock();
                            if cancel.is_cancelled()
                                || *current != cfg
                                || !rules.current_review(&req.session_id, &epoch)
                            {
                                return Ok(deny(
                                    "approval.stale",
                                    "policy changed or review cancelled",
                                ));
                            }
                            {
                                let mut cache = self.classifier_cache.lock();
                                if !req.read_only {
                                    cache.clear_session(&req.session_id);
                                }
                                if routing.is_none() {
                                    cache.insert(cache_key, reason);
                                }
                            }
                            let tok = self.tokens.issue(
                                Some(req.session_id.clone()),
                                &req.tool_name,
                                &req.arguments,
                            );
                            let audit = if auto_review {
                                "approval.auto_review.safe"
                            } else {
                                "auto.classifier.safe"
                            };
                            self.emit_decision_audit(&req, &cfg, "allow", audit, correlation_id);
                            return Ok(PermissionDecision::Allow {
                                rule_id: Some(audit.to_owned()),
                                decision_token: Some(tok),
                            });
                        }
                        ClassifierVerdict::Deny { reason } => {
                            self.emit_decision_audit(
                                &req,
                                &cfg,
                                "deny",
                                "auto.classifier.deny",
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
                        ClassifierVerdict::Ask { .. } if auto_review => {
                            return Ok(deny(
                                "approval.auto_review.declined",
                                "reviewer requires human confirmation",
                            ))
                        }
                        ClassifierVerdict::Unavailable { reason } if auto_review => {
                            let id = if reason.contains("timed out") {
                                "approval.auto_review.timeout"
                            } else {
                                "approval.auto_review.unavailable"
                            };
                            return Ok(deny(id, "automatic review could not complete"));
                        }
                        ClassifierVerdict::Ask { risk, reason } => (
                            Vec::new(),
                            Some(format!("[auto-classifier:{risk}] {reason}")),
                        ),
                        ClassifierVerdict::Unavailable { reason } => (
                            suggested_rules,
                            Some(format!("[auto-classifier fallback] {reason}")),
                        ),
                    }
                }
            }
        };

        if auto_review {
            return Ok(deny(
                "approval.auto_review.ineligible",
                "this action requires a human reviewer",
            ));
        }
        if cancel.is_cancelled() {
            return Err(Box::new(cancel_payload("approval cancelled before prompt")));
        }
        suggested_rules.retain(|rule| bounded_suggestion(&req, rule));
        for rule in &mut suggested_rules {
            rule.source_pattern.clone_from(&req.annotations.source);
        }
        // Interactive confirmation via optional `approval@1` (strict fail-closed when unmounted).
        if self.plugin_ctx.get(APPROVAL_SERVICE_KEY).is_none() {
            self.emit_decision_audit(&req, &cfg, "deny", "approval.unmounted", correlation_id);
            return Ok(PermissionDecision::Deny {
                code: "permission.approval_unavailable".to_string(),
                reason: format!(
                    "Corin `{APPROVAL_SERVICE_KEY}` service is not mounted (fail-closed)"
                ),
                rule_id: Some("approval.unmounted".to_string()),
            });
        }

        let switchable_modes: Vec<PermissionMode> =
            if routing.is_some() || req.sandbox_escalation.is_some() {
                Vec::new()
            } else {
                PermissionMode::ALL
                    .into_iter()
                    .filter(|m| *m != cfg.mode)
                    .collect()
            };
        let approval_req = ApprovalRequest {
            session_id: req.session_id.clone(),
            run_id: req.run_id.clone(),
            turn: req.turn,
            tool_call_id: req.tool_call_id.clone(),
            tool_name: req.tool_name.clone(),
            arguments: req.arguments.clone(),
            read_only: req.read_only,
            parallel_safe: req.parallel_safe,
            annotations: req.annotations.clone(),
            consecutive_identical_calls: req.consecutive_identical_calls,
            suggested_rules: suggested_rules.clone(),
            current_mode: Some(cfg.mode),
            risk_reason,
            switchable_modes: switchable_modes.clone(),
            sandbox_escalation: req.sandbox_escalation.clone(),
        };
        let opts = ctx.child_options();
        let client = ApprovalContractClient::new(&self.plugin_ctx).with_options(opts);
        match client.decide(approval_req).await {
            Ok(resp) => {
                if cancel.is_cancelled() {
                    return Err(Box::new(cancel_payload("approval response cancelled")));
                }
                if !valid_response(
                    &req,
                    &resp,
                    &suggested_rules,
                    &switchable_modes,
                    routing.is_some(),
                ) {
                    return Ok(deny(
                        "approval.invalid_response",
                        "approval response exceeded offered choices",
                    ));
                }
                if resp.approved {
                    // Commit only the offered decision, checking current rules under the same locks.
                    // No lock crosses an RPC, filesystem operation or await.
                    let mut current = self.config.write();
                    let mut store = self.session_rules.lock();
                    let live = store.rules_for(&req.session_id);
                    if cancel.is_cancelled()
                        || !store.current_review(&req.session_id, &epoch)
                        || *current != cfg
                    {
                        return Ok(deny(
                            "approval.stale",
                            "policy changed or approval cancelled",
                        ));
                    }
                    if let Some(next_mode) = resp.switch_mode {
                        current.mode = next_mode;
                        self.emit_control_audit(
                            &req.session_id,
                            &req.tool_name,
                            next_mode,
                            "mode_switch",
                            next_mode.as_str(),
                            correlation_id,
                        );
                    }
                    if !req.read_only {
                        self.classifier_cache.lock().clear_session(&req.session_id);
                    }
                    let granted_rule_id = resp.granted_rule.as_ref().map(|r| r.id.clone());
                    if let Some(rule) = resp.granted_rule {
                        if rule.scope == PermissionScope::Session {
                            if live.iter().any(|r| r.id == rule.id && r != &rule) {
                                return Ok(deny(
                                    "approval.rule_conflict",
                                    "session rule id is already in use",
                                ));
                            }
                            store.insert(req.session_id.clone(), rule);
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

                    self.emit_decision_audit(&req, &current, "allow", audit_rule, correlation_id);
                    Ok(PermissionDecision::Allow {
                        rule_id: Some(audit_rule.to_string()),
                        decision_token: Some(tok),
                    })
                } else {
                    self.emit_decision_audit(&req, &cfg, "deny", "approval.denied", correlation_id);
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
                if payload.code == elfin_contracts::APPROVAL_TURN_CANCELLED {
                    self.emit_decision_audit(
                        &req,
                        &cfg,
                        "deny",
                        "approval.cancelled",
                        correlation_id,
                    );
                    return Err(Box::new(payload));
                }
                if cancel.is_cancelled()
                    || payload.category == "cancel"
                    || payload.code == "host_cancel"
                {
                    return Err(Box::new(cancel_payload("permission approval cancelled")));
                }
                self.emit_decision_audit(&req, &cfg, "deny", "approval.error", correlation_id);
                Ok(PermissionDecision::Deny {
                    code: "permission.approval_error".to_string(),
                    reason: format!("approval@1 error (fail-closed): {}", payload.error),
                    rule_id: Some("approval.error".to_string()),
                })
            }
        }
    }
}

fn invalid_rule_payload(msg: impl Into<String>) -> ErrorPayload {
    ErrorPayload::new(msg)
        .with_code("permission.invalid_rule")
        .with_category("bad_request")
        .with_certainty("not_executed")
        .with_retry("never")
}

#[corin::service_impl]
impl PermissionContract for PermissionService {
    async fn evaluate(
        &self,
        ctx: CallContext,
        req: PermissionCheckRequest,
    ) -> std::result::Result<PermissionDecision, ErrorPayload> {
        self.evaluate_inner(&ctx, req).await.map_err(|e| *e)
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
        if next != mode {
            return Err(invalid_rule_payload(
                "mode conflicts with explicit approval policy",
            ));
        }
        self.emit_control_audit(
            "",
            "",
            next,
            "mode_switch",
            next.as_str(),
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
        self.emit_control_audit(
            "",
            "",
            next,
            "mode_switch",
            next.as_str(),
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
            return Err(invalid_rule_payload(
                "permission rule id and tool_pattern must be non-empty",
            ));
        }
        let id = req.rule.id.clone();
        let tool_pat = req.rule.tool_pattern.clone();
        let audit_sid = req.session_id.clone().unwrap_or_default();
        match req.rule.scope {
            PermissionScope::Session | PermissionScope::Once => {
                let sid = req.session_id.ok_or_else(|| {
                    invalid_rule_payload(
                        "session_id is required for session-scoped permission rules",
                    )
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
                validate_config(&candidate)
                    .map_err(|issues| invalid_rule_payload(issues.join("; ")))?;
                *guard = candidate;
            }
        }
        self.emit_control_audit(
            &audit_sid,
            &tool_pat,
            self.mode(),
            "grant_rule",
            &id,
            ctx.correlation_id(),
        );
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
        let cleared = self.session_rules.lock().clear_session(&req.session_id);
        let status = if cleared { "cleared" } else { "noop" };
        self.emit_control_audit(
            &req.session_id,
            "",
            self.mode(),
            "clear_session_rules",
            status,
            ctx.correlation_id(),
        );
        Ok(cleared)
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

    async fn audit_status(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<PermissionAuditStatus, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(cancel_payload("permission audit_status cancelled"));
        }
        Ok(PermissionAuditStatus {
            enabled: self.audit_tx.is_some(),
            path: self.config.read().audit_jsonl_path.clone(),
            written: self.audit_counters.written.load(Ordering::Relaxed),
            dropped: self.audit_counters.dropped.load(Ordering::Relaxed),
            write_errors: self.audit_counters.write_errors.load(Ordering::Relaxed),
        })
    }
}
