//! Tier-1 Corin `"permission@1"` service with LRU session rules, single-use decision tokens,
//! fail-closed `approval@1` delegation, and optional non-blocking audit JSONL logging.

use crate::config::{validate_config, PermissionPluginConfig};
use crate::rules::{
    check_hard_deny, hash_canonical_json, is_safe_readonly_shell_command, is_workspace_edit_only,
    rule_matches_with_context, suggest_least_privilege_rules,
};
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
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_PERMISSION_SESSIONS: usize = 4096;
const MAX_DECISION_TOKENS: usize = 4096;
const DECISION_TOKEN_TTL: Duration = Duration::from_secs(60);

struct SessionRuleBucket {
    last_access: u64,
    rules: Vec<PermissionRule>,
}

struct SessionRuleStore {
    seq: u64,
    sessions: HashMap<String, SessionRuleBucket>,
}

impl SessionRuleStore {
    fn new() -> Self {
        Self {
            seq: 0,
            sessions: HashMap::new(),
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn insert(&mut self, session_id: String, rule: PermissionRule) {
        let now = self.next_seq();
        if !self.sessions.contains_key(&session_id)
            && self.sessions.len() >= MAX_PERMISSION_SESSIONS
        {
            if let Some(lru_key) = self
                .sessions
                .iter()
                .min_by_key(|(_, b)| b.last_access)
                .map(|(k, _)| k.clone())
            {
                self.sessions.remove(&lru_key);
            }
        }
        let bucket = self
            .sessions
            .entry(session_id)
            .or_insert_with(|| SessionRuleBucket {
                last_access: now,
                rules: Vec::new(),
            });
        bucket.last_access = now;
        if let Some(existing) = bucket.rules.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule;
        } else {
            bucket.rules.push(rule);
        }
    }

    fn rules_for(&mut self, session_id: &str) -> Vec<PermissionRule> {
        let now = self.next_seq();
        if let Some(bucket) = self.sessions.get_mut(session_id) {
            bucket.last_access = now;
            bucket.rules.clone()
        } else {
            Vec::new()
        }
    }

    fn clear_session(&mut self, session_id: &str) -> bool {
        self.sessions.remove(session_id).is_some()
    }

    fn consume_rule(&mut self, session_id: &str, rule_id: &str) {
        if let Some(bucket) = self.sessions.get_mut(session_id) {
            bucket.rules.retain(|r| r.id != rule_id);
            if bucket.rules.is_empty() {
                self.sessions.remove(session_id);
            }
        }
    }

    fn summaries(&self) -> Vec<PermissionRuleSummary> {
        let mut out = Vec::new();
        for (sid, bucket) in &self.sessions {
            for r in &bucket.rules {
                out.push(PermissionRuleSummary {
                    id: r.id.clone(),
                    effect: r.effect,
                    scope: r.scope,
                    tool_pattern: r.tool_pattern.clone(),
                    session_id: Some(sid.clone()),
                    path_glob: r.path_glob.clone(),
                    command_prefix: r.command_prefix.clone(),
                    source_pattern: r.source_pattern.clone(),
                    domain_glob: r.domain_glob.clone(),
                });
            }
        }
        out
    }
}

struct DecisionTokenEntry {
    session_id: Option<String>,
    tool_name: String,
    args_hash: u64,
    expires_at: Instant,
}

struct DecisionTokenStore {
    seq: AtomicU64,
    entries: Mutex<HashMap<String, DecisionTokenEntry>>,
}

impl DecisionTokenStore {
    fn new() -> Self {
        Self {
            seq: AtomicU64::new(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn issue(&self, session_id: Option<String>, tool_name: &str, args: &Value) -> String {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let args_hash = hash_canonical_json(args);
        let now = Instant::now();
        let token = format!("ptok_{seq:016x}_{args_hash:016x}");
        let mut guard = self.entries.lock();
        if guard.len() >= MAX_DECISION_TOKENS {
            guard.retain(|_, v| v.expires_at > now);
            if guard.len() >= MAX_DECISION_TOKENS {
                if let Some(oldest) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest);
                }
            }
        }
        guard.insert(
            token.clone(),
            DecisionTokenEntry {
                session_id,
                tool_name: tool_name.to_string(),
                args_hash,
                expires_at: now + DECISION_TOKEN_TTL,
            },
        );
        token
    }

    fn consume(
        &self,
        token: &str,
        session_id: Option<&str>,
        tool_name: &str,
        args: &Value,
    ) -> bool {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        let Some(entry) = guard.remove(token) else {
            return false;
        };
        if entry.expires_at <= now {
            return false;
        }
        if entry.tool_name != tool_name {
            return false;
        }
        if entry.args_hash != hash_canonical_json(args) {
            return false;
        }
        match (entry.session_id.as_deref(), session_id) {
            (Some(expected), Some(actual)) => expected == actual,
            (None, _) => true,
            (Some(_), None) => false,
        }
    }
}

pub(crate) type AuditSender = Arc<Mutex<Option<tokio::sync::mpsc::Sender<String>>>>;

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
    },
}

/// Single pure policy kernel shared by `permission@1::evaluate` and L2 `evaluate_non_interactive`
/// so both enforcement layers obey identical precedence with zero drift.
fn evaluate_policy(
    cfg: &PermissionPluginConfig,
    session_rules: &[PermissionRule],
    input: &PolicyInput<'_>,
) -> PolicyVerdict {
    // 1. Hard Deny (non-bypassable by mode or session rules).
    if let Some((rule_id, reason)) =
        check_hard_deny(input.tool_name, input.arguments, &cfg.hard_deny_paths)
    {
        return PolicyVerdict::Deny {
            code: "permission.hard_deny",
            reason,
            rule_id,
        };
    }

    // 2. ReadOnly mode blocks all non-read-only tools unconditionally.
    if cfg.mode == PermissionMode::ReadOnly && !input.read_only {
        return PolicyVerdict::Deny {
            code: "permission.read_only",
            reason: format!(
                "tool `{}` blocked because permission mode is `read_only`",
                input.tool_name
            ),
            rule_id: "mode.read_only".to_string(),
        };
    }

    // 3. Explicit Deny rules always take precedence over Allow rules & modes.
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

    // 4. Built-in read-only tools are allowed (after Hard Deny & explicit Deny checks).
    if input.read_only {
        return PolicyVerdict::Allow {
            rule_id: "builtin.read_only".to_string(),
            consume_once_rule: None,
        };
    }

    // 5. Doom-loop circuit breaker: repeated identical mutating calls force interactive review
    //    (or fail-closed Deny in `dont_ask` mode) even under `AutoApprove`/`AcceptEdits`.
    if cfg.doom_loop_threshold > 0 && input.consecutive_identical_calls >= cfg.doom_loop_threshold {
        if cfg.mode == PermissionMode::DontAsk {
            return PolicyVerdict::Deny {
                code: "permission.doom_loop",
                reason: format!(
                    "tool `{}` repeated {} identical times (doom-loop threshold {}); blocked in `dont_ask` mode",
                    input.tool_name, input.consecutive_identical_calls, cfg.doom_loop_threshold
                ),
                rule_id: "builtin.doom_loop".to_string(),
            };
        }
        return PolicyVerdict::NeedsApproval {
            suggested_rules: Vec::new(),
        };
    }

    // 6. Explicit Ask rules take precedence over mode postures (`readonly_shell`, `AutoApprove`,
    //    `AcceptEdits`) and `Allow` rules, guaranteeing `Deny > Ask > Mode / Allow`.
    for rule in session_rules.iter().chain(cfg.rules.iter()) {
        if rule.effect == PermissionRuleEffect::Ask
            && rule_matches_with_context(rule, input.tool_name, input.arguments, input.annotations)
        {
            if cfg.mode == PermissionMode::DontAsk {
                return PolicyVerdict::Deny {
                    code: "permission.dont_ask",
                    reason: format!(
                        "tool `{}` matched explicit ask rule `{}` in `dont_ask` mode (fail-closed)",
                        input.tool_name, rule.id
                    ),
                    rule_id: rule.id.clone(),
                };
            }
            return PolicyVerdict::NeedsApproval {
                suggested_rules: suggest_least_privilege_rules(
                    input.tool_name,
                    input.arguments,
                    input.annotations,
                ),
            };
        }
    }

    // 7. Verified read-only shell commands are auto-allowed (unless in `Custom` mode or disabled)
    //    so routine diagnostic commands (`git status`, `git diff`, `rg`, `ls`) never prompt.
    if cfg.auto_allow_readonly_shell
        && cfg.mode != PermissionMode::Custom
        && input.tool_name == "shell"
        && is_safe_readonly_shell_command(input.arguments, &cfg.hard_deny_paths)
    {
        return PolicyVerdict::Allow {
            rule_id: "builtin.readonly_shell".to_string(),
            consume_once_rule: None,
        };
    }

    // 8. AutoApprove mode allows non-hard-denied writes.
    if cfg.mode == PermissionMode::AutoApprove {
        return PolicyVerdict::Allow {
            rule_id: "mode.auto_approve".to_string(),
            consume_once_rule: None,
        };
    }

    // 9. AcceptEdits mode auto-allows non-destructive builtin workspace edits while still
    //    gating shell, deletions, and open-world/MCP calls behind rules & approval.
    if cfg.mode == PermissionMode::AcceptEdits
        && is_workspace_edit_only(input.tool_name, input.arguments, input.annotations)
    {
        return PolicyVerdict::Allow {
            rule_id: "mode.accept_edits".to_string(),
            consume_once_rule: None,
        };
    }

    // 10. Matching session / static Allow rules.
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

    // 11. DontAsk mode fails closed without interactive prompting.
    if cfg.mode == PermissionMode::DontAsk {
        return PolicyVerdict::Deny {
            code: "permission.dont_ask",
            reason: format!(
                "tool `{}` has no matching allow rule and permission mode is `dont_ask` (fail-closed)",
                input.tool_name
            ),
            rule_id: "mode.dont_ask".to_string(),
        };
    }

    PolicyVerdict::NeedsApproval {
        suggested_rules: suggest_least_privilege_rules(
            input.tool_name,
            input.arguments,
            input.annotations,
        ),
    }
}

/// Tier-1 `"permission@1"` service evaluating Hard Deny, mode posture, explicit rules, and
/// fail-closed `approval@1` delegation.
pub struct PermissionService {
    config: RwLock<PermissionPluginConfig>,
    session_rules: Mutex<SessionRuleStore>,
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
        let session_rules = session_id
            .map(|sid| self.session_rules.lock().rules_for(sid))
            .unwrap_or_default();
        let default_annotations = ToolAnnotations::default();
        let input = PolicyInput {
            tool_name,
            arguments: args,
            read_only: false,
            annotations: &default_annotations,
            consecutive_identical_calls: 0,
        };
        match evaluate_policy(&cfg, &session_rules, &input) {
            PolicyVerdict::Allow {
                consume_once_rule, ..
            } => {
                if let (Some(sid), Some(rid)) = (session_id, consume_once_rule.as_deref()) {
                    self.session_rules.lock().consume_rule(sid, rid);
                }
                Ok(())
            }
            PolicyVerdict::Deny { code, reason, .. } => Err((code.to_string(), reason)),
            PolicyVerdict::NeedsApproval { .. } => Err((
                "permission.missing_decision_token".to_string(),
                format!(
                    "tool `{tool_name}` requires permission@1::evaluate approval before tools@1 execution (fail-closed)"
                ),
            )),
        }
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
        let session_rules = self.session_rules.lock().rules_for(&req.session_id);
        let input = PolicyInput {
            tool_name: &req.tool_name,
            arguments: &req.arguments,
            read_only: req.read_only,
            annotations: &req.annotations,
            consecutive_identical_calls: req.consecutive_identical_calls,
        };
        let suggested_rules = match evaluate_policy(&cfg, &session_rules, &input) {
            PolicyVerdict::Allow {
                rule_id,
                consume_once_rule,
            } => {
                if let Some(rid) = consume_once_rule.as_deref() {
                    self.session_rules.lock().consume_rule(&req.session_id, rid);
                }
                let tok =
                    self.tokens
                        .issue(Some(req.session_id.clone()), &req.tool_name, &req.arguments);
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
            PolicyVerdict::NeedsApproval { suggested_rules } => suggested_rules,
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
        };
        let mut opts = CallOptions::new().with_cancel(cancel.clone());
        if let Some(cid) = correlation_id {
            opts = opts.with_correlation_id(cid);
        }
        let client = ApprovalContractClient::new(&self.plugin_ctx).with_options(opts);
        match client.decide(approval_req).await {
            Ok(resp) if resp.approved => {
                let mut granted_rule_id = None;
                if let Some(mut rule) = resp.granted_rule {
                    if !rule.id.trim().is_empty()
                        && !rule.tool_pattern.trim().is_empty()
                        && matches!(rule.scope, PermissionScope::Session | PermissionScope::Once)
                        && rule.effect == PermissionRuleEffect::Allow
                    {
                        // Interactive approval grants are always scoped to the active session.
                        rule.scope = PermissionScope::Session;
                        granted_rule_id = Some(rule.id.clone());
                        self.session_rules
                            .lock()
                            .insert(req.session_id.clone(), rule);
                    }
                }
                let tok =
                    self.tokens
                        .issue(Some(req.session_id.clone()), &req.tool_name, &req.arguments);
                let audit_rule = granted_rule_id.as_deref().unwrap_or("approval.granted");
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
            }
            Ok(resp) => {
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
                if let Some(existing) = guard.rules.iter_mut().find(|r| r.id == req.rule.id) {
                    *existing = req.rule;
                } else {
                    guard.rules.push(req.rule);
                }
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
