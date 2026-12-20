//! Bounded LRU session rule store and single-use decision token store for `elfin-permission`.

use crate::rules::{extract_target_domain, extract_target_paths, hash_canonical_json};
use corin::core::sync::Mutex;
use elfin_ir::{redact_secrets_in_text, PermissionMode, PermissionRule, PermissionRuleSummary};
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

pub(crate) struct SessionRuleStore {
    seq: u64,
    sessions: HashMap<String, SessionRuleBucket>,
    // Keep only weak references to in-flight checks. Clearing an empty session must
    // revoke pending answers without evicting stored rules for unrelated sessions.
    reviews: HashMap<String, std::sync::Weak<()>>,
}

impl SessionRuleStore {
    pub(crate) fn new() -> Self {
        Self {
            seq: 0,
            sessions: HashMap::new(),
            reviews: HashMap::new(),
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    pub(crate) fn review_epoch(&mut self, session_id: &str) -> Arc<()> {
        if let Some(epoch) = self
            .reviews
            .get(session_id)
            .and_then(std::sync::Weak::upgrade)
        {
            return epoch;
        }
        if self.reviews.len() >= MAX_PERMISSION_SESSIONS {
            self.reviews.retain(|_, epoch| epoch.strong_count() != 0);
        }
        let epoch = Arc::new(());
        self.reviews
            .insert(session_id.to_owned(), Arc::downgrade(&epoch));
        epoch
    }

    pub(crate) fn current_review(&self, session_id: &str, epoch: &Arc<()>) -> bool {
        self.reviews
            .get(session_id)
            .is_some_and(|e| e.ptr_eq(&Arc::downgrade(epoch)))
    }

    pub(crate) fn insert(&mut self, session_id: String, rule: PermissionRule) {
        self.reviews.remove(&session_id);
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
                self.reviews.remove(&lru_key);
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

    pub(crate) fn rules_for(&mut self, session_id: &str) -> Vec<PermissionRule> {
        let now = self.next_seq();
        if let Some(bucket) = self.sessions.get_mut(session_id) {
            bucket.last_access = now;
            bucket.rules.clone()
        } else {
            Vec::new()
        }
    }

    pub(crate) fn clear_session(&mut self, session_id: &str) -> bool {
        self.reviews.remove(session_id);
        self.sessions.remove(session_id).is_some()
    }

    /// Remove a rule from a session bucket. Returns `true` only if this call removed it, so callers
    /// can make single-use authorization conditional on a successful consume.
    pub(crate) fn consume_rule(&mut self, session_id: &str, rule_id: &str) -> bool {
        let Some(bucket) = self.sessions.get_mut(session_id) else {
            return false;
        };
        let before = bucket.rules.len();
        bucket.rules.retain(|r| r.id != rule_id);
        let removed = bucket.rules.len() < before;
        if removed {
            self.reviews.remove(session_id);
        }
        if bucket.rules.is_empty() {
            self.sessions.remove(session_id);
        }
        removed
    }

    pub(crate) fn summaries(&self) -> Vec<PermissionRuleSummary> {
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

static NEXT_TOKEN_STORE_GEN: AtomicU64 = AtomicU64::new(1);

pub(crate) struct DecisionTokenStore {
    generation: u64,
    seq: AtomicU64,
    entries: Mutex<HashMap<String, DecisionTokenEntry>>,
}

impl DecisionTokenStore {
    pub(crate) fn new() -> Self {
        Self {
            generation: NEXT_TOKEN_STORE_GEN.fetch_add(1, Ordering::Relaxed),
            seq: AtomicU64::new(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn issue(
        &self,
        session_id: Option<String>,
        tool_name: &str,
        args: &Value,
    ) -> String {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let args_hash = hash_canonical_json(args);
        let now = Instant::now();
        let token = format!("ptok_{:016x}_{seq:016x}_{args_hash:016x}", self.generation);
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

    pub(crate) fn consume(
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

#[derive(Default)]
pub(crate) struct AuditCounters {
    pub(crate) written: AtomicU64,
    pub(crate) dropped: AtomicU64,
    pub(crate) write_errors: AtomicU64,
}

impl AuditCounters {
    pub(crate) fn record_batch(&self, written: u64, errors: u64) {
        if written > 0 {
            self.written.fetch_add(written, Ordering::Relaxed);
        }
        if errors > 0 {
            self.write_errors.fetch_add(errors, Ordering::Relaxed);
        }
    }
}

pub(crate) struct AuditEvent<'a> {
    pub(crate) review: Option<(
        &'a elfin_ir::PermissionCheckRequest,
        Option<&'a crate::ApprovalRouting>,
    )>,
    pub(crate) session_id: &'a str,
    pub(crate) tool_name: &'a str,
    pub(crate) mode: PermissionMode,
    pub(crate) decision: &'a str,
    pub(crate) rule_id: Option<&'a str>,
    pub(crate) arguments: Option<&'a Value>,
    pub(crate) correlation_id: Option<&'a str>,
}

fn truncate_audit_text(raw: &str, max_chars: usize) -> String {
    let compact: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (count, ch) in compact.chars().enumerate() {
        if count >= max_chars {
            out.push_str("...");
            return out;
        }
        out.push(ch);
    }
    out
}

/// Produce a bounded, secret-redacted target summary for JSONL audit records without ever logging
/// raw file contents, patch bodies, or credentials.
fn summarize_audit_target(tool_name: &str, arguments: Option<&Value>) -> Option<String> {
    let args = arguments?;
    if matches!(tool_name, "shell" | "proc_start") {
        let mut parts = Vec::new();
        if let Some(cmd) = args.get("command").and_then(Value::as_str) {
            if let Some(argv) = args.get("argv").and_then(Value::as_array) {
                let joined_argv: Vec<&str> = argv.iter().filter_map(Value::as_str).collect();
                parts.push(format!("direct:`{cmd}` argv={joined_argv:?}"));
            } else {
                parts.push(format!("cmd:`{cmd}`"));
            }
        }
        if let Some(cwd) = args.get("cwd").and_then(Value::as_str) {
            if !cwd.trim().is_empty() {
                parts.push(format!("cwd=`{cwd}`"));
            }
        }
        if !parts.is_empty() {
            let redacted = redact_secrets_in_text(&parts.join(" "));
            return Some(truncate_audit_text(&redacted, 200));
        }
    }
    let paths = extract_target_paths(tool_name, args);
    if !paths.is_empty() {
        let shown: Vec<&str> = paths.iter().take(4).map(String::as_str).collect();
        let suffix = if paths.len() > 4 {
            format!(" (+{} more)", paths.len() - 4)
        } else {
            String::new()
        };
        let redacted = redact_secrets_in_text(&format!("paths={}{suffix}", shown.join(",")));
        return Some(truncate_audit_text(&redacted, 200));
    }
    if let Some(domain) = extract_target_domain(args) {
        return Some(truncate_audit_text(&format!("domain={domain}"), 120));
    }
    if let Some(obj) = args.as_object() {
        if !obj.is_empty() {
            let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
            keys.sort_unstable();
            return Some(truncate_audit_text(
                &format!("keys={}", keys.join(",")),
                120,
            ));
        }
    }
    None
}

pub(crate) fn emit_audit_record(
    audit_tx: Option<&AuditSender>,
    counters: &AuditCounters,
    ev: AuditEvent<'_>,
) {
    let Some(tx_slot) = audit_tx else {
        return;
    };
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let summary = summarize_audit_target(ev.tool_name, ev.arguments);
    let dropped = counters.dropped.load(Ordering::Relaxed);
    let mut line = json!({
        "ts_ms": ts_ms,
        "session_id": ev.session_id,
        "tool_name": ev.tool_name,
        "mode": ev.mode.as_str(),
        "decision": ev.decision,
        "rule_id": ev.rule_id,
        "correlation_id": ev.correlation_id,
    });
    if let Some(obj) = line.as_object_mut() {
        if let Some((req, routing)) = ev.review {
            obj.insert("run_id".into(), json!(redact_secrets_in_text(&req.run_id)));
            obj.insert("turn".into(), json!(req.turn));
            obj.insert(
                "tool_call_id".into(),
                json!(redact_secrets_in_text(&req.tool_call_id)),
            );
            obj.insert(
                "approval_stage".into(),
                json!(if req.sandbox_escalation.is_some() {
                    "sandbox_retry"
                } else {
                    "initial"
                }),
            );
            if let Some(routing) = routing {
                obj.insert("approval_policy".into(), json!(routing.policy));
                obj.insert("approvals_reviewer".into(), json!(routing.reviewer));
            }
        }
        if let Some(summary) = summary {
            obj.insert("summary".to_string(), json!(summary));
        }
        if dropped > 0 {
            obj.insert("audit_dropped_total".to_string(), json!(dropped));
        }
    }
    if let Ok(raw) = serde_json::to_string(&line) {
        let guard = tx_slot.lock();
        if let Some(tx) = guard.as_ref() {
            if tx.try_send(raw).is_err() {
                counters.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
