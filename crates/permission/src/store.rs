//! Bounded LRU session rule store and single-use decision token store for `elfin-permission`.

use crate::rules::hash_canonical_json;
use corin::core::sync::Mutex;
use elfin_ir::{PermissionRule, PermissionRuleSummary};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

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
}

impl SessionRuleStore {
    pub(crate) fn new() -> Self {
        Self {
            seq: 0,
            sessions: HashMap::new(),
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    pub(crate) fn insert(&mut self, session_id: String, rule: PermissionRule) {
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
