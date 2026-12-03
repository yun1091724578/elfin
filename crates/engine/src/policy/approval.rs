//! Session-scoped `"approval@1"` Cordis service built with `rust-cordis 0.1.11`'s
//! `#[cordis::service]` / `#[cordis::service_impl]` macros (`CallContext` + `trace_native_calls`).

use crate::error::EngineErrorKind;
use crate::policy::tool::{ApprovalDecision, ApprovalProvider, ToolCallContext};
use cordis::core::{BoxFuture, Config, Ctx, Plugin, Result};
use cordis::{CallContext, ErrorPayload};
use cordis_agent_ir::{ApprovalRequest, ApprovalResponse, APPROVAL_SERVICE_KEY};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

#[cordis::service(name = "approval", version = 1, trace_native_calls = true)]
pub trait ApprovalContract {
    async fn decide(
        &self,
        ctx: CallContext,
        req: ApprovalRequest,
    ) -> std::result::Result<ApprovalResponse, ErrorPayload>;

    async fn allow_session_tool(
        &self,
        session_id: String,
        tool_name: String,
    ) -> std::result::Result<bool, ErrorPayload>;

    async fn clear_session_rules(
        &self,
        session_id: String,
    ) -> std::result::Result<bool, ErrorPayload>;
}

const DEFAULT_MAX_APPROVAL_SESSIONS: usize = 4096;

/// Fail-closed `"approval@1"` implementation with per-session tool allowlists (`"*"` = all tools
/// in that session) and an optional interactive fallback [`ApprovalProvider`].
#[derive(Default)]
pub struct SessionApprovalService {
    rules: RwLock<HashMap<String, HashSet<String>>>,
    fallback: Option<Arc<dyn ApprovalProvider>>,
}

impl SessionApprovalService {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_fallback(provider: Arc<dyn ApprovalProvider>) -> Self {
        Self {
            rules: RwLock::new(HashMap::new()),
            fallback: Some(provider),
        }
    }

    pub fn allow_session_tool_sync(&self, session_id: &str, tool_name: &str) -> bool {
        let mut guard = self.rules.write().unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(session_id) && guard.len() >= DEFAULT_MAX_APPROVAL_SESSIONS {
            if let Some(evict_key) = guard.keys().next().cloned() {
                guard.remove(&evict_key);
            }
        }
        guard
            .entry(session_id.to_string())
            .or_default()
            .insert(tool_name.to_string())
    }

    pub fn clear_session_rules_sync(&self, session_id: &str) -> bool {
        let mut guard = self.rules.write().unwrap_or_else(|e| e.into_inner());
        guard.remove(session_id).is_some()
    }

    pub fn is_allowed_for_session(&self, session_id: &str, tool_name: &str) -> bool {
        let guard = self.rules.read().unwrap_or_else(|e| e.into_inner());
        guard
            .get(session_id)
            .is_some_and(|set| set.contains(tool_name) || set.contains("*"))
    }
}

#[cordis::service_impl]
impl ApprovalContract for SessionApprovalService {
    async fn decide(
        &self,
        ctx: CallContext,
        req: ApprovalRequest,
    ) -> std::result::Result<ApprovalResponse, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(ErrorPayload::new("approval cancelled")
                .with_code("host_cancel")
                .with_category("cancel")
                .with_certainty("not_executed")
                .with_retry("safe"));
        }
        if self.is_allowed_for_session(&req.session_id, &req.tool_name) {
            return Ok(ApprovalResponse {
                approved: true,
                reason: Some("allowed by session rule".to_string()),
            });
        }
        let Some(fallback) = self.fallback.as_ref().map(Arc::clone) else {
            return Ok(ApprovalResponse {
                approved: false,
                reason: Some("no approval rule or fallback provider (fail-closed)".to_string()),
            });
        };
        let tool_ctx = ToolCallContext {
            session_id: req.session_id,
            run_id: req.run_id,
            turn: req.turn,
            tool_call_id: req.tool_call_id,
            tool_name: req.tool_name,
            arguments: req.arguments,
            read_only: req.read_only,
            parallel_safe: req.parallel_safe,
            consecutive_identical_calls: req.consecutive_identical_calls,
        };
        match fallback.approve(tool_ctx, ctx.cancel().clone()).await {
            Ok(ApprovalDecision::Approve) => Ok(ApprovalResponse {
                approved: true,
                reason: None,
            }),
            Ok(ApprovalDecision::Deny { reason }) => Ok(ApprovalResponse {
                approved: false,
                reason: Some(reason),
            }),
            Err(err) if err.kind == EngineErrorKind::Cancelled => {
                Err(ErrorPayload::new(err.message)
                    .with_code("host_cancel")
                    .with_category("cancel")
                    .with_certainty("not_executed")
                    .with_retry("safe"))
            }
            Err(err) => Ok(ApprovalResponse {
                approved: false,
                reason: Some(format!("approval fallback error (fail-closed): {err}")),
            }),
        }
    }

    async fn allow_session_tool(
        &self,
        session_id: String,
        tool_name: String,
    ) -> std::result::Result<bool, ErrorPayload> {
        Ok(self.allow_session_tool_sync(&session_id, &tool_name))
    }

    async fn clear_session_rules(
        &self,
        session_id: String,
    ) -> std::result::Result<bool, ErrorPayload> {
        Ok(self.clear_session_rules_sync(&session_id))
    }
}

/// Cordis T1 plugin mounting [`SessionApprovalService`] on `"approval@1"`.
pub struct SessionApprovalPlugin {
    service: Arc<SessionApprovalService>,
}

impl Default for SessionApprovalPlugin {
    fn default() -> Self {
        Self::new(Arc::new(SessionApprovalService::new()))
    }
}

impl SessionApprovalPlugin {
    pub fn new(service: Arc<SessionApprovalService>) -> Self {
        Self { service }
    }
}

impl Plugin for SessionApprovalPlugin {
    fn name(&self) -> &str {
        "cordis-agent-approval"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn provision(&self) -> Vec<String> {
        vec![APPROVAL_SERVICE_KEY.to_string()]
    }

    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<Result<()>> {
        let svc = Arc::clone(&self.service);
        Box::pin(async move {
            ApprovalContractService::provide(&ctx, svc)?;
            Ok(())
        })
    }
}
