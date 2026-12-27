use corin::core::{BoxFuture, CancelToken};
use corin::{CallContext, ErrorPayload};
use elfin_ir::{ApprovalRequest, ApprovalResponse, PermissionMode, PermissionRule};

/// Native metadata tied to the same Fiber generation as approval@1.
/// Legacy RPC names remain on v1 even when the implementation has no rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalRuleStorage {
    Stateless,
    Session,
}

impl ApprovalRuleStorage {
    pub const KEY: &'static str = "approval.rule_storage@1";

    pub fn provide<T: ApprovalContract + 'static>(
        self,
        ctx: &corin::core::Ctx,
        service: std::sync::Arc<T>,
    ) -> corin::core::Result<()> {
        ApprovalContractService::provide(ctx, service)?;
        ctx.provide(Self::KEY, corin::core::Dyn::new(self))?;
        Ok(())
    }
}

/// Decision returned by an [`ApprovalProvider`] for side-effecting tool calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalDecision {
    /// Approve this single invocation.
    Approve,
    /// Approve this invocation and register a least-privilege session rule with `permission@1`.
    ApproveWithRule(PermissionRule),
    /// Approve this invocation and ask `permission@1` to atomically switch to `mode`.
    ApproveAndSwitchMode(PermissionMode),
    /// Reject this invocation fail-closed with a human-readable `reason`.
    Deny {
        /// Human-readable denial reason returned to the caller/model.
        reason: String,
    },
}

impl ApprovalDecision {
    /// Convert this interactive decision into the wire [`ApprovalResponse`] returned by
    /// `approval@1::decide`.
    pub fn into_response(self) -> ApprovalResponse {
        match self {
            Self::Approve => ApprovalResponse {
                approved: true,
                reason: None,
                granted_rule: None,
                switch_mode: None,
            },
            Self::ApproveWithRule(rule) => ApprovalResponse {
                approved: true,
                reason: None,
                granted_rule: Some(rule),
                switch_mode: None,
            },
            Self::ApproveAndSwitchMode(mode) => ApprovalResponse {
                approved: true,
                reason: None,
                granted_rule: None,
                switch_mode: Some(mode),
            },
            Self::Deny { reason } => ApprovalResponse {
                approved: false,
                reason: Some(reason),
                granted_rule: None,
                switch_mode: None,
            },
        }
    }
}

impl From<ApprovalDecision> for ApprovalResponse {
    fn from(decision: ApprovalDecision) -> Self {
        decision.into_response()
    }
}

/// Structured signal for an explicit operator cancellation of the enclosing run.
pub const APPROVAL_TURN_CANCELLED: &str = "approval.turn_cancelled";

/// Construct a canonical Corin cancellation [`ErrorPayload`] (`code = "host_cancel"`,
/// `category = "cancel"`, `certainty = "not_executed"`, `retry = "safe"`) for cancelled approval
/// prompts.
pub fn approval_cancelled_error(message: impl Into<String>) -> ErrorPayload {
    ErrorPayload::new(message)
        .with_code("host_cancel")
        .with_category("cancel")
        .with_certainty("not_executed")
        .with_retry("safe")
}

/// Runtime-neutral async approval callback for tools requiring explicit confirmation.
///
/// Sits in Tier-0 `elfin-contracts` so Tier-3 frontends (`elfin-cli`, `elfin-eval`) and Tier-1
/// plugins can implement or consume interactive approvals without coupling to Tier-2
/// `elfin-engine` (`EngineError` / `ToolCallContext`).
pub trait ApprovalProvider: Send + Sync {
    /// Evaluate an interactive [`ApprovalRequest`] with cooperative [`CancelToken`] support.
    fn approve(
        &self,
        req: ApprovalRequest,
        cancel: CancelToken,
    ) -> BoxFuture<std::result::Result<ApprovalDecision, ErrorPayload>>;
}

#[corin::service(name = "approval", version = 1, envelope = "object", native = true)]
pub trait ApprovalContract {
    async fn decide(
        &self,
        ctx: CallContext,
        #[flatten] req: ApprovalRequest,
    ) -> std::result::Result<ApprovalResponse, ErrorPayload>;

    async fn allow_session_tool(
        &self,
        ctx: CallContext,
        session_id: String,
        tool_name: String,
    ) -> std::result::Result<bool, ErrorPayload>;

    async fn clear_session_rules(
        &self,
        ctx: CallContext,
        session_id: String,
    ) -> std::result::Result<bool, ErrorPayload>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use elfin_ir::{PermissionRuleEffect, PermissionScope, ToolAnnotations};
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    fn poll_ready<T>(mut fut: BoxFuture<T>) -> T {
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => val,
            Poll::Pending => panic!("test future unexpectedly returned Poll::Pending"),
        }
    }

    fn sample_request() -> ApprovalRequest {
        ApprovalRequest {
            session_id: "s1".to_string(),
            run_id: "r1".to_string(),
            turn: 1,
            tool_call_id: "tc1".to_string(),
            tool_name: "shell".to_string(),
            arguments: serde_json::json!({ "command": "echo hi" }),
            read_only: false,
            parallel_safe: false,
            annotations: ToolAnnotations::default(),
            consecutive_identical_calls: 0,
            suggested_rules: Vec::new(),
            current_mode: Some(PermissionMode::Auto),
            risk_reason: None,
            switchable_modes: vec![PermissionMode::AcceptEdits],
            sandbox_escalation: None,
        }
    }

    #[test]
    fn approval_decision_converts_cleanly_to_wire_response() {
        let ok: ApprovalResponse = ApprovalDecision::Approve.into();
        assert_eq!(
            ok,
            ApprovalResponse {
                approved: true,
                reason: None,
                granted_rule: None,
                switch_mode: None,
            }
        );

        let rule = PermissionRule {
            id: "r1".to_string(),
            effect: PermissionRuleEffect::Allow,
            scope: PermissionScope::Session,
            tool_pattern: "shell".to_string(),
            path_glob: None,
            command_prefix: Some("cargo test".to_string()),
            source_pattern: None,
            domain_glob: None,
            reason: None,
        };
        let with_rule: ApprovalResponse = ApprovalDecision::ApproveWithRule(rule.clone()).into();
        assert!(with_rule.approved);
        assert_eq!(with_rule.granted_rule, Some(rule));
        assert_eq!(with_rule.switch_mode, None);

        let switched: ApprovalResponse =
            ApprovalDecision::ApproveAndSwitchMode(PermissionMode::AcceptEdits).into();
        assert!(switched.approved);
        assert_eq!(switched.switch_mode, Some(PermissionMode::AcceptEdits));
        assert_eq!(switched.granted_rule, None);

        let denied: ApprovalResponse = ApprovalDecision::Deny {
            reason: "nope".to_string(),
        }
        .into();
        assert!(!denied.approved);
        assert_eq!(denied.reason.as_deref(), Some("nope"));
    }

    #[test]
    fn approval_provider_is_object_safe_and_honors_cancel() {
        struct MockProvider;
        impl ApprovalProvider for MockProvider {
            fn approve(
                &self,
                req: ApprovalRequest,
                cancel: CancelToken,
            ) -> BoxFuture<std::result::Result<ApprovalDecision, ErrorPayload>> {
                Box::pin(async move {
                    if cancel.is_cancelled() {
                        return Err(approval_cancelled_error("cancelled"));
                    }
                    if req.tool_name == "shell" {
                        Ok(ApprovalDecision::Approve)
                    } else {
                        Ok(ApprovalDecision::Deny {
                            reason: "blocked".to_string(),
                        })
                    }
                })
            }
        }

        let provider: Arc<dyn ApprovalProvider> = Arc::new(MockProvider);
        let decision = poll_ready(provider.approve(sample_request(), CancelToken::new())).unwrap();
        assert_eq!(decision, ApprovalDecision::Approve);

        let cancel = CancelToken::new();
        cancel.cancel();
        let err = poll_ready(provider.approve(sample_request(), cancel)).unwrap_err();
        assert_eq!(err.code, "host_cancel");
        assert_eq!(err.category, "cancel");
        assert_eq!(err.certainty, "not_executed");
        assert_eq!(err.retry, "safe");
    }
}
