//! Stateless Tier-1 `"approval@1"` Corin service and [`ApprovalPlugin`] (ADR 0005).
//!
//! Strictly Tier-0 within `elfin-permission` (zero intra-crate dependencies): delegates
//! interactive `approval@1::decide` prompts directly to a Tier-0
//! [`elfin_contracts::ApprovalProvider`] (or fails closed when headless) without maintaining any
//! mutable session rule map. All session and persistent permission rules live exclusively in
//! `permission@1` (`PermissionService`).

use corin::core::{BoxFuture, Config, Ctx, Plugin};
use corin::{CallContext, ErrorPayload};
use elfin_contracts::{
    approval_cancelled_error, ApprovalContract, ApprovalDecision, ApprovalProvider,
};
use elfin_ir::{ApprovalRequest, ApprovalResponse, APPROVAL_SERVICE_KEY};
use std::sync::Arc;

/// Canonical error code returned by legacy stateful rule RPCs (`allow_session_tool` and
/// `clear_session_rules`) on [`StatelessApprovalService`], directing callers to `permission@1`.
pub const ERROR_CODE_APPROVAL_RULES_MOVED: &str = "APPROVAL_RULES_MOVED";

/// Stateless fail-closed `"approval@1"` Corin service delegating interactive `decide` prompts
/// directly to an [`ApprovalProvider`] without retaining any mutable session rule map (ADR 0005).
///
/// Construct via [`StatelessApprovalService::new`] for interactive frontends or
/// [`StatelessApprovalService::deny_all`] for fail-closed headless hosts.
#[derive(Default)]
pub struct StatelessApprovalService {
    provider: Option<Arc<dyn ApprovalProvider>>,
}

impl StatelessApprovalService {
    /// Create a stateless `"approval@1"` service delegating `decide` to `provider`.
    pub fn new(provider: Arc<dyn ApprovalProvider>) -> Self {
        Self {
            provider: Some(provider),
        }
    }

    /// Create a fail-closed headless `"approval@1"` service that denies every `decide` request.
    pub fn deny_all() -> Self {
        Self { provider: None }
    }
}

fn rules_moved_error(method: &str, replacement: &str) -> ErrorPayload {
    ErrorPayload::new(format!(
        "approval@1::{method} is unsupported on stateless ApprovalPlugin; use {replacement} instead"
    ))
    .with_code(ERROR_CODE_APPROVAL_RULES_MOVED)
    .with_category("protocol")
    .with_certainty("not_executed")
    .with_retry("never")
}

#[corin::service_impl]
impl ApprovalContract for StatelessApprovalService {
    async fn decide(
        &self,
        ctx: CallContext,
        req: ApprovalRequest,
    ) -> std::result::Result<ApprovalResponse, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(approval_cancelled_error("approval cancelled"));
        }
        let Some(provider) = self.provider.as_ref().map(Arc::clone) else {
            return Ok(ApprovalDecision::Deny {
                reason: "no approval provider configured (fail-closed)".to_string(),
            }
            .into_response());
        };
        let cancel = ctx.cancel().clone();
        match provider.approve(req, cancel).await {
            Ok(_) if ctx.is_cancelled() => Err(approval_cancelled_error("approval cancelled")),
            Ok(decision) => Ok(decision.into_response()),
            Err(err) => {
                if err.category == "cancel" || err.code == "host_cancel" {
                    Err(err)
                } else if ctx.is_cancelled() {
                    Err(approval_cancelled_error(err.error))
                } else {
                    Err(err)
                }
            }
        }
    }

    async fn allow_session_tool(
        &self,
        ctx: CallContext,
        _session_id: String,
        _tool_name: String,
    ) -> std::result::Result<bool, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(approval_cancelled_error(
                "approval allow_session_tool cancelled",
            ));
        }
        Err(rules_moved_error(
            "allow_session_tool",
            "permission@1::grant_rule",
        ))
    }

    async fn clear_session_rules(
        &self,
        ctx: CallContext,
        _session_id: String,
    ) -> std::result::Result<bool, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(approval_cancelled_error(
                "approval clear_session_rules cancelled",
            ));
        }
        Err(rules_moved_error(
            "clear_session_rules",
            "permission@1::clear_session_rules",
        ))
    }
}

/// Corin Tier-1 plugin (`"elfin-approval"`) mounting [`StatelessApprovalService`] on
/// `"approval@1"` (ADR 0005).
#[derive(Default)]
pub struct ApprovalPlugin {
    service: Arc<StatelessApprovalService>,
}

impl ApprovalPlugin {
    /// Create a stateless `"elfin-approval"` plugin backed by `provider`.
    pub fn new(provider: Arc<dyn ApprovalProvider>) -> Self {
        Self {
            service: Arc::new(StatelessApprovalService::new(provider)),
        }
    }

    /// Create a fail-closed headless `"elfin-approval"` plugin that denies every prompt.
    pub fn deny_all() -> Self {
        Self {
            service: Arc::new(StatelessApprovalService::deny_all()),
        }
    }
}

impl Plugin for ApprovalPlugin {
    fn name(&self) -> &str {
        "elfin-approval"
    }

    fn version(&self) -> Option<&str> {
        Some(env!("CARGO_PKG_VERSION"))
    }

    fn provision(&self) -> Vec<String> {
        vec![
            APPROVAL_SERVICE_KEY.to_string(),
            elfin_contracts::approval::ApprovalRuleStorage::KEY.to_string(),
        ]
    }

    fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
        let svc = Arc::clone(&self.service);
        Box::pin(async move {
            elfin_contracts::approval::ApprovalRuleStorage::Stateless.provide(&ctx, svc)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corin::core::{App, CallOptions, CancelToken};
    use elfin_contracts::ApprovalContractClient;
    use elfin_ir::{
        PermissionMode, PermissionRule, PermissionRuleEffect, PermissionScope, ToolAnnotations,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn sample_request(tool_name: &str) -> ApprovalRequest {
        ApprovalRequest {
            session_id: "sess-1".to_string(),
            run_id: "run-1".to_string(),
            turn: 1,
            tool_call_id: "tc-1".to_string(),
            tool_name: tool_name.to_string(),
            arguments: serde_json::json!({ "command": "cargo test" }),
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

    struct MockApprovalProvider {
        calls: Arc<AtomicUsize>,
        decision: ApprovalDecision,
    }

    impl ApprovalProvider for MockApprovalProvider {
        fn approve(
            &self,
            _req: ApprovalRequest,
            cancel: CancelToken,
        ) -> BoxFuture<std::result::Result<ApprovalDecision, ErrorPayload>> {
            let calls = Arc::clone(&self.calls);
            let decision = self.decision.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                if cancel.is_cancelled() {
                    return Err(approval_cancelled_error("provider observed cancel"));
                }
                Ok(decision)
            })
        }
    }

    #[tokio::test]
    async fn stateless_approval_delegates_all_decision_variants_without_caching_state() {
        let calls = Arc::new(AtomicUsize::new(0));
        let rule = PermissionRule {
            id: "sess.shell.cargo_test".to_string(),
            effect: PermissionRuleEffect::Allow,
            scope: PermissionScope::Session,
            tool_pattern: "shell".to_string(),
            path_glob: None,
            command_prefix: Some("cargo test".to_string()),
            source_pattern: None,
            domain_glob: None,
            reason: None,
        };
        let provider: Arc<dyn ApprovalProvider> = Arc::new(MockApprovalProvider {
            calls: Arc::clone(&calls),
            decision: ApprovalDecision::ApproveWithRule(rule.clone()),
        });

        let app = App::new();
        app.plugin(
            Arc::new(ApprovalPlugin::new(provider)),
            serde_json::json!(null),
        )
        .await
        .expect("mount approval plugin");

        let client = ApprovalContractClient::new(&app.root);
        let resp1 = client
            .decide(sample_request("shell"))
            .await
            .expect("first decide");
        assert!(resp1.approved);
        assert_eq!(resp1.granted_rule, Some(rule.clone()));
        assert_eq!(resp1.switch_mode, None);

        // Second call MUST still invoke the provider (zero hidden mutable rule map!).
        let resp2 = client
            .decide(sample_request("shell"))
            .await
            .expect("second decide");
        assert!(resp2.approved);
        assert_eq!(resp2.granted_rule, Some(rule));
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        app.close().await;
    }

    #[tokio::test]
    async fn stateless_approval_supports_mode_switch_and_explicit_deny() {
        let calls = Arc::new(AtomicUsize::new(0));
        let app_switch = App::new();
        app_switch
            .plugin(
                Arc::new(ApprovalPlugin::new(Arc::new(MockApprovalProvider {
                    calls: Arc::clone(&calls),
                    decision: ApprovalDecision::ApproveAndSwitchMode(PermissionMode::AcceptEdits),
                }))),
                serde_json::json!(null),
            )
            .await
            .expect("mount");
        let resp = ApprovalContractClient::new(&app_switch.root)
            .decide(sample_request("edit_file"))
            .await
            .expect("decide");
        assert!(resp.approved);
        assert_eq!(resp.switch_mode, Some(PermissionMode::AcceptEdits));
        app_switch.close().await;

        let app_deny = App::new();
        app_deny
            .plugin(
                Arc::new(ApprovalPlugin::new(Arc::new(MockApprovalProvider {
                    calls,
                    decision: ApprovalDecision::Deny {
                        reason: "operator rejected".to_string(),
                    },
                }))),
                serde_json::json!(null),
            )
            .await
            .expect("mount");
        let denied = ApprovalContractClient::new(&app_deny.root)
            .decide(sample_request("shell"))
            .await
            .expect("decide deny");
        assert!(!denied.approved);
        assert_eq!(denied.reason.as_deref(), Some("operator rejected"));
        app_deny.close().await;
    }

    #[tokio::test]
    async fn deny_all_fails_closed_and_legacy_rule_rpcs_return_explicit_error() {
        let app = App::new();
        app.plugin(
            Arc::new(ApprovalPlugin::deny_all()),
            serde_json::json!(null),
        )
        .await
        .expect("mount deny_all");

        let client = ApprovalContractClient::new(&app.root);
        let resp = client
            .decide(sample_request("shell"))
            .await
            .expect("deny_all decide");
        assert!(!resp.approved);
        assert!(
            resp.reason
                .as_deref()
                .is_some_and(|r| r.contains("fail-closed")),
            "expected fail-closed reason, got {resp:?}"
        );

        let allow_err = client
            .allow_session_tool("sess-1".to_string(), "shell".to_string())
            .await
            .expect_err("allow_session_tool must fail explicitly");
        let allow_payload = corin::core::to_error_payload(allow_err.as_ref());
        assert_eq!(allow_payload.code, ERROR_CODE_APPROVAL_RULES_MOVED);

        let clear_err = client
            .clear_session_rules("sess-1".to_string())
            .await
            .expect_err("clear_session_rules must fail explicitly");
        let clear_payload = corin::core::to_error_payload(clear_err.as_ref());
        assert_eq!(clear_payload.code, ERROR_CODE_APPROVAL_RULES_MOVED);

        app.close().await;
    }

    #[tokio::test]
    async fn cancellation_propagates_cleanly_pre_and_in_flight() {
        struct WaitForCancelProvider;
        impl ApprovalProvider for WaitForCancelProvider {
            fn approve(
                &self,
                _req: ApprovalRequest,
                cancel: CancelToken,
            ) -> BoxFuture<std::result::Result<ApprovalDecision, ErrorPayload>> {
                Box::pin(async move {
                    cancel.cancelled().await;
                    Err(approval_cancelled_error("in-flight approval cancelled"))
                })
            }
        }

        let app = App::new();
        app.plugin(
            Arc::new(ApprovalPlugin::new(Arc::new(WaitForCancelProvider))),
            serde_json::json!(null),
        )
        .await
        .expect("mount");

        // 1. Pre-cancelled token short-circuits cleanly.
        let pre_cancel = CancelToken::new();
        pre_cancel.cancel();
        let pre_err = ApprovalContractClient::new(&app.root)
            .with_options(CallOptions::new().with_cancel(pre_cancel))
            .decide(sample_request("shell"))
            .await
            .expect_err("pre-cancelled decide must error");
        let pre_payload = corin::core::to_error_payload(pre_err.as_ref());
        assert_eq!(pre_payload.code, "host_cancel");
        assert_eq!(pre_payload.category, "cancel");

        // 2. In-flight cancel propagates cleanly through provider.
        let inflight_cancel = CancelToken::new();
        let trigger = inflight_cancel.clone();
        let client = ApprovalContractClient::new(&app.root)
            .with_options(CallOptions::new().with_cancel(inflight_cancel));
        let call_fut = client.decide(sample_request("shell"));
        let cancel_fut = async move {
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            trigger.cancel();
        };
        let (res, ()) = tokio::join!(call_fut, cancel_fut);
        let inflight_err = res.expect_err("in-flight cancel must error");
        let inflight_payload = corin::core::to_error_payload(inflight_err.as_ref());
        assert_eq!(inflight_payload.code, "host_cancel");
        assert_eq!(inflight_payload.category, "cancel");
        assert_eq!(inflight_payload.certainty, "not_executed");

        app.close().await;
    }
}
