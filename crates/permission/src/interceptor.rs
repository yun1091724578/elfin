//! Host-level L1 (`MethodAllowList`) and L2 (`PermissionCallInterceptor`) enforcement adapters
//! built atop `corin 1.2.0` (ADR 0005).

use crate::service::PermissionService;
use corin::core::{
    BoxFuture, CallInterceptor, CallInvocation, CancelToken, Config, ErrorPayload,
    InterceptDecision, MethodAllowList,
};
use std::sync::Arc;

/// `caller_meta` key carrying the single-use, argument-bound decision token issued by
/// `permission@1::evaluate` and verified+consumed by [`PermissionCallInterceptor`].
pub const PERMISSION_TOKEN_META_KEY: &str = "permission_token";

/// Build the default Tier-aware L1 [`MethodAllowList`] for an `elfin` host `App`.
///
/// Default-deny for all plugin-to-plugin calls while allowing surviving root host contexts:
/// - `elfin-engine` → `provider@1`, `tools@1`, `session@1`, `context@1`, `permission@1`, `approval@1`
/// - `elfin-context` → `provider@1::complete`, `session@1::put_artifact`
/// - `elfin-tools` → `session@1::read_artifact`
/// - `elfin-permission` → `approval@1` only
/// - `elfin-cli` → `engine@1`, `provider@1::list_models`, `permission@1::{list_rules, grant_rule, clear_session_rules}`,
///   `approval@1::{allow_session_tool, clear_session_rules}` (never `tools@1::execute`)
pub fn build_default_method_allow_list() -> MethodAllowList {
    MethodAllowList::new()
        .allow_plugin_service("elfin-engine", "provider@1")
        .allow_plugin_service("elfin-engine", "tools@1")
        .allow_plugin_service("elfin-engine", "session@1")
        .allow_plugin_service("elfin-engine", "context@1")
        .allow_plugin_service("elfin-engine", "permission@1")
        .allow_plugin_service("elfin-engine", "approval@1")
        .allow_plugin_method("elfin-context", "provider@1", "complete")
        .allow_plugin_method("elfin-context", "session@1", "put_artifact")
        .allow_plugin_method("elfin-tools", "session@1", "read_artifact")
        .allow_plugin_service("elfin-permission", "approval@1")
        .allow_plugin_service("elfin-cli", "engine@1")
        .allow_plugin_method("elfin-cli", "provider@1", "list_models")
        .allow_plugin_methods(
            "elfin-cli",
            "permission@1",
            ["list_rules", "grant_rule", "clear_session_rules"],
        )
        .allow_plugin_methods(
            "elfin-cli",
            "approval@1",
            ["allow_session_tool", "clear_session_rules"],
        )
}

/// Host-mounted L2 [`CallInterceptor`] enforcing non-bypassable Hard Deny and single-use
/// argument-bound decision token verification on `tools@1::{execute, execute_stream}`.
///
/// Only intercepts `tools@1` (never `permission@1` or `approval@1`), eliminating reentrancy and
/// double-prompting while ensuring no plugin can invoke `tools@1` without passing permission
/// governance.
pub struct PermissionCallInterceptor {
    service: Arc<PermissionService>,
}

impl PermissionCallInterceptor {
    pub fn new(service: Arc<PermissionService>) -> Self {
        Self { service }
    }
}

fn deny_payload(code: &str, reason: String) -> ErrorPayload {
    ErrorPayload::new(reason)
        .with_code(code)
        .with_category("permission")
        .with_certainty("not_executed")
        .with_retry("never")
}

impl CallInterceptor for PermissionCallInterceptor {
    fn name(&self) -> &str {
        "elfin-permission-l2"
    }

    fn before_call(
        &self,
        call: CallInvocation,
        args: Config,
        cancel: CancelToken,
    ) -> BoxFuture<std::result::Result<InterceptDecision, ErrorPayload>> {
        if call.service.as_ref() != "tools@1"
            || !matches!(call.method.as_ref(), "execute" | "execute_stream")
        {
            return Box::pin(std::future::ready(Ok(InterceptDecision::Allow)));
        }

        if cancel.is_cancelled() {
            return Box::pin(std::future::ready(Err(ErrorPayload::new(
                "permission interceptor cancelled",
            )
            .with_code("host_cancel")
            .with_category("cancel")
            .with_certainty("not_executed")
            .with_retry("safe"))));
        }

        // 1. Unforgeable CallerIdentity check (never trust caller_meta for identity).
        if !(call.caller.is_root || call.caller.plugin == "elfin-engine") {
            return Box::pin(std::future::ready(Ok(InterceptDecision::Deny(
                deny_payload(
                    "permission.unauthorized_caller",
                    format!(
                        "caller `{}` is not authorized to invoke tools@1::{}",
                        call.caller.plugin, call.method
                    ),
                ),
            ))));
        }

        let tool_name = args
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let tool_args = args.get("arguments").unwrap_or(&serde_json::Value::Null);
        let session_id = args.get("session_id").and_then(serde_json::Value::as_str);

        // 2. Always enforce non-bypassable Hard Deny directly on wire arguments.
        if let Some((_, reason)) = self.service.check_hard_deny_only(tool_name, tool_args) {
            return Box::pin(std::future::ready(Ok(InterceptDecision::Deny(
                deny_payload("permission.hard_deny", reason),
            ))));
        }

        // 3. Verify and consume single-use argument-bound decision token if attached.
        let token = call
            .caller_meta
            .as_ref()
            .and_then(|m| m.get(PERMISSION_TOKEN_META_KEY))
            .and_then(serde_json::Value::as_str);
        if let Some(tok) = token {
            if self
                .service
                .consume_decision_token(tok, session_id, tool_name, tool_args)
            {
                return Box::pin(std::future::ready(Ok(InterceptDecision::Allow)));
            }
            return Box::pin(std::future::ready(Ok(InterceptDecision::Deny(
                deny_payload(
                    "permission.invalid_token",
                    format!(
                        "invalid, expired, or argument-mismatched permission token for `{tool_name}`"
                    ),
                ),
            ))));
        }

        // 4. Root host calls without a token still obey Hard Deny (above); non-root engine calls
        // without a token fall back to non-interactive policy evaluation (fail-closed).
        if call.caller.is_root {
            return Box::pin(std::future::ready(Ok(InterceptDecision::Allow)));
        }

        match self
            .service
            .evaluate_non_interactive(session_id, tool_name, tool_args)
        {
            Ok(()) => Box::pin(std::future::ready(Ok(InterceptDecision::Allow))),
            Err((code, reason)) => Box::pin(std::future::ready(Ok(InterceptDecision::Deny(
                deny_payload(&code, reason),
            )))),
        }
    }
}
