//! Host-level L1 (`MethodAllowList`) and L2 (`PermissionCallInterceptor`) enforcement adapters
//! built atop `corin 1.2.0` (ADR 0005).

use crate::service::{PermissionService, PermissionServiceHandle};
use corin::core::{
    BoxFuture, CallInterceptor, CallInvocation, CancelToken, Config, ErrorPayload,
    InterceptDecision, MethodAllowList,
};
use elfin_ir::{
    APPROVAL_SERVICE_KEY, CONTEXT_SERVICE_KEY, ENGINE_SERVICE_KEY, HOOKS_SERVICE_KEY,
    PERMISSION_SERVICE_KEY, PROVIDER_SERVICE_KEY, SESSION_SERVICE_KEY, SKILLS_SERVICE_KEY,
    TOOLS_SERVICE_KEY, WEB_SERVICE_KEY,
};
use std::sync::Arc;

/// `caller_meta` key carrying the single-use, argument-bound decision token issued by
/// `permission@1::evaluate` and verified+consumed by [`PermissionCallInterceptor`].
pub const PERMISSION_TOKEN_META_KEY: &str = "permission_token";

pub const FRONTEND_PERMISSION_METHODS: [&str; 7] = [
    "get_mode",
    "set_mode",
    "cycle_mode",
    "list_rules",
    "grant_rule",
    "clear_session_rules",
    "audit_status",
];

/// Common product grants. Host adds the evaluator identity in its own layer.
pub fn build_core_method_allow_list() -> MethodAllowList {
    MethodAllowList::new()
        .allow_plugin_service("elfin-engine", PROVIDER_SERVICE_KEY)
        .allow_plugin_service("elfin-engine", TOOLS_SERVICE_KEY)
        .allow_plugin_service("elfin-engine", SESSION_SERVICE_KEY)
        .allow_plugin_methods(
            "elfin-driver",
            elfin_ir::goal::ENGINE_CONTROL_KEY,
            ["check_history", "cancel_attempt", "run_stream"],
        )
        .allow_plugin_methods(
            "elfin-driver",
            elfin_ir::goal::SERVICE_KEY,
            ["goal_load", "goal_cas"],
        )
        .allow_plugin_methods(
            "elfin-engine",
            elfin_ir::goal::SERVICE_KEY,
            [
                "ordinary",
                "controlled_read",
                "controlled_append",
                "confirm_effect",
            ],
        )
        .allow_plugin_service("elfin-engine", CONTEXT_SERVICE_KEY)
        .allow_plugin_service("elfin-engine", PERMISSION_SERVICE_KEY)
        .allow_plugin_method("elfin-engine", HOOKS_SERVICE_KEY, "run")
        .allow_plugin_methods(
            "elfin-engine",
            SKILLS_SERVICE_KEY,
            ["capabilities", "catalog", "load"],
        )
        .allow_plugin_method("elfin-engine", APPROVAL_SERVICE_KEY, "decide")
        .allow_plugin_service("elfin-cli", ENGINE_SERVICE_KEY)
        .allow_plugin_method("elfin-cli", PROVIDER_SERVICE_KEY, "list_models")
        .allow_plugin_method("elfin-cli", WEB_SERVICE_KEY, "capabilities")
        .allow_plugin_methods(
            "elfin-cli",
            SKILLS_SERVICE_KEY,
            [
                "capabilities",
                "status",
                "catalog",
                "search",
                "trust_project",
                "revoke_project",
                "reload",
            ],
        )
        .allow_plugin_methods(
            "elfin-cli",
            HOOKS_SERVICE_KEY,
            ["status", "trust_project", "revoke_project"],
        )
        .allow_plugin_methods(
            "elfin-cli",
            PERMISSION_SERVICE_KEY,
            FRONTEND_PERMISSION_METHODS,
        )
        .allow_plugin_methods(
            "elfin-context",
            PROVIDER_SERVICE_KEY,
            ["complete", "list_models"],
        )
        .allow_plugin_method("elfin-context", SESSION_SERVICE_KEY, "put_artifact")
        .allow_plugin_method("elfin-tools", SESSION_SERVICE_KEY, "read_artifact")
        .allow_plugin_method(
            "elfin-composite-tools",
            SESSION_SERVICE_KEY,
            "read_artifact",
        )
        .allow_plugin_service("elfin-composite-tools", WEB_SERVICE_KEY)
        .allow_plugin_methods(
            "elfin-composite-tools",
            SKILLS_SERVICE_KEY,
            ["capabilities", "search", "load", "read_resource"],
        )
        .allow_plugin_method("elfin-tools-remote", SESSION_SERVICE_KEY, "read_artifact")
        .allow_plugin_method("elfin-permission", APPROVAL_SERVICE_KEY, "decide")
        .allow_plugin_method("elfin-permission", PROVIDER_SERVICE_KEY, "complete")
}

/// Compatibility policy for embedded callers using stateful approval@1.
/// Product frontends should use `elfin_host::build_default_method_allow_list`.
pub fn build_default_method_allow_list() -> MethodAllowList {
    build_core_method_allow_list()
        .allow_plugin_service("elfin-engine", APPROVAL_SERVICE_KEY)
        .allow_plugin_service("elfin-permission", APPROVAL_SERVICE_KEY)
}

/// Host-mounted L2 [`CallInterceptor`] enforcing non-bypassable Hard Deny and single-use
/// argument-bound decision token verification on `tools@1::{execute, execute_stream}`.
///
/// Only intercepts `tools@1` (never `permission@1` or `approval@1`), eliminating reentrancy and
/// double-prompting while ensuring no plugin can invoke `tools@1` without passing permission
/// governance.
pub struct PermissionCallInterceptor {
    handle: PermissionServiceHandle,
}

impl PermissionCallInterceptor {
    /// Create an interceptor bound to a single static [`PermissionService`] instance.
    pub fn new(service: Arc<PermissionService>) -> Self {
        Self {
            handle: PermissionServiceHandle::static_service(service),
        }
    }

    /// Create a generation-aware interceptor bound to a [`PermissionServiceHandle`] from
    /// [`crate::PermissionPlugin::service_handle`], tracking full plugin reloads and failing
    /// closed whenever `permission@1` is unmounted.
    pub fn from_handle(handle: PermissionServiceHandle) -> Self {
        Self { handle }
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
        if call.service.as_ref() != TOOLS_SERVICE_KEY
            || !matches!(
                call.method.as_ref(),
                "execute" | "execute_stream" | "release_session"
            )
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

        // Lifecycle operations require a trusted caller, but have no model arguments.
        if call.method.as_ref() == "release_session" {
            return Box::pin(std::future::ready(Ok(InterceptDecision::Allow)));
        }

        let Some(service) = self.handle.current() else {
            return Box::pin(std::future::ready(Ok(InterceptDecision::Deny(
                deny_payload(
                    "permission.service_unavailable",
                    "permission@1 service is not currently mounted (fail-closed)".to_string(),
                ),
            ))));
        };

        let tool_name = args
            .get("name")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        let tool_args = args
            .get("arguments")
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let session_id = args
            .get("session_id")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let token = call
            .caller_meta
            .as_ref()
            .and_then(|m| m.get(PERMISSION_TOKEN_META_KEY))
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let is_root = call.caller.is_root;

        Box::pin(async move {
            // 2. Always enforce non-bypassable Hard Deny directly on wire arguments.
            if let Some((_, reason)) = service
                .check_hard_deny_only_async(&tool_name, &tool_args, &cancel)
                .await
                .map_err(|e| *e)?
            {
                return Ok(InterceptDecision::Deny(deny_payload(
                    "permission.hard_deny",
                    reason,
                )));
            }

            // 3. Verify and consume single-use argument-bound decision token if attached.
            if let Some(tok) = token.as_deref() {
                if service.consume_decision_token(
                    tok,
                    session_id.as_deref(),
                    &tool_name,
                    &tool_args,
                ) {
                    return Ok(InterceptDecision::Allow);
                }
                return Ok(InterceptDecision::Deny(deny_payload(
                    "permission.invalid_token",
                    format!(
                        "invalid, expired, or argument-mismatched permission token for `{tool_name}`"
                    ),
                )));
            }

            // 4. Root host calls without a token still obey Hard Deny (above); non-root engine calls
            // without a token fall back to non-interactive policy evaluation (fail-closed).
            if is_root {
                if let Some(sid) = session_id.as_deref() {
                    if !matches!(
                        tool_name.as_str(),
                        "read_file"
                            | "read_image"
                            | "list_dir"
                            | "search_files"
                            | "read_artifact"
                            | "skill"
                    ) {
                        service.invalidate_classifier_cache(sid);
                    }
                }
                return Ok(InterceptDecision::Allow);
            }

            match service
                .evaluate_non_interactive_async(
                    session_id.as_deref(),
                    &tool_name,
                    &tool_args,
                    &cancel,
                )
                .await
                .map_err(|e| *e)?
            {
                Ok(()) => Ok(InterceptDecision::Allow),
                Err((code, reason)) => Ok(InterceptDecision::Deny(deny_payload(&code, reason))),
            }
        })
    }
}
