//! Host-level L1 (`MethodAllowList`) and L2 (`PermissionCallInterceptor`) enforcement adapters
//! built atop `corin 1.2.0` (ADR 0005).

use crate::policy::cancel_payload;
use crate::rules::check_hard_deny_with_workspace;
use crate::service::{PermissionService, PermissionServiceHandle};
use corin::core::{
    run_blocking_io, ArgsAccess, ArgsView, BlockingError, BoxFuture, CallInterceptor,
    CallInvocation, CancelToken, Config, ErrorPayload, InterceptDecision, InterceptFilter,
    InterceptPhase, MethodAllowList, SyncInterceptResult,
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

    fn filter(&self) -> InterceptFilter {
        InterceptFilter::Methods(&[
            (TOOLS_SERVICE_KEY, "execute"),
            (TOOLS_SERVICE_KEY, "execute_stream"),
            (TOOLS_SERVICE_KEY, "release_session"),
        ])
    }

    fn args_access(&self) -> ArgsAccess {
        ArgsAccess::ReadOnly
    }

    fn phase(&self) -> InterceptPhase {
        InterceptPhase::Verify
    }

    fn before_call_sync(
        &self,
        call: &CallInvocation,
        args: &ArgsView<'_>,
        cancel: &CancelToken,
    ) -> SyncInterceptResult {
        self.intercept(call, || args.as_config().unwrap_or(&Config::Null), cancel)
    }

    fn before_call(
        &self,
        call: CallInvocation,
        args: Config,
        cancel: CancelToken,
    ) -> BoxFuture<Result<InterceptDecision, ErrorPayload>> {
        match self.intercept(&call, || &args, &cancel) {
            SyncInterceptResult::Decision(result) => Box::pin(std::future::ready(result)),
            SyncInterceptResult::DeferAsync(check) => check,
            SyncInterceptResult::FallbackLegacy => {
                unreachable!("permission always decides or defers")
            }
        }
    }
}

impl PermissionCallInterceptor {
    fn intercept<'a>(
        &self,
        call: &CallInvocation,
        args: impl FnOnce() -> &'a Config,
        cancel: &CancelToken,
    ) -> SyncInterceptResult {
        use SyncInterceptResult::Decision;
        if !self.filter().matches(&call.service, &call.method) {
            return Decision(Ok(InterceptDecision::Allow));
        }
        if cancel.is_cancelled() {
            return Decision(Err(cancel_payload("permission interceptor cancelled")));
        }

        // Only Corin's caller identity can authorize lifecycle and execution calls.
        let is_root = call.caller.is_root;
        if !(is_root || call.caller.plugin == "elfin-engine") {
            return Decision(Ok(InterceptDecision::Deny(deny_payload(
                "permission.unauthorized_caller",
                format!(
                    "caller `{}` is not authorized to invoke tools@1::{}",
                    call.caller.plugin, call.method
                ),
            ))));
        }
        if call.method.as_ref() == "release_session" {
            return Decision(Ok(InterceptDecision::Allow));
        }
        let Some(service) = self.handle.current() else {
            return Decision(Ok(InterceptDecision::Deny(deny_payload(
                "permission.service_unavailable",
                "permission@1 service is not currently mounted (fail-closed)".to_string(),
            ))));
        };

        let args = args();
        let name = args.get("name").and_then(Config::as_str).unwrap_or("");
        let arguments = args.get("arguments").unwrap_or(&Config::Null);
        let session_id = args.get("session_id").and_then(Config::as_str);
        let token = call
            .caller_meta
            .as_ref()
            .and_then(|m| m.get(PERMISSION_TOKEN_META_KEY))
            .and_then(Config::as_str);
        let (workspace, paths) = service.hard_deny_config();

        // No filesystem work: check borrowed arguments before spending a token.
        if workspace.is_none() {
            if let Some((_, reason)) = check_hard_deny_with_workspace(name, arguments, &paths, None)
            {
                return Decision(Ok(hard_deny(reason)));
            }
            if let Some(decision) =
                token_or_root(&service, token, is_root, session_id, name, arguments)
            {
                return Decision(Ok(decision));
            }
        }

        // Only the fields used after suspension need to outlive the borrowed view.
        let (name, arguments) = (name.to_owned(), arguments.clone());
        let session_id = session_id.map(str::to_owned);
        let token = token.map(str::to_owned);
        let cancel = cancel.clone();
        SyncInterceptResult::DeferAsync(Box::pin(async move {
            let session_id = session_id.as_deref();
            let (name, arguments) = if let Some(root) = workspace {
                // Move the arguments back from the blocking worker for token/policy checks.
                let result = run_blocking_io(cancel.clone(), move |_| {
                    let hit =
                        check_hard_deny_with_workspace(&name, &arguments, &paths, Some(&root));
                    (name, arguments, hit)
                })
                .await;
                let (name, arguments) = match result {
                    Ok((_, _, Some((_, reason)))) => return Ok(hard_deny(reason)),
                    Ok((name, arguments, None)) => (name, arguments),
                    Err(
                        BlockingError::CancelledBeforeStart(_)
                        | BlockingError::CancelledInFlight(_),
                    ) => {
                        return Err(cancel_payload("permission interceptor cancelled"));
                    }
                    Err(BlockingError::Failed(msg)) => {
                        return Ok(hard_deny(format!(
                            "workspace path verification failed (fail-closed): {msg}"
                        )))
                    }
                };
                if let Some(decision) = token_or_root(
                    &service,
                    token.as_deref(),
                    is_root,
                    session_id,
                    &name,
                    &arguments,
                ) {
                    return Ok(decision);
                }
                (name, arguments)
            } else {
                (name, arguments)
            };

            match service
                .evaluate_non_interactive_async(session_id, &name, &arguments, &cancel)
                .await
                .map_err(|e| *e)?
            {
                Ok(()) => Ok(InterceptDecision::Allow),
                Err((code, reason)) => Ok(InterceptDecision::Deny(deny_payload(&code, reason))),
            }
        }))
    }
}

fn hard_deny(reason: String) -> InterceptDecision {
    InterceptDecision::Deny(deny_payload("permission.hard_deny", reason))
}

/// Called only after Hard Deny. An engine call without a token still needs policy evaluation.
fn token_or_root(
    service: &PermissionService,
    token: Option<&str>,
    is_root: bool,
    session_id: Option<&str>,
    name: &str,
    arguments: &Config,
) -> Option<InterceptDecision> {
    if let Some(token) = token {
        return Some(
            if service.consume_decision_token(token, session_id, name, arguments) {
                InterceptDecision::Allow
            } else {
                InterceptDecision::Deny(deny_payload(
                    "permission.invalid_token",
                    format!(
                        "invalid, expired, or argument-mismatched permission token for `{name}`"
                    ),
                ))
            },
        );
    }
    if !is_root {
        return None;
    }
    if let Some(sid) = session_id {
        if !matches!(
            name,
            "read_file" | "read_image" | "list_dir" | "search_files" | "read_artifact" | "skill"
        ) {
            service.invalidate_classifier_cache(sid);
        }
    }
    Some(InterceptDecision::Allow)
}
