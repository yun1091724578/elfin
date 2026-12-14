//! Session-scoped `"approval@1"` Corin service built with `corin`'s
//! `#[corin::service]` / `#[corin::service_impl]` macros (`CallContext` + `trace_native_calls`).

use crate::config::ApprovalMode;
use crate::error::{EngineError, EngineErrorKind, EngineResult};
use crate::policy::tool::{
    ApprovalDecision, ApprovalProvider, GovernedToolPolicy, ToolCallContext, ToolPolicy,
};
use corin::core::sync::RwLock;
use corin::core::{BoxFuture, CallOptions, CancelToken, Config, Ctx, Plugin, Result};
use corin::{CallContext, ErrorPayload};
pub use elfin_contracts::{ApprovalContract, ApprovalContractClient, ApprovalContractService};
use elfin_ir::{ApprovalRequest, ApprovalResponse, APPROVAL_SERVICE_KEY};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

const DEFAULT_MAX_APPROVAL_SESSIONS: usize = 4096;

/// Fail-closed `"approval@1"` implementation with per-session tool allowlists (`"*"` = all tools
/// in that session) and an optional interactive fallback [`ApprovalProvider`].
///
/// Legacy shim retained through Phase 3.5 Wave 3 for downstream `cli`/`eval`/`integration-tests`
/// compilation; scheduled for removal in Wave 4 once callers migrate to
/// `elfin_contracts::ApprovalProvider` + `elfin_permission::ApprovalPlugin`.
#[doc(hidden)]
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
        let mut guard = self.rules.write();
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
        let mut guard = self.rules.write();
        guard.remove(session_id).is_some()
    }

    pub fn is_allowed_for_session(&self, session_id: &str, tool_name: &str) -> bool {
        let guard = self.rules.read();
        guard
            .get(session_id)
            .is_some_and(|set| set.contains(tool_name) || set.contains("*"))
    }
}

#[corin::service_impl]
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
                granted_rule: None,
                switch_mode: None,
            });
        }
        let Some(fallback) = self.fallback.as_ref().map(Arc::clone) else {
            return Ok(ApprovalResponse {
                approved: false,
                reason: Some("no approval rule or fallback provider (fail-closed)".to_string()),
                granted_rule: None,
                switch_mode: None,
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
            annotations: req.annotations,
            consecutive_identical_calls: req.consecutive_identical_calls,
            suggested_rules: req.suggested_rules,
            current_mode: req.current_mode,
            risk_reason: req.risk_reason,
            switchable_modes: req.switchable_modes,
        };
        match fallback.approve(tool_ctx, ctx.cancel().clone()).await {
            Ok(ApprovalDecision::Approve) => Ok(ApprovalResponse {
                approved: true,
                reason: None,
                granted_rule: None,
                switch_mode: None,
            }),
            Ok(ApprovalDecision::ApproveWithRule(rule)) => Ok(ApprovalResponse {
                approved: true,
                reason: None,
                granted_rule: Some(rule),
                switch_mode: None,
            }),
            Ok(ApprovalDecision::ApproveAndSwitchMode(mode)) => Ok(ApprovalResponse {
                approved: true,
                reason: None,
                granted_rule: None,
                switch_mode: Some(mode),
            }),
            Ok(ApprovalDecision::Deny { reason }) => Ok(ApprovalResponse {
                approved: false,
                reason: Some(reason),
                granted_rule: None,
                switch_mode: None,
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
                granted_rule: None,
                switch_mode: None,
            }),
        }
    }

    async fn allow_session_tool(
        &self,
        ctx: CallContext,
        session_id: String,
        tool_name: String,
    ) -> std::result::Result<bool, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(ErrorPayload::new("approval allow_session_tool cancelled")
                .with_code("host_cancel")
                .with_category("cancel")
                .with_certainty("not_executed")
                .with_retry("safe"));
        }
        Ok(self.allow_session_tool_sync(&session_id, &tool_name))
    }

    async fn clear_session_rules(
        &self,
        ctx: CallContext,
        session_id: String,
    ) -> std::result::Result<bool, ErrorPayload> {
        if ctx.is_cancelled() {
            return Err(ErrorPayload::new("approval clear_session_rules cancelled")
                .with_code("host_cancel")
                .with_category("cancel")
                .with_certainty("not_executed")
                .with_retry("safe"));
        }
        Ok(self.clear_session_rules_sync(&session_id))
    }
}

/// Corin T1 plugin mounting `SessionApprovalService` on `"approval@1"`.
///
/// Legacy shim retained through Phase 3.5 Wave 3 for downstream `cli`/`eval`/`integration-tests`
/// compilation; scheduled for removal in Wave 4 once callers migrate to
/// `elfin_contracts::ApprovalProvider` + `elfin_permission::ApprovalPlugin`.
#[doc(hidden)]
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
        "elfin-approval"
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

/// Fail-closed [`ApprovalProvider`] delegating to Corin `"approval@1"` via [`ApprovalContractClient`].
#[derive(Clone)]
pub struct CorinApprovalProvider {
    ctx: Ctx,
    require_service: bool,
}

impl CorinApprovalProvider {
    pub fn new(ctx: Ctx) -> Self {
        Self {
            ctx,
            require_service: true,
        }
    }

    pub fn with_auto_allow_when_unmounted(ctx: Ctx) -> Self {
        Self {
            ctx,
            require_service: false,
        }
    }
}

pub fn build_default_tool_policy(
    ctx: &Ctx,
    mode: ApprovalMode,
    spill_dir: Option<&str>,
) -> Arc<dyn ToolPolicy> {
    let mut governed = match mode {
        ApprovalMode::AllowAll => GovernedToolPolicy::new().with_require_approval_for_writes(false),
        ApprovalMode::FailClosedWrites => GovernedToolPolicy::new()
            .with_require_approval_for_writes(true)
            .with_approval_provider(Arc::new(CorinApprovalProvider::new(ctx.clone()))),
        ApprovalMode::Auto => GovernedToolPolicy::new()
            .with_require_approval_for_writes(true)
            .with_approval_provider(Arc::new(
                CorinApprovalProvider::with_auto_allow_when_unmounted(ctx.clone()),
            )),
    };
    if let Some(dir) = spill_dir.map(str::trim).filter(|s| !s.is_empty()) {
        governed = governed.with_spill(
            std::path::PathBuf::from(dir),
            crate::config::DEFAULT_MAX_TOOL_OUTPUT_BYTES,
        );
    }
    Arc::new(governed)
}

impl ApprovalProvider for CorinApprovalProvider {
    fn approve(
        &self,
        req: ToolCallContext,
        cancel: CancelToken,
    ) -> BoxFuture<EngineResult<ApprovalDecision>> {
        let ctx = self.ctx.clone();
        let require_service = self.require_service;
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(EngineError::cancelled("tool approval cancelled"));
            }
            // When Tier-1 `permission@1` is mounted, `permission@1::evaluate` owns the single
            // interactive `approval@1::decide` delegation so callers never double-prompt.
            if ctx.get(elfin_ir::PERMISSION_SERVICE_KEY).is_some() {
                return Ok(ApprovalDecision::Approve);
            }
            if ctx.get(APPROVAL_SERVICE_KEY).is_none() {
                if !require_service {
                    return Ok(ApprovalDecision::Approve);
                }
                return Ok(ApprovalDecision::Deny {
                    reason: format!(
                        "Corin `{APPROVAL_SERVICE_KEY}` service is not mounted (fail-closed)"
                    ),
                });
            }
            let wire = ApprovalRequest {
                session_id: req.session_id,
                run_id: req.run_id,
                turn: req.turn,
                tool_call_id: req.tool_call_id,
                tool_name: req.tool_name,
                arguments: req.arguments,
                read_only: req.read_only,
                parallel_safe: req.parallel_safe,
                annotations: req.annotations,
                consecutive_identical_calls: req.consecutive_identical_calls,
                suggested_rules: Vec::new(),
                current_mode: req.current_mode,
                risk_reason: req.risk_reason,
                switchable_modes: req.switchable_modes,
            };
            let resp = ApprovalContractClient::new(&ctx)
                .with_options(CallOptions::new().with_cancel(cancel.clone()))
                .decide(wire)
                .await
                .map_err(|e| {
                    if cancel.is_cancelled() || error_is_cancel(&e) {
                        EngineError::cancelled("tool approval cancelled")
                    } else {
                        EngineError::protocol(format!("approval@1::decide failed: {e}"))
                    }
                })?;
            if resp.approved {
                Ok(ApprovalDecision::Approve)
            } else {
                Ok(ApprovalDecision::Deny {
                    reason: resp
                        .reason
                        .unwrap_or_else(|| "denied by approval@1".to_string()),
                })
            }
        })
    }
}

fn error_is_cancel(err: &corin::core::Error) -> bool {
    let payload = corin::core::to_error_payload(err.as_ref());
    payload.category == "cancel" || payload.code == "host_cancel"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn corin_approval_provider_maps_server_host_cancel_payload_to_cancelled() {
        use corin::core::{
            App, BoxFuture, CallContext, Config, Dyn, ErrorPayload, ExternService, Plugin,
        };

        struct CancelApprovalSvc;
        impl ExternService for CancelApprovalSvc {
            fn service(&self) -> &str {
                APPROVAL_SERVICE_KEY
            }
            fn version(&self) -> u32 {
                1
            }
            fn methods(&self) -> Vec<String> {
                vec!["decide".to_string()]
            }
            fn call(
                &self,
                _call_ctx: CallContext,
                _method: String,
                _args: Config,
            ) -> BoxFuture<corin::core::Result<Config>> {
                Box::pin(async move {
                    let payload = ErrorPayload::new("approval cancelled on server")
                        .with_code("host_cancel")
                        .with_category("cancel");
                    Err(Box::new(payload) as corin::core::Error)
                })
            }
        }

        struct CancelApprovalPlugin;
        impl Plugin for CancelApprovalPlugin {
            fn name(&self) -> &str {
                "test-cancel-approval"
            }
            fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<corin::core::Result<()>> {
                Box::pin(async move {
                    let svc = Arc::new(CancelApprovalSvc);
                    let dyn_svc = Dyn::shared(Arc::clone(&svc)).with_adapter(svc);
                    ctx.provide(APPROVAL_SERVICE_KEY, dyn_svc)?;
                    Ok(())
                })
            }
        }

        let app = App::new();
        app.plugin(Arc::new(CancelApprovalPlugin), serde_json::json!(null))
            .await
            .expect("mount");

        let provider = CorinApprovalProvider::new(app.root.clone());
        let caller_cancel = CancelToken::new();
        let err = provider
            .approve(
                ToolCallContext {
                    session_id: "s1".to_string(),
                    run_id: "r1".to_string(),
                    turn: 1,
                    tool_call_id: "tc1".to_string(),
                    tool_name: "shell".to_string(),
                    arguments: serde_json::json!({ "command": "echo hi" }),
                    read_only: false,
                    parallel_safe: false,
                    annotations: elfin_ir::ToolAnnotations {
                        destructive: true,
                        idempotent: false,
                        open_world: true,
                        source: Some("builtin".to_string()),
                    },
                    consecutive_identical_calls: 0,
                    suggested_rules: Vec::new(),
                    current_mode: None,
                    risk_reason: None,
                    switchable_modes: Vec::new(),
                },
                caller_cancel,
            )
            .await
            .expect_err("must propagate cancel");
        assert_eq!(err.kind, EngineErrorKind::Cancelled);
        app.close().await;
    }

    #[test]
    fn engine_config_validates_spill_dir_and_builds_policy() {
        let bad = crate::config::EnginePluginConfig {
            spill_dir: Some("   ".to_string()),
            ..Default::default()
        };
        assert!(crate::config::validate_config(&bad).is_err());

        let ok = crate::config::EnginePluginConfig {
            spill_dir: Some("eval-spill".to_string()),
            ..Default::default()
        };
        assert!(crate::config::validate_config(&ok).is_ok());
    }
}
