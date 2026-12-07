//! Session-scoped `"approval@1"` Cordis service built with `rust-cordis`'s
//! `#[cordis::service]` / `#[cordis::service_impl]` macros (`CallContext` + `trace_native_calls`).

use crate::config::ApprovalMode;
use crate::error::{EngineError, EngineErrorKind, EngineResult};
use crate::policy::tool::{
    ApprovalDecision, ApprovalProvider, GovernedToolPolicy, ToolCallContext, ToolPolicy,
};
use cordis::core::{BoxFuture, CallOptions, CancelToken, Config, Ctx, Plugin, Result};
use cordis::{CallContext, ErrorPayload};
use elfin_ir::{ApprovalRequest, ApprovalResponse, APPROVAL_SERVICE_KEY};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

#[cordis::service(name = "approval", version = 1, envelope = "object")]
pub trait ApprovalContract {
    async fn decide(
        &self,
        ctx: CallContext,
        #[flatten] req: ApprovalRequest,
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

/// Fail-closed [`ApprovalProvider`] delegating to Cordis `"approval@1"` via [`ApprovalContractClient`].
#[derive(Clone)]
pub struct CordisApprovalProvider {
    ctx: Ctx,
    require_service: bool,
}

impl CordisApprovalProvider {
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
            .with_approval_provider(Arc::new(CordisApprovalProvider::new(ctx.clone()))),
        ApprovalMode::Auto => GovernedToolPolicy::new()
            .with_require_approval_for_writes(true)
            .with_approval_provider(Arc::new(
                CordisApprovalProvider::with_auto_allow_when_unmounted(ctx.clone()),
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

impl ApprovalProvider for CordisApprovalProvider {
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
            if ctx.get(APPROVAL_SERVICE_KEY).is_none() {
                if !require_service {
                    return Ok(ApprovalDecision::Approve);
                }
                return Ok(ApprovalDecision::Deny {
                    reason: format!(
                        "Cordis `{APPROVAL_SERVICE_KEY}` service is not mounted (fail-closed)"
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
                consecutive_identical_calls: req.consecutive_identical_calls,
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

fn error_is_cancel(err: &cordis::core::Error) -> bool {
    let payload = cordis::core::to_error_payload(err.as_ref());
    payload.category == "cancel" || payload.code == "host_cancel"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cordis_approval_provider_maps_server_host_cancel_payload_to_cancelled() {
        use cordis::core::{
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
            ) -> BoxFuture<cordis::core::Result<Config>> {
                Box::pin(async move {
                    let payload = ErrorPayload::new("approval cancelled on server")
                        .with_code("host_cancel")
                        .with_category("cancel");
                    Err(Box::new(payload) as cordis::core::Error)
                })
            }
        }

        struct CancelApprovalPlugin;
        impl Plugin for CancelApprovalPlugin {
            fn name(&self) -> &str {
                "test-cancel-approval"
            }
            fn apply(&self, ctx: Ctx, _config: Config) -> BoxFuture<cordis::core::Result<()>> {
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

        let provider = CordisApprovalProvider::new(app.root.clone());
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
                    consecutive_identical_calls: 0,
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
