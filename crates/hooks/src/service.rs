//! Corin `hooks@1` service implementation (`HooksService`).

use crate::config::{load_hooks_snapshot, HooksPluginConfig};
use crate::runner::execute_hook_rule;
use crate::trust::{check_project_trust, grant_project_trust, revoke_project_trust};
use corin::core::{
    run_blocking_io, BlockingError, BoxFuture, CallContext, CancelToken, ErrorPayload,
};
use corin_process::{BoundedReaper, BoundedReaperConfig};
use elfin_contracts::HookContract;
use elfin_ir::{
    HookDecision, HookEvent, HookRuleSummary, HookRunOutcome, HookRunRequest, HookScope,
    HookStatus, HookTrustResult,
};
use std::path::PathBuf;
use std::sync::Arc;

/// Tier-1 service implementing [`HookContract`] (`hooks@1`).
///
/// Reloads hooks metadata cleanly on demand (respecting SHA-256 project fingerprint trust) so
/// `/hooks trust`, `/hooks revoke`, or editing `~/.elfin/hooks.json` takes effect immediately
/// without restarting the process.
#[derive(Clone)]
pub struct HooksService {
    config: Arc<HooksPluginConfig>,
    reaper: Arc<BoundedReaper>,
}

fn cancelled(message: impl Into<String>) -> Box<ErrorPayload> {
    Box::new(
        ErrorPayload::new(message)
            .with_code("host_cancel")
            .with_category("cancel")
            .with_certainty("not_executed")
            .with_retry("safe"),
    )
}

fn resolve_trust_store_or_err(
    cfg: &HooksPluginConfig,
) -> Result<elfin_fs::OutsideWorkspacePath, HookTrustResult> {
    match cfg.validated_trust_store_path() {
        Ok(Some(path)) => Ok(path),
        Ok(None) => Err(HookTrustResult {
            trusted: false,
            project_file: None,
            sha256: None,
            message: "cannot resolve home directory for hook trust store".to_string(),
        }),
        Err(err) => Err(HookTrustResult {
            trusted: false,
            project_file: None,
            sha256: None,
            message: err,
        }),
    }
}

impl HooksService {
    pub fn new(config: HooksPluginConfig) -> Self {
        Self {
            config: Arc::new(config),
            reaper: BoundedReaper::new(BoundedReaperConfig::default()),
        }
    }

    pub(crate) fn close_reaper(&self) {
        // Stop new launches immediately. Corin drains admitted children on its own threads.
        self.reaper.shutdown(std::time::Duration::ZERO);
    }

    pub fn config(&self) -> &HooksPluginConfig {
        &self.config
    }

    fn workspace_path(&self) -> Option<PathBuf> {
        self.config
            .workspace_root
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    }

    pub async fn run_hooks(
        &self,
        req: HookRunRequest,
        cancel: CancelToken,
    ) -> Result<HookRunOutcome, Box<ErrorPayload>> {
        if !self.config.enabled {
            return Ok(HookRunOutcome::allow());
        }
        if cancel.is_cancelled() {
            return Err(cancelled("hooks@1 execution cancelled"));
        }
        let cfg = Arc::clone(&self.config);
        let ws = self.workspace_path();
        let (rules, project_trusted, ws) = run_blocking_io(cancel.clone(), move |_| {
            let loaded = load_hooks_snapshot(&cfg);
            let project_trusted = match (
                loaded.project_sha256.as_deref(),
                ws.as_deref(),
                cfg.validated_trust_store_path(),
            ) {
                (Some(sha), Some(root), Ok(Some(store))) => {
                    check_project_trust(store.as_path(), root, sha).0
                }
                _ => false,
            };
            (loaded.rules, project_trusted, ws)
        })
        .await
        .map_err(|err| match err {
            BlockingError::CancelledBeforeStart(msg) | BlockingError::CancelledInFlight(msg) => {
                cancelled(msg)
            }
            BlockingError::Failed(msg) => Box::new(
                ErrorPayload::new(format!("hooks@1 execution aborted: {msg}"))
                    .with_code("hooks.aborted")
                    .with_category("internal")
                    .with_certainty("unknown")
                    .with_retry("safe"),
            ),
        })?;

        let mut outcome = HookRunOutcome::allow();
        let mut active_req = req;
        for rule in rules {
            if cancel.is_cancelled() {
                return Err(cancelled(format!(
                    "hook execution cancelled before `{}`",
                    rule.id
                )));
            }
            if rule.event != active_req.event {
                continue;
            }
            if rule.scope == HookScope::Project && !project_trusted {
                continue;
            }
            if matches!(
                active_req.event,
                HookEvent::PreToolUse | HookEvent::PostToolUse
            ) && !rule.matches_tool(active_req.tool_name.as_deref())
            {
                continue;
            }
            let single =
                execute_hook_rule(&rule, &active_req, ws.as_deref(), &self.reaper, &cancel).await;
            if single.record.status == "cancelled" {
                return Err(cancelled(
                    single
                        .record
                        .summary
                        .unwrap_or_else(|| format!("hook `{}` cancelled", rule.id)),
                ));
            }
            outcome.records.push(single.record);
            if let Some(ctx_text) = single.additional_context {
                if !ctx_text.trim().is_empty() {
                    outcome.additional_context.push(ctx_text);
                }
            }
            if active_req.event == HookEvent::PreToolUse {
                if let Some(updated) = single.updated_input {
                    active_req.tool_input = Some(updated.clone());
                    outcome.updated_input = Some(updated);
                }
            }
            if single.decision != HookDecision::Allow {
                outcome.decision = single.decision;
                outcome.reason = single.reason;
                break;
            }
        }
        Ok(outcome)
    }

    pub async fn status_snapshot(
        &self,
        cancel: CancelToken,
    ) -> Result<HookStatus, Box<ErrorPayload>> {
        let cfg = Arc::clone(&self.config);
        let ws = self.workspace_path();
        run_blocking_io(cancel, move |_| {
            let loaded = load_hooks_snapshot(&cfg);
            let mut warnings = loaded.warnings;
            let project_trusted = match cfg.validated_trust_store_path() {
                Ok(Some(store)) => match (loaded.project_sha256.as_deref(), ws.as_deref()) {
                    (Some(sha), Some(root)) => {
                        let (trusted, warn) = check_project_trust(store.as_path(), root, sha);
                        if let Some(w) = warn {
                            warnings.push(w);
                        }
                        trusted
                    }
                    _ => false,
                },
                Ok(None) => false,
                Err(err) => {
                    warnings.push(err);
                    false
                }
            };
            let rules = loaded
                .rules
                .iter()
                .map(|r| HookRuleSummary {
                    event: r.event,
                    scope: r.scope,
                    id: r.id.clone(),
                    matcher: r.matcher.clone(),
                    command_preview: r.command_preview(),
                    timeout_ms: r.timeout_ms,
                    failure_policy: r.failure_policy,
                    trusted: r.scope == HookScope::User || project_trusted,
                    inherit_all_env: r.inherit_all_env,
                    env_keys: r.env.keys().cloned().collect(),
                })
                .collect();
            HookStatus {
                enabled: cfg.enabled,
                user_file: loaded.user_file.map(|p| p.display().to_string()),
                project_file: loaded.project_file.map(|p| p.display().to_string()),
                project_sha256: loaded.project_sha256,
                project_trusted,
                rules,
                warnings,
            }
        })
        .await
        .map_err(|err| {
            Box::new(
                ErrorPayload::new(format!("hooks@1 status failed: {err}"))
                    .with_code("hooks.status"),
            )
        })
    }

    pub async fn trust_current_project(
        &self,
        cancel: CancelToken,
    ) -> Result<HookTrustResult, Box<ErrorPayload>> {
        let cfg = Arc::clone(&self.config);
        let ws = self.workspace_path();
        run_blocking_io(cancel, move |_| {
            let Some(root) = ws else {
                return HookTrustResult {
                    trusted: false,
                    project_file: None,
                    sha256: None,
                    message: "no workspace directory configured".to_string(),
                };
            };
            let store = match resolve_trust_store_or_err(&cfg) {
                Ok(path) => path,
                Err(res) => return res,
            };
            let loaded = load_hooks_snapshot(&cfg);
            let (Some(proj_file), Some(sha)) = (loaded.project_file, loaded.project_sha256) else {
                return HookTrustResult {
                    trusted: false,
                    project_file: None,
                    sha256: None,
                    message: "no project .elfin/hooks.json found".to_string(),
                };
            };
            match grant_project_trust(store.as_path(), &root, &sha) {
                Ok(()) => HookTrustResult {
                    trusted: true,
                    project_file: Some(proj_file.display().to_string()),
                    sha256: Some(sha.clone()),
                    message: format!(
                        "trusted project hooks ({})",
                        elfin_ir::short_sha_prefix(&sha)
                    ),
                },
                Err(err) => HookTrustResult {
                    trusted: false,
                    project_file: Some(proj_file.display().to_string()),
                    sha256: Some(sha),
                    message: err,
                },
            }
        })
        .await
        .map_err(|err| {
            Box::new(
                ErrorPayload::new(format!("hooks@1 trust failed: {err}")).with_code("hooks.trust"),
            )
        })
    }

    pub async fn revoke_current_project(
        &self,
        cancel: CancelToken,
    ) -> Result<HookTrustResult, Box<ErrorPayload>> {
        let cfg = Arc::clone(&self.config);
        let ws = self.workspace_path();
        run_blocking_io(cancel, move |_| {
            let Some(root) = ws else {
                return HookTrustResult {
                    trusted: false,
                    project_file: None,
                    sha256: None,
                    message: "no workspace directory configured".to_string(),
                };
            };
            let store = match resolve_trust_store_or_err(&cfg) {
                Ok(path) => path,
                Err(res) => return res,
            };
            match revoke_project_trust(store.as_path(), &root) {
                Ok(true) => HookTrustResult {
                    trusted: false,
                    project_file: cfg
                        .resolved_project_hooks_path()
                        .map(|p| p.display().to_string()),
                    sha256: None,
                    message: "revoked trust for project hooks".to_string(),
                },
                Ok(false) => HookTrustResult {
                    trusted: false,
                    project_file: cfg
                        .resolved_project_hooks_path()
                        .map(|p| p.display().to_string()),
                    sha256: None,
                    message: "no saved trust entry found for this workspace".to_string(),
                },
                Err(err) => HookTrustResult {
                    trusted: false,
                    project_file: None,
                    sha256: None,
                    message: err,
                },
            }
        })
        .await
        .map_err(|err| {
            Box::new(
                ErrorPayload::new(format!("hooks@1 revoke failed: {err}"))
                    .with_code("hooks.revoke"),
            )
        })
    }
}

impl HookContract for HooksService {
    fn run(
        &self,
        ctx: CallContext,
        req: HookRunRequest,
    ) -> BoxFuture<Result<HookRunOutcome, ErrorPayload>> {
        let cancel = ctx.cancel().clone();
        let this = self.clone();
        Box::pin(async move { this.run_hooks(req, cancel).await.map_err(|e| *e) })
    }

    fn status(&self, ctx: CallContext) -> BoxFuture<Result<HookStatus, ErrorPayload>> {
        let cancel = ctx.cancel().clone();
        let this = self.clone();
        Box::pin(async move { this.status_snapshot(cancel).await.map_err(|e| *e) })
    }

    fn trust_project(&self, ctx: CallContext) -> BoxFuture<Result<HookTrustResult, ErrorPayload>> {
        let cancel = ctx.cancel().clone();
        let this = self.clone();
        Box::pin(async move { this.trust_current_project(cancel).await.map_err(|e| *e) })
    }

    fn revoke_project(&self, ctx: CallContext) -> BoxFuture<Result<HookTrustResult, ErrorPayload>> {
        let cancel = ctx.cancel().clone();
        let this = self.clone();
        Box::pin(async move { this.revoke_current_project(cancel).await.map_err(|e| *e) })
    }
}
