//! HookPolicy seam bridging `elfin-engine` business lifecycle events onto `hooks@1`
//! (`HookContractClient`).

use corin::core::{CallOptions, CancelToken, Ctx};
use elfin_contracts::HookContractClient;
use elfin_ir::{
    escape_xml_tags, redact_secrets_in_text, HookDecision, HookEvent, HookRunOutcome,
    HookRunRequest, HOOKS_SERVICE_KEY,
};

/// Maximum consecutive `Stop` hook blocks per run to prevent infinite continuation loops.
pub const MAX_STOP_HOOK_BLOCKS: u32 = 3;

/// Structured failure returned by [`run_hooks_if_mounted`] so cancellation/timeout never gets
/// misclassified as a policy denial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HookCallError {
    Cancelled(String),
    TimedOut(String),
    Failed(String),
}

/// Redact high-confidence secrets and escape closing framing XML tags before injecting hook
/// output (`additional_context` or `reason`) into model context.
pub(crate) fn sanitize_hook_context_block(raw: &str) -> String {
    let redacted = redact_secrets_in_text(raw);
    escape_xml_tags(
        &redacted,
        &[
            "</project_instructions",
            "</project_context",
            "</rules",
            "</session_start",
            "</hook",
        ],
    )
}

/// Invoke `hooks@1::run` if the service is mounted; otherwise return `HookRunOutcome::allow()`.
pub(crate) async fn run_hooks_if_mounted(
    ctx: &Ctx,
    req: HookRunRequest,
    cancel: &CancelToken,
) -> Result<HookRunOutcome, HookCallError> {
    if ctx.get(HOOKS_SERVICE_KEY).is_none() {
        return Ok(HookRunOutcome::allow());
    }
    let event = req.event;
    let client =
        HookContractClient::new(ctx).with_options(CallOptions::new().with_cancel(cancel.clone()));
    match client.run(req).await {
        Ok(outcome) => Ok(outcome),
        Err(err) => {
            let payload = corin::core::to_error_payload(err.as_ref());
            if payload.category == "timeout" {
                return Err(HookCallError::TimedOut(payload.error));
            }
            if cancel.is_cancelled()
                || payload.category == "cancel"
                || payload.code == "host_cancel"
            {
                return Err(HookCallError::Cancelled(payload.error));
            }
            if event == HookEvent::PreToolUse {
                Err(HookCallError::Failed(format!(
                    "hooks@1 error (fail-closed): {}",
                    payload.error
                )))
            } else {
                Ok(HookRunOutcome {
                    decision: HookDecision::Allow,
                    reason: None,
                    updated_input: None,
                    additional_context: vec![format!(
                        "[hooks warning ({}): {}]",
                        event.display_name(),
                        payload.error
                    )],
                    records: Vec::new(),
                })
            }
        }
    }
}
