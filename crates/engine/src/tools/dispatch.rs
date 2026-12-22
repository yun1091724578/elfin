//! Wire dispatch to Corin `"tools@1"` (`execute` / `execute_stream`), structured RPC error
//! classification, and on-demand sandbox escalation token requests.
//!
//! Strictly depends on leaf submodules (`barrier`, `output`, `timing`) — never imports back from
//! `super` (`tools/mod.rs`) — preserving a strictly acyclic intra-crate DAG.

use super::barrier::PendingCall;
use super::output::StreamingDeltaRedactor;
use super::timing::ShellStage;
use crate::policy::ToolCallContext;
use crate::session::Clock;
use corin::core::{CallOptions, CancelToken, Ctx};
use elfin_contracts::{PermissionContractClient, ToolsContractClient};
use elfin_ir::{
    PermissionCheckRequest, PermissionDecision, ToolExecutionOutput, ToolExecutionRequest,
    ToolOutputStreamKind, ToolResultMessage, ToolStreamFrame, UserContent,
};
use serde_json::Value;
use std::time::Duration;

pub const TOOLS_SERVICE_KEY: &str = "tools@1";
pub const TOOL_NOT_STARTED_PREFIX: &str = "[TOOL_NOT_STARTED]";
pub const TOOL_OUTCOME_UNKNOWN_PREFIX: &str = "[TOOL_OUTCOME_UNKNOWN]";

pub(crate) type ToolDeltaTx =
    tokio::sync::mpsc::Sender<(String, String, ToolOutputStreamKind, String)>;

/// Ask `permission@1::evaluate` (which enforces Hard Deny and delegates to `approval@1::decide`)
/// whether a sandbox-blocked tool invocation may retry once after user-approved escalation.
/// Returns `Some(decision_token)` when approved, or `None` when denied/timed out/cancelled.
pub(crate) async fn request_sandbox_escalation_token(
    ctx: &Ctx,
    wall_deadline: Option<tokio::time::Instant>,
    run_cancel: &CancelToken,
    tool_ctx: &ToolCallContext,
    tool_cancel: &CancelToken,
    block_info: elfin_ir::SandboxBlockInfo,
) -> Option<Option<String>> {
    let esc_req = PermissionCheckRequest {
        review_intent: None,
        session_id: tool_ctx.session_id.clone(),
        run_id: tool_ctx.run_id.clone(),
        turn: tool_ctx.turn,
        tool_call_id: tool_ctx.tool_call_id.clone(),
        tool_name: tool_ctx.tool_name.clone(),
        arguments: tool_ctx.arguments.clone(),
        read_only: tool_ctx.read_only,
        parallel_safe: tool_ctx.parallel_safe,
        annotations: tool_ctx.annotations.clone(),
        consecutive_identical_calls: tool_ctx.consecutive_identical_calls,
        sandbox_escalation: Some(block_info),
    };
    let perm_client = PermissionContractClient::new(ctx)
        .with_options(CallOptions::new().with_cancel(tool_cancel.clone()));
    let fut = perm_client.evaluate(esc_req);
    let res = match wall_deadline {
        Some(dl) => tokio::time::timeout_at(dl, fut).await.ok()?,
        None => fut.await,
    };
    match res {
        Ok(PermissionDecision::Allow { decision_token, .. })
        | Ok(PermissionDecision::AllowWithArgs { decision_token, .. }) => Some(decision_token),
        Err(err)
            if corin::core::to_error_payload(err.as_ref()).code
                == elfin_contracts::APPROVAL_TURN_CANCELLED =>
        {
            run_cancel.cancel();
            None
        }
        Ok(PermissionDecision::Deny { .. }) | Err(_) => None,
    }
}

fn find_error_payload<'a>(
    err: &'a (dyn std::error::Error + 'static),
) -> Option<&'a corin::core::ErrorPayload> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(payload) = e.downcast_ref::<corin::core::ErrorPayload>() {
            return Some(payload);
        }
        cur = e.source();
    }
    None
}

pub(crate) struct ToolRpcInvokeParams<'a> {
    pub(crate) ctx: &'a Ctx,
    pub(crate) scope: &'a std::sync::Arc<elfin_ir::ToolExecutionScope>,
    pub(crate) call: &'a PendingCall,
    pub(crate) tool_ctx: &'a ToolCallContext,
    pub(crate) deadline: Option<tokio::time::Instant>,
    pub(crate) tool_cancel: &'a CancelToken,
    pub(crate) clock: &'a dyn Clock,
    pub(crate) delta_tx: Option<ToolDeltaTx>,
}

pub(crate) async fn invoke_tools_service(
    params: ToolRpcInvokeParams<'_>,
) -> std::result::Result<ToolExecutionOutput, Box<(ToolResultMessage, bool, bool)>> {
    let ToolRpcInvokeParams {
        ctx,
        scope,
        call,
        tool_ctx,
        deadline,
        tool_cancel,
        clock,
        delta_tx,
    } = params;
    let _service = ShellStage::start(&call.name, &tool_ctx.run_id, &call.id, "service");
    let remaining = deadline.map(|dl| dl.saturating_duration_since(tokio::time::Instant::now()));
    if remaining.is_some_and(|d| d.is_zero()) {
        tool_cancel.cancel();
        return Err(Box::new((
            make_not_started_result(
                call,
                &format!("tool `{}` deadline expired before dispatch", call.name),
                clock,
            ),
            false,
            false,
        )));
    }
    let timeout_ms = remaining.map(|d| {
        u64::try_from(d.as_nanos().div_ceil(1_000_000))
            .unwrap_or(u64::MAX)
            .max(1)
    });
    let req = ToolExecutionRequest {
        scope: Some(scope.as_ref().clone()),
        tool_call_id: call.id.clone(),
        name: call.name.clone(),
        arguments: tool_ctx.arguments.clone(),
        timeout_ms,
        session_id: Some(tool_ctx.session_id.clone()),
        run_id: Some(tool_ctx.run_id.clone()),
    };

    let mut opts = CallOptions::new().with_cancel(tool_cancel.clone());
    if let Some(rem) = remaining {
        opts = opts.with_timeout(rem);
    }

    let has_execute_stream = ctx
        .get(TOOLS_SERVICE_KEY)
        .and_then(|d| d.adapter())
        .is_some_and(|iface| iface.is_method_stream("execute_stream"));
    // Built-in file mutations only produce a final result. A Corin stream
    // closes on cancellation before the handler can report a completed commit.
    // The unary RPC keeps the same authorization, cancellation and deadline,
    // and lets the engine drain the result during the existing grace period.
    let file_mutation = tool_ctx.annotations.source.as_deref() == Some("builtin")
        && matches!(
            call.name.as_str(),
            "edit_file" | "write_file" | "delete_file" | "apply_patch"
        );
    if file_mutation || !has_execute_stream {
        let client = ToolsContractClient::new(ctx).with_options(opts);
        return match client.execute(req).await {
            Ok(out) => Ok(out),
            Err(err) => map_tools_rpc_error(call, err, tool_cancel, clock),
        };
    }

    let mut stream = match ToolsContractClient::new(ctx)
        .with_options(opts)
        .execute_stream(req)
    {
        Ok(s) => s,
        Err(err) => {
            return map_tools_rpc_error(call, err, tool_cancel, clock);
        }
    };

    let mut final_output: Option<ToolExecutionOutput> = None;
    let mut stdout_redactor = StreamingDeltaRedactor::new(
        &call.name,
        Some(tool_ctx.read_only),
        Some(&tool_ctx.annotations),
    );
    let mut stderr_redactor = StreamingDeltaRedactor::new(
        &call.name,
        Some(tool_ctx.read_only),
        Some(&tool_ctx.annotations),
    );
    let stream_fut = async {
        while let Some(item) = stream.next().await? {
            match decode_tool_stream_item(item) {
                Some(DecodedToolItem::Delta { stream, delta }) => {
                    if let Some(tx) = delta_tx.as_ref() {
                        let redactor = match stream {
                            ToolOutputStreamKind::Stdout => &mut stdout_redactor,
                            ToolOutputStreamKind::Stderr => &mut stderr_redactor,
                        };
                        if let Some(safe_delta) = redactor.push(&delta) {
                            let _ = tx.try_send((
                                call.id.clone(),
                                call.name.clone(),
                                stream,
                                safe_delta,
                            ));
                        }
                    }
                }
                Some(DecodedToolItem::Final(output)) => final_output = Some(output),
                None => {
                    return Ok::<_, corin::core::Error>(Some(ToolExecutionOutput::err_text(
                        "tools@1::execute returned invalid stream item",
                    )));
                }
            }
        }
        if let Some(tx) = delta_tx.as_ref() {
            for (kind, redactor) in [
                (ToolOutputStreamKind::Stdout, &mut stdout_redactor),
                (ToolOutputStreamKind::Stderr, &mut stderr_redactor),
            ] {
                if let Some(safe_delta) = redactor.flush() {
                    let _ = tx.try_send((call.id.clone(), call.name.clone(), kind, safe_delta));
                }
            }
        }
        Ok(final_output)
    };

    match stream_fut.await {
        Ok(Some(out)) => Ok(out),
        Ok(None) if tool_cancel.is_cancelled() => Err(Box::new((
            make_error_result(
                call,
                format!(
                    "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool `{}` stream cancelled; side effects may have partially occurred — verify current state before retrying",
                    call.name
                ),
                clock,
            ),
            true,
            true,
        ))),
        Ok(None) => Ok(ToolExecutionOutput::err_text(
            "tools@1::execute stream ended without a final output",
        )),
        Err(err) => map_tools_rpc_error(call, err, tool_cancel, clock),
    }
}

fn map_tools_rpc_error(
    call: &PendingCall,
    err: corin::core::Error,
    tool_cancel: &CancelToken,
    clock: &dyn Clock,
) -> std::result::Result<ToolExecutionOutput, Box<(ToolResultMessage, bool, bool)>> {
    if let Some(payload) = find_error_payload(err.as_ref()) {
        let is_cancel = payload.category == "cancel"
            || payload.code == "host_cancel"
            || tool_cancel.is_cancelled();
        let is_infra_cat = matches!(
            payload.category.as_str(),
            "transport" | "protocol" | "lifecycle" | "cancel" | "timeout"
        );
        if is_infra_cat && payload.certainty == "unknown" {
            let msg = format!(
                "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool `{}` interrupted or outcome unknown ({err}); side effects may have partially occurred — verify current state before retrying",
                call.name
            );
            return Err(Box::new((
                make_error_result(call, msg, clock),
                true,
                is_cancel,
            )));
        } else if is_infra_cat && payload.certainty == "not_executed" {
            let msg = format!("tool `{}` did not execute ({err})", call.name);
            return Err(Box::new((
                make_not_started_result(call, &msg, clock),
                false,
                is_cancel,
            )));
        }
    }
    if tool_cancel.is_cancelled() {
        let msg = format!(
            "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool `{}` cancelled ({err}); side effects may have partially occurred — verify current state before retrying",
            call.name
        );
        return Err(Box::new((make_error_result(call, msg, clock), true, true)));
    }
    Ok(ToolExecutionOutput::err_text(format!(
        "tool `{}` failed: {err}",
        call.name
    )))
}

pub(crate) fn make_not_started_result(
    call: &PendingCall,
    reason: &str,
    clock: &dyn Clock,
) -> ToolResultMessage {
    make_error_result(
        call,
        format!("{TOOL_NOT_STARTED_PREFIX} skipped: {reason}"),
        clock,
    )
}

pub(crate) fn make_outcome_unknown_result(
    call: &PendingCall,
    elapsed: Duration,
    reason: &str,
    clock: &dyn Clock,
) -> ToolResultMessage {
    let ms = elapsed.as_millis();
    let msg = format!(
        "{TOOL_OUTCOME_UNKNOWN_PREFIX} tool aborted after {ms}ms ({reason}); side effects may have partially occurred — verify current state before retrying"
    );
    make_error_result(call, msg, clock)
}

fn make_error_result(call: &PendingCall, message: String, clock: &dyn Clock) -> ToolResultMessage {
    ToolResultMessage::new(
        call.id.clone(),
        call.name.clone(),
        vec![UserContent::text(elfin_ir::redact_secrets_in_text(
            &message,
        ))],
        true,
        clock.now_ms(),
    )
}

pub(super) enum DecodedToolItem {
    Delta {
        stream: ToolOutputStreamKind,
        delta: String,
    },
    Final(ToolExecutionOutput),
}

pub(super) fn decode_tool_stream_item(item: serde_json::Value) -> Option<DecodedToolItem> {
    if matches!(
        item.get("kind").and_then(Value::as_str),
        Some("delta" | "final")
    ) {
        match serde_json::from_value::<ToolStreamFrame>(item).ok()? {
            ToolStreamFrame::Delta { stream, delta } => {
                Some(DecodedToolItem::Delta { stream, delta })
            }
            ToolStreamFrame::Final { output } => Some(DecodedToolItem::Final(output)),
        }
    } else {
        serde_json::from_value::<ToolExecutionOutput>(item)
            .ok()
            .map(DecodedToolItem::Final)
    }
}
