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
    let file_mutation = tool_ctx.annotations.source.as_deref() == Some("builtin")
        && matches!(
            call.name.as_str(),
            "edit_file" | "write_file" | "delete_file" | "apply_patch"
        );
    let mut req_scope = scope.as_ref().clone();
    if !file_mutation {
        req_scope.read_fingerprints.clear();
    }
    let req = ToolExecutionRequest {
        scope: Some(req_scope),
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
        loop {
            // Only bound the post-Final handshake, never the tool's execution time.
            let next = if final_output.is_some() {
                tokio::time::timeout(Duration::from_secs(1), stream.next())
                    .await
                    .map_err(|_| stream_protocol_error("stream did not close after final output"))?
            } else {
                stream.next().await
            };
            let Some(item) = next? else { break };
            if final_output.is_some() {
                return Err(stream_protocol_error("frame after final output"));
            }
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
                None => return Err(stream_protocol_error("invalid stream item")),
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
            unknown_result(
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
        Ok(None) => map_tools_rpc_error(
            call,
            stream_protocol_error("stream ended without a final output"),
            tool_cancel,
            clock,
        ),
        Err(err) => map_tools_rpc_error(call, err, tool_cancel, clock),
    }
}

fn stream_protocol_error(reason: &str) -> corin::core::Error {
    Box::new(
        corin::core::ErrorPayload::new(format!("tools@1::execute_stream: {reason}"))
            .with_code("tools.protocol")
            .with_category("protocol")
            .with_certainty("unknown")
            .with_retry("unknown"),
    )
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
                unknown_result(call, msg, clock),
                true,
                is_cancel,
            )));
        } else if payload.certainty == "not_executed" {
            // A pre-dispatch rejection (including permission gates) is conclusive
            // even when cancellation races with delivery of the error.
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
        return Err(Box::new((unknown_result(call, msg, clock), true, true)));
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
    unknown_result(call, msg, clock)
}

fn unknown_result(call: &PendingCall, message: String, clock: &dyn Clock) -> ToolResultMessage {
    make_error_result(call, message, clock).with_error_kind(elfin_ir::ToolErrorKind::OutcomeUnknown)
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

pub(super) fn decode_tool_stream_item(item: Value) -> Option<DecodedToolItem> {
    // Only untagged legacy outputs may bypass the frame decoder.
    if item.get("kind").is_some() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::SystemClock;
    use corin::core::ErrorPayload;

    use corin::core::{App, CallContext, StreamSink};
    use elfin_contracts::{ToolsContract, ToolsContractService};
    use elfin_ir::ToolSpec;
    use serde_json::json;
    use std::sync::Arc;

    struct Frames {
        items: Vec<Value>,
        stall_after_final: bool,
    }

    #[corin::service_impl]
    impl ToolsContract for Frames {
        async fn release_session(
            &self,
            _ctx: CallContext,
            _id: String,
        ) -> Result<(), ErrorPayload> {
            unreachable!()
        }
        async fn list(&self, _ctx: CallContext) -> Result<Vec<ToolSpec>, ErrorPayload> {
            unreachable!()
        }
        async fn execute(
            &self,
            _ctx: CallContext,
            _req: ToolExecutionRequest,
        ) -> Result<ToolExecutionOutput, ErrorPayload> {
            unreachable!()
        }
        async fn execute_stream(
            &self,
            _ctx: CallContext,
            _req: ToolExecutionRequest,
            sink: StreamSink,
        ) -> Result<(), ErrorPayload> {
            for frame in &self.items {
                let _ = sink.send(frame.clone()).await;
            }
            if self.stall_after_final {
                _ctx.cancel().cancelled().await;
            }
            sink.close();
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn tool_stream_requires_one_terminal_output() {
        let output = ToolExecutionOutput::ok_text("done");
        let bare = json!(output);
        let end = json!({"kind":"final", "output": output});
        let delta = json!({"kind":"delta", "stream":"stdout", "delta":"x"});
        let mut bad = Vec::new();
        for (name, frames, valid) in [
            ("legacy", vec![bare.clone()], true),
            ("normal", vec![delta.clone(), end.clone()], true),
            ("stalled", vec![end.clone()], false),
            ("missing", vec![delta.clone()], false),
            ("duplicate", vec![end.clone(), end.clone()], false),
            ("late delta", vec![end, delta], false),
            ("invalid", vec![json!({"kind":"final"})], false),
            (
                "unknown tag",
                vec![json!({"kind":"other", "content":bare["content"], "is_error":false})],
                false,
            ),
        ] {
            let app = App::new();
            ToolsContractService::provide(
                &app.root,
                Arc::new(Frames {
                    items: frames,
                    stall_after_final: name == "stalled",
                }),
            )
            .unwrap();
            let call = PendingCall {
                index: 0,
                id: "c".into(),
                name: "demo".into(),
                arguments: json!({}),
                parse_error: None,
            };
            let tool_ctx = ToolCallContext {
                session_id: "s".into(),
                run_id: "r".into(),
                turn: 1,
                tool_call_id: call.id.clone(),
                tool_name: call.name.clone(),
                arguments: json!({}),
                read_only: false,
                parallel_safe: false,
                annotations: Default::default(),
                consecutive_identical_calls: 0,
                suggested_rules: vec![],
                current_mode: None,
                risk_reason: None,
                switchable_modes: vec![],
                sandbox_escalation: None,
            };
            let result = tokio::time::timeout(
                Duration::from_secs(3),
                invoke_tools_service(ToolRpcInvokeParams {
                    ctx: &app.root,
                    scope: &Arc::default(),
                    call: &call,
                    tool_ctx: &tool_ctx,
                    deadline: None,
                    tool_cancel: &CancelToken::new(),
                    clock: &SystemClock,
                    delta_tx: None,
                }),
            )
            .await;
            app.close().await;
            let result = result.unwrap_or_else(|_| panic!("{name}: tool stream failed to settle"));
            if valid {
                assert_eq!(result.unwrap(), output, "{name}");
            } else {
                let unknown = result.is_err_and(|err| {
                    let (msg, dispatched, cancelled) = *err;
                    dispatched && !cancelled && msg.is_error
                        && msg.error_kind == Some(elfin_ir::ToolErrorKind::OutcomeUnknown)
                        && matches!(msg.content.first(),
                        Some(UserContent::Text {text}) if text.starts_with(TOOL_OUTCOME_UNKNOWN_PREFIX))
                });
                if !unknown {
                    bad.push(name);
                }
            }
        }
        assert!(bad.is_empty(), "streams not marked unknown: {bad:?}");
    }

    fn check_permission_rejection(cancelled: bool) {
        let call = PendingCall {
            index: 0,
            id: "c1".into(),
            name: "write_file".into(),
            arguments: serde_json::json!({}),
            parse_error: None,
        };
        let cancel = CancelToken::new();
        if cancelled {
            cancel.cancel();
        }
        let denial = ErrorPayload::new("access denied")
            .with_code("access.unavailable")
            .with_category("permission")
            .with_certainty("not_executed")
            .with_retry("never");
        let (result, dispatched, was_cancelled) =
            *map_tools_rpc_error(&call, Box::new(denial), &cancel, &SystemClock)
                .expect_err("rejected RPC must not become a dispatched tool output");
        assert!(
            !dispatched,
            "rejection was counted as dispatched: {result:?}"
        );
        assert_eq!(was_cancelled, cancelled);
        assert!(
            matches!(result.content.first(), Some(UserContent::Text { text })
            if text.starts_with(TOOL_NOT_STARTED_PREFIX))
        );
    }

    #[test]
    fn permission_rejection_is_not_dispatched() {
        check_permission_rejection(false);
    }

    #[test]
    fn cancellation_does_not_override_confirmed_permission_rejection() {
        check_permission_rejection(true);
    }
}
