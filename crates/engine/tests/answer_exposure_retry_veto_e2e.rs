//! End-to-end tests enforcing the iCode `exposed_answer_text` retry-veto invariant:
//! - Once visible answer text (`TextDelta`/`TextEnd`) has been streamed to a frontend, NO retry
//!   lane (`RetryTransientMidStream`, `RetryOverflow`, `StripImages`, `StripReasoning`) may
//!   resend the request — even if a fallback `Error` event arrives with an empty `partial`.
//! - Pure reasoning (`Thinking`) partials without any visible answer text MAY still withdraw
//!   and retry on transient stream drops.

mod common;

use common::{mount_allow_all_engine, openai_text_tape, sse_tape_entry};
use corin::core::{App, CallContext, ErrorPayload, TypedStreamSink};
use elfin_contracts::{ProviderContract, ProviderContractService};
use elfin_engine::{
    AgentEvent, EngineErrorKind, ProviderErrorKind, RunRequest, RunStatus, StopReason,
};
use elfin_ir::{
    Api, AssistantMessage, AssistantMessageEvent, ContentBlock, ProviderCallRequest, RetryConfig,
    Usage, WireModelSummary,
};
use elfin_provider::{ProviderPlugin, TapeReplayTransport};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn provider_cfg_with_retry(retry: RetryConfig) -> Value {
    json!({
        "providers": {
            "oai": { "api": "openai-completions", "base_url": "http://mock.local/v1" }
        },
        "models": {
            "m": { "id": "gpt-4o", "provider": "oai" }
        },
        "default_model": "m",
        "default_retry": retry
    })
}

fn fast_retry(max_retries: u32) -> RetryConfig {
    RetryConfig {
        max_retries,
        initial_backoff: Duration::from_millis(5),
        max_backoff: Duration::from_millis(20),
        retry_on_empty_response: true,
    }
}

fn gateway_403_sse_frame() -> String {
    format!(
        "data: {}\n\n",
        json!({
            "error": {
                "message": "openai_error",
                "type": "new_api_error",
                "code": "bad_response_status_code",
                "status": 403
            }
        })
    )
}

/// Business E2E (Target Negative — P0-3):
/// Once visible answer text (`content: "partial draft"`) has streamed to the frontend, a
/// mid-stream transient error MUST NOT trigger `TurnWithdrawn` or resend the provider request.
#[tokio::test]
async fn exposed_answer_text_vetoes_mid_stream_transient_retry() {
    let partial_answer_chunk = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-partial-answer",
            "choices": [{
                "index": 0,
                "delta": {
                    "reasoning_content": "thinking...",
                    "content": "partial draft"
                },
                "finish_reason": null
            }]
        })
    );

    let replay = Arc::new(TapeReplayTransport::new(vec![
        sse_tape_entry(&[partial_answer_chunk, gateway_403_sse_frame()]),
        openai_text_tape("must never be requested", "stop", 50, 12),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_with_retry(fast_retry(2)),
    )
    .await
    .expect("mount provider");
    let engine = mount_allow_all_engine(&app).await;

    let mut stream = engine
        .run_stream(RunRequest::user_text("s-veto-1", "answer me"), None)
        .await
        .expect("start stream");

    let mut saw_text_delta = false;
    let mut saw_withdrawn = false;
    while let Some(env) = stream.next().await {
        match &env.event {
            AgentEvent::ModelEvent {
                event: AssistantMessageEvent::TextDelta { delta, .. },
                ..
            } if !delta.is_empty() => {
                saw_text_delta = true;
            }
            AgentEvent::TurnWithdrawn { .. } => {
                saw_withdrawn = true;
            }
            _ => {}
        }
    }
    let outcome = stream.result().await.expect("join stream");

    assert!(
        saw_text_delta,
        "visible answer TextDelta must have streamed"
    );
    assert!(
        !saw_withdrawn,
        "exposed answer text must NOT emit TurnWithdrawn for retry"
    );
    assert_eq!(
        replay.captured_requests().len(),
        1,
        "provider must NOT be called a second time once visible answer text was exposed"
    );
    assert_eq!(outcome.status, RunStatus::Failed);
    assert_eq!(
        outcome.error.as_ref().map(|e| e.kind),
        Some(EngineErrorKind::ProviderError)
    );

    app.close().await;
}

/// Business E2E (Stable Positive — reasoning-only retry stays intact):
/// When ONLY `reasoning_content` (zero visible answer text) has streamed before a transient
/// stream drop, mid-stream retry withdraws thinking and completes cleanly on the second attempt.
#[tokio::test]
async fn reasoning_only_mid_stream_transient_error_withdraws_and_retries() {
    let thinking_only_chunk = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-thinking-only",
            "choices": [{
                "index": 0,
                "delta": {
                    "reasoning_content": "thinking halfway through..."
                },
                "finish_reason": null
            }]
        })
    );

    let replay = Arc::new(TapeReplayTransport::new(vec![
        sse_tape_entry(&[thinking_only_chunk, gateway_403_sse_frame()]),
        openai_text_tape("clean answer after thinking retry", "stop", 50, 12),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_with_retry(fast_retry(2)),
    )
    .await
    .expect("mount provider");
    let engine = mount_allow_all_engine(&app).await;

    let mut stream = engine
        .run_stream(RunRequest::user_text("s-thinking-retry", "solve it"), None)
        .await
        .expect("start stream");

    let mut saw_withdrawn = false;
    let mut withdrawn_chars_total = 0usize;
    while let Some(env) = stream.next().await {
        if let AgentEvent::TurnWithdrawn {
            reason,
            withdrawn_chars,
            ..
        } = &env.event
        {
            if reason == "transient_stream_retry" {
                saw_withdrawn = true;
                withdrawn_chars_total += *withdrawn_chars;
            }
        }
    }
    let outcome = stream.result().await.expect("join stream");

    assert!(
        saw_withdrawn && withdrawn_chars_total > 0,
        "reasoning-only mid-stream transient failure must withdraw thinking before retry"
    );
    assert_eq!(replay.captured_requests().len(), 2);
    assert_eq!(outcome.status, RunStatus::Completed);
    assert_eq!(
        outcome.final_message.as_ref().map(|m| m.text()),
        Some("clean answer after thinking retry".to_string())
    );

    app.close().await;
}

/// Custom in-process Corin `provider@1` stub reproducing `emit_missing_terminal_fallback`:
/// streams visible `TextDelta` and then emits `AssistantMessageEvent::Error` carrying an EMPTY
/// `partial` (testing that `PartialAccumulator` never wipes `exposed_answer_text` and vetoes
/// `RetryOverflow` / `RetryTransientMidStream`).
struct EmptyPartialErrorProvider {
    calls: Arc<AtomicUsize>,
    error_kind: ProviderErrorKind,
}

#[corin::service_impl]
impl ProviderContract for EmptyPartialErrorProvider {
    async fn list_models(&self, _ctx: CallContext) -> Result<Vec<WireModelSummary>, ErrorPayload> {
        Ok(vec![])
    }

    async fn complete(
        &self,
        _ctx: CallContext,
        _req: ProviderCallRequest,
    ) -> Result<AssistantMessage, ErrorPayload> {
        unreachable!()
    }

    async fn stream(
        &self,
        _ctx: CallContext,
        _req: ProviderCallRequest,
        sink: TypedStreamSink<AssistantMessageEvent>,
    ) -> Result<(), ErrorPayload> {
        let attempt = self.calls.fetch_add(1, Ordering::SeqCst);
        let base = AssistantMessage {
            content: Vec::new(),
            api: Api::OpenAiCompletions,
            provider: "stub".into(),
            model: "stub-model".into(),
            usage: Usage::default(),
            stop_reason: StopReason::Error,
            error_message: None,
            response_id: None,
            timestamp: 1,
        };
        if attempt == 0 {
            let _ = sink
                .send(AssistantMessageEvent::Start {
                    partial: base.clone(),
                })
                .await;
            let _ = sink
                .send(AssistantMessageEvent::TextDelta {
                    content_index: 0,
                    delta: "already displayed to user".into(),
                })
                .await;
            let _ = sink
                .send(AssistantMessageEvent::Error {
                    reason: StopReason::Error,
                    error: self.error_kind.clone(),
                    message: "invalid signature in thinking block".into(),
                    status: Some(400),
                    provider_code: Some("invalid_request_error".into()),
                    retry_after_ms: None,
                    // Empty partial reproduces `emit_missing_terminal_fallback`.
                    partial: base,
                })
                .await;
            sink.fail_after_drain_payload(
                ErrorPayload::new("provider fallback error")
                    .with_category("provider")
                    .with_certainty("unknown"),
            );
            return Ok(());
        }
        let mut ok = base;
        ok.stop_reason = StopReason::Stop;
        ok.content = vec![ContentBlock::Text {
            text: "second call must never happen".into(),
            phase: None,
            item_id: None,
            is_refusal: false,
        }];
        let _ = sink
            .send(AssistantMessageEvent::Done {
                reason: StopReason::Stop,
                message: ok,
            })
            .await;
        sink.close();
        Ok(())
    }
}

/// Non-Functional E2E (Degenerate / Missing-Terminal Empty-Partial — P0-3 compound defect):
/// Even when the terminal `AssistantMessageEvent::Error` carries an empty `partial`, previously
/// streamed visible `TextDelta`s MUST permanently latch `exposed_answer_text` and veto
/// `StripReasoning` / `RetryOverflow` (and any other recovery lane).
#[tokio::test]
async fn empty_partial_error_after_streamed_text_delta_vetoes_recovery_retry() {
    let calls = Arc::new(AtomicUsize::new(0));
    let app = App::new();
    ProviderContractService::provide(
        &app.root,
        Arc::new(EmptyPartialErrorProvider {
            calls: Arc::clone(&calls),
            error_kind: ProviderErrorKind::BadRequest,
        }),
    )
    .expect("provide stub provider");
    let engine = mount_allow_all_engine(&app).await;

    let mut req = RunRequest::user_text("s-empty-partial", "hello");
    req.provider_options.reasoning_effort = Some(elfin_ir::ReasoningEffort::Medium);
    let mut stream = engine.run_stream(req, None).await.expect("start stream");
    let mut run_failed_partial = None;
    while let Some(env) = stream.next().await {
        if let AgentEvent::RunFailed { partial, .. } = env.event {
            run_failed_partial = partial;
        }
    }
    let outcome = stream.result().await.expect("run settles cleanly");

    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "empty partial on terminal Error must NEVER reset exposed_answer_text and trigger recovery resend"
    );
    assert_eq!(outcome.status, RunStatus::Failed);
    assert_eq!(
        run_failed_partial.as_ref().map(|m| m.text()),
        Some("already displayed to user".to_string()),
        "empty-partial Error event must NOT clobber accumulated partial answer text"
    );
    let snap = engine.get_session("s-empty-partial").await.unwrap();
    common::assert_authoritative_history_invariants(&snap.messages);
    assert!(
        snap.messages.iter().any(|m| matches!(
            m,
            elfin_ir::Message::Assistant(a)
                if a.text() == "already displayed to user"
                    && a.stop_reason == StopReason::Interrupted
                    && a.error_message.is_some()
        )),
        "keep_partial_answer must persist displayed partial answer into SessionJournal: {:?}",
        snap.messages
    );

    app.close().await;
}

/// Business E2E (Decision 2 — `keep_partial_answer` + `NEW-4` legal bare `RunRequest::resume`):
/// 1. When Run 1 streams visible answer text ("Half of the explanation...") and fails mid-stream,
///    `SessionJournal` persists `[User, Assistant(partial, StopReason::Error)]` (zero orphan
///    tool calls) matching what the user saw on screen.
/// 2. Run 2 invokes bare `RunRequest::resume(sid)` against `AnthropicAdapter`: the outbound wire
///    payload MUST end on `role: "user"` (never illegal trailing `role: "assistant"` prefill) and
///    MUST include the persisted partial assistant answer so the model continues seamlessly.
#[tokio::test]
async fn keep_partial_answer_persists_and_bare_resume_continues_legally_on_anthropic_wire() {
    let partial_answer_sse = format!(
        "event: message_start\ndata: {}\n\n\
         event: content_block_start\ndata: {}\n\n\
         event: content_block_delta\ndata: {}\n\n\
         event: error\ndata: {}\n\n",
        json!({
            "type": "message_start",
            "message": {
                "id": "msg_partial_1",
                "type": "message",
                "role": "assistant",
                "model": "claude-sonnet-4-20250514",
                "content": [],
                "usage": { "input_tokens": 20, "output_tokens": 0 }
            }
        }),
        json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": { "type": "text", "text": "" }
        }),
        json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": { "type": "text_delta", "text": "Half of the explanation..." }
        }),
        json!({
            "type": "error",
            "error": { "type": "overloaded_error", "message": "stream dropped mid-answer" }
        })
    );
    let resume_ok_sse = format!(
        "event: message_start\ndata: {}\n\n\
         event: content_block_start\ndata: {}\n\n\
         event: content_block_delta\ndata: {}\n\n\
         event: content_block_stop\ndata: {}\n\n\
         event: message_delta\ndata: {}\n\n\
         event: message_stop\ndata: {}\n\n",
        json!({
            "type": "message_start",
            "message": {
                "id": "msg_resume_2",
                "type": "message",
                "role": "assistant",
                "model": "claude-sonnet-4-20250514",
                "content": [],
                "usage": { "input_tokens": 45, "output_tokens": 12 }
            }
        }),
        json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": { "type": "text", "text": "" }
        }),
        json!({
            "type": "content_block_delta",
            "index": 0,
            "delta": { "type": "text_delta", "text": "...and here is the rest." }
        }),
        json!({ "type": "content_block_stop", "index": 0 }),
        json!({
            "type": "message_delta",
            "delta": { "stop_reason": "end_turn" },
            "usage": { "output_tokens": 12 }
        }),
        json!({ "type": "message_stop" })
    );

    let replay = Arc::new(TapeReplayTransport::new(vec![
        sse_tape_entry(&[partial_answer_sse]),
        sse_tape_entry(&[resume_ok_sse]),
    ]));
    let anthropic_cfg = json!({
        "providers": {
            "ant": { "api": "anthropic-messages", "base_url": "http://mock.local/v1", "api_key": "k" }
        },
        "models": {
            "claude": { "id": "claude-sonnet-4-20250514", "provider": "ant" }
        },
        "default_model": "claude",
        "default_retry": fast_retry(2)
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        anthropic_cfg,
    )
    .await
    .expect("mount anthropic provider");
    let engine = mount_allow_all_engine(&app).await;

    // Run 1: visible answer text exposed then stream fails -> veto retry AND keep_partial_answer!
    let mut st1 = engine
        .run_stream(
            RunRequest::user_text("s-keep-partial", "Explain lifetimes"),
            None,
        )
        .await
        .expect("run 1 stream");
    let mut r1_partial = None;
    while let Some(env) = st1.next().await {
        if let AgentEvent::RunFailed { partial, .. } = env.event {
            r1_partial = partial;
        }
    }
    let r1 = st1.result().await.expect("run 1 settles");
    assert_eq!(r1.status, RunStatus::Failed);
    assert_eq!(
        replay.captured_requests().len(),
        1,
        "exposed text must veto retry on Run 1"
    );
    assert_eq!(
        r1_partial.as_ref().map(|m| m.text()),
        Some("Half of the explanation...".to_string())
    );

    let snap1 = engine.get_session("s-keep-partial").await.unwrap();
    common::assert_authoritative_history_invariants(&snap1.messages);
    assert_eq!(
        snap1.messages.len(),
        2,
        "must persist [User, PartialAssistant]"
    );
    assert!(matches!(
        &snap1.messages[1],
        elfin_ir::Message::Assistant(a)
            if a.text() == "Half of the explanation..."
                && a.stop_reason == StopReason::Interrupted
                && a.error_message.is_some()
    ));

    // Run 2: bare RunRequest::resume(sid) must send a legal trailing role=user continuation!
    let r2 = engine
        .run(RunRequest::resume("s-keep-partial"), None)
        .await
        .expect("bare resume settles");
    assert_eq!(r2.status, RunStatus::Completed, "err={:?}", r2.error);
    assert_eq!(
        r2.final_message.as_ref().map(|m| m.text()),
        Some("...and here is the rest.".to_string())
    );

    let captured = replay.captured_requests();
    assert_eq!(captured.len(), 2);
    let wire2: Value = serde_json::from_str(&captured[1].2).expect("valid wire JSON");
    let wire_msgs = wire2["messages"].as_array().expect("wire messages array");
    assert_eq!(
        wire_msgs.last().and_then(|m| m["role"].as_str()),
        Some("user"),
        "bare resume after trailing assistant must end on role=user on wire: {wire2}"
    );
    assert!(
        wire2.to_string().contains("Half of the explanation..."),
        "resumed wire request must preserve displayed partial answer in context: {wire2}"
    );

    let snap2 = engine.get_session("s-keep-partial").await.unwrap();
    common::assert_authoritative_history_invariants(&snap2.messages);
    app.close().await;
}

/// Non-Functional E2E (Decision 2 boundary — partial answer + incomplete ToolCall):
/// If a stream emits visible answer text AND begins an incomplete ToolCall before dropping,
/// `keep_partial_answer` MUST strip the incomplete orphan ToolCall before persisting so
/// `SessionJournal` never violates authoritative history invariants.
#[tokio::test]
async fn keep_partial_answer_strips_incomplete_orphan_tool_calls_before_persisting() {
    let text_plus_partial_tool = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-mixed",
            "choices": [{
                "index": 0,
                "delta": {
                    "content": "Checking Cargo.toml now...",
                    "tool_calls": [{
                        "index": 0,
                        "id": "call_orphan_1",
                        "type": "function",
                        "function": { "name": "read_file", "arguments": "{\"path\":" }
                    }]
                },
                "finish_reason": null
            }]
        })
    );
    let replay = Arc::new(TapeReplayTransport::new(vec![
        sse_tape_entry(&[text_plus_partial_tool, gateway_403_sse_frame()]),
        openai_text_tape("resumed cleanly", "stop", 30, 5),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_with_retry(fast_retry(2)),
    )
    .await
    .expect("mount provider");
    let engine = mount_allow_all_engine(&app).await;

    let r1 = engine
        .run(RunRequest::user_text("s-partial-tc", "check cargo"), None)
        .await
        .expect("run 1");
    assert_eq!(r1.status, RunStatus::Failed);
    let snap1 = engine.get_session("s-partial-tc").await.unwrap();
    common::assert_authoritative_history_invariants(&snap1.messages);
    let Some(elfin_ir::Message::Assistant(persisted)) = snap1.messages.last() else {
        panic!("expected persisted partial assistant: {:?}", snap1.messages);
    };
    assert_eq!(persisted.text(), "Checking Cargo.toml now...");
    assert!(
        !persisted
            .content
            .iter()
            .any(|b| matches!(b, ContentBlock::ToolCall { .. })),
        "orphan incomplete tool call must be stripped before persisting partial answer"
    );

    let r2 = engine
        .run(RunRequest::resume("s-partial-tc"), None)
        .await
        .expect("resume after stripped partial");
    assert_eq!(r2.status, RunStatus::Completed);
    app.close().await;
}

/// Business & Wire-Contract E2E (Pillar 2 — strict OpenAI role alternation after bare resume):
/// Run 1 exposes partial text and fails -> persists partial answer;
/// Run 2 bare-resumes and completes -> durable journal has `[User, PartialAssistant, ResumedAssistant]`;
/// Run 3 sends a new user message on OpenAI Completions -> wire `messages` MUST coalesce adjacent
/// non-tool assistant fragments into a single `role: "assistant"` turn so strict role-alternating
/// OpenAI-compatible gateways never reject Run 3 with HTTP 400.
#[tokio::test]
async fn openai_completions_coalesces_consecutive_resumed_assistant_turns_on_wire() {
    let partial_chunk = format!(
        "data: {}\n\n",
        json!({
            "id": "chatcmpl-raii-1",
            "choices": [{
                "index": 0,
                "delta": { "content": "Part 1 of RAII..." },
                "finish_reason": null
            }]
        })
    );
    let replay = Arc::new(TapeReplayTransport::new(vec![
        sse_tape_entry(&[partial_chunk, gateway_403_sse_frame()]),
        openai_text_tape("Part 2 of RAII.", "stop", 40, 10),
        openai_text_tape("Here is a Drop example.", "stop", 60, 12),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(replay.clone())),
        provider_cfg_with_retry(fast_retry(2)),
    )
    .await
    .expect("mount provider");
    let engine = mount_allow_all_engine(&app).await;

    let r1 = engine
        .run(RunRequest::user_text("s-oai-merge", "Explain RAII"), None)
        .await
        .expect("run 1");
    assert_eq!(r1.status, RunStatus::Failed);

    let r2 = engine
        .run(RunRequest::resume("s-oai-merge"), None)
        .await
        .expect("run 2 resume");
    assert_eq!(r2.status, RunStatus::Completed);

    let r3 = engine
        .run(
            RunRequest::user_text("s-oai-merge", "Give an example"),
            None,
        )
        .await
        .expect("run 3 follow-up");
    assert_eq!(r3.status, RunStatus::Completed);

    let captured = replay.captured_requests();
    assert_eq!(captured.len(), 3);
    let wire3: Value = serde_json::from_str(&captured[2].2).expect("valid Run 3 wire JSON");
    let roles: Vec<&str> = wire3["messages"]
        .as_array()
        .expect("messages array")
        .iter()
        .filter_map(|m| m["role"].as_str())
        .collect();
    assert_eq!(
        roles,
        vec!["user", "assistant", "user"],
        "Run 3 on OpenAI Completions must coalesce consecutive non-tool assistant fragments: {wire3}"
    );
    let merged_asst = wire3["messages"][1]["content"]
        .as_str()
        .expect("merged assistant string content");
    assert!(
        merged_asst.contains("Part 1 of RAII...") && merged_asst.contains("Part 2 of RAII."),
        "merged assistant content must preserve both partial and resumed fragments: {merged_asst:?}"
    );

    app.close().await;
}

#[tokio::test]
async fn thinking_only_eof_retries_but_repeated_silent_stops_fail() {
    for early_eof in [true, false] {
        let frame = format!(
            "data: {}\n\n",
            json!({
                "id":"thinking", "choices":[{"index":0,"delta":{"reasoning_content":"thinking..."}, "finish_reason":null}]
            })
        );
        let tape = if early_eof {
            vec![
                sse_tape_entry(&[frame]),
                openai_text_tape("visible answer", "stop", 20, 5),
            ]
        } else {
            let stop = format!(
                "data: {}\n\ndata: [DONE]\n\n",
                json!({"id":"thinking","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]})
            );
            vec![sse_tape_entry(&[frame, stop]); 3]
        };
        let app = App::new();
        let replay = Arc::new(TapeReplayTransport::new(tape));
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(replay.clone())),
            provider_cfg_with_retry(fast_retry(0)),
        )
        .await
        .unwrap();
        let engine = mount_allow_all_engine(&app).await;
        let result = engine
            .run(RunRequest::user_text("silent", "answer me"), None)
            .await
            .unwrap();
        if early_eof {
            assert_eq!(result.status, RunStatus::Completed, "{:?}", result.error);
            assert_eq!(result.final_message.unwrap().text(), "visible answer");
            assert_eq!(replay.captured_requests().len(), 2);
        } else {
            assert_eq!(result.status, RunStatus::Failed);
            assert!(matches!(
                result.error.unwrap().provider_kind,
                Some(ProviderErrorKind::EmptyResponse { .. })
            ));
            assert_eq!(replay.captured_requests().len(), 3);
            assert!(replay.captured_requests()[1].2.contains("visible answer"));
        }
        app.close().await;
    }
}
