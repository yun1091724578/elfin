use async_trait::async_trait;
use bytes::Bytes;
use cordis_agent_provider::{
    transform_messages, AnthropicAdapter, Api, ApiAdapter, AssistantMessage, AssistantMessageEvent,
    ContentBlock, Context, HttpRequest, HttpResponse, HttpTransport, Message, Model,
    OpenAiCompletionsAdapter, OpenAiResponsesAdapter, ProviderErrorKind, ProviderService,
    RetryConfig, StopReason, StreamOptions, TapeEntry, TapeReplayTransport, ToolResultMessage,
    Usage, UserContent,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::Arc;

/// transform_messages drops orphaned tool results following an aborted assistant turn.
#[test]
fn transform_drops_orphan_tool_results_after_aborted_assistant() {
    let model = Model::anthropic_messages("claude-sonnet-4", "https://api.anthropic.com");
    let history = vec![
        Message::user_text("run tool"),
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::ToolCall {
                id: "call_aborted".to_string(),
                name: "read_file".to_string(),
                arguments: json!({"path": "a.rs"}),
                raw_arguments: r#"{"path":"a.rs"}"#.to_string(),
                parse_error: None,
                incomplete: false,
            }],
            api: Api::AnthropicMessages,
            provider: "anthropic".to_string(),
            model: "claude-sonnet-4".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::Aborted,
            error_message: Some("cancelled".to_string()),
            response_id: None,
            timestamp: 1,
        }),
        Message::tool_result_text("call_aborted", "read_file", "partial output", false),
    ];

    let transformed = transform_messages(&history, &model);
    assert_eq!(
        transformed.len(),
        1,
        "orphan tool_result after aborted assistant must be dropped, got: {transformed:?}"
    );
    assert!(matches!(transformed[0], Message::User { .. }));
}

/// Premature EOF after partial content fails with Protocol error and preserves partial without retrying.
#[tokio::test]
async fn non_empty_truncated_eof_fails_and_preserves_partial() {
    // No finish_reason and no [DONE] — abruptly hits EOF after text delta.
    let truncated_sse =
        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"halfway\"}}]}\n\n";
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    let tape = TapeEntry {
        url: "http://mock.local/v1/chat/completions".to_string(),
        request_headers: BTreeMap::new(),
        request_body: String::new(),
        status: 200,
        response_headers: headers,
        chunks: vec![truncated_sse.as_bytes().to_vec()],
        send_error: None,
        stream_error: None,
    };

    let svc = ProviderService::with_transport(Arc::new(TapeReplayTransport::new(vec![tape])));
    let mut stream = svc
        .stream(
            Model::openai_completions("gpt-4o", "http://mock.local/v1"),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions {
                retry: Some(RetryConfig {
                    max_retries: 2,
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .unwrap();

    let mut error_partial = None;
    while let Some(ev) = stream.next().await {
        if let AssistantMessageEvent::Error { partial, .. } = ev {
            error_partial = Some(partial);
        }
    }
    let err = stream.result().await.unwrap_err();
    assert_eq!(err.kind, ProviderErrorKind::Protocol);
    assert_eq!(error_partial.unwrap().text(), "halfway");
}

/// Duplicate tool IDs disambiguate by tool_name out-of-order, error on ambiguity, and drop incomplete tool calls on replay.
#[tokio::test]
async fn duplicate_tool_id_disambiguation_and_incomplete_tool_replay() {
    let target = Model::openai_responses("gpt-5.4", "http://mock.local/v1");

    // 1a. Duplicate original tool IDs with distinct `tool_name` arriving OUT OF ORDER:
    //     `tool_b` returns before `tool_a` -> must match by `tool_name`, never swap!
    let mut asst_ooo = AssistantMessage::empty_for(&target);
    asst_ooo.content.push(ContentBlock::ToolCall {
        id: "dup".into(),
        name: "tool_a".into(),
        arguments: json!({}),
        raw_arguments: "{}".into(),
        parse_error: None,
        incomplete: false,
    });
    asst_ooo.content.push(ContentBlock::ToolCall {
        id: "dup".into(),
        name: "tool_b".into(),
        arguments: json!({}),
        raw_arguments: "{}".into(),
        parse_error: None,
        incomplete: false,
    });
    let hist_ooo = vec![
        Message::user_text("run both"),
        Message::Assistant(asst_ooo),
        // tool_b arrives FIRST!
        Message::ToolResult(ToolResultMessage {
            tool_call_id: "dup".into(),
            tool_name: "tool_b".into(),
            content: vec![UserContent::text("result from B")],
            is_error: false,
            timestamp: 1,
        }),
        Message::ToolResult(ToolResultMessage {
            tool_call_id: "dup".into(),
            tool_name: "tool_a".into(),
            content: vec![UserContent::text("result from A")],
            is_error: false,
            timestamp: 2,
        }),
    ];
    let out_ooo = transform_messages(&hist_ooo, &target);
    let trs_ooo: Vec<&ToolResultMessage> = out_ooo
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => Some(tr),
            _ => None,
        })
        .collect();
    assert_eq!(trs_ooo.len(), 2);
    // First result is tool_b -> must map to target_id `dup_2` (NOT `dup`!).
    assert_eq!(trs_ooo[0].tool_name, "tool_b");
    assert_eq!(trs_ooo[0].tool_call_id, "dup_2");
    assert!(!trs_ooo[0].is_error);
    // Second result is tool_a -> must map to target_id `dup`.
    assert_eq!(trs_ooo[1].tool_name, "tool_a");
    assert_eq!(trs_ooo[1].tool_call_id, "dup");
    assert!(!trs_ooo[1].is_error);

    // 1b. Duplicate original tool IDs with IDENTICAL `tool_name` (genuinely ambiguous):
    //     must NOT silently assign via FIFO; must emit explicit ambiguity error for both calls.
    let mut asst_amb = AssistantMessage::empty_for(&target);
    asst_amb.content.push(ContentBlock::ToolCall {
        id: "dup".into(),
        name: "search".into(),
        arguments: json!({"q": "a"}),
        raw_arguments: r#"{"q":"a"}"#.into(),
        parse_error: None,
        incomplete: false,
    });
    asst_amb.content.push(ContentBlock::ToolCall {
        id: "dup".into(),
        name: "search".into(),
        arguments: json!({"q": "b"}),
        raw_arguments: r#"{"q":"b"}"#.into(),
        parse_error: None,
        incomplete: false,
    });
    let hist_amb = vec![
        Message::user_text("search twice"),
        Message::Assistant(asst_amb),
        Message::ToolResult(ToolResultMessage {
            tool_call_id: "dup".into(),
            tool_name: "search".into(),
            content: vec![UserContent::text("which one?")],
            is_error: false,
            timestamp: 1,
        }),
        Message::user_text("next"),
    ];
    let out_amb = transform_messages(&hist_amb, &target);
    let trs_amb: Vec<&ToolResultMessage> = out_amb
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => Some(tr),
            _ => None,
        })
        .collect();
    assert_eq!(trs_amb.len(), 2);
    assert!(trs_amb[0].is_error);
    assert!(trs_amb[1].is_error);
    assert_eq!(trs_amb[0].tool_call_id, "dup");
    assert_eq!(trs_amb[1].tool_call_id, "dup_2");
    for tr in &trs_amb {
        let txt = match &tr.content[0] {
            UserContent::Text { text } => text.as_str(),
            _ => "",
        };
        assert!(
            txt.contains("Ambiguous"),
            "expected explicit ambiguity error, got: {txt}"
        );
    }

    // 2. OpenAI Responses `response.incomplete` preserves `incomplete: true` & `parse_error: Some(_)`
    //    in the final `AssistantMessage`, AND replaying that message into the next turn drops the
    //    incomplete tool call (never encodes it as a `function_call`, never synthesizes `No result provided`).
    struct IncompleteRespTransport(Vec<u8>);
    #[async_trait]
    impl HttpTransport for IncompleteRespTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(
                    self.0.clone(),
                ))])),
            })
        }
    }
    let resp_inc_sse = concat!(
        "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"id\":\"fc_0\",\"call_id\":\"call_ok\",\"name\":\"done_tool\"}}\n\n",
        "event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"delta\":\"{\\\"x\\\":1}\"}\n\n",
        "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"type\":\"function_call\",\"id\":\"fc_0\",\"call_id\":\"call_ok\",\"name\":\"done_tool\",\"status\":\"completed\",\"arguments\":\"{\\\"x\\\":1}\"}}\n\n",
        "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"type\":\"function_call\",\"id\":\"fc_1\",\"call_id\":\"call_cut\",\"name\":\"cut_tool\"}}\n\n",
        "event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":1,\"delta\":\"{\\\"partial\\\":\"}\n\n",
        "event: response.incomplete\ndata: {\"type\":\"response.incomplete\",\"response\":{\"id\":\"resp_inc\",\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n",
    );
    let svc = ProviderService::with_transport(Arc::new(IncompleteRespTransport(
        resp_inc_sse.as_bytes().to_vec(),
    )));
    let msg = svc
        .complete(
            target.clone(),
            Context {
                messages: vec![Message::user_text("hi")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .await
        .expect("response.incomplete returns Done(Length)");
    assert_eq!(msg.stop_reason, StopReason::Length);
    assert_eq!(msg.content.len(), 2);
    match &msg.content[0] {
        ContentBlock::ToolCall {
            id,
            incomplete,
            parse_error,
            ..
        } => {
            assert_eq!(id, "call_ok");
            assert!(!incomplete);
            assert!(parse_error.is_none());
        }
        other => panic!("expected completed ToolCall, got {other:?}"),
    }
    match &msg.content[1] {
        ContentBlock::ToolCall {
            id,
            arguments,
            incomplete,
            parse_error,
            ..
        } => {
            assert_eq!(id, "call_cut");
            assert!(*incomplete, "truncated tool call must have incomplete=true");
            assert_eq!(*arguments, Value::Null);
            assert!(
                parse_error.is_some(),
                "truncated tool call must set parse_error"
            );
        }
        other => panic!("expected incomplete ToolCall, got {other:?}"),
    }

    // Feed `msg` + real result for `call_ok` into next turn's Responses request.
    let next_ctx = Context {
        messages: vec![
            Message::user_text("hi"),
            Message::Assistant(msg),
            Message::ToolResult(ToolResultMessage {
                tool_call_id: "call_ok".into(),
                tool_name: "done_tool".into(),
                content: vec![UserContent::text("ok result")],
                is_error: false,
                timestamp: 10,
            }),
            Message::user_text("continue"),
        ],
        ..Default::default()
    };
    let built = OpenAiResponsesAdapter
        .build_request(&target, &next_ctx, &StreamOptions::default(), None)
        .unwrap();
    let input = built.payload["input"].as_array().unwrap();
    // Only `call_ok` is encoded as `function_call`; `call_cut` must NOT appear at all
    // (neither as `function_call` nor as a fabricated `No result provided` output).
    let fc_ids: Vec<&str> = input
        .iter()
        .filter(|it| it["type"] == "function_call")
        .filter_map(|it| it["call_id"].as_str())
        .collect();
    assert_eq!(fc_ids, vec!["call_ok"]);
    let fco_ids: Vec<&str> = input
        .iter()
        .filter(|it| it["type"] == "function_call_output")
        .filter_map(|it| it["call_id"].as_str())
        .collect();
    assert_eq!(fco_ids, vec!["call_ok"]);
}

/// Pre-filter ID collision prevents incomplete tool results binding to completed calls; Chat Completions length preserves incomplete tool state.
#[tokio::test]
async fn pre_filter_tool_id_collision_and_chat_completions_length_truncation() {
    let target = Model::openai_completions("gpt-4o", "http://mock.local/v1");

    // 1a. Completed + incomplete tool calls share the same original ID with distinct `tool_name`.
    //     When the incomplete call's error result arrives first, it must be dropped rather than
    //     bound to the completed call, allowing the completed call's real result to match.
    let mut asst_mix = AssistantMessage::empty_for(&target);
    asst_mix.content.push(ContentBlock::ToolCall {
        id: "dup".into(),
        name: "tool_ok".into(),
        arguments: json!({"x": 1}),
        raw_arguments: r#"{"x":1}"#.into(),
        parse_error: None,
        incomplete: false,
    });
    asst_mix.content.push(ContentBlock::ToolCall {
        id: "dup".into(),
        name: "tool_inc".into(),
        arguments: Value::Null,
        raw_arguments: r#"{"y":"#.into(),
        parse_error: Some("truncated".into()),
        incomplete: true,
    });
    let hist_mix = vec![
        Message::user_text("run"),
        Message::Assistant(asst_mix),
        // Incomplete call's error result arrives FIRST:
        Message::ToolResult(ToolResultMessage {
            tool_call_id: "dup".into(),
            tool_name: "tool_inc".into(),
            content: vec![UserContent::text("incomplete call failed")],
            is_error: true,
            timestamp: 1,
        }),
        // Completed call's real result arrives SECOND:
        Message::ToolResult(ToolResultMessage {
            tool_call_id: "dup".into(),
            tool_name: "tool_ok".into(),
            content: vec![UserContent::text("real ok output")],
            is_error: false,
            timestamp: 2,
        }),
    ];
    let out_mix = transform_messages(&hist_mix, &target);
    let trs_mix: Vec<&ToolResultMessage> = out_mix
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => Some(tr),
            _ => None,
        })
        .collect();
    assert_eq!(trs_mix.len(), 1);
    assert_eq!(trs_mix[0].tool_call_id, "dup");
    assert_eq!(trs_mix[0].tool_name, "tool_ok");
    assert!(!trs_mix[0].is_error);
    match &trs_mix[0].content[0] {
        UserContent::Text { text } => assert_eq!(text, "real ok output"),
        other => panic!("unexpected content: {other:?}"),
    }

    // 1b. Completed + incomplete tool calls share BOTH original ID and `tool_name`:
    //     result is genuinely ambiguous -> must fail explicitly rather than blindly binding.
    let mut asst_mix_amb = AssistantMessage::empty_for(&target);
    asst_mix_amb.content.push(ContentBlock::ToolCall {
        id: "dup".into(),
        name: "search".into(),
        arguments: json!({"q": "a"}),
        raw_arguments: r#"{"q":"a"}"#.into(),
        parse_error: None,
        incomplete: false,
    });
    asst_mix_amb.content.push(ContentBlock::ToolCall {
        id: "dup".into(),
        name: "search".into(),
        arguments: Value::Null,
        raw_arguments: r#"{"q":"#.into(),
        parse_error: Some("truncated".into()),
        incomplete: true,
    });
    let hist_mix_amb = vec![
        Message::user_text("search"),
        Message::Assistant(asst_mix_amb),
        Message::ToolResult(ToolResultMessage {
            tool_call_id: "dup".into(),
            tool_name: "search".into(),
            content: vec![UserContent::text("ambiguous output")],
            is_error: false,
            timestamp: 1,
        }),
        Message::user_text("next"),
    ];
    let out_mix_amb = transform_messages(&hist_mix_amb, &target);
    let trs_mix_amb: Vec<&ToolResultMessage> = out_mix_amb
        .iter()
        .filter_map(|m| match m {
            Message::ToolResult(tr) => Some(tr),
            _ => None,
        })
        .collect();
    assert_eq!(trs_mix_amb.len(), 1);
    assert!(trs_mix_amb[0].is_error);
    match &trs_mix_amb[0].content[0] {
        UserContent::Text { text } => assert!(
            text.contains("Ambiguous"),
            "expected explicit ambiguity error, got: {text}"
        ),
        other => panic!("unexpected content: {other:?}"),
    }

    // 2. Chat Completions hitting `finish_reason: "length"` mid-tool-arguments must NOT emit
    //    `ToolCallEnd`, must keep `incomplete: true` & `parse_error: Some(_)`, and must NOT
    //    replay the truncated tool call or synthesize `No result provided` on the next turn.
    struct CcTruncTransport(Vec<u8>);
    #[async_trait]
    impl HttpTransport for CcTruncTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(
                    self.0.clone(),
                ))])),
            })
        }
    }
    let cc_trunc_sse = concat!(
        "data: {\"id\":\"cmpl_len\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_len\",\"type\":\"function\",\"function\":{\"name\":\"search\",\"arguments\":\"{\\\"query\\\":\\\"ru\"}}]}}]}\n\n",
        "data: {\"id\":\"cmpl_len\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"length\"}]}\n\n",
        "data: [DONE]\n\n",
    );
    let svc = ProviderService::with_transport(Arc::new(CcTruncTransport(
        cc_trunc_sse.as_bytes().to_vec(),
    )));
    let mut s = svc
        .stream(
            target.clone(),
            Context {
                messages: vec![Message::user_text("search rust")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .unwrap();
    let mut saw_tool_start = false;
    let mut saw_tool_end = false;
    while let Some(ev) = s.next().await {
        match ev {
            AssistantMessageEvent::ToolCallStart { .. } => saw_tool_start = true,
            AssistantMessageEvent::ToolCallEnd { .. } => saw_tool_end = true,
            _ => {}
        }
    }
    let msg = s
        .result()
        .await
        .expect("finish_reason: length completes as Done(Length)");
    assert!(saw_tool_start);
    assert!(
        !saw_tool_end,
        "finish_reason: length must NOT emit ToolCallEnd for truncated tool call"
    );
    assert_eq!(msg.stop_reason, StopReason::Length);
    match &msg.content[0] {
        ContentBlock::ToolCall {
            id,
            arguments,
            raw_arguments,
            parse_error,
            incomplete,
            ..
        } => {
            assert_eq!(id, "call_len");
            assert!(*incomplete);
            assert_eq!(*arguments, Value::Null);
            assert_eq!(raw_arguments, r#"{"query":"ru"#);
            assert!(parse_error.is_some());
        }
        other => panic!("expected incomplete ToolCall, got {other:?}"),
    }

    // Replaying `msg` into the next turn must drop the truncated tool call and synthesize
    // zero `tool` messages (no `No result provided`).
    let next_ctx = Context {
        messages: vec![
            Message::user_text("search rust"),
            Message::Assistant(msg),
            Message::user_text("try again"),
        ],
        ..Default::default()
    };
    let built = OpenAiCompletionsAdapter
        .build_request(&target, &next_ctx, &StreamOptions::default(), None)
        .unwrap();
    let wire_msgs = built.payload["messages"].as_array().unwrap();
    assert!(
        !wire_msgs.iter().any(|m| m.get("tool_calls").is_some()),
        "truncated tool call must not be replayed as tool_calls"
    );
    assert!(
        !wire_msgs.iter().any(|m| m["role"] == "tool"),
        "truncated tool call must not trigger synthetic No result provided"
    );
}

/// Anthropic defers tool completion past content_block_stop for max_tokens and applies identical truncation rules on EOF.
#[tokio::test]
async fn anthropic_max_tokens_and_eof_message_stop_preserve_incomplete_tools() {
    struct StaticSseTransport(Vec<u8>);
    #[async_trait]
    impl HttpTransport for StaticSseTransport {
        async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
            let mut h = BTreeMap::new();
            h.insert("content-type".to_string(), "text/event-stream".to_string());
            Ok(HttpResponse {
                status: 200,
                headers: h,
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from(
                    self.0.clone(),
                ))])),
            })
        }
    }

    let model = Model::anthropic_messages("claude-sonnet-4-6", "http://mock.local");

    // 1. Anthropic sends `content_block_stop` BEFORE `message_delta(stop_reason: "max_tokens")`:
    //    earlier completed tool_use (`toolu_ok`) emits `ToolCallEnd` once the next block starts,
    //    while the truncated trailing tool_use (`toolu_cut`) must NOT emit `ToolCallEnd` and must
    //    remain `incomplete: true` with `parse_error: Some(_)`.
    let anth_max_tokens_sse = concat!(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"usage\":{\"input_tokens\":10}}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_ok\",\"name\":\"read_file\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"a.rs\\\"}\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_cut\",\"name\":\"write_file\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"b.rs\\\",\\\"content\\\":\\\"trunc\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},\"usage\":{\"output_tokens\":100}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    );
    let svc1 = ProviderService::with_transport(Arc::new(StaticSseTransport(
        anth_max_tokens_sse.as_bytes().to_vec(),
    )));
    let mut s1 = svc1
        .stream(
            model.clone(),
            Context {
                messages: vec![Message::user_text("edit files")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .unwrap();
    let mut tool_ends_1 = Vec::new();
    while let Some(ev) = s1.next().await {
        if let AssistantMessageEvent::ToolCallEnd { id, .. } = ev {
            tool_ends_1.push(id);
        }
    }
    let msg1 = s1
        .result()
        .await
        .expect("max_tokens ends with Done(Length)");
    assert_eq!(msg1.stop_reason, StopReason::Length);
    assert_eq!(tool_ends_1, vec!["toolu_ok".to_string()]);
    match &msg1.content[0] {
        ContentBlock::ToolCall {
            id,
            incomplete,
            parse_error,
            ..
        } => {
            assert_eq!(id, "toolu_ok");
            assert!(!incomplete);
            assert!(parse_error.is_none());
        }
        other => panic!("expected completed ToolCall, got {other:?}"),
    }
    match &msg1.content[1] {
        ContentBlock::ToolCall {
            id,
            arguments,
            incomplete,
            parse_error,
            ..
        } => {
            assert_eq!(id, "toolu_cut");
            assert!(*incomplete);
            assert_eq!(*arguments, Value::Null);
            assert!(parse_error.is_some());
        }
        other => panic!("expected incomplete ToolCall, got {other:?}"),
    }

    // Replaying `msg1` into next turn keeps `toolu_ok` and drops `toolu_cut`.
    let next_ctx = Context {
        messages: vec![
            Message::user_text("edit files"),
            Message::Assistant(msg1),
            Message::ToolResult(ToolResultMessage {
                tool_call_id: "toolu_ok".into(),
                tool_name: "read_file".into(),
                content: vec![UserContent::text("file contents")],
                is_error: false,
                timestamp: 10,
            }),
            Message::user_text("continue"),
        ],
        ..Default::default()
    };
    let built = AnthropicAdapter
        .build_request(&model, &next_ctx, &StreamOptions::default(), None)
        .unwrap();
    let serialized = serde_json::to_string(&built.payload).unwrap();
    assert!(serialized.contains("toolu_ok"));
    assert!(!serialized.contains("toolu_cut"));
    assert!(!serialized.contains("No result provided"));

    // 2. Final `message_stop` arrives at EOF WITHOUT trailing blank line (parsed via `parser.finish()`
    //    and immediately followed by `decoder.on_eof()`): `on_eof()` must preserve the truncated
    //    incomplete state and NEVER emit `ToolCallEnd` or flip `incomplete` back to `false`.
    let anth_eof_no_blank_sse = concat!(
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_2\",\"usage\":{\"input_tokens\":5}}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_eof\",\"name\":\"search\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"q\\\":\\\"ru\"}}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},\"usage\":{\"output_tokens\":20}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}",
    );
    let svc2 = ProviderService::with_transport(Arc::new(StaticSseTransport(
        anth_eof_no_blank_sse.as_bytes().to_vec(),
    )));
    let mut s2 = svc2
        .stream(
            model,
            Context {
                messages: vec![Message::user_text("search")],
                ..Default::default()
            },
            StreamOptions::default(),
        )
        .unwrap();
    let mut saw_tool_end_2 = false;
    while let Some(ev) = s2.next().await {
        if matches!(ev, AssistantMessageEvent::ToolCallEnd { .. }) {
            saw_tool_end_2 = true;
        }
    }
    let msg2 = s2.result().await.expect("EOF message_stop succeeds");
    assert!(
        !saw_tool_end_2,
        "on_eof must not emit ToolCallEnd after truncated message_stop"
    );
    assert_eq!(msg2.stop_reason, StopReason::Length);
    match &msg2.content[0] {
        ContentBlock::ToolCall {
            id,
            arguments,
            incomplete,
            parse_error,
            ..
        } => {
            assert_eq!(id, "toolu_eof");
            assert!(*incomplete, "on_eof must preserve incomplete=true");
            assert_eq!(*arguments, Value::Null);
            assert!(parse_error.is_some());
        }
        other => panic!("expected incomplete ToolCall, got {other:?}"),
    }
}
