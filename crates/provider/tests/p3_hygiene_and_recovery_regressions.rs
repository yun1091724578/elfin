use async_trait::async_trait;
use bytes::Bytes;
use corin::core::{App, CallOptions, Ctx};
use elfin_provider::{
    AnthropicAdapter, Api, ApiAdapter, AssistantMessage, AssistantMessageEvent, CacheRetention,
    ContentBlock, Context, HttpRequest, HttpResponse, HttpTransport, Message, Model, OpenAiCompat,
    OpenAiCompletionsAdapter, OpenAiResponsesAdapter, ProviderError, ProviderErrorKind,
    ProviderPlugin, SecretString, StopReason, StreamOptions, ToolDefinition, Usage,
};
use futures_util::stream;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

struct RecordingTransport {
    requests: Mutex<Vec<HttpRequest>>,
    responses: Mutex<Vec<HttpResponse>>,
}

impl RecordingTransport {
    fn new(responses: Vec<HttpResponse>) -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            responses: Mutex::new(responses),
        }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl HttpTransport for RecordingTransport {
    async fn send(&self, request: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        self.requests.lock().unwrap().push(request);
        let mut resps = self.responses.lock().unwrap();
        if resps.is_empty() {
            return Err(ProviderError::new(
                ProviderErrorKind::Network,
                "no more mock responses",
            ));
        }
        Ok(resps.remove(0))
    }
}

fn json_error_response(status: u16, body: &str) -> HttpResponse {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    let bytes = Bytes::from(body.as_bytes().to_vec());
    HttpResponse {
        status,
        headers,
        body: Box::pin(stream::iter(vec![Ok(bytes)])),
    }
}

fn sse_ok_response(frames: &[String]) -> HttpResponse {
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "text/event-stream".to_string());
    let chunks: Vec<elfin_provider::Result<Bytes>> = frames
        .iter()
        .map(|s| Ok(Bytes::from(s.as_bytes().to_vec())))
        .collect();
    HttpResponse {
        status: 200,
        headers,
        body: Box::pin(stream::iter(chunks)),
    }
}

#[test]
fn openai_responses_stateless_omits_ids_but_groups_parts_and_preserves_store_true() {
    let ctx = Context {
        system_prompt: None,
        messages: vec![
            Message::user_text("hi"),
            Message::Assistant(AssistantMessage {
                content: vec![
                    ContentBlock::Thinking {
                        thinking: "step 1".into(),
                        signature: Some("enc_1".into()),
                        item_id: Some("rs_1".into()),
                        is_summary: false,
                    },
                    ContentBlock::Text {
                        text: "part A".into(),
                        phase: Some("commentary".into()),
                        item_id: Some("msg_1".into()),
                        is_refusal: false,
                    },
                    ContentBlock::Text {
                        text: "part B".into(),
                        phase: Some("commentary".into()),
                        item_id: Some("msg_1".into()),
                        is_refusal: false,
                    },
                    ContentBlock::Text {
                        text: "part C".into(),
                        phase: Some("final_answer".into()),
                        item_id: Some("msg_2".into()),
                        is_refusal: false,
                    },
                ],
                api: Api::OpenAiResponses,
                provider: "openai".into(),
                model: "gpt-5.4".into(),
                usage: Usage::default(),
                stop_reason: StopReason::Stop,
                error_message: None,
                response_id: None,
                timestamp: 1,
            }),
        ],
        tools: vec![],
        tool_choice: None,
    };

    // 1. Default stateless (`supports_store = true` -> `"store": false`): omit `"id"` on both
    //    reasoning and grouped assistant message items while preserving part grouping & phase.
    let model = Model::openai_responses("gpt-5.4", "https://api.openai.com/v1");
    let built = OpenAiResponsesAdapter
        .build_request(
            &model,
            &ctx,
            &StreamOptions::default(),
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    let input = built.payload["input"].as_array().unwrap();
    assert_eq!(built.payload["store"], false);
    assert_eq!(input.len(), 4); // user, reasoning, msg_1 (2 parts), msg_2 (1 part)
    assert!(input[1].get("id").is_none());
    assert_eq!(input[1]["encrypted_content"], "enc_1");
    assert!(input[2].get("id").is_none());
    assert_eq!(input[2]["phase"], "commentary");
    assert_eq!(input[2]["status"], "completed");
    assert_eq!(input[2]["content"].as_array().unwrap().len(), 2);
    assert!(input[3].get("id").is_none());
    assert_eq!(input[3]["phase"], "final_answer");

    // 2. Stateful (`supports_store = false` -> no `"store": false`): preserve `"id"`.
    let mut stateful_model = model;
    stateful_model.compat = Some(OpenAiCompat {
        supports_store: false,
        ..Default::default()
    });
    let built_stateful = OpenAiResponsesAdapter
        .build_request(
            &stateful_model,
            &ctx,
            &StreamOptions::default(),
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    let s_input = built_stateful.payload["input"].as_array().unwrap();
    assert_eq!(s_input[1]["id"], "rs_1");
    assert_eq!(s_input[2]["id"], "msg_1");
    assert_eq!(s_input[3]["id"], "msg_2");
}

#[test]
fn cache_key_affinity_across_responses_and_openrouter_respects_retention_and_header_safety() {
    let resp_model = Model::openai_responses("gpt-5.4", "https://api.openai.com/v1");
    let ctx = Context {
        messages: vec![Message::user_text("hello")],
        ..Default::default()
    };

    let opts = StreamOptions {
        cache_key: Some("  sess-alpha-123  ".into()),
        cache_retention: CacheRetention::Short,
        ..Default::default()
    };
    let built_resp = OpenAiResponsesAdapter
        .build_request(
            &resp_model,
            &ctx,
            &opts,
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    assert_eq!(built_resp.payload["prompt_cache_key"], "sess-alpha-123");
    assert_eq!(
        built_resp.headers.get("session_id").map(String::as_str),
        Some("sess-alpha-123")
    );

    // Unsafe control-byte cache_key: kept in JSON body, skipped as HTTP header so request does not fail.
    let unsafe_hdr_opts = StreamOptions {
        cache_key: Some("bad\nsess".into()),
        ..Default::default()
    };
    let built_unsafe_hdr = OpenAiResponsesAdapter
        .build_request(
            &resp_model,
            &ctx,
            &unsafe_hdr_opts,
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    assert_eq!(built_unsafe_hdr.payload["prompt_cache_key"], "bad\nsess");
    assert!(!built_unsafe_hdr.headers.contains_key("session_id"));

    // CacheRetention::None disables cache_key forwarding.
    let no_cache_opts = StreamOptions {
        cache_key: Some("sess-disabled".into()),
        cache_retention: CacheRetention::None,
        ..Default::default()
    };
    let built_no_cache = OpenAiResponsesAdapter
        .build_request(
            &resp_model,
            &ctx,
            &no_cache_opts,
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    assert!(built_no_cache.payload.get("prompt_cache_key").is_none());
    assert!(!built_no_cache.headers.contains_key("session_id"));

    // OpenAI Completions sends custom session affinity header only when declared via
    // `OpenAiCompat.session_id_header` (capability-driven, zero vendor-host hardcoding).
    let mut or_model =
        Model::openai_completions("deepseek/deepseek-chat", "https://openrouter.ai/api/v1");
    or_model.compat = Some(OpenAiCompat {
        session_id_header: Some("x-session-id".to_string()),
        ..Default::default()
    });
    let built_or = OpenAiCompletionsAdapter
        .build_request(&or_model, &ctx, &opts, Some(&SecretString::new("sk-test")))
        .unwrap();
    assert_eq!(
        built_or.headers.get("x-session-id").map(String::as_str),
        Some("sess-alpha-123")
    );

    let generic_model = Model::openai_completions("deepseek-chat", "https://api.deepseek.com/v1");
    let built_generic = OpenAiCompletionsAdapter
        .build_request(
            &generic_model,
            &ctx,
            &opts,
            Some(&SecretString::new("sk-test")),
        )
        .unwrap();
    assert!(!built_generic.headers.contains_key("x-session-id"));
}

#[test]
fn anthropic_sliding_cache_breakpoints_respect_four_breakpoint_budget() {
    let model = Model::anthropic_messages("claude-sonnet-4-6", "https://api.anthropic.com");
    let messages = vec![
        Message::user_text("turn 1"),
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "reply 1".into(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::AnthropicMessages,
            provider: "anthropic".into(),
            model: "claude-sonnet-4-6".into(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 1,
        }),
        Message::user_text("turn 2"),
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "reply 2".into(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::AnthropicMessages,
            provider: "anthropic".into(),
            model: "claude-sonnet-4-6".into(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 2,
        }),
        Message::user_text("turn 3"),
        Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::Text {
                text: "reply 3".into(),
                phase: None,
                item_id: None,
                is_refusal: false,
            }],
            api: Api::AnthropicMessages,
            provider: "anthropic".into(),
            model: "claude-sonnet-4-6".into(),
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            error_message: None,
            response_id: None,
            timestamp: 3,
        }),
        Message::user_text("turn 4"),
    ];

    // With system + tools = 2 breakpoints, at most 2 user turns get breakpoints (4 total).
    let ctx_with_tools = Context {
        system_prompt: Some("sys".into()),
        messages: messages.clone(),
        tools: vec![ToolDefinition {
            name: "read_file".into(),
            description: "read".into(),
            parameters: json!({ "type": "object" }),
            strict: None,
        }],
        tool_choice: None,
    };
    let built_with_tools = AnthropicAdapter
        .build_request(
            &model,
            &ctx_with_tools,
            &StreamOptions::default(),
            Some(&SecretString::new("sk-ant")),
        )
        .unwrap();
    let user_bps_with_tools: usize = built_with_tools.payload["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| {
            m["role"] == "user"
                && m["content"]
                    .as_array()
                    .unwrap()
                    .last()
                    .unwrap()
                    .get("cache_control")
                    .is_some()
        })
        .count();
    assert_eq!(user_bps_with_tools, 2);

    // With system only (no tools) = 1 breakpoint, 3 user turns get breakpoints (4 total).
    let ctx_no_tools = Context {
        system_prompt: Some("sys".into()),
        messages,
        tools: vec![],
        tool_choice: None,
    };
    let built_no_tools = AnthropicAdapter
        .build_request(
            &model,
            &ctx_no_tools,
            &StreamOptions::default(),
            Some(&SecretString::new("sk-ant")),
        )
        .unwrap();
    let user_bps_no_tools: usize = built_no_tools.payload["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| {
            m["role"] == "user"
                && m["content"]
                    .as_array()
                    .unwrap()
                    .last()
                    .unwrap()
                    .get("cache_control")
                    .is_some()
        })
        .count();
    assert_eq!(user_bps_no_tools, 3);
}

#[test]
fn recursive_gateway_error_unwrapping_extracts_inner_code_status_and_classifiers() {
    let litellm_body = json!({
        "error": {
            "message": "litellm.BadRequestError: OpenAIException - {\"error\":{\"code\":\"context_length_exceeded\",\"message\":\"This model's maximum context length is 128000 tokens.\",\"type\":\"invalid_request_error\"}}",
            "type": "proxy_error",
            "code": 500
        }
    })
    .to_string();
    let err = ProviderError::from_http_status(400, &litellm_body, None);
    assert_eq!(err.kind, ProviderErrorKind::ContextLengthExceeded);
    assert_eq!(
        err.provider_code.as_deref(),
        Some("context_length_exceeded")
    );
    assert!(err.message.contains("maximum context length"));

    let openrouter_raw = json!({
        "error": {
            "message": "Provider returned error",
            "code": 400,
            "metadata": {
                "raw": "{\"error\":{\"code\":\"invalid_image\",\"message\":\"Unable to decode image attachment\"}}"
            }
        }
    })
    .to_string();
    let img_err = ProviderError::from_http_status(400, &openrouter_raw, None);
    assert_eq!(img_err.kind, ProviderErrorKind::BadRequest);
    assert!(img_err.is_image_input_rejected());
    assert!(!img_err.is_reasoning_replay_rejected());

    let reasoning_err = ProviderError::from_http_status(
        400,
        r#"{"error":{"code":"invalid_request_error","message":"The encrypted_content for reasoning item does not belong to this model"}}"#,
        None,
    );
    assert!(reasoning_err.is_reasoning_replay_rejected());
    assert!(!reasoning_err.is_image_input_rejected());
}

#[tokio::test]
async fn executor_strips_stream_options_once_when_rejected_and_succeeds() {
    let f1 = format!(
        "data: {}\n\n",
        json!({
            "id": "c1",
            "choices": [{ "index": 0, "delta": { "role": "assistant", "content": "ok" } }]
        })
    );
    let f2 = format!(
        "data: {}\n\n",
        json!({
            "id": "c1",
            "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }]
        })
    );
    let transport = Arc::new(RecordingTransport::new(vec![
        json_error_response(
            400,
            r#"{"error":{"message":"Extra inputs are not permitted: stream_options","type":"invalid_request_error"}}"#,
        ),
        sse_ok_response(&[f1, f2, "data: [DONE]\n\n".to_string()]),
    ]));

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(
            Arc::clone(&transport) as Arc<dyn HttpTransport>
        )),
        json!({
            "providers": {
                "relay": {
                    "api": "openai-completions",
                    "base_url": "https://relay.invalid/v1",
                    "api_key": "sk-test"
                }
            },
            "models": {
                "m": { "id": "m", "provider": "relay" }
            },
            "default_model": "m"
        }),
    )
    .await
    .unwrap();

    let ctx: &Ctx = &app.root;
    let mut stream = ctx
        .call_iface_stream_with(
            "provider@1",
            1,
            "stream",
            json!({
                "context": { "messages": [Message::user_text("hi")] }
            }),
            CallOptions::new(),
        )
        .unwrap();

    let mut saw_done = false;
    while let Ok(Some(val)) = stream.next().await {
        let ev: AssistantMessageEvent = serde_json::from_value(val).unwrap();
        if let AssistantMessageEvent::Done { message, .. } = ev {
            assert_eq!(message.text(), "ok");
            saw_done = true;
        }
    }
    assert!(saw_done);

    let reqs = transport.requests();
    assert_eq!(reqs.len(), 2);
    let body0: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    let body1: Value = serde_json::from_slice(&reqs[1].body).unwrap();
    assert!(body0.get("stream_options").is_some());
    assert!(body1.get("stream_options").is_none());

    app.close().await;
}

#[test]
fn anthropic_missing_thinking_block_400_is_classified_as_reasoning_replay_rejection() {
    assert!(elfin_ir::error::is_reasoning_replay_rejected_fields(
        Some(400),
        Some("invalid_request_error"),
        "messages.1.content.0: Expected `thinking` or `redacted_thinking`, but found `text`."
    ));
}

#[tokio::test]
async fn executor_enforces_retry_and_timeout_bounds_and_exempts_length_stop_from_empty_retry() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let app = App::new();
    let hits = Arc::new(AtomicUsize::new(0));
    struct LengthEmptyTransport(Arc<AtomicUsize>);
    #[async_trait]
    impl HttpTransport for LengthEmptyTransport {
        async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
            self.0.fetch_add(1, Ordering::SeqCst);
            let sse = b"data: {\"id\":\"1\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"},\"finish_reason\":\"length\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":50}}\n\ndata: [DONE]\n\n";
            Ok(HttpResponse {
                status: 200,
                headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
                body: Box::pin(futures_util::stream::iter(vec![Ok(Bytes::from_static(
                    sse,
                ))])),
            })
        }
    }

    app.plugin(
        Arc::new(ProviderPlugin::with_transport(Arc::new(
            LengthEmptyTransport(Arc::clone(&hits)),
        ))),
        json!({
            "providers": { "mock": { "api": "openai-completions", "base_url": "http://mock.local/v1" } },
            "models": { "m": { "id": "m", "provider": "mock" } },
            "default_model": "m"
        }),
    )
    .await
    .unwrap();

    // 1. Zero timeout is rejected synchronously with BadRequest.
    let zero_timeout = app
        .root
        .call_iface(
            "provider@1",
            1,
            "complete",
            json!({
                "context": { "messages": [Message::user_text("hi")] },
                "options": { "timeouts": { "first_chunk": { "secs": 0, "nanos": 0 }, "idle": { "secs": 1, "nanos": 0 }, "total": { "secs": 5, "nanos": 0 } } }
            }),
        )
        .await
        .unwrap_err();
    assert!(
        zero_timeout.to_string().contains("greater than zero"),
        "{zero_timeout}"
    );

    // 2. Unbounded max_retries (> 16) is rejected synchronously.
    let huge_retry = app
        .root
        .call_iface(
            "provider@1",
            1,
            "complete",
            json!({
                "context": { "messages": [Message::user_text("hi")] },
                "options": { "retry": { "max_retries": 100, "initial_backoff": { "secs": 1, "nanos": 0 }, "max_backoff": { "secs": 10, "nanos": 0 }, "retry_on_empty_response": true } }
            }),
        )
        .await
        .unwrap_err();
    assert!(
        huge_retry.to_string().contains("max_retries"),
        "{huge_retry}"
    );

    // 3. Zero initial_backoff with max_retries > 0 is rejected synchronously.
    let zero_backoff = app
        .root
        .call_iface(
            "provider@1",
            1,
            "complete",
            json!({
                "context": { "messages": [Message::user_text("hi")] },
                "options": { "retry": { "max_retries": 2, "initial_backoff": { "secs": 0, "nanos": 0 }, "max_backoff": { "secs": 10, "nanos": 0 }, "retry_on_empty_response": true } }
            }),
        )
        .await
        .unwrap_err();
    assert!(
        zero_backoff.to_string().contains("initial_backoff"),
        "{zero_backoff}"
    );

    // 4. Empty response with terminal `finish_reason: "length"` returns Ok(StopReason::Length) in 1 attempt.
    let raw = app
        .root
        .call_iface(
            "provider@1",
            1,
            "complete",
            json!({
                "context": { "messages": [Message::user_text("hi")] }
            }),
        )
        .await
        .expect("finish_reason=length with 0 visible blocks must succeed as Length");
    let msg: AssistantMessage = serde_json::from_value(raw).unwrap();
    assert_eq!(msg.stop_reason, StopReason::Length);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    app.close().await;
}
