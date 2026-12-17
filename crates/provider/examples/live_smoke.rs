use corin::core::App;
use elfin_provider::{
    AssistantMessageEvent, ContentBlock, Context, MaxTokensField, Message, Model, OpenAiCompat,
    ProviderPlugin, ReqwestTransport, SecretString, StreamOptions, TapeRecorder, ThinkingFormat,
    ToolDefinition,
};
use serde_json::json;
use std::sync::Arc;

async fn test_provider(label: &str, model: Model, api_key: String, with_tool: bool) {
    println!("\n==================== [{label}] ====================");
    println!(
        "api={}  model={}  base_url={}",
        model.api.as_str(),
        model.id,
        model.base_url
    );

    let recorder = Arc::new(TapeRecorder::new(Arc::new(
        ReqwestTransport::new().expect("reqwest transport"),
    )));
    let app = App::new();
    let plugin = Arc::new(ProviderPlugin::with_transport(recorder.clone()));
    app.plugin(
        Arc::clone(&plugin) as Arc<dyn corin::core::Plugin>,
        json!(null),
    )
    .await
    .expect("mount provider plugin");

    let svc = plugin.service().expect("resolve provider@1");
    svc.register_model("target", model);

    let mut ctx = Context {
        system_prompt: Some("You are a concise assistant.".to_string()),
        messages: vec![Message::user_text(if with_tool {
            "Call the `get_weather` tool for Tokyo, then stop."
        } else {
            "Reply with exactly: PONG"
        })],
        tools: Vec::new(),
        tool_choice: None,
    };

    if with_tool {
        ctx.tools.push(ToolDefinition {
            name: "get_weather".to_string(),
            description: "Get current weather for a city".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "city": { "type": "string", "description": "City name" }
                },
                "required": ["city"]
            }),
            strict: None,
        });
    }

    let opts = StreamOptions {
        api_key: Some(SecretString::new(api_key)),
        max_tokens: Some(256),
        ..Default::default()
    };

    let started = std::time::Instant::now();
    let mut ttft: Option<std::time::Duration> = None;
    let mut stream = svc.stream("target", ctx, opts).expect("start stream");
    let mut text_deltas = 0usize;
    let mut thinking_deltas = 0usize;
    let mut tool_deltas = 0usize;

    while let Some(ev) = stream.next().await {
        match ev {
            AssistantMessageEvent::TextDelta { .. } => {
                if ttft.is_none() {
                    ttft = Some(started.elapsed());
                }
                text_deltas += 1;
            }
            AssistantMessageEvent::ThinkingDelta { .. } => {
                if ttft.is_none() {
                    ttft = Some(started.elapsed());
                }
                thinking_deltas += 1;
            }
            AssistantMessageEvent::ToolCallDelta { .. } => {
                if ttft.is_none() {
                    ttft = Some(started.elapsed());
                }
                tool_deltas += 1;
            }
            AssistantMessageEvent::Error { error, message, .. } => {
                println!("  [EVENT Error] kind={error:?} msg={message}");
            }
            _ => {}
        }
    }

    let total_elapsed = started.elapsed();
    let ttft_ms = ttft.map(|d| d.as_millis()).unwrap_or(0);
    match stream.result().await {
        Ok(msg) => {
            let tps = if total_elapsed.as_secs_f64() > 0.0 {
                msg.usage.output as f64 / total_elapsed.as_secs_f64()
            } else {
                0.0
            };
            println!(
                "  STATUS: OK | stop_reason={:?} | response_id={:?}",
                msg.stop_reason, msg.response_id
            );
            println!(
                "  TIMING: ttft={}ms total={}ms throughput={:.1} tok/s",
                ttft_ms,
                total_elapsed.as_millis(),
                tps
            );
            println!("  DELTAS: text={text_deltas} thinking={thinking_deltas} tool={tool_deltas}");
            println!(
                "  USAGE : input={} output={} cache_read={} cache_write={} total={}",
                msg.usage.input,
                msg.usage.output,
                msg.usage.cache_read,
                msg.usage.cache_write,
                msg.usage.total_tokens
            );
            for (i, block) in msg.content.iter().enumerate() {
                match block {
                    ContentBlock::Text { text, .. } => {
                        println!("  BLOCK[{i}] Text: {:?}", text);
                    }
                    ContentBlock::Thinking {
                        thinking,
                        signature,
                        item_id,
                        ..
                    } => {
                        let preview: String = thinking.chars().take(80).collect();
                        println!(
                            "  BLOCK[{i}] Thinking: {:?}... (sig_len={:?}, item_id={:?})",
                            preview,
                            signature.as_ref().map(|s| s.len()),
                            item_id
                        );
                    }
                    ContentBlock::RedactedThinking { data } => {
                        println!("  BLOCK[{i}] RedactedThinking (len={})", data.len());
                    }
                    ContentBlock::ToolCall {
                        id,
                        name,
                        arguments,
                        parse_error,
                        ..
                    } => {
                        println!(
                            "  BLOCK[{i}] ToolCall: id={id} name={name} args={arguments} parse_error={parse_error:?}"
                        );
                    }
                }
            }
        }
        Err(err) => {
            println!(
                "  STATUS: ERR | elapsed={}ms | kind={:?} | status={:?} | code={:?} | msg={}",
                total_elapsed.as_millis(),
                err.kind,
                err.status,
                err.provider_code,
                err.message
            );
            for (idx, entry) in recorder.entries().iter().enumerate() {
                let raw: String = entry
                    .chunks
                    .iter()
                    .flat_map(|c| c.iter().copied())
                    .take(512)
                    .map(|b| b as char)
                    .collect();
                println!(
                    "  TAPE[{idx}] url={} status={} ct={:?} body_preview={:?}",
                    entry.url,
                    entry.status,
                    entry.response_headers.get("content-type"),
                    raw
                );
            }
        }
    }

    app.close().await;
}

#[tokio::main]
async fn main() {
    // 1. OpenAI Completions (GLM)
    if let (Ok(base_url), Ok(api_key), Ok(model_id)) = (
        std::env::var("SMOKE_GLM_BASE_URL"),
        std::env::var("SMOKE_GLM_API_KEY"),
        std::env::var("SMOKE_GLM_MODEL"),
    ) {
        let mut model = Model::openai_completions(model_id, base_url);
        model.provider = "zhipu".to_string();
        model.compat = Some(OpenAiCompat {
            supports_store: false,
            supports_developer_role: false,
            supports_reasoning_effort: false,
            supports_usage_in_streaming: true,
            max_tokens_field: MaxTokensField::MaxTokens,
            thinking_format: ThinkingFormat::ReasoningContent,
            supports_strict_tools: false,
            supports_image_input: false,
            ..OpenAiCompat::default()
        });
        test_provider(
            "GLM openai-completions (text)",
            model.clone(),
            api_key.clone(),
            false,
        )
        .await;
        test_provider("GLM openai-completions (tool)", model, api_key, true).await;
    }

    // 2. OpenAI Responses (DeepSeek)
    if let (Ok(base_url), Ok(api_key), Ok(model_id)) = (
        std::env::var("SMOKE_DS_BASE_URL"),
        std::env::var("SMOKE_DS_API_KEY"),
        std::env::var("SMOKE_DS_MODEL"),
    ) {
        let mut model = Model::openai_responses(model_id, base_url);
        model.provider = "deepseek".to_string();
        test_provider(
            "DeepSeek openai-responses (text)",
            model.clone(),
            api_key.clone(),
            false,
        )
        .await;
        test_provider("DeepSeek openai-responses (tool)", model, api_key, true).await;
    }
}
