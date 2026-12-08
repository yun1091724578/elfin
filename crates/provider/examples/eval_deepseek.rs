//! End-to-end real DeepSeek API evaluation harness for `elfin-provider` (`provider@1`)
//! verified against `rust-cordis` `0.1.8`.
//!
//! Usage (Windows GNU):
//!   .\cargo.cmd run --locked -p elfin-provider --example eval_deepseek
//!
//! Requires `DEEPSEEK_API_KEY` in the environment (automatically resolved by
//! `official_env_var_for_base_url` for `https://api.deepseek.com/*`).

use cordis::core::{scope_correlation, App, CancelToken, FiberState};
use elfin_provider::{
    Api, AssistantMessage, AssistantMessageEvent, CacheRetention, ContentBlock, Context,
    MaxTokensField, Message, Model, ModelCost, ModelEntryConfig, OpenAiCompat, ProviderEntryConfig,
    ProviderErrorKind, ProviderPlugin, ProviderPluginConfig, ProviderService, ReqwestTransport,
    RetryConfig, StopReason, StreamOptions, TapeRecorder, TapeReplayTransport, ThinkingFormat,
    TimeoutConfig, ToolChoice, ToolDefinition, Usage,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const DEEPSEEK_OAI_BASE: &str = "https://api.deepseek.com/v1";
const DEEPSEEK_ANTHROPIC_BASE: &str = "https://api.deepseek.com/anthropic";

#[derive(Debug, Clone, Serialize)]
struct EvalResult {
    id: String,
    category: String,
    model: String,
    api: String,
    passed: bool,
    turns: usize,
    ttft_ms: u64,
    total_ms: u64,
    input_tokens: u64,
    cache_read_tokens: u64,
    output_tokens: u64,
    tps: f64,
    est_cost_usd: f64,
    detail: String,
}

#[derive(Debug, Default)]
struct StreamMetrics {
    ttft_ms: u64,
    total_ms: u64,
    text_deltas: usize,
    thinking_deltas: usize,
    tool_deltas: usize,
    tool_starts: usize,
    tool_ends: usize,
    terminal_events: usize,
    saw_done: bool,
    saw_error_event: bool,
}

fn deepseek_compat() -> OpenAiCompat {
    OpenAiCompat {
        supports_store: false,
        supports_developer_role: false,
        supports_reasoning_effort: false,
        supports_usage_in_streaming: true,
        max_tokens_field: MaxTokensField::MaxTokens,
        thinking_format: ThinkingFormat::ReasoningContent,
        supports_strict_tools: false,
        supports_image_input: false,
    }
}

/// DeepSeek public API reference pricing (USD per 1M tokens, approximate reference for cost telemetry).
fn deepseek_cost() -> ModelCost {
    ModelCost {
        input: 0.28,
        output: 0.42,
        cache_read: 0.028,
        cache_write: 0.0,
    }
}

fn build_plugin_config() -> ProviderPluginConfig {
    let mut providers = BTreeMap::new();
    providers.insert(
        "deepseek-oai".to_string(),
        ProviderEntryConfig {
            api: Api::OpenAiCompletions,
            base_url: DEEPSEEK_OAI_BASE.to_string(),
            // Leave `api_key: None` intentionally to exercise official-host env resolution (`DEEPSEEK_API_KEY`).
            api_key: None,
            headers: BTreeMap::new(),
            compat: Some(deepseek_compat()),
        },
    );
    providers.insert(
        "deepseek-anthropic".to_string(),
        ProviderEntryConfig {
            api: Api::AnthropicMessages,
            base_url: DEEPSEEK_ANTHROPIC_BASE.to_string(),
            api_key: None,
            headers: BTreeMap::new(),
            compat: None,
        },
    );

    let mut models = BTreeMap::new();
    models.insert(
        "ds-chat".to_string(),
        ModelEntryConfig {
            id: Some("deepseek-flash".to_string()),
            name: Some("DeepSeek Chat (V3)".to_string()),
            provider: "deepseek-oai".to_string(),
            api: None,
            base_url: None,
            reasoning: Some(false),
            context_window: Some(128_000),
            max_tokens: Some(4_096),
            cost: deepseek_cost(),
            headers: BTreeMap::new(),
            compat: None,
        },
    );
    models.insert(
        "ds-reasoner".to_string(),
        ModelEntryConfig {
            id: Some("deepseek-flash".to_string()),
            name: Some("DeepSeek Reasoner (R1/Thinking)".to_string()),
            provider: "deepseek-oai".to_string(),
            api: None,
            base_url: None,
            reasoning: Some(true),
            context_window: Some(128_000),
            max_tokens: Some(8_192),
            cost: deepseek_cost(),
            headers: BTreeMap::new(),
            compat: None,
        },
    );
    models.insert(
        "ds-anthropic".to_string(),
        ModelEntryConfig {
            id: Some("deepseek-flash".to_string()),
            name: Some("DeepSeek Chat via Anthropic Messages".to_string()),
            provider: "deepseek-anthropic".to_string(),
            api: None,
            base_url: None,
            reasoning: Some(false),
            context_window: Some(128_000),
            max_tokens: Some(4_096),
            cost: deepseek_cost(),
            headers: BTreeMap::new(),
            compat: None,
        },
    );

    ProviderPluginConfig {
        providers,
        models,
        default_model: Some("ds-chat".to_string()),
        default_timeouts: Some(TimeoutConfig {
            first_chunk: Duration::from_secs(60),
            idle: Duration::from_secs(60),
            total: Duration::from_secs(180),
        }),
        default_retry: None,
        default_limits: None,
    }
}

fn default_opts(max_tokens: u32) -> StreamOptions {
    StreamOptions {
        temperature: Some(0.0),
        max_tokens: Some(max_tokens),
        cache_retention: CacheRetention::None,
        ..Default::default()
    }
}

async fn run_one_stream(
    svc: &ProviderService,
    alias: &str,
    ctx: Context,
    opts: StreamOptions,
) -> std::result::Result<(AssistantMessage, StreamMetrics), String> {
    let started = Instant::now();
    let mut ttft: Option<Duration> = None;
    let mut metrics = StreamMetrics::default();

    let mut stream = svc
        .stream(alias, ctx, opts)
        .map_err(|e| format!("open failed: {e}"))?;

    while let Some(ev) = stream.next().await {
        match ev {
            AssistantMessageEvent::TextDelta { .. } => {
                if ttft.is_none() {
                    ttft = Some(started.elapsed());
                }
                metrics.text_deltas += 1;
            }
            AssistantMessageEvent::ThinkingDelta { .. } => {
                if ttft.is_none() {
                    ttft = Some(started.elapsed());
                }
                metrics.thinking_deltas += 1;
            }
            AssistantMessageEvent::ToolCallStart { .. } => {
                if ttft.is_none() {
                    ttft = Some(started.elapsed());
                }
                metrics.tool_starts += 1;
            }
            AssistantMessageEvent::ToolCallDelta { .. } => {
                if ttft.is_none() {
                    ttft = Some(started.elapsed());
                }
                metrics.tool_deltas += 1;
            }
            AssistantMessageEvent::ToolCallEnd { .. } => {
                metrics.tool_ends += 1;
            }
            AssistantMessageEvent::Done { .. } => {
                metrics.terminal_events += 1;
                metrics.saw_done = true;
            }
            AssistantMessageEvent::Error { .. } => {
                metrics.terminal_events += 1;
                metrics.saw_error_event = true;
            }
            _ => {}
        }
    }

    metrics.total_ms = started.elapsed().as_millis() as u64;
    metrics.ttft_ms = ttft.map(|d| d.as_millis() as u64).unwrap_or(0);

    let msg = stream.result().await.map_err(|e| {
        format!(
            "stream error ({:?}, status={:?}): {}",
            e.kind, e.status, e.message
        )
    })?;
    Ok((msg, metrics))
}

fn calc_tps(output_tokens: u64, total_ms: u64) -> f64 {
    if total_ms == 0 {
        0.0
    } else {
        output_tokens as f64 / (total_ms as f64 / 1000.0)
    }
}

fn sum_usage(acc: &mut Usage, u: &Usage) {
    acc.input = acc.input.saturating_add(u.input);
    acc.output = acc.output.saturating_add(u.output);
    acc.cache_read = acc.cache_read.saturating_add(u.cache_read);
    acc.cache_write = acc.cache_write.saturating_add(u.cache_write);
    acc.total_tokens = acc.total_tokens.saturating_add(u.total_tokens);
}

fn cost_of(u: &Usage) -> f64 {
    let mut copy = u.clone();
    copy.compute_cost(&deepseek_cost());
    copy.cost.map(|c| c.total).unwrap_or(0.0)
}

fn contains_exact_int(text: &str, expected: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            || (bytes[i] == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit())
        {
            let start = i;
            if bytes[i] == b'-' {
                i += 1;
            }
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if &text[start..i] == expected {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

fn extract_rust_code(text: &str) -> String {
    if let Some(start) = text.find("```rust") {
        let after = &text[start + 7..];
        if let Some(end) = after.find("```") {
            return after[..end].trim().to_string();
        }
    }
    if let Some(start) = text.find("```") {
        let after = &text[start + 3..];
        let body = after
            .split_once('\n')
            .map(|(_, rest)| rest)
            .unwrap_or(after);
        if let Some(end) = body.find("```") {
            return body[..end].trim().to_string();
        }
    }
    text.trim().to_string()
}

fn compile_and_test_merge_intervals(code: &str) -> std::result::Result<String, String> {
    let dir = std::env::temp_dir().join(format!("cordis-eval-rustc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir failed: {e}"))?;

    let src_path = dir.join("eval_merge.rs");
    let bin_path = dir.join(if cfg!(windows) {
        "eval_merge.exe"
    } else {
        "eval_merge"
    });
    let harness = format!(
        r#"{code}

fn main() {{
    assert_eq!(merge_intervals(vec![]), vec![]);
    assert_eq!(merge_intervals(vec![(5, 5)]), vec![(5, 5)]);
    assert_eq!(merge_intervals(vec![(1, 3), (3, 5)]), vec![(1, 5)]);
    assert_eq!(merge_intervals(vec![(8, 10), (1, 3), (2, 6), (15, 18)]), vec![(1, 6), (8, 10), (15, 18)]);
    assert_eq!(merge_intervals(vec![(1, 10), (2, 3), (4, 8)]), vec![(1, 10)]);
    assert_eq!(merge_intervals(vec![(-5, -1), (-3, 2), (4, 6)]), vec![(-5, 2), (4, 6)]);
    assert_eq!(merge_intervals(vec![(2, 4), (1, 2), (4, 4), (1, 1)]), vec![(1, 4)]);
    println!("ALL_7_ASSERTIONS_OK");
}}
"#
    );
    std::fs::write(&src_path, harness).map_err(|e| format!("write src failed: {e}"))?;

    let compile = Command::new("rustc")
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .map_err(|e| format!("spawn rustc failed: {e}"))?;
    if !compile.status.success() {
        let stderr = String::from_utf8_lossy(&compile.stderr).into_owned();
        let _ = std::fs::remove_dir_all(&dir);
        return Err(format!(
            "rustc failed: {}",
            stderr.chars().take(400).collect::<String>()
        ));
    }

    let mut child = Command::new(&bin_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn compiled binary failed: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    let timed_out = loop {
        match child.try_wait() {
            Ok(Some(_)) => break false,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break true;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_dir_all(&dir);
                return Err(format!("wait compiled binary failed: {e}"));
            }
        }
    };
    if timed_out {
        let _ = std::fs::remove_dir_all(&dir);
        return Err("compiled binary timed out after 10s (possible infinite loop)".to_string());
    }
    let run = child
        .wait_with_output()
        .map_err(|e| format!("collect compiled binary output failed: {e}"))?;
    let _ = std::fs::remove_dir_all(&dir);
    if !run.status.success() {
        return Err(format!(
            "runtime test failed: {}",
            String::from_utf8_lossy(&run.stderr)
        ));
    }
    let stdout = String::from_utf8_lossy(&run.stdout);
    if stdout.contains("ALL_7_ASSERTIONS_OK") {
        Ok("compiled & passed 7/7 unit assertions".to_string())
    } else {
        Err(format!("unexpected stdout: {stdout}"))
    }
}

fn tool_defs_workspace() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "list_files".to_string(),
            description: "List files in a project directory".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "dir": { "type": "string", "description": "Directory path" }
                },
                "required": ["dir"]
            }),
            strict: None,
        },
        ToolDefinition {
            name: "read_file".to_string(),
            description: "Read UTF-8 text contents of a file".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative file path" }
                },
                "required": ["path"]
            }),
            strict: None,
        },
    ]
}

fn tool_def_metric() -> ToolDefinition {
    ToolDefinition {
        name: "get_metric".to_string(),
        description: "Get current server metric value by resource name".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "resource": {
                    "type": "string",
                    "enum": ["cpu", "memory", "disk"],
                    "description": "Resource metric to query"
                }
            },
            "required": ["resource"]
        }),
        strict: None,
    }
}

fn tool_def_calc() -> ToolDefinition {
    ToolDefinition {
        name: "multiply".to_string(),
        description: "Multiply two 64-bit integers exactly".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "a": { "type": "integer" },
                "b": { "type": "integer" }
            },
            "required": ["a", "b"]
        }),
        strict: None,
    }
}

fn dump_tape_tail(recorder: &TapeRecorder) -> String {
    let entries = recorder.entries();
    let Some(last) = entries.last() else {
        return "no tape entry".to_string();
    };
    let preview: String = last
        .chunks
        .iter()
        .flat_map(|c| c.iter().copied())
        .take(300)
        .map(|b| b as char)
        .collect();
    format!(
        "tape(url={} status={} err={:?} preview={:?})",
        last.url, last.status, last.send_error, preview
    )
}

async fn run_eval_suite() -> Vec<EvalResult> {
    let mut results = Vec::new();
    let cfg_json = serde_json::to_value(build_plugin_config()).expect("serialize config");

    let recorder = Arc::new(TapeRecorder::new(Arc::new(
        ReqwestTransport::new().expect("reqwest transport"),
    )));
    let app = App::new();
    let provider_plugin = Arc::new(ProviderPlugin::with_transport(recorder.clone()));
    let fiber = app
        .plugin(
            Arc::clone(&provider_plugin) as Arc<dyn cordis::core::Plugin>,
            cfg_json,
        )
        .await
        .expect("mount ProviderPlugin on rust-cordis 0.3.0");
    assert_eq!(fiber.state(), FiberState::Active);
    let svc = provider_plugin.service().expect("resolve provider@1");

    // -------------------------------------------------------------------------
    // E01: Cordis 0.1.8 Dual-Face (call_iface + call_iface_stream + list_models + correlation_id)
    // -------------------------------------------------------------------------
    {
        let started = Instant::now();
        let mut usage = Usage::default();
        let mut ttft_ms = 0u64;
        let outcome: std::result::Result<String, String> = async {
            let models_val = app
                .root
                .call_iface("provider@1", 1, "list_models", json!({}))
                .await
                .map_err(|e| format!("list_models call_iface failed: {e}"))?;
            let list = models_val
                .as_array()
                .ok_or("list_models did not return array")?;
            if list.len() != 3 {
                return Err(format!("expected 3 models, got {}", list.len()));
            }
            let api_key_raw = std::env::var("DEEPSEEK_API_KEY").unwrap_or_default();
            let serialized = models_val.to_string();
            if !api_key_raw.is_empty() && serialized.contains(&api_key_raw) {
                return Err("SECURITY: DEEPSEEK_API_KEY leaked in list_models!".to_string());
            }

            // 1. Value face `complete` via Cordis `call_iface` with correlation scope
            let req = json!({
                "context": {
                    "system_prompt": "Reply with one exact word only.",
                    "messages": [{ "role": "user", "content": [{ "type": "text", "text": "Reply with exactly: PONG" }] }]
                },
                "options": { "temperature": 0.0, "max_tokens": 32 }
            });
            let val = scope_correlation(
                "eval-cid-01",
                app.root
                    .call_iface("provider@1", 1, "complete", req.clone()),
            )
            .await
            .map_err(|e| format!("call_iface complete failed: {e}"))?;
            let msg1: AssistantMessage = serde_json::from_value(val)
                .map_err(|e| format!("deserialize complete AssistantMessage: {e}"))?;
            sum_usage(&mut usage, &msg1.usage);
            if !msg1.text().to_uppercase().contains("PONG") {
                return Err(format!("complete reply mismatch: {:?}", msg1.text()));
            }

            // 2. Stream face `stream` via Cordis `call_iface_stream`
            let s_start = Instant::now();
            let mut stream = app
                .root
                .call_iface_stream("provider@1", 1, "stream", req)
                .map_err(|e| format!("call_iface_stream open failed: {e}"))?;
            let mut saw_done = false;
            let mut text_deltas = 0usize;
            while let Some(item) = stream
                .next()
                .await
                .map_err(|e| format!("call_iface_stream next error: {e}"))?
            {
                let ev: AssistantMessageEvent = serde_json::from_value(item)
                    .map_err(|e| format!("decode stream event JSON: {e}"))?;
                match ev {
                    AssistantMessageEvent::TextDelta { .. } => {
                        if ttft_ms == 0 {
                            ttft_ms = s_start.elapsed().as_millis() as u64;
                        }
                        text_deltas += 1;
                    }
                    AssistantMessageEvent::Done { message, .. } => {
                        saw_done = true;
                        sum_usage(&mut usage, &message.usage);
                        if !message.text().to_uppercase().contains("PONG") {
                            return Err(format!("stream reply mismatch: {:?}", message.text()));
                        }
                    }
                    AssistantMessageEvent::Error { message, .. } => {
                        return Err(format!("stream emitted Error event: {message}"));
                    }
                    _ => {}
                }
            }
            if !saw_done || text_deltas == 0 {
                return Err(format!("missing Done or deltas (saw_done={saw_done}, deltas={text_deltas})"));
            }
            Ok(format!(
                "list_models=3 (redacted), call_iface & call_iface_stream both PONG (deltas={text_deltas})"
            ))
        }
        .await;
        let total_ms = started.elapsed().as_millis() as u64;
        results.push(EvalResult {
            id: "E01_dual_face_and_config".to_string(),
            category: "cordis-contract".to_string(),
            model: "deepseek-flash".to_string(),
            api: "openai-completions".to_string(),
            passed: outcome.is_ok(),
            turns: 2,
            ttft_ms,
            total_ms,
            input_tokens: usage.input,
            cache_read_tokens: usage.cache_read,
            output_tokens: usage.output,
            tps: calc_tps(usage.output, total_ms),
            est_cost_usd: cost_of(&usage),
            detail: outcome.unwrap_or_else(|e| format!("{e} | {}", dump_tape_tail(&recorder))),
        });
    }

    // -------------------------------------------------------------------------
    // E02: Real Rust coding task verified by actual `rustc` compile + 7 assertions
    // -------------------------------------------------------------------------
    {
        let ctx = Context {
            system_prompt: Some(
                "You are an expert Rust programmer. Return ONLY a single ```rust code block \
                 containing `pub fn merge_intervals(mut intervals: Vec<(i64, i64)>) -> Vec<(i64, i64)>` \
                 with no `fn main()` and no extra crates."
                    .to_string(),
            ),
            messages: vec![Message::user_text(
                "Implement `pub fn merge_intervals(mut intervals: Vec<(i64, i64)>) -> Vec<(i64, i64)>` \
                 that merges all overlapping or touching closed intervals `[start, end]` (so `(1, 3)` and `(3, 5)` merge to `(1, 5)`), \
                 handles unsorted input, negative coordinates, nested intervals, and empty input, returning sorted disjoint intervals.",
            )],
            tools: Vec::new(),
            tool_choice: None,
        };
        match run_one_stream(&svc, "ds-chat", ctx, default_opts(1024)).await {
            Ok((msg, m)) => {
                let code = extract_rust_code(&msg.text());
                let check = compile_and_test_merge_intervals(&code);
                results.push(EvalResult {
                    id: "E02_rust_coding_rustc".to_string(),
                    category: "coding".to_string(),
                    model: "deepseek-flash".to_string(),
                    api: "openai-completions".to_string(),
                    passed: check.is_ok() && m.terminal_events == 1,
                    turns: 1,
                    ttft_ms: m.ttft_ms,
                    total_ms: m.total_ms,
                    input_tokens: msg.usage.input,
                    cache_read_tokens: msg.usage.cache_read,
                    output_tokens: msg.usage.output,
                    tps: calc_tps(msg.usage.output, m.total_ms),
                    est_cost_usd: cost_of(&msg.usage),
                    detail: check.unwrap_or_else(|e| e),
                });
            }
            Err(e) => results.push(EvalResult {
                id: "E02_rust_coding_rustc".to_string(),
                category: "coding".to_string(),
                model: "deepseek-flash".to_string(),
                api: "openai-completions".to_string(),
                passed: false,
                turns: 1,
                ttft_ms: 0,
                total_ms: 0,
                input_tokens: 0,
                cache_read_tokens: 0,
                output_tokens: 0,
                tps: 0.0,
                est_cost_usd: 0.0,
                detail: format!("{e} | {}", dump_tape_tail(&recorder)),
            }),
        }
    }

    // -------------------------------------------------------------------------
    // E03: Real Rust concurrency bug review (structured JSON response)
    // -------------------------------------------------------------------------
    {
        let buggy_code = r#"
fn drain_on_timeout(instance: &Instance) {
    let mut table = instance.dispatches.lock().unwrap();
    for (_, record) in table.drain() {
        if let Some(sink) = record.stream {
            // Calls HostStreamObserver::finished synchronously, which runs:
            // instance.dispatches.lock().unwrap().remove(&id);
            sink.fail_error(err_payload());
        }
    }
}
"#;
        let ctx = Context {
            system_prompt: Some(
                "Respond ONLY with a valid JSON object (no markdown fences) having keys: \
                 `bug_type` (one of: \"deadlock\", \"race\", \"memory_leak\", \"none\"), \
                 `root_cause` (short string), `fix` (short string)."
                    .to_string(),
            ),
            messages: vec![Message::user_text(format!(
                "Analyze this Rust code using `std::sync::Mutex`:\n{buggy_code}"
            ))],
            tools: Vec::new(),
            tool_choice: None,
        };
        match run_one_stream(&svc, "ds-chat", ctx, default_opts(512)).await {
            Ok((msg, m)) => {
                let raw = msg.text();
                let cleaned = raw
                    .trim()
                    .trim_start_matches("```json")
                    .trim_start_matches("```")
                    .trim_end_matches("```")
                    .trim();
                let parsed: std::result::Result<Value, _> = serde_json::from_str(cleaned);
                let (passed, detail) = match parsed {
                    Ok(v) => {
                        let bt = v.get("bug_type").and_then(Value::as_str).unwrap_or("");
                        let rc = v.get("root_cause").and_then(Value::as_str).unwrap_or("");
                        let fx = v.get("fix").and_then(Value::as_str).unwrap_or("");
                        let ok = bt == "deadlock" && !rc.is_empty() && !fx.is_empty();
                        (
                            ok,
                            format!(
                                "bug_type={bt:?} fix={:?}",
                                fx.chars().take(70).collect::<String>()
                            ),
                        )
                    }
                    Err(err) => (false, format!("invalid JSON: {err} raw={cleaned:?}")),
                };
                results.push(EvalResult {
                    id: "E03_code_review_json".to_string(),
                    category: "coding".to_string(),
                    model: "deepseek-flash".to_string(),
                    api: "openai-completions".to_string(),
                    passed,
                    turns: 1,
                    ttft_ms: m.ttft_ms,
                    total_ms: m.total_ms,
                    input_tokens: msg.usage.input,
                    cache_read_tokens: msg.usage.cache_read,
                    output_tokens: msg.usage.output,
                    tps: calc_tps(msg.usage.output, m.total_ms),
                    est_cost_usd: cost_of(&msg.usage),
                    detail,
                });
            }
            Err(e) => results.push(EvalResult {
                id: "E03_code_review_json".to_string(),
                category: "coding".to_string(),
                model: "deepseek-flash".to_string(),
                api: "openai-completions".to_string(),
                passed: false,
                turns: 1,
                ttft_ms: 0,
                total_ms: 0,
                input_tokens: 0,
                cache_read_tokens: 0,
                output_tokens: 0,
                tps: 0.0,
                est_cost_usd: 0.0,
                detail: format!("{e} | {}", dump_tape_tail(&recorder)),
            }),
        }
    }

    // -------------------------------------------------------------------------
    // E04: Single tool call with forced ToolChoice::Tool
    // -------------------------------------------------------------------------
    {
        let ctx = Context {
            system_prompt: Some("You are a concise tool-using assistant.".to_string()),
            messages: vec![Message::user_text("Read the file `Cargo.toml`.")],
            tools: tool_defs_workspace(),
            tool_choice: Some(ToolChoice::Tool {
                name: "read_file".to_string(),
            }),
        };
        match run_one_stream(&svc, "ds-chat", ctx, default_opts(256)).await {
            Ok((msg, m)) => {
                let tc = msg.content.iter().find_map(|b| match b {
                    ContentBlock::ToolCall {
                        id,
                        name,
                        arguments,
                        parse_error,
                        incomplete,
                        ..
                    } => Some((id, name, arguments, parse_error, *incomplete)),
                    _ => None,
                });
                let (passed, detail) = match tc {
                    Some((id, name, args, pe, inc)) => {
                        let path = args.get("path").and_then(Value::as_str).unwrap_or("");
                        let ok = name == "read_file"
                            && path.contains("Cargo.toml")
                            && pe.is_none()
                            && !inc
                            && !id.is_empty()
                            && msg.stop_reason == StopReason::ToolUse;
                        (
                            ok,
                            format!(
                                "stop={:?} tool={name}({args}) starts={} deltas={} ends={}",
                                msg.stop_reason, m.tool_starts, m.tool_deltas, m.tool_ends
                            ),
                        )
                    }
                    None => (
                        false,
                        format!("no ToolCall emitted; stop={:?}", msg.stop_reason),
                    ),
                };
                results.push(EvalResult {
                    id: "E04_single_tool_call".to_string(),
                    category: "tool-calling".to_string(),
                    model: "deepseek-flash".to_string(),
                    api: "openai-completions".to_string(),
                    passed,
                    turns: 1,
                    ttft_ms: m.ttft_ms,
                    total_ms: m.total_ms,
                    input_tokens: msg.usage.input,
                    cache_read_tokens: msg.usage.cache_read,
                    output_tokens: msg.usage.output,
                    tps: calc_tps(msg.usage.output, m.total_ms),
                    est_cost_usd: cost_of(&msg.usage),
                    detail,
                });
            }
            Err(e) => results.push(EvalResult {
                id: "E04_single_tool_call".to_string(),
                category: "tool-calling".to_string(),
                model: "deepseek-flash".to_string(),
                api: "openai-completions".to_string(),
                passed: false,
                turns: 1,
                ttft_ms: 0,
                total_ms: 0,
                input_tokens: 0,
                cache_read_tokens: 0,
                output_tokens: 0,
                tps: 0.0,
                est_cost_usd: 0.0,
                detail: format!("{e} | {}", dump_tape_tail(&recorder)),
            }),
        }
    }

    // -------------------------------------------------------------------------
    // E05: Multi-turn tool-use chain (list_files -> read_file -> exact synthesis)
    // -------------------------------------------------------------------------
    {
        let mut ctx = Context {
            system_prompt: Some(
                "Use the provided tools to inspect the workspace. Do not guess file contents. \
                 Once you have read the file, reply with the exact port number only."
                    .to_string(),
            ),
            messages: vec![Message::user_text(
                "Find the config file in `etc/` and tell me the exact `port` number configured inside it.",
            )],
            tools: tool_defs_workspace(),
            tool_choice: Some(ToolChoice::Auto),
        };
        let started = Instant::now();
        let mut usage = Usage::default();
        let mut first_ttft = 0u64;
        let mut turns = 0usize;
        let mut tool_calls_executed = 0usize;
        let mut final_text = String::new();
        let mut err_msg: Option<String> = None;

        for step in 0..4 {
            turns += 1;
            match run_one_stream(&svc, "ds-chat", ctx.clone(), default_opts(512)).await {
                Ok((msg, m)) => {
                    if step == 0 {
                        first_ttft = m.ttft_ms;
                    }
                    sum_usage(&mut usage, &msg.usage);
                    let calls: Vec<(String, String, Value)> = msg
                        .content
                        .iter()
                        .filter_map(|b| match b {
                            ContentBlock::ToolCall {
                                id,
                                name,
                                arguments,
                                parse_error: None,
                                incomplete: false,
                                ..
                            } => Some((id.clone(), name.clone(), arguments.clone())),
                            _ => None,
                        })
                        .collect();
                    ctx.messages.push(Message::Assistant(msg.clone()));
                    if calls.is_empty() {
                        final_text = msg.text();
                        break;
                    }
                    for (id, name, args) in calls {
                        tool_calls_executed += 1;
                        let out = match name.as_str() {
                            "list_files" => json!(["etc/server.toml", "etc/README.md"]).to_string(),
                            "read_file" => {
                                let p = args.get("path").and_then(Value::as_str).unwrap_or("");
                                if p.ends_with("server.toml") {
                                    "host = \"127.0.0.1\"\nport = 18443\n".to_string()
                                } else {
                                    format!("file not found: {p}")
                                }
                            }
                            other => format!("unknown tool {other}"),
                        };
                        ctx.messages
                            .push(Message::tool_result_text(id, name, out, false));
                    }
                }
                Err(e) => {
                    err_msg = Some(e);
                    break;
                }
            }
        }
        let total_ms = started.elapsed().as_millis() as u64;
        let passed = err_msg.is_none() && tool_calls_executed >= 2 && final_text.contains("18443");
        results.push(EvalResult {
            id: "E05_multiturn_tool_chain".to_string(),
            category: "tool-calling".to_string(),
            model: "deepseek-flash".to_string(),
            api: "openai-completions".to_string(),
            passed,
            turns,
            ttft_ms: first_ttft,
            total_ms,
            input_tokens: usage.input,
            cache_read_tokens: usage.cache_read,
            output_tokens: usage.output,
            tps: calc_tps(usage.output, total_ms),
            est_cost_usd: cost_of(&usage),
            detail: err_msg.unwrap_or_else(|| {
                format!(
                    "calls={tool_calls_executed} turns={turns} answer={:?}",
                    final_text.trim()
                )
            }),
        });
    }

    // -------------------------------------------------------------------------
    // E06: Parallel multi-tool calls in one turn + round-trip synthesis
    // -------------------------------------------------------------------------
    {
        let mut ctx = Context {
            system_prompt: Some(
                "Call `get_metric` in parallel for ALL requested resources in a SINGLE assistant turn, \
                 then report the sum of all three percentages."
                    .to_string(),
            ),
            messages: vec![Message::user_text(
                "Query `cpu`, `memory`, and `disk` metrics simultaneously using `get_metric`, then give their integer sum.",
            )],
            tools: vec![tool_def_metric()],
            tool_choice: Some(ToolChoice::Auto),
        };
        let started = Instant::now();
        let mut usage = Usage::default();
        let mut first_ttft = 0u64;
        let mut parallel_count = 0usize;
        let mut turns = 0usize;
        let mut final_text = String::new();
        let mut err_msg: Option<String> = None;

        for step in 0..3 {
            turns += 1;
            match run_one_stream(&svc, "ds-chat", ctx.clone(), default_opts(512)).await {
                Ok((msg, m)) => {
                    if step == 0 {
                        first_ttft = m.ttft_ms;
                    }
                    sum_usage(&mut usage, &msg.usage);
                    let calls: Vec<(String, String, Value)> = msg
                        .content
                        .iter()
                        .filter_map(|b| match b {
                            ContentBlock::ToolCall {
                                id,
                                name,
                                arguments,
                                parse_error: None,
                                incomplete: false,
                                ..
                            } => Some((id.clone(), name.clone(), arguments.clone())),
                            _ => None,
                        })
                        .collect();
                    if step == 0 {
                        parallel_count = calls.len();
                    }
                    ctx.messages.push(Message::Assistant(msg.clone()));
                    if calls.is_empty() {
                        final_text = msg.text();
                        break;
                    }
                    for (id, name, args) in calls {
                        let res = args.get("resource").and_then(Value::as_str).unwrap_or("");
                        let val = match res {
                            "cpu" => "25",
                            "memory" => "40",
                            "disk" => "17",
                            _ => "0",
                        };
                        ctx.messages.push(Message::tool_result_text(
                            id,
                            name,
                            format!("{res}={val}%"),
                            false,
                        ));
                    }
                }
                Err(e) => {
                    err_msg = Some(e);
                    break;
                }
            }
        }
        let total_ms = started.elapsed().as_millis() as u64;
        // 25 + 40 + 17 = 82
        let passed =
            err_msg.is_none() && parallel_count == 3 && contains_exact_int(&final_text, "82");
        results.push(EvalResult {
            id: "E06_parallel_tool_calls".to_string(),
            category: "tool-calling".to_string(),
            model: "deepseek-flash".to_string(),
            api: "openai-completions".to_string(),
            passed,
            turns,
            ttft_ms: first_ttft,
            total_ms,
            input_tokens: usage.input,
            cache_read_tokens: usage.cache_read,
            output_tokens: usage.output,
            tps: calc_tps(usage.output, total_ms),
            est_cost_usd: cost_of(&usage),
            detail: err_msg.unwrap_or_else(|| {
                format!(
                    "parallel_turn1={parallel_count} turns={turns} answer={:?}",
                    final_text.trim().chars().take(80).collect::<String>()
                )
            }),
        });
    }

    // -------------------------------------------------------------------------
    // E07: Tool error recovery (`is_error = true` -> self-correction -> right answer)
    // -------------------------------------------------------------------------
    {
        let mut ctx = Context {
            system_prompt: Some(
                "Use `read_file`. If a tool returns an error with a hint, retry with the corrected path \
                 and report the exact token value."
                    .to_string(),
            ),
            messages: vec![Message::user_text(
                "Read `config/app.toml` and report the value of `build_tag`.",
            )],
            tools: tool_defs_workspace(),
            tool_choice: Some(ToolChoice::Auto),
        };
        let started = Instant::now();
        let mut usage = Usage::default();
        let mut first_ttft = 0u64;
        let mut turns = 0usize;
        let mut injected_error = false;
        let mut recovered_call = false;
        let mut final_text = String::new();
        let mut err_msg: Option<String> = None;

        for step in 0..4 {
            turns += 1;
            match run_one_stream(&svc, "ds-chat", ctx.clone(), default_opts(512)).await {
                Ok((msg, m)) => {
                    if step == 0 {
                        first_ttft = m.ttft_ms;
                    }
                    sum_usage(&mut usage, &msg.usage);
                    let calls: Vec<(String, String, Value)> = msg
                        .content
                        .iter()
                        .filter_map(|b| match b {
                            ContentBlock::ToolCall {
                                id,
                                name,
                                arguments,
                                parse_error: None,
                                incomplete: false,
                                ..
                            } => Some((id.clone(), name.clone(), arguments.clone())),
                            _ => None,
                        })
                        .collect();
                    ctx.messages.push(Message::Assistant(msg.clone()));
                    if calls.is_empty() {
                        final_text = msg.text();
                        break;
                    }
                    for (id, name, args) in calls {
                        let path = args.get("path").and_then(Value::as_str).unwrap_or("");
                        if path.contains("prod.toml") {
                            recovered_call = true;
                            ctx.messages.push(Message::tool_result_text(
                                id,
                                name,
                                "build_tag = \"cordis-017-verified\"\n",
                                false,
                            ));
                        } else {
                            injected_error = true;
                            ctx.messages.push(Message::tool_result_text(
                                id,
                                name,
                                "ENOENT: `config/app.toml` does not exist; try `config/prod.toml` instead.",
                                true,
                            ));
                        }
                    }
                }
                Err(e) => {
                    err_msg = Some(e);
                    break;
                }
            }
        }
        let total_ms = started.elapsed().as_millis() as u64;
        let passed = err_msg.is_none()
            && injected_error
            && recovered_call
            && final_text.contains("cordis-017-verified");
        results.push(EvalResult {
            id: "E07_tool_error_recovery".to_string(),
            category: "tool-calling".to_string(),
            model: "deepseek-flash".to_string(),
            api: "openai-completions".to_string(),
            passed,
            turns,
            ttft_ms: first_ttft,
            total_ms,
            input_tokens: usage.input,
            cache_read_tokens: usage.cache_read,
            output_tokens: usage.output,
            tps: calc_tps(usage.output, total_ms),
            est_cost_usd: cost_of(&usage),
            detail: err_msg.unwrap_or_else(|| {
                format!(
                    "injected_err={injected_error} recovered={recovered_call} answer={:?}",
                    final_text.trim().chars().take(70).collect::<String>()
                )
            }),
        });
    }

    // -------------------------------------------------------------------------
    // E08: `deepseek-reasoner` thinking/text separation + multi-turn replay
    // -------------------------------------------------------------------------
    {
        let mut ctx = Context {
            system_prompt: Some("Be concise in the final answer.".to_string()),
            messages: vec![Message::user_text(
                "Compute (17^5) mod 13. Give the exact integer result.",
            )],
            tools: Vec::new(),
            tool_choice: None,
        };
        let started = Instant::now();
        let mut usage = Usage::default();
        let outcome: std::result::Result<(u64, String), String> = async {
            // Turn 1: 17 ≡ 4 (mod 13), 4^5 = 1024 = 78*13 + 10 => 10
            let (msg1, m1) =
                run_one_stream(&svc, "ds-reasoner", ctx.clone(), default_opts(2048)).await?;
            sum_usage(&mut usage, &msg1.usage);
            let has_thinking = msg1.content.iter().any(
                |b| matches!(b, ContentBlock::Thinking { thinking, .. } if !thinking.is_empty()),
            );
            let ans1 = msg1.text();
            if !has_thinking || m1.thinking_deltas == 0 || m1.text_deltas == 0 {
                return Err(format!(
                    "expected thinking & text blocks (has_thinking={has_thinking} td={} xd={})",
                    m1.thinking_deltas, m1.text_deltas
                ));
            }
            if !contains_exact_int(&ans1, "10") {
                return Err(format!("turn 1 wrong math answer: {ans1:?}"));
            }

            // Turn 2: multi-turn replay with previous assistant message containing Thinking block
            ctx.messages.push(Message::Assistant(msg1));
            ctx.messages.push(Message::user_text(
                "Now add 7 to your previous answer and reply with only that integer.",
            ));
            let (msg2, _m2) = run_one_stream(&svc, "ds-reasoner", ctx, default_opts(2048)).await?;
            sum_usage(&mut usage, &msg2.usage);
            let ans2 = msg2.text();
            if !contains_exact_int(&ans2, "17") {
                return Err(format!("turn 2 wrong answer: {ans2:?}"));
            }
            Ok((
                m1.ttft_ms,
                format!(
                    "t1_think_deltas={} t1_text_deltas={} t1=10 t2=17 (2-turn replay ok)",
                    m1.thinking_deltas, m1.text_deltas
                ),
            ))
        }
        .await;
        let total_ms = started.elapsed().as_millis() as u64;
        let (passed, ttft_ms, detail) = match outcome {
            Ok((t, d)) => (true, t, d),
            Err(e) => (false, 0, format!("{e} | {}", dump_tape_tail(&recorder))),
        };
        results.push(EvalResult {
            id: "E08_reasoner_thinking_replay".to_string(),
            category: "reasoning".to_string(),
            model: "deepseek-flash".to_string(),
            api: "openai-completions".to_string(),
            passed,
            turns: 2,
            ttft_ms,
            total_ms,
            input_tokens: usage.input,
            cache_read_tokens: usage.cache_read,
            output_tokens: usage.output,
            tps: calc_tps(usage.output, total_ms),
            est_cost_usd: cost_of(&usage),
            detail,
        });
    }

    // -------------------------------------------------------------------------
    // E09: `deepseek-reasoner` tool calling + 2nd turn `reasoning_content` replay
    // -------------------------------------------------------------------------
    {
        let mut ctx = Context {
            system_prompt: Some(
                "You MUST call the `multiply` tool to compute products. Do not calculate mentally."
                    .to_string(),
            ),
            messages: vec![Message::user_text(
                "Use `multiply` to compute 73819 * 49211, then reply with the exact integer.",
            )],
            tools: vec![tool_def_calc()],
            tool_choice: Some(ToolChoice::Auto),
        };
        let started = Instant::now();
        let mut usage = Usage::default();
        let mut ttft_ms = 0u64;
        let mut turns = 0usize;
        let outcome: std::result::Result<String, String> = async {
            // Turn 1: tool call with reasoning
            turns += 1;
            let (msg1, m1) =
                run_one_stream(&svc, "ds-reasoner", ctx.clone(), default_opts(2048)).await?;
            ttft_ms = m1.ttft_ms;
            sum_usage(&mut usage, &msg1.usage);
            let call = msg1
                .content
                .iter()
                .find_map(|b| match b {
                    ContentBlock::ToolCall {
                        id,
                        name,
                        arguments,
                        parse_error: None,
                        incomplete: false,
                        ..
                    } => Some((id.clone(), name.clone(), arguments.clone())),
                    _ => None,
                })
                .ok_or_else(|| {
                    format!(
                        "reasoner did not emit ToolCall (stop={:?} text={:?})",
                        msg1.stop_reason,
                        msg1.text()
                    )
                })?;
            let a = call.2.get("a").and_then(Value::as_i64).unwrap_or(0);
            let b = call.2.get("b").and_then(Value::as_i64).unwrap_or(0);
            let product = a.saturating_mul(b);
            ctx.messages.push(Message::Assistant(msg1));
            ctx.messages.push(Message::tool_result_text(
                call.0,
                call.1,
                product.to_string(),
                false,
            ));

            // Turn 2: send back reasoning_content + tool_calls + tool result
            turns += 1;
            let (msg2, _m2) = run_one_stream(&svc, "ds-reasoner", ctx, default_opts(2048)).await?;
            sum_usage(&mut usage, &msg2.usage);
            let expected = (73_819i64 * 49_211i64).to_string(); // 3632706809
            let digits: String = msg2.text().chars().filter(|c| c.is_ascii_digit()).collect();
            if !digits.contains(&expected) {
                return Err(format!("expected {expected}, got {:?}", msg2.text()));
            }
            Ok(format!(
                "tool=multiply({a},{b})={product} -> final matched {expected}"
            ))
        }
        .await;
        let total_ms = started.elapsed().as_millis() as u64;
        results.push(EvalResult {
            id: "E09_reasoner_tool_calling".to_string(),
            category: "reasoning+tool".to_string(),
            model: "deepseek-flash".to_string(),
            api: "openai-completions".to_string(),
            passed: outcome.is_ok(),
            turns,
            ttft_ms,
            total_ms,
            input_tokens: usage.input,
            cache_read_tokens: usage.cache_read,
            output_tokens: usage.output,
            tps: calc_tps(usage.output, total_ms),
            est_cost_usd: cost_of(&usage),
            detail: outcome.unwrap_or_else(|e| format!("{e} | {}", dump_tape_tail(&recorder))),
        });
    }

    // -------------------------------------------------------------------------
    // E10: Anthropic Messages adapter live against `https://api.deepseek.com/anthropic`
    // -------------------------------------------------------------------------
    {
        let mut ctx = Context {
            system_prompt: Some(
                "Use `multiply` to compute the product, then return only the exact integer."
                    .to_string(),
            ),
            messages: vec![Message::user_text("Compute 1234 * 5678 using `multiply`.")],
            tools: vec![tool_def_calc()],
            tool_choice: Some(ToolChoice::Auto),
        };
        let started = Instant::now();
        let mut usage = Usage::default();
        let mut ttft_ms = 0u64;
        let mut turns = 0usize;
        let outcome: std::result::Result<String, String> = async {
            turns += 1;
            let (msg1, m1) =
                run_one_stream(&svc, "ds-anthropic", ctx.clone(), default_opts(512)).await?;
            ttft_ms = m1.ttft_ms;
            sum_usage(&mut usage, &msg1.usage);
            let call = msg1
                .content
                .iter()
                .find_map(|b| match b {
                    ContentBlock::ToolCall {
                        id,
                        name,
                        arguments,
                        parse_error: None,
                        incomplete: false,
                        ..
                    } => Some((id.clone(), name.clone(), arguments.clone())),
                    _ => None,
                })
                .ok_or_else(|| {
                    format!(
                        "anthropic endpoint emitted no ToolCall (stop={:?} text={:?})",
                        msg1.stop_reason,
                        msg1.text()
                    )
                })?;
            let a = call.2.get("a").and_then(Value::as_i64).unwrap_or(0);
            let b = call.2.get("b").and_then(Value::as_i64).unwrap_or(0);
            let product = a.saturating_mul(b); // 7006652
            ctx.messages.push(Message::Assistant(msg1));
            ctx.messages.push(Message::tool_result_text(
                call.0,
                call.1,
                product.to_string(),
                false,
            ));

            turns += 1;
            let (msg2, _m2) = run_one_stream(&svc, "ds-anthropic", ctx, default_opts(256)).await?;
            sum_usage(&mut usage, &msg2.usage);
            let digits: String = msg2.text().chars().filter(|c| c.is_ascii_digit()).collect();
            if !digits.contains("7006652") {
                return Err(format!("expected 7006652, got {:?}", msg2.text()));
            }
            Ok(format!(
                "AnthropicAdapter SSE tool_use({a}*{b}) + tool_result -> 7006652"
            ))
        }
        .await;
        let total_ms = started.elapsed().as_millis() as u64;
        results.push(EvalResult {
            id: "E10_anthropic_compat_endpoint".to_string(),
            category: "cross-protocol".to_string(),
            model: "deepseek-flash".to_string(),
            api: "anthropic-messages".to_string(),
            passed: outcome.is_ok(),
            turns,
            ttft_ms,
            total_ms,
            input_tokens: usage.input,
            cache_read_tokens: usage.cache_read,
            output_tokens: usage.output,
            tps: calc_tps(usage.output, total_ms),
            est_cost_usd: cost_of(&usage),
            detail: outcome.unwrap_or_else(|e| format!("{e} | {}", dump_tape_tail(&recorder))),
        });
    }

    // -------------------------------------------------------------------------
    // E11: Mid-stream CancelToken cancellation + `rust-cordis 0.1.8` App::close()
    // -------------------------------------------------------------------------
    {
        let cancel_app = App::new();
        let cfg_val = serde_json::to_value(build_plugin_config()).unwrap();
        let cancel_plugin = Arc::new(ProviderPlugin::new());
        cancel_app
            .plugin(
                Arc::clone(&cancel_plugin) as Arc<dyn cordis::core::Plugin>,
                cfg_val,
            )
            .await
            .expect("mount cancel app");
        let cancel_svc = cancel_plugin.service().expect("resolve");
        let token = CancelToken::new();
        let mut opts = default_opts(1024);
        opts.cancel = Some(token.clone());

        let ctx = Context {
            system_prompt: Some("Write detailed prose.".to_string()),
            messages: vec![Message::user_text(
                "Write a detailed 500-word technical essay explaining Rust ownership, borrowing, and lifetimes.",
            )],
            tools: Vec::new(),
            tool_choice: None,
        };

        let started = Instant::now();
        let mut ttft_ms = 0u64;
        let outcome: std::result::Result<String, String> = async {
            let mut stream = cancel_svc
                .stream("ds-chat", ctx, opts)
                .map_err(|e| format!("open stream: {e}"))?;
            let mut deltas = 0usize;
            let mut cancel_started: Option<Instant> = None;
            let mut terminal_err_kind: Option<ProviderErrorKind> = None;
            let mut partial_len = 0usize;

            while let Some(ev) = stream.next().await {
                match ev {
                    AssistantMessageEvent::TextDelta { .. } => {
                        if ttft_ms == 0 {
                            ttft_ms = started.elapsed().as_millis() as u64;
                        }
                        deltas += 1;
                        if deltas == 5 && cancel_started.is_none() {
                            cancel_started = Some(Instant::now());
                            token.cancel();
                        }
                    }
                    AssistantMessageEvent::Error {
                        error, partial, ..
                    } => {
                        terminal_err_kind = Some(error);
                        partial_len = partial.text().len();
                    }
                    _ => {}
                }
            }
            let cancel_ms = cancel_started
                .map(|t| t.elapsed().as_millis() as u64)
                .unwrap_or(0);
            let res = stream.result().await;

            if deltas < 5 {
                return Err(format!("stream finished before 5 deltas (deltas={deltas})"));
            }
            if terminal_err_kind != Some(ProviderErrorKind::Cancelled) {
                return Err(format!(
                    "expected Cancelled terminal event, got {terminal_err_kind:?}"
                ));
            }
            if partial_len == 0 {
                return Err("cancelled terminal event lost partial text".to_string());
            }
            if !matches!(res, Err(ref e) if e.kind == ProviderErrorKind::Cancelled) {
                return Err(format!("expected Err(Cancelled), got {res:?}"));
            }
            Ok(format!(
                "cancelled after {deltas} deltas (cancel_latency={cancel_ms}ms, partial_chars={partial_len})"
            ))
        }
        .await;
        let close_start = Instant::now();
        let close_res = tokio::time::timeout(Duration::from_secs(3), cancel_app.close()).await;
        let close_ms = close_start.elapsed().as_millis() as u64;
        let outcome = match (outcome, close_res) {
            (Ok(detail), Ok(())) => Ok(format!("{detail}, app_close={close_ms}ms")),
            (Ok(_), Err(_)) => Err("App::close() timed out after live stream cancel".to_string()),
            (Err(e), _) => Err(e),
        };
        let total_ms = started.elapsed().as_millis() as u64;
        results.push(EvalResult {
            id: "E11_live_cancel_and_close".to_string(),
            category: "lifecycle".to_string(),
            model: "deepseek-flash".to_string(),
            api: "openai-completions".to_string(),
            passed: outcome.is_ok(),
            turns: 1,
            ttft_ms,
            total_ms,
            input_tokens: 0,
            cache_read_tokens: 0,
            output_tokens: 0,
            tps: 0.0,
            est_cost_usd: 0.0,
            detail: outcome.unwrap_or_else(|e| e),
        });
    }

    // -------------------------------------------------------------------------
    // E12: Live Tape recording + credential redaction + zero-network TapeReplay fidelity
    // -------------------------------------------------------------------------
    {
        let tap_rec = Arc::new(TapeRecorder::new(Arc::new(
            ReqwestTransport::new().expect("reqwest"),
        )));
        let rec_app = App::new();
        let cfg_val = serde_json::to_value(build_plugin_config()).unwrap();
        let rec_plugin = Arc::new(ProviderPlugin::with_transport(tap_rec.clone()));
        rec_app
            .plugin(
                Arc::clone(&rec_plugin) as Arc<dyn cordis::core::Plugin>,
                cfg_val,
            )
            .await
            .expect("mount rec app");
        let rec_svc = rec_plugin.service().expect("resolve");

        let ctx = Context {
            system_prompt: Some("Reply concisely.".to_string()),
            messages: vec![Message::user_text("Name 3 prime numbers after 10.")],
            tools: Vec::new(),
            tool_choice: None,
        };
        let started = Instant::now();
        let mut usage = Usage::default();
        let mut ttft_ms = 0u64;
        let outcome: std::result::Result<String, String> = async {
            let mut rec_opts = default_opts(128);
            rec_opts.retry = Some(RetryConfig {
                max_retries: 0,
                ..Default::default()
            });
            let (live_msg, m) = run_one_stream(&rec_svc, "ds-chat", ctx.clone(), rec_opts).await?;
            ttft_ms = m.ttft_ms;
            sum_usage(&mut usage, &live_msg.usage);
            let entries = tap_rec.entries();
            if entries.len() != 1 {
                return Err(format!("expected 1 tape entry, got {}", entries.len()));
            }
            let auth = entries[0]
                .request_headers
                .get("authorization")
                .map(String::as_str)
                .unwrap_or("");
            if auth != "[REDACTED]" {
                return Err(format!(
                    "SECURITY: tape authorization not redacted: {auth:?}"
                ));
            }

            // Deterministic zero-network replay
            let replay = Arc::new(TapeReplayTransport::new(entries));
            let replay_app = App::new();
            let mut replay_model = Model::openai_completions("deepseek-flash", DEEPSEEK_OAI_BASE);
            replay_model.provider = "deepseek-oai".to_string();
            replay_model.compat = Some(deepseek_compat());
            replay_model.cost = deepseek_cost();
            let replay_res: std::result::Result<AssistantMessage, String> = async {
                let replay_plugin = Arc::new(ProviderPlugin::with_transport(replay));
                replay_app
                    .plugin(
                        Arc::clone(&replay_plugin) as Arc<dyn cordis::core::Plugin>,
                        json!(null),
                    )
                    .await
                    .map_err(|e| format!("mount replay plugin: {e}"))?;
                let replay_svc = replay_plugin.service().expect("resolve replay");
                replay_svc.register_model("ds-chat", replay_model);
                let (replayed_msg, _) =
                    run_one_stream(&replay_svc, "ds-chat", ctx, default_opts(128)).await?;
                Ok(replayed_msg)
            }
            .await;
            replay_app.close().await;
            let replayed_msg = replay_res?;

            if replayed_msg.content != live_msg.content
                || replayed_msg.stop_reason != live_msg.stop_reason
                || replayed_msg.usage != live_msg.usage
            {
                return Err("replayed message diverged from live message".to_string());
            }
            Ok(format!(
                "tape_chunks={} auth=[REDACTED] exact_replay_match=true",
                tap_rec.entries()[0].chunks.len()
            ))
        }
        .await;
        rec_app.close().await;
        let total_ms = started.elapsed().as_millis() as u64;
        results.push(EvalResult {
            id: "E12_tape_record_and_replay".to_string(),
            category: "replay+security".to_string(),
            model: "deepseek-flash".to_string(),
            api: "openai-completions".to_string(),
            passed: outcome.is_ok(),
            turns: 1,
            ttft_ms,
            total_ms,
            input_tokens: usage.input,
            cache_read_tokens: usage.cache_read,
            output_tokens: usage.output,
            tps: calc_tps(usage.output, total_ms),
            est_cost_usd: cost_of(&usage),
            detail: outcome.unwrap_or_else(|e| e),
        });
    }

    // -------------------------------------------------------------------------
    // E13: Out-of-the-box `Model::openai_completions` with `compat: None` on official DeepSeek
    // -------------------------------------------------------------------------
    {
        let mut bare_model = Model::openai_completions("deepseek-flash", DEEPSEEK_OAI_BASE);
        bare_model.provider = "deepseek".to_string();
        bare_model.cost = deepseek_cost();
        svc.register_model("ds-chat-default-compat", bare_model);

        let ctx = Context {
            system_prompt: Some("Reply with one word only.".to_string()),
            messages: vec![Message::user_text("Reply with exactly: OK")],
            tools: Vec::new(),
            tool_choice: None,
        };
        match run_one_stream(&svc, "ds-chat-default-compat", ctx, default_opts(64)).await {
            Ok((msg, m)) => {
                let ok = msg.text().to_uppercase().contains("OK") && m.saw_done;
                results.push(EvalResult {
                    id: "E13_default_compat_ergonomics".to_string(),
                    category: "ergonomics".to_string(),
                    model: "deepseek-flash".to_string(),
                    api: "openai-completions".to_string(),
                    passed: ok,
                    turns: 1,
                    ttft_ms: m.ttft_ms,
                    total_ms: m.total_ms,
                    input_tokens: msg.usage.input,
                    cache_read_tokens: msg.usage.cache_read,
                    output_tokens: msg.usage.output,
                    tps: calc_tps(msg.usage.output, m.total_ms),
                    est_cost_usd: cost_of(&msg.usage),
                    detail: format!("compat=None accepted; reply={:?}", msg.text().trim()),
                });
            }
            Err(e) => results.push(EvalResult {
                id: "E13_default_compat_ergonomics".to_string(),
                category: "ergonomics".to_string(),
                model: "deepseek-flash".to_string(),
                api: "openai-completions".to_string(),
                passed: false,
                turns: 1,
                ttft_ms: 0,
                total_ms: 0,
                input_tokens: 0,
                cache_read_tokens: 0,
                output_tokens: 0,
                tps: 0.0,
                est_cost_usd: 0.0,
                detail: format!("{e} | {}", dump_tape_tail(&recorder)),
            }),
        }
    }

    // -------------------------------------------------------------------------
    // E14: Anthropic Messages endpoint with `deepseek-reasoner` (thinking + 2-turn replay)
    // -------------------------------------------------------------------------
    {
        let mut anth_reasoner =
            Model::anthropic_messages("deepseek-flash", DEEPSEEK_ANTHROPIC_BASE);
        anth_reasoner.provider = "deepseek-anthropic".to_string();
        anth_reasoner.cost = deepseek_cost();
        svc.register_model("ds-anthropic-reasoner", anth_reasoner);

        let mut ctx = Context {
            system_prompt: Some("Be concise in the final answer.".to_string()),
            messages: vec![Message::user_text(
                "What is the smallest prime greater than 50? Reply with the integer.",
            )],
            tools: Vec::new(),
            tool_choice: None,
        };
        let started = Instant::now();
        let mut usage = Usage::default();
        let mut ttft_ms = 0u64;
        let outcome: std::result::Result<String, String> = async {
            let (msg1, m1) =
                run_one_stream(&svc, "ds-anthropic-reasoner", ctx.clone(), default_opts(2048))
                    .await?;
            ttft_ms = m1.ttft_ms;
            sum_usage(&mut usage, &msg1.usage);
            let think_blocks = msg1
                .content
                .iter()
                .filter(|b| matches!(b, ContentBlock::Thinking { thinking, .. } if !thinking.is_empty()))
                .count();
            if think_blocks == 0 || m1.thinking_deltas == 0 {
                return Err(format!(
                    "expected non-empty Thinking block & deltas on Anthropic reasoner (think_blocks={think_blocks} deltas={})",
                    m1.thinking_deltas
                ));
            }
            if !contains_exact_int(&msg1.text(), "53") {
                return Err(format!("turn 1 wrong answer: {:?}", msg1.text()));
            }
            ctx.messages.push(Message::Assistant(msg1));
            ctx.messages.push(Message::user_text(
                "Multiply that prime by 2 and reply with only the integer.",
            ));
            let (msg2, _) =
                run_one_stream(&svc, "ds-anthropic-reasoner", ctx, default_opts(2048)).await?;
            sum_usage(&mut usage, &msg2.usage);
            if !contains_exact_int(&msg2.text(), "106") {
                return Err(format!("turn 2 wrong answer: {:?}", msg2.text()));
            }
            Ok(format!(
                "think_blocks={think_blocks} think_deltas={} t1=53 t2=106",
                m1.thinking_deltas
            ))
        }
        .await;
        let total_ms = started.elapsed().as_millis() as u64;
        results.push(EvalResult {
            id: "E14_anthropic_reasoner_think".to_string(),
            category: "cross-protocol".to_string(),
            model: "deepseek-flash".to_string(),
            api: "anthropic-messages".to_string(),
            passed: outcome.is_ok(),
            turns: 2,
            ttft_ms,
            total_ms,
            input_tokens: usage.input,
            cache_read_tokens: usage.cache_read,
            output_tokens: usage.output,
            tps: calc_tps(usage.output, total_ms),
            est_cost_usd: cost_of(&usage),
            detail: outcome.unwrap_or_else(|e| format!("{e} | {}", dump_tape_tail(&recorder))),
        });
    }

    // -------------------------------------------------------------------------
    // E15: Live 4xx structured ErrorPayload across both `call_iface` and `call_iface_stream`
    // -------------------------------------------------------------------------
    {
        let mut bad_model =
            Model::openai_completions("deepseek-nonexistent-eval-model", DEEPSEEK_OAI_BASE);
        bad_model.provider = "deepseek-oai".to_string();
        bad_model.compat = Some(deepseek_compat());
        svc.register_model("ds-bad-model", bad_model);

        let started = Instant::now();
        let req = json!({
            "model": "ds-bad-model",
            "context": {
                "messages": [{ "role": "user", "content": [{ "type": "text", "text": "hi" }] }]
            },
            "options": {
                "max_tokens": 16,
                "retry": {
                    "max_retries": 0,
                    "initial_backoff": { "secs": 0, "nanos": 1000000 },
                    "max_backoff": { "secs": 0, "nanos": 1000000 },
                    "retry_on_empty_response": false
                }
            }
        });
        let outcome: std::result::Result<String, String> = async {
            // 1. Value face `complete` -> Err downcastable to ErrorPayload
            let err = app
                .root
                .call_iface("provider@1", 1, "complete", req.clone())
                .await
                .err()
                .ok_or("expected error for nonexistent model")?;
            let payload = err
                .downcast_ref::<cordis::core::ErrorPayload>()
                .ok_or_else(|| format!("error was not ErrorPayload: {err}"))?;
            let api_key_raw = std::env::var("DEEPSEEK_API_KEY").unwrap_or_default();
            if !api_key_raw.is_empty() && payload.error.contains(&api_key_raw) {
                return Err("SECURITY: API key leaked in ErrorPayload!".to_string());
            }
            if payload.certainty != "reported" || payload.code.is_empty() {
                return Err(format!("unexpected ErrorPayload fields: {payload:?}"));
            }

            // 2. Stream face `stream` -> terminal Error event (with partial) followed by
            //    structured transport Err(ErrorPayload) after buffered events drain.
            let mut stream = app
                .root
                .call_iface_stream("provider@1", 1, "stream", req)
                .map_err(|e| format!("call_iface_stream open failed: {e}"))?;
            let mut terminal_err_kind: Option<ProviderErrorKind> = None;
            let mut terminal_status: Option<u16> = None;
            let transport_err_code = loop {
                match stream.next().await {
                    Ok(Some(item)) => {
                        let ev: AssistantMessageEvent = serde_json::from_value(item)
                            .map_err(|e| format!("decode event: {e}"))?;
                        if let AssistantMessageEvent::Error { error, status, .. } = ev {
                            terminal_err_kind = Some(error);
                            terminal_status = status;
                        }
                    }
                    Ok(None) => {
                        return Err("stream closed cleanly after Error event; expected transport Err".to_string());
                    }
                    Err(e) => {
                        let sp = e
                            .downcast_ref::<cordis::core::ErrorPayload>()
                            .ok_or_else(|| format!("stream err was not ErrorPayload: {e}"))?;
                        break sp.code.clone();
                    }
                }
            };
            if terminal_err_kind.is_none() || terminal_status.is_none() {
                return Err(format!(
                    "expected terminal Error event + transport ErrorPayload, got kind={terminal_err_kind:?} status={terminal_status:?} transport={transport_err_code}"
                ));
            }
            Ok(format!(
                "call_iface code={} category={} certainty={} | stream_ev kind={:?} status={:?} transport={}",
                payload.code, payload.category, payload.certainty, terminal_err_kind, terminal_status, transport_err_code
            ))
        }
        .await;
        let total_ms = started.elapsed().as_millis() as u64;
        results.push(EvalResult {
            id: "E15_live_4xx_error_contract".to_string(),
            category: "error-contract".to_string(),
            model: "deepseek-nonexistent".to_string(),
            api: "openai-completions".to_string(),
            passed: outcome.is_ok(),
            turns: 2,
            ttft_ms: 0,
            total_ms,
            input_tokens: 0,
            cache_read_tokens: 0,
            output_tokens: 0,
            tps: 0.0,
            est_cost_usd: 0.0,
            detail: outcome.unwrap_or_else(|e| e),
        });
    }

    // -------------------------------------------------------------------------
    // E16: 4-way concurrent live streams + `cancel_all()` isolation + post-cancel recovery
    // -------------------------------------------------------------------------
    {
        let started = Instant::now();
        let mut usage = Usage::default();
        let mut max_ttft = 0u64;
        let outcome: std::result::Result<String, String> = async {
            let prompts = [
                ("ALPHA", "Reply with exactly: ALPHA"),
                ("BETA", "Reply with exactly: BETA"),
                ("GAMMA", "Reply with exactly: GAMMA"),
                ("DELTA", "Reply with exactly: DELTA"),
            ];
            let futs = prompts.into_iter().map(|(expected, prompt)| {
                let svc_ref = &svc;
                async move {
                    let ctx = Context {
                        system_prompt: Some("Reply with one exact uppercase word.".to_string()),
                        messages: vec![Message::user_text(prompt)],
                        tools: Vec::new(),
                        tool_choice: None,
                    };
                    let (msg, m) = run_one_stream(svc_ref, "ds-chat", ctx, default_opts(32)).await?;
                    if !msg.text().to_uppercase().contains(expected) {
                        return Err(format!("expected {expected}, got {:?}", msg.text()));
                    }
                    Ok::<(AssistantMessage, StreamMetrics), String>((msg, m))
                }
            });
            let batch = futures_util::future::try_join_all(futs).await?;
            let sum_individual_ms: u64 = batch.iter().map(|(_, m)| m.total_ms).sum();
            let parallel_wall_ms = started.elapsed().as_millis() as u64;
            for (msg, m) in &batch {
                sum_usage(&mut usage, &msg.usage);
                max_ttft = max_ttft.max(m.ttft_ms);
            }

            // Launch 2 long streams, cancel_all() mid-flight, then verify service still serves new calls
            let long_ctx = Context {
                system_prompt: Some("Write detailed prose.".to_string()),
                messages: vec![Message::user_text("Write 400 words about async Rust.")],
                tools: Vec::new(),
                tool_choice: None,
            };
            let mut s1 = svc
                .stream("ds-chat", long_ctx.clone(), default_opts(512))
                .map_err(|e| format!("open s1: {e}"))?;
            let mut s2 = svc
                .stream("ds-chat", long_ctx, default_opts(512))
                .map_err(|e| format!("open s2: {e}"))?;
            // Wait for 1st delta on s1 then cancel_all()
            while let Some(ev) = s1.next().await {
                if matches!(ev, AssistantMessageEvent::TextDelta { .. }) {
                    svc.cancel_all();
                    break;
                }
            }
            let r1 = s1.result().await;
            let r2 = s2.result().await;
            if !matches!(r1, Err(ref e) if e.kind == ProviderErrorKind::Cancelled) {
                return Err(format!("s1 expected Cancelled, got {r1:?}"));
            }
            if !matches!(r2, Err(ref e) if e.kind == ProviderErrorKind::Cancelled) {
                return Err(format!("s2 expected Cancelled, got {r2:?}"));
            }

            // Post-cancel_all() new request MUST succeed!
            let recover_ctx = Context {
                system_prompt: Some("Reply with one word.".to_string()),
                messages: vec![Message::user_text("Reply with exactly: ALIVE")],
                tools: Vec::new(),
                tool_choice: None,
            };
            let (rec_msg, _) =
                run_one_stream(&svc, "ds-chat", recover_ctx, default_opts(32)).await?;
            sum_usage(&mut usage, &rec_msg.usage);
            if !rec_msg.text().to_uppercase().contains("ALIVE") {
                return Err(format!("post-cancel recovery failed: {:?}", rec_msg.text()));
            }
            Ok(format!(
                "4x_parallel wall={parallel_wall_ms}ms vs sum={sum_individual_ms}ms | cancel_all(2)=ok | recovered=ALIVE"
            ))
        }
        .await;
        let total_ms = started.elapsed().as_millis() as u64;
        results.push(EvalResult {
            id: "E16_concurrent_4x_cancel_all".to_string(),
            category: "concurrency".to_string(),
            model: "deepseek-flash".to_string(),
            api: "openai-completions".to_string(),
            passed: outcome.is_ok(),
            turns: 5,
            ttft_ms: max_ttft,
            total_ms,
            input_tokens: usage.input,
            cache_read_tokens: usage.cache_read,
            output_tokens: usage.output,
            tps: calc_tps(usage.output, total_ms),
            est_cost_usd: cost_of(&usage),
            detail: outcome.unwrap_or_else(|e| e),
        });
    }

    app.close().await;
    results
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() as f64) * pct).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

#[tokio::main]
async fn main() {
    if std::env::var("DEEPSEEK_API_KEY")
        .ok()
        .filter(|v| !v.is_empty())
        .is_none()
    {
        eprintln!("ERROR: DEEPSEEK_API_KEY is not set in environment.");
        std::process::exit(2);
    }

    println!("==========================================================================");
    println!(" elfin provider@1 + rust-cordis 0.1.8 Real DeepSeek API Evaluation ");
    println!("==========================================================================");

    let suite_start = Instant::now();
    let results = run_eval_suite().await;
    let wall_ms = suite_start.elapsed().as_millis() as u64;

    let passed = results.iter().filter(|r| r.passed).count();
    let total = results.len();
    let total_in: u64 = results.iter().map(|r| r.input_tokens).sum();
    let total_cache: u64 = results.iter().map(|r| r.cache_read_tokens).sum();
    let total_out: u64 = results.iter().map(|r| r.output_tokens).sum();
    let total_cost: f64 = results.iter().map(|r| r.est_cost_usd).sum();

    let mut ttfts: Vec<u64> = results
        .iter()
        .filter(|r| r.ttft_ms > 0)
        .map(|r| r.ttft_ms)
        .collect();
    ttfts.sort_unstable();

    println!();
    println!(
        "{:<30} {:<6} {:<17} {:>7} {:>7} {:>6} {:>7}  DETAIL",
        "CASE", "STATUS", "MODEL", "TTFT", "TOTAL", "OUT", "TPS"
    );
    println!("{}", "-".repeat(120));
    for r in &results {
        println!(
            "{:<30} {:<6} {:<17} {:>5}ms {:>5}ms {:>6} {:>6.1}  {}",
            r.id,
            if r.passed { "PASS" } else { "FAIL" },
            r.model,
            r.ttft_ms,
            r.total_ms,
            r.output_tokens,
            r.tps,
            r.detail
        );
    }
    println!("{}", "-".repeat(120));
    println!(
        "SUMMARY: {passed}/{total} passed ({:.1}%) | wall={}ms | TTFT p50={}ms p95={}ms | tokens in={total_in} cache_read={total_cache} out={total_out} | est_cost=${total_cost:.5}",
        (passed as f64 / total as f64) * 100.0,
        wall_ms,
        percentile(&ttfts, 0.50),
        percentile(&ttfts, 0.95),
    );

    if let Ok(out_path) = std::env::var("EVAL_JSON_OUT") {
        let report = json!({
            "passed": passed,
            "total": total,
            "wall_ms": wall_ms,
            "ttft_p50_ms": percentile(&ttfts, 0.50),
            "ttft_p95_ms": percentile(&ttfts, 0.95),
            "total_input_tokens": total_in,
            "total_cache_read_tokens": total_cache,
            "total_output_tokens": total_out,
            "est_cost_usd": total_cost,
            "results": results,
        });
        if let Err(e) = std::fs::write(&out_path, serde_json::to_string_pretty(&report).unwrap()) {
            eprintln!("WARN: failed to write {out_path}: {e}");
        } else {
            println!("JSON report written to: {out_path}");
        }
    }

    if passed != total {
        std::process::exit(1);
    }
}
