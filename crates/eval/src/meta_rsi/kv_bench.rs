use crate::app::close_on_error;
use bytes::Bytes;
use corin::core::run_blocking_io;
use corin::core::sync::Mutex;
use corin::core::{App, CallOptions, CancelToken};
use elfin_context::{estimate_context_tokens, ContextPlugin};
use elfin_contracts::{EngineContractClient, ToolsContractClient};
use elfin_engine::{
    EnginePlugin, RunRequest, RunStatus, SessionApprovalPlugin, SessionApprovalService, TurnBudget,
};
use elfin_ir::ToolDefinition;
use elfin_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderError, ProviderErrorKind, ProviderPlugin,
};
use elfin_tools::ToolsPlugin;
use futures_util::stream;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use super::types::{LongHorizonReport, META_SEQ};

struct KvAccountingState {
    responses: VecDeque<String>,
    prev_tools_bytes: Option<Vec<u8>>,
    prev_msgs: Vec<Vec<u8>>,
    total_cached_tokens: u64,
    total_uncached_tokens: u64,
    prefix_break_turns: u32,
    max_turn_tokens: usize,
    turn_latencies_us: Vec<u64>,
    last_req_at: Option<Instant>,
}

#[derive(Clone)]
struct KvCacheAccountingTransport(Arc<Mutex<KvAccountingState>>);

#[async_trait::async_trait]
impl HttpTransport for KvCacheAccountingTransport {
    async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        let parsed: Value = serde_json::from_slice(&req.body).map_err(|e| {
            ProviderError::new(ProviderErrorKind::Protocol, format!("invalid JSON: {e}"))
        })?;
        let tools_bytes = serde_json::to_vec(&parsed["tools"]).unwrap_or_default();
        let msgs_arr = parsed["messages"].as_array().cloned().unwrap_or_default();
        let cur_msgs: Vec<Vec<u8>> = msgs_arr
            .iter()
            .map(|m| serde_json::to_vec(m).unwrap_or_default())
            .collect();

        let total_bytes = tools_bytes.len()
            + cur_msgs
                .iter()
                .map(Vec::len)
                .fold(0usize, usize::saturating_add);
        let est_tokens = total_bytes.div_ceil(4);
        if est_tokens > 10_000 {
            return Err(ProviderError::new(
                ProviderErrorKind::ContextLengthExceeded,
                format!("simulated 10k context window exceeded: est_tokens={est_tokens}"),
            ));
        }

        let mut st = self.0.lock();
        let now = Instant::now();
        if let Some(prev_t) = st.last_req_at.replace(now) {
            st.turn_latencies_us
                .push(prev_t.elapsed().as_micros() as u64);
        }
        st.max_turn_tokens = st.max_turn_tokens.max(est_tokens);

        let mut matching_prefix_bytes = 0usize;
        let mut broke_prefix = false;
        if let Some(prev_tools) = st.prev_tools_bytes.as_ref() {
            if *prev_tools == tools_bytes {
                matching_prefix_bytes += tools_bytes.len();
                let mut common_msgs = 0usize;
                for (a, b) in st.prev_msgs.iter().zip(cur_msgs.iter()) {
                    if a == b {
                        matching_prefix_bytes += a.len();
                        common_msgs += 1;
                    } else {
                        break;
                    }
                }
                if common_msgs < st.prev_msgs.len() {
                    broke_prefix = true;
                }
            } else {
                broke_prefix = true;
            }
        }
        if broke_prefix {
            st.prefix_break_turns += 1;
        }

        // DeepSeek-style 64-token (~256-byte) prefix cache block alignment.
        let cached_blocks = matching_prefix_bytes / 256;
        let cached_tokens = (cached_blocks * 64).min(est_tokens) as u64;
        let uncached_tokens = (est_tokens as u64).saturating_sub(cached_tokens);
        st.total_cached_tokens = st.total_cached_tokens.saturating_add(cached_tokens);
        st.total_uncached_tokens = st.total_uncached_tokens.saturating_add(uncached_tokens);
        st.prev_tools_bytes = Some(tools_bytes);
        st.prev_msgs = cur_msgs;

        let sse = st.responses.pop_front().ok_or_else(|| {
            ProviderError::new(ProviderErrorKind::Protocol, "long-horizon SSE exhausted")
        })?;
        drop(st);

        let bytes = Bytes::from(sse);
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
            body: Box::pin(stream::once(async move { Ok(bytes) })),
        })
    }
}

pub(crate) fn sse_tool_calls(calls: &[(&str, &str, String)], id: &str) -> String {
    let tcs: Vec<Value> = calls
        .iter()
        .enumerate()
        .map(|(idx, (tc_id, name, args_json))| {
            json!({
                "index": idx,
                "id": tc_id,
                "type": "function",
                "function": {
                    "name": name,
                    "arguments": args_json
                }
            })
        })
        .collect();
    let chunk1 = json!({
        "id": id,
        "choices": [{
            "index": 0,
            "delta": { "role": "assistant", "tool_calls": tcs },
            "finish_reason": Value::Null
        }]
    });
    let chunk2 = json!({
        "id": id,
        "choices": [{ "index": 0, "delta": {}, "finish_reason": "tool_calls" }],
        "usage": { "prompt_tokens": 20, "completion_tokens": 10 }
    });
    format!("data: {chunk1}\n\ndata: {chunk2}\n\ndata: [DONE]\n\n")
}

pub(crate) fn sse_text(content: &str, id: &str) -> String {
    let chunk1 = json!({
        "id": id,
        "choices": [{
            "index": 0,
            "delta": { "role": "assistant", "content": content },
            "finish_reason": Value::Null
        }]
    });
    let chunk2 = json!({
        "id": id,
        "choices": [{ "index": 0, "delta": {}, "finish_reason": "stop" }],
        "usage": { "prompt_tokens": 20, "completion_tokens": 6 }
    });
    format!("data: {chunk1}\n\ndata: {chunk2}\n\ndata: [DONE]\n\n")
}

fn setup_long_horizon_ws_sync() -> std::io::Result<PathBuf> {
    let seq = META_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("corin_lh_kv_{}_{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("src"))?;
    for i in 0..6 {
        let mut body = format!("// module {i}\npub fn f_{i}() -> usize {{ {i} }}\n");
        while body.len() < 1_800 {
            body.push_str(&format!("// padding line for module {i} context budget\n"));
        }
        std::fs::write(root.join("src").join(format!("mod_{i}.rs")), body)?;
    }
    let mut summary_body = String::from("// summary\n// step 0\npub fn done() -> bool { true }\n");
    while summary_body.len() < 1_100 {
        summary_body.push_str("// summary context padding line for microCompact watermark test\n");
    }
    std::fs::write(root.join("src").join("summary.rs"), summary_body)?;
    Ok(root)
}

pub(crate) fn cleanup_dir_sync(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
}

/// Run the deterministic 30-turn multi-file engineering KV-cache benchmark.
pub async fn run_long_horizon_kv_benchmark() -> Result<LongHorizonReport, String> {
    let ws = run_blocking_io(CancelToken::new(), |_| setup_long_horizon_ws_sync())
        .await
        .map_err(|e| format!("lh setup blocking error: {e}"))?
        .map_err(|e| format!("lh setup failed: {e}"))?;

    let outcome = run_long_horizon_in_ws(&ws).await;

    let ws_c = ws.clone();
    let _ = run_blocking_io(CancelToken::new(), move |_| cleanup_dir_sync(&ws_c)).await;
    outcome
}

async fn run_long_horizon_in_ws(ws: &Path) -> Result<LongHorizonReport, String> {
    let mut responses = VecDeque::new();
    for i in 0..6 {
        responses.push_back(sse_tool_calls(
            &[(
                &format!("lh_r_{i}"),
                "read_file",
                json!({ "path": format!("src/mod_{i}.rs") }).to_string(),
            )],
            &format!("lh_t_{i}"),
        ));
    }
    for step in 0..11 {
        responses.push_back(sse_tool_calls(
            &[(
                &format!("lh_rs_{step}"),
                "read_file",
                json!({ "path": "src/summary.rs" }).to_string(),
            )],
            &format!("lh_tr_{step}"),
        ));
        responses.push_back(sse_tool_calls(
            &[(
                &format!("lh_e_{step}"),
                "edit_file",
                json!({
                    "path": "src/summary.rs",
                    "old_text": format!("// step {step}"),
                    "new_text": format!("// step {}", step + 1)
                })
                .to_string(),
            )],
            &format!("lh_te_{step}"),
        ));
    }
    responses.push_back(sse_text("LONG_HORIZON_COMPLETE", "lh_done"));

    let state = Arc::new(Mutex::new(KvAccountingState {
        responses,
        prev_tools_bytes: None,
        prev_msgs: Vec::new(),
        total_cached_tokens: 0,
        total_uncached_tokens: 0,
        prefix_break_turns: 0,
        max_turn_tokens: 0,
        turn_latencies_us: Vec::new(),
        last_req_at: None,
    }));
    let transport = Arc::new(KvCacheAccountingTransport(Arc::clone(&state)));

    let app = App::new();
    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(transport)),
            json!({
                "providers": {
                    "lh": {
                        "api": "openai-completions",
                        "base_url": "https://lh.invalid/v1",
                        "api_key": "sk-lh"
                    }
                },
                "models": {
                    "lh-model": {
                        "id": "lh-model",
                        "provider": "lh",
                        "context_window": 12000,
                        "max_tokens": 1000
                    }
                },
                "default_model": "lh-model"
            }),
        )
        .await
        .map_err(|e| format!("mount lh provider: {e}")),
        app,
    )
    .await?;

    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(ToolsPlugin::new()),
            json!({
                "workspace_root": ws.to_string_lossy(),
                "enable_shell": false
            }),
        )
        .await
        .map_err(|e| format!("mount lh tools: {e}")),
        app,
    )
    .await?;

    let approval = Arc::new(SessionApprovalService::new());
    let (app, _) = close_on_error(
        app.plugin(Arc::new(SessionApprovalPlugin::new(approval)), json!({}))
            .await
            .map_err(|e| format!("mount lh approval: {e}")),
        app,
    )
    .await?;

    let mounted_tools: Vec<ToolDefinition> = ToolsContractClient::new(&app.root)
        .list()
        .await
        .map_err(|e| format!("list lh tools: {e}"))?
        .into_iter()
        .map(|spec| spec.definition)
        .collect();
    let tools_overhead_tokens = estimate_context_tokens(None, &[], &mounted_tools);
    // Calibrate soft/hard thresholds against a fixed message-history budget (`3,800` / `6,600`
    // tokens under the framing + punctuation-aware estimator, matching the original 3,950 / 6,500
    // raw-byte baseline) so adding built-in tools or tightening code/JSON estimation does not
    // artificially shrink the history window under test.
    const HISTORY_SOFT_PRUNE_BUDGET: usize = 3_800;
    const HISTORY_HARD_COMPACT_BUDGET: usize = 6_600;
    let soft_prune_tokens = tools_overhead_tokens.saturating_add(HISTORY_SOFT_PRUNE_BUDGET);
    let hard_compact_tokens = tools_overhead_tokens.saturating_add(HISTORY_HARD_COMPACT_BUDGET);

    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(ContextPlugin::new()),
            json!({
                "soft_prune_tokens": soft_prune_tokens,
                "hard_compact_tokens": hard_compact_tokens,
                "keep_recent_tool_results": 3,
                "keep_recent_messages": 6,
                "folded_result_min_bytes": 256,
                "auto_summarize": false
            }),
        )
        .await
        .map_err(|e| format!("mount lh context: {e}")),
        app,
    )
    .await?;

    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({
                "default_model": "lh-model",
                "approval_mode": "allow_all",
                "default_system_prompt": "Execute the 30-turn multi-file engineering workflow.",
                "require_context_service": true
            }),
        )
        .await
        .map_err(|e| format!("mount lh engine: {e}")),
        app,
    )
    .await?;

    let engine = EngineContractClient::new(&app.root);
    let mut req = RunRequest::user_text("lh-session", "Inspect modules and update summary.");
    req.budget = Some(TurnBudget {
        max_turns: Some(40),
        max_tool_calls: Some(40),
        max_wall_time_ms: Some(30_000),
        max_cost_usd: None,
    });
    let run_res = engine.run_with(req, CallOptions::new()).await;
    app.close().await;

    let st = state.lock();
    let total_tokens = st
        .total_cached_tokens
        .saturating_add(st.total_uncached_tokens);
    let cache_hit_rate = if total_tokens == 0 {
        0.0
    } else {
        st.total_cached_tokens as f64 / total_tokens as f64
    };
    let mut lats = st.turn_latencies_us.clone();
    lats.sort_unstable();
    let p95_turn_us = if lats.is_empty() {
        0
    } else {
        lats[(lats.len().saturating_sub(1)).saturating_mul(95) / 100]
    };

    match run_res {
        Ok(res) if res.status == RunStatus::Completed => Ok(LongHorizonReport {
            task_passed: true,
            turns: res.turns,
            total_cached_tokens: st.total_cached_tokens,
            total_uncached_tokens: st.total_uncached_tokens,
            cache_hit_rate,
            prefix_break_turns: st.prefix_break_turns,
            max_turn_tokens: st.max_turn_tokens,
            p95_turn_us,
            failure_reason: None,
        }),
        Ok(res) => Ok(LongHorizonReport {
            task_passed: false,
            turns: res.turns,
            total_cached_tokens: st.total_cached_tokens,
            total_uncached_tokens: st.total_uncached_tokens,
            cache_hit_rate,
            prefix_break_turns: st.prefix_break_turns,
            max_turn_tokens: st.max_turn_tokens,
            p95_turn_us,
            failure_reason: Some(format!("unexpected status {:?}", res.status)),
        }),
        Err(e) => Ok(LongHorizonReport {
            task_passed: false,
            turns: 0,
            total_cached_tokens: st.total_cached_tokens,
            total_uncached_tokens: st.total_uncached_tokens,
            cache_hit_rate,
            prefix_break_turns: st.prefix_break_turns,
            max_turn_tokens: st.max_turn_tokens,
            p95_turn_us,
            failure_reason: Some(e.to_string()),
        }),
    }
}
