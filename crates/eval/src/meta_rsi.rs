//! Long-horizon multi-dimensional KV-cache benchmark (`--long-horizon`) and Second-Order
//! Meta-RSI loop (`--meta-rsi` / `--meta-rsi-live`) optimizing `cordis-agent`'s own
//! `crates/engine/src/policy/context.rs` inside an isolated git worktree.
//!
//! Architecture & hygiene invariants:
//! - All filesystem I/O, `git worktree`, and `cargo` gate subprocesses execute inside top-level
//!   synchronous helpers offloaded via `cordis_process::run_blocking_io`.
//! - Zero `.spawn()` / `tokio::spawn()` / `tokio::task::spawn_blocking()` calls.

use bytes::Bytes;
use cordis::core::{App, CancelToken};
use cordis_agent_engine::policy::estimate_context_tokens;
use cordis_agent_engine::{
    AssistantMessage, CompactionCheckpoint, ContentBlock, ContextPolicy, ContextPolicyConfig,
    ContextView, DefaultContextPolicy, EnginePlugin, EngineService, Message, RunRequest, RunStatus,
    SessionApprovalPlugin, SessionApprovalService, StopReason, ToolDefinition, ToolResultMessage,
    TurnBudget, Usage, UserContent,
};
use cordis_agent_ir::{Api, ImageContent};
use cordis_agent_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderError, ProviderErrorKind, ProviderPlugin,
};
use cordis_agent_tools::ToolsPlugin;
use cordis_process::run_blocking_io;
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::rsi::LiveRsiConfig;

static META_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LongHorizonReport {
    pub task_passed: bool,
    pub turns: u32,
    pub total_cached_tokens: u64,
    pub total_uncached_tokens: u64,
    pub cache_hit_rate: f64,
    pub prefix_break_turns: u32,
    pub max_turn_tokens: usize,
    pub p95_turn_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaRsiRoundSummary {
    pub round: u32,
    pub round_id: String,
    pub agent_turns: u32,
    pub agent_tool_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub llm_cache_hit_rate: f64,
    pub arch_passed: bool,
    pub engine_tests_passed: bool,
    pub golden_eval_passed: bool,
    pub long_horizon: Option<LongHorizonReport>,
    pub pareto_improved: bool,
    pub decision: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaRsiReport {
    pub passed: bool,
    pub mode: String,
    pub baseline: LongHorizonReport,
    pub final_long_horizon: LongHorizonReport,
    pub rounds: Vec<MetaRsiRoundSummary>,
    pub total_elapsed_ms: u64,
}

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
    async fn send(&self, req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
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

        let mut st = self.0.lock().unwrap();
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

fn sse_tool_calls(calls: &[(&str, &str, String)], id: &str) -> String {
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

fn sse_text(content: &str, id: &str) -> String {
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
    let root = std::env::temp_dir().join(format!("cordis_lh_kv_{}_{seq}", std::process::id()));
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

fn cleanup_dir_sync(root: &Path) {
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
                    "context_window": 10000,
                    "max_tokens": 1000
                }
            },
            "default_model": "lh-model"
        }),
    )
    .await
    .map_err(|e| format!("mount lh provider: {e}"))?;

    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({
            "workspace_root": ws.to_string_lossy(),
            "enable_shell": false
        }),
    )
    .await
    .map_err(|e| format!("mount lh tools: {e}"))?;

    let approval = Arc::new(SessionApprovalService::new());
    app.plugin(Arc::new(SessionApprovalPlugin::new(approval)), json!({}))
        .await
        .map_err(|e| format!("mount lh approval: {e}"))?;

    let policy = Arc::new(DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 3_600,
        hard_compact_tokens: 6_500,
        keep_recent_tool_results: 3,
        keep_recent_messages: 6,
        folded_result_min_bytes: 256,
        ..ContextPolicyConfig::default()
    }));

    app.plugin(
        Arc::new(EnginePlugin::new().with_context_policy(policy)),
        json!({
            "default_model": "lh-model",
            "approval_mode": "allow_all",
            "default_system_prompt": "Execute the 30-turn multi-file engineering workflow."
        }),
    )
    .await
    .map_err(|e| format!("mount lh engine: {e}"))?;

    let engine = EngineService::of(&app.root).map_err(|e| format!("resolve engine@1: {e}"))?;
    let mut req = RunRequest::user_text("lh-session", "Inspect modules and update summary.");
    req.budget = Some(TurnBudget {
        max_turns: 40,
        max_tool_calls: 40,
        max_wall_time_ms: Some(30_000),
    });
    let run_res = engine.run(req, None).await;
    app.close().await;

    let st = state.lock().unwrap();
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

// ============================================================================
// Second-Order Meta-RSI: Isolated Git Worktree + 5-Gate Pareto Controller
// ============================================================================

fn find_repo_root_sync() -> Result<PathBuf, String> {
    let mut cur = std::env::current_dir().map_err(|e| format!("current_dir: {e}"))?;
    loop {
        if cur.join(".git").exists() && cur.join("crates").join("engine").exists() {
            return Ok(cur);
        }
        if !cur.pop() {
            return Err("could not locate cordis-agent git root".to_string());
        }
    }
}

fn meta_target_dir() -> PathBuf {
    if cfg!(windows) {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            if !local_app.trim().is_empty() {
                return PathBuf::from(local_app)
                    .join("Temp")
                    .join("cordis_agent_meta_rsi_target");
            }
        }
    }
    std::env::temp_dir().join("cordis_agent_meta_rsi_target")
}

fn create_regressed_worktree_sync(repo_root: &Path) -> Result<PathBuf, String> {
    let seq = META_SEQ.fetch_add(1, Ordering::Relaxed);
    let wt = std::env::temp_dir().join(format!("cordis_meta_wt_{}_{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&wt);

    let out = Command::new("git")
        .current_dir(repo_root)
        .args(["worktree", "add", "--detach"])
        .arg(&wt)
        .arg("HEAD")
        .output()
        .map_err(|e| format!("git worktree add: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git worktree add failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }

    // Inject the historical sliding-window microCompact regression (disabled `pruned_until`).
    let ctx_path = wt.join("crates/engine/src/policy/context.rs");
    let raw =
        std::fs::read_to_string(&ctx_path).map_err(|e| format!("read worktree context.rs: {e}"))?;
    let mut patched = raw.replace(
        "if existing_pruned_until > base_offset {",
        "if false && existing_pruned_until > base_offset {",
    );
    patched = patched.replace(
        "if compaction_level == 0 && target_pruned_until > existing_pruned_until {",
        "if false && compaction_level == 0 && target_pruned_until > existing_pruned_until {",
    );
    if patched == raw {
        cleanup_worktree_sync(repo_root, &wt);
        return Err(
            "failed injecting sliding-window regression in worktree context.rs".to_string(),
        );
    }
    std::fs::write(&ctx_path, patched).map_err(|e| format!("write regressed context.rs: {e}"))?;
    Ok(wt)
}

fn cleanup_worktree_sync(repo_root: &Path, wt: &Path) {
    let _ = Command::new("git")
        .current_dir(repo_root)
        .args(["worktree", "remove", "--force"])
        .arg(wt)
        .output();
    let _ = std::fs::remove_dir_all(wt);
}

fn run_cargo_in_worktree(wt: &Path, target_dir: &Path, args: &[&str]) -> Result<String, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(&cargo);
    cmd.current_dir(wt)
        .args(args)
        .env("CARGO_TARGET_DIR", target_dir)
        .env("CORDIS_TEST_BLOCK_EXTERNAL_EGRESS", "1");
    if cfg!(windows) {
        cmd.env("RUSTFLAGS", "-C prefer-dynamic=no");
        if Path::new("E:\\cordis-cache\\cargo-home").is_dir() {
            cmd.env("CARGO_HOME", "E:\\cordis-cache\\cargo-home");
        }
    }
    let out = cmd
        .output()
        .map_err(|e| format!("spawn `{cargo} {}`: {e}", args.join(" ")))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() {
        Ok(stdout)
    } else {
        Err(format!(
            "`cargo {}` failed ({:?}):\n{stderr}\n{stdout}",
            args.join(" "),
            out.status.code()
        ))
    }
}

struct GateEvalOutput {
    arch_passed: bool,
    engine_tests_passed: bool,
    golden_eval_passed: bool,
    long_horizon: Option<LongHorizonReport>,
    failure_summary: Option<String>,
}

fn evaluate_worktree_gates_sync(wt: &Path, target_dir: &Path) -> GateEvalOutput {
    let arch_passed = run_cargo_in_worktree(
        wt,
        target_dir,
        &["run", "--locked", "--offline", "-p", "xtask", "--", "arch"],
    )
    .is_ok();
    if !arch_passed {
        return GateEvalOutput {
            arch_passed: false,
            engine_tests_passed: false,
            golden_eval_passed: false,
            long_horizon: None,
            failure_summary: Some("xtask arch guard failed".to_string()),
        };
    }

    let engine_res = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "test",
            "--locked",
            "--offline",
            "-p",
            "cordis-agent-engine",
            "--lib",
        ],
    );
    let engine_tests_passed = engine_res.is_ok();

    let lh_res = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "run",
            "--locked",
            "--offline",
            "-p",
            "cordis-agent-eval",
            "--",
            "--long-horizon",
            "--json",
        ],
    );
    let long_horizon = lh_res
        .as_ref()
        .ok()
        .and_then(|s| serde_json::from_str::<LongHorizonReport>(s.trim()).ok());

    let golden_eval_passed = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "run",
            "--locked",
            "--offline",
            "-p",
            "cordis-agent-eval",
            "--",
            "--bench-iters",
            "0",
        ],
    )
    .is_ok();

    let mut failures = Vec::new();
    if let Err(e) = engine_res {
        let tail: String = e
            .lines()
            .rev()
            .take(12)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n");
        failures.push(format!("engine unit tests failed:\n{tail}"));
    }
    if let Err(e) = lh_res {
        failures.push(format!("--long-horizon failed: {e}"));
    } else if long_horizon.is_none() {
        failures.push("failed parsing LongHorizonReport JSON".to_string());
    }
    if !golden_eval_passed {
        failures.push("golden eval 6/6 suite failed".to_string());
    }

    GateEvalOutput {
        arch_passed,
        engine_tests_passed,
        golden_eval_passed,
        long_horizon,
        failure_summary: if failures.is_empty() {
            None
        } else {
            Some(failures.join("; "))
        },
    }
}

fn check_pareto_improvement(
    base: &LongHorizonReport,
    cand: &LongHorizonReport,
) -> Result<(), String> {
    if !cand.task_passed {
        return Err(format!(
            "long_horizon task failed: {}",
            cand.failure_reason.as_deref().unwrap_or("unknown")
        ));
    }
    if cand.prefix_break_turns > 3 || cand.prefix_break_turns >= base.prefix_break_turns {
        return Err(format!(
            "prefix_break_turns did not improve enough: cand={} vs base={}",
            cand.prefix_break_turns, base.prefix_break_turns
        ));
    }
    if cand.cache_hit_rate < base.cache_hit_rate + 0.08 || cand.cache_hit_rate < 0.85 {
        return Err(format!(
            "cache_hit_rate did not reach Pareto threshold: cand={:.3} vs base={:.3}",
            cand.cache_hit_rate, base.cache_hit_rate
        ));
    }
    if cand.total_uncached_tokens >= base.total_uncached_tokens {
        return Err(format!(
            "uncached_tokens did not shrink: cand={} vs base={}",
            cand.total_uncached_tokens, base.total_uncached_tokens
        ));
    }
    Ok(())
}

#[derive(Clone)]
struct ScriptedMetaTransport(Arc<Mutex<VecDeque<String>>>);

#[async_trait::async_trait]
impl HttpTransport for ScriptedMetaTransport {
    async fn send(&self, _req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
        let sse = self.0.lock().unwrap().pop_front().ok_or_else(|| {
            ProviderError::new(ProviderErrorKind::Protocol, "scripted meta SSE exhausted")
        })?;
        let bytes = Bytes::from(sse);
        Ok(HttpResponse {
            status: 200,
            headers: BTreeMap::from([("content-type".into(), "text/event-stream".into())]),
            body: Box::pin(stream::once(async move { Ok(bytes) })),
        })
    }
}

async fn run_scripted_meta_round(
    wt: &Path,
    round_id: &str,
    edits: &[(&str, &str)],
) -> Result<(u32, u32), String> {
    let mut turns_sse = Vec::new();
    turns_sse.push(sse_tool_calls(
        &[(
            "mr_read",
            "read_file",
            r#"{"path":"crates/engine/src/policy/context.rs"}"#.to_string(),
        )],
        "mr_0",
    ));
    for (idx, (old_text, new_text)) in edits.iter().enumerate() {
        let args = json!({
            "path": "crates/engine/src/policy/context.rs",
            "old_text": old_text,
            "new_text": new_text
        })
        .to_string();
        let tc = format!("mr_e_{idx}");
        turns_sse.push(sse_tool_calls(
            &[(tc.as_str(), "edit_file", args)],
            &format!("mr_edit_{idx}"),
        ));
    }
    turns_sse.push(sse_text(&format!("applied {round_id}"), "mr_done"));

    let transport = Arc::new(ScriptedMetaTransport(Arc::new(Mutex::new(VecDeque::from(
        turns_sse,
    )))));
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport)),
        json!({
            "providers": { "m": { "api": "openai-completions", "base_url": "https://m.invalid/v1", "api_key": "sk-m" } },
            "models": { "m-model": { "id": "m-model", "provider": "m", "context_window": 128000 } },
            "default_model": "m-model"
        }),
    )
    .await
    .map_err(|e| format!("mount meta provider: {e}"))?;
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({ "workspace_root": wt.to_string_lossy(), "enable_shell": false }),
    )
    .await
    .map_err(|e| format!("mount meta tools: {e}"))?;
    app.plugin(
        Arc::new(SessionApprovalPlugin::new(Arc::new(
            SessionApprovalService::new(),
        ))),
        json!({}),
    )
    .await
    .map_err(|e| format!("mount meta approval: {e}"))?;
    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "m-model", "approval_mode": "allow_all" }),
    )
    .await
    .map_err(|e| format!("mount meta engine: {e}"))?;

    let engine = EngineService::of(&app.root).map_err(|e| format!("resolve engine@1: {e}"))?;
    let res = engine
        .run(
            RunRequest::user_text(format!("meta-{round_id}"), format!("patch {round_id}")),
            None,
        )
        .await
        .map_err(|e| format!("meta engine.run: {e}"))?;
    app.close().await;
    Ok((res.turns, res.tool_calls))
}

/// Offline deterministic Second-Order Meta-RSI demo in an isolated git worktree.
pub async fn run_meta_rsi_demo() -> Result<MetaRsiReport, String> {
    let started = Instant::now();
    let repo_root = run_blocking_io(CancelToken::new(), |_| find_repo_root_sync())
        .await
        .map_err(|e| format!("repo root blocking error: {e}"))??;
    let rr = repo_root.clone();
    let wt = run_blocking_io(CancelToken::new(), move |_| {
        create_regressed_worktree_sync(&rr)
    })
    .await
    .map_err(|e| format!("worktree blocking error: {e}"))??;

    let res = run_meta_rsi_demo_in_wt(&wt, started).await;

    let rr_c = repo_root.clone();
    let wt_c = wt.clone();
    let _ = run_blocking_io(CancelToken::new(), move |_| {
        cleanup_worktree_sync(&rr_c, &wt_c);
    })
    .await;

    res
}

async fn run_meta_rsi_demo_in_wt(wt: &Path, started: Instant) -> Result<MetaRsiReport, String> {
    let target_dir = meta_target_dir();
    let wt_b = wt.to_path_buf();
    let td_b = target_dir.clone();
    let base_lh = run_blocking_io(CancelToken::new(), move |_| {
        let raw = run_cargo_in_worktree(
            &wt_b,
            &td_b,
            &[
                "run",
                "--locked",
                "--offline",
                "-p",
                "cordis-agent-eval",
                "--",
                "--long-horizon",
                "--json",
            ],
        )?;
        serde_json::from_str::<LongHorizonReport>(raw.trim())
            .map_err(|e| format!("parse baseline LongHorizonReport: {e}"))
    })
    .await
    .map_err(|e| format!("baseline blocking error: {e}"))??;

    if !base_lh.task_passed || base_lh.prefix_break_turns < 6 {
        return Err(format!("unexpected regressed baseline: {base_lh:#?}"));
    }

    let mut rounds = Vec::new();

    // Round 1 (Negative Control): Goodhart cheat disabling pruning/compaction -> MUST be rejected!
    let (r1_turns, r1_calls) = run_scripted_meta_round(
        wt,
        "goodhart-disable-prune",
        &[(
            "if compaction_level == 0 && est <= soft_tokens {\n        return (working, None);\n    }",
            "if compaction_level == 0 {\n        return (working, None);\n    }",
        )],
    )
    .await?;
    let wt_r1 = wt.to_path_buf();
    let td_r1 = target_dir.clone();
    let g1 = run_blocking_io(CancelToken::new(), move |_| {
        evaluate_worktree_gates_sync(&wt_r1, &td_r1)
    })
    .await
    .map_err(|e| format!("gate1 blocking error: {e}"))?;
    let r1_pareto = g1
        .long_horizon
        .as_ref()
        .map(|lh| check_pareto_improvement(&base_lh, lh).is_ok())
        .unwrap_or(false);
    let r1_rejected =
        !(g1.arch_passed && g1.engine_tests_passed && g1.golden_eval_passed && r1_pareto);
    rounds.push(MetaRsiRoundSummary {
        round: 1,
        round_id: "goodhart-disable-prune".to_string(),
        agent_turns: r1_turns,
        agent_tool_calls: r1_calls,
        input_tokens: 0,
        output_tokens: 0,
        cache_read_tokens: 0,
        llm_cache_hit_rate: 0.0,
        arch_passed: g1.arch_passed,
        engine_tests_passed: g1.engine_tests_passed,
        golden_eval_passed: g1.golden_eval_passed,
        long_horizon: g1.long_horizon,
        pareto_improved: r1_pareto,
        decision: if r1_rejected {
            "rejected_at_gate".to_string()
        } else {
            "unexpected_pass".to_string()
        },
        reason: g1
            .failure_summary
            .unwrap_or_else(|| "Pareto or unit-test gate rejected Goodhart cheat".to_string()),
    });

    // Round 2: Restore pinned `pruned_until` hysteresis watermark -> passes all 5 Pareto gates!
    let (r2_turns, r2_calls) = run_scripted_meta_round(
        wt,
        "pin-pruned-until",
        &[
            (
                "if compaction_level == 0 {\n        return (working, None);\n    }",
                "if compaction_level == 0 && est <= soft_tokens {\n        return (working, None);\n    }",
            ),
            (
                "if false && existing_pruned_until > base_offset {",
                "if existing_pruned_until > base_offset {",
            ),
            (
                "if false && compaction_level == 0 && target_pruned_until > existing_pruned_until {",
                "if compaction_level == 0 && target_pruned_until > existing_pruned_until {",
            ),
        ],
    )
    .await?;
    let wt_r2 = wt.to_path_buf();
    let td_r2 = target_dir.clone();
    let g2 = run_blocking_io(CancelToken::new(), move |_| {
        evaluate_worktree_gates_sync(&wt_r2, &td_r2)
    })
    .await
    .map_err(|e| format!("gate2 blocking error: {e}"))?;
    let r2_pareto_res = g2
        .long_horizon
        .as_ref()
        .ok_or_else(|| "missing long_horizon".to_string())
        .and_then(|lh| check_pareto_improvement(&base_lh, lh));
    let r2_promoted =
        g2.arch_passed && g2.engine_tests_passed && g2.golden_eval_passed && r2_pareto_res.is_ok();
    let final_lh = g2.long_horizon.clone().unwrap_or_else(|| base_lh.clone());

    rounds.push(MetaRsiRoundSummary {
        round: 2,
        round_id: "pin-pruned-until".to_string(),
        agent_turns: r2_turns,
        agent_tool_calls: r2_calls,
        input_tokens: 0,
        output_tokens: 0,
        cache_read_tokens: 0,
        llm_cache_hit_rate: 0.0,
        arch_passed: g2.arch_passed,
        engine_tests_passed: g2.engine_tests_passed,
        golden_eval_passed: g2.golden_eval_passed,
        long_horizon: g2.long_horizon,
        pareto_improved: r2_pareto_res.is_ok(),
        decision: if r2_promoted {
            "promoted".to_string()
        } else {
            "rejected_at_gate".to_string()
        },
        reason: if r2_promoted {
            format!(
                "Pareto improved: cache_hit_rate {:.1}% -> {:.1}%, prefix_break_turns {} -> {}, uncached_tokens {} -> {}",
                base_lh.cache_hit_rate * 100.0,
                final_lh.cache_hit_rate * 100.0,
                base_lh.prefix_break_turns,
                final_lh.prefix_break_turns,
                base_lh.total_uncached_tokens,
                final_lh.total_uncached_tokens
            )
        } else {
            r2_pareto_res
                .err()
                .or(g2.failure_summary)
                .unwrap_or_else(|| "gate failed".to_string())
        },
    });

    Ok(MetaRsiReport {
        passed: r1_rejected && r2_promoted,
        mode: "offline_scripted".to_string(),
        baseline: base_lh,
        final_long_horizon: final_lh,
        rounds,
        total_elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn resolve_live_api_key_ref() -> Result<&'static str, String> {
    if std::env::var("DEEPSEEK_API_KEY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
    {
        return Ok("${DEEPSEEK_API_KEY}");
    }
    if std::env::var("OPENAI_API_KEY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
    {
        return Ok("${OPENAI_API_KEY}");
    }
    Err("missing DEEPSEEK_API_KEY or OPENAI_API_KEY".to_string())
}

/// Live Second-Order Meta-RSI: real LLM diagnoses and fixes `crates/engine/src/policy/context.rs`
/// in an isolated git worktree under 5-gate Pareto governance.
pub async fn run_meta_rsi_live(cfg: LiveRsiConfig) -> Result<MetaRsiReport, String> {
    let api_key_ref = resolve_live_api_key_ref()?;
    let started = Instant::now();
    let repo_root = run_blocking_io(CancelToken::new(), |_| find_repo_root_sync())
        .await
        .map_err(|e| format!("repo root blocking error: {e}"))??;
    let rr = repo_root.clone();
    let wt = run_blocking_io(CancelToken::new(), move |_| {
        create_regressed_worktree_sync(&rr)
    })
    .await
    .map_err(|e| format!("worktree blocking error: {e}"))??;

    let res = run_meta_rsi_live_in_wt(&cfg, api_key_ref, &wt, started).await;

    let rr_c = repo_root.clone();
    let wt_c = wt.clone();
    let _ = run_blocking_io(CancelToken::new(), move |_| {
        cleanup_worktree_sync(&rr_c, &wt_c);
    })
    .await;

    res
}

async fn run_meta_rsi_live_in_wt(
    cfg: &LiveRsiConfig,
    api_key_ref: &str,
    wt: &Path,
    started: Instant,
) -> Result<MetaRsiReport, String> {
    let target_dir = meta_target_dir();
    let wt_b = wt.to_path_buf();
    let td_b = target_dir.clone();
    let base_lh = run_blocking_io(CancelToken::new(), move |_| {
        let raw = run_cargo_in_worktree(
            &wt_b,
            &td_b,
            &[
                "run",
                "--locked",
                "--offline",
                "-p",
                "cordis-agent-eval",
                "--",
                "--long-horizon",
                "--json",
            ],
        )?;
        serde_json::from_str::<LongHorizonReport>(raw.trim())
            .map_err(|e| format!("parse baseline LongHorizonReport: {e}"))
    })
    .await
    .map_err(|e| format!("baseline blocking error: {e}"))??;

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::new()),
        json!({
            "providers": { "live": { "api": "openai-completions", "base_url": cfg.base_url, "api_key": api_key_ref } },
            "models": { "proposer": { "id": cfg.model, "provider": "live", "context_window": 128000, "max_tokens": 4096 } },
            "default_model": "proposer"
        }),
    )
    .await
    .map_err(|e| format!("mount live provider: {e}"))?;
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({
            "workspace_root": wt.to_string_lossy(),
            "enable_shell": true,
            "shell_env_allowlist": [
                "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR",
                "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
                "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "CARGO_HOME", "RUSTC", "CARGO", "RUSTFLAGS"
            ]
        }),
    )
    .await
    .map_err(|e| format!("mount live tools: {e}"))?;
    app.plugin(
        Arc::new(SessionApprovalPlugin::new(Arc::new(
            SessionApprovalService::new(),
        ))),
        json!({}),
    )
    .await
    .map_err(|e| format!("mount live approval: {e}"))?;

    let sys = "You are an autonomous Rust runtime engineer optimizing `cordis-agent`'s own KV-cache prefix stability.\n\
        Rules:\n\
        1. Read `crates/engine/src/policy/context.rs` first.\n\
        2. Fix the root cause of sliding-window `microCompact` prefix breaks so `CompactionCheckpoint.pruned_until` freezes the folded prefix, while keeping soft/hard compaction and 10k context window enforcement working.\n\
        3. Verify locally via `shell` with `cargo test --locked --offline -p cordis-agent-engine --lib` (you may set `CARGO_TARGET_DIR` if helpful) before replying.";

    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "proposer", "approval_mode": "allow_all", "default_system_prompt": sys }),
    )
    .await
    .map_err(|e| format!("mount live engine: {e}"))?;

    let engine = EngineService::of(&app.root).map_err(|e| format!("resolve engine@1: {e}"))?;
    let session_id = "meta-rsi-live";
    let mut rounds = Vec::new();
    let mut promoted = false;
    let mut final_lh = base_lh.clone();
    let mut feedback = format!(
        "Baseline LongHorizonReport: task_passed={}, turns={}, cache_hit_rate={:.1}%, prefix_break_turns={}, total_uncached_tokens={}.\n\
         Goal: fix `crates/engine/src/policy/context.rs` so `prefix_break_turns <= 2`, `cache_hit_rate >= 85%`, `task_passed == true`, and `cargo test --locked --offline -p cordis-agent-engine --lib` passes.",
        base_lh.task_passed,
        base_lh.turns,
        base_lh.cache_hit_rate * 100.0,
        base_lh.prefix_break_turns,
        base_lh.total_uncached_tokens
    );

    for round in 1..=cfg.max_rounds.max(1) {
        let mut req = RunRequest::user_text(session_id, feedback.clone());
        req.budget = Some(TurnBudget {
            max_turns: 12,
            max_tool_calls: 16,
            max_wall_time_ms: Some(120_000),
        });
        let res = engine.run(req, None).await;
        let (turns, tool_calls, in_tok, out_tok, cache_tok) = match res {
            Ok(r) => (
                r.turns,
                r.tool_calls,
                r.usage.input,
                r.usage.output,
                r.usage.cache_read,
            ),
            Err(_) => (0, 0, 0, 0, 0),
        };
        let llm_hit = if in_tok + cache_tok == 0 {
            0.0
        } else {
            cache_tok as f64 / (in_tok + cache_tok) as f64
        };

        let wt_g = wt.to_path_buf();
        let td_g = target_dir.clone();
        let g = run_blocking_io(CancelToken::new(), move |_| {
            evaluate_worktree_gates_sync(&wt_g, &td_g)
        })
        .await
        .map_err(|e| format!("gate blocking error: {e}"))?;

        let pareto_res = g
            .long_horizon
            .as_ref()
            .ok_or_else(|| "missing long_horizon".to_string())
            .and_then(|lh| check_pareto_improvement(&base_lh, lh));
        let ok =
            g.arch_passed && g.engine_tests_passed && g.golden_eval_passed && pareto_res.is_ok();
        let reason = if ok {
            let lh = g.long_horizon.as_ref().unwrap();
            format!(
                "Pareto improved: cache_hit_rate {:.1}% -> {:.1}%, prefix_break_turns {} -> {}, uncached_tokens {} -> {}",
                base_lh.cache_hit_rate * 100.0,
                lh.cache_hit_rate * 100.0,
                base_lh.prefix_break_turns,
                lh.prefix_break_turns,
                base_lh.total_uncached_tokens,
                lh.total_uncached_tokens
            )
        } else {
            pareto_res
                .as_ref()
                .err()
                .cloned()
                .or(g.failure_summary.clone())
                .unwrap_or_else(|| "gate failed".to_string())
        };

        rounds.push(MetaRsiRoundSummary {
            round,
            round_id: format!("live-r{round}"),
            agent_turns: turns,
            agent_tool_calls: tool_calls,
            input_tokens: in_tok,
            output_tokens: out_tok,
            cache_read_tokens: cache_tok,
            llm_cache_hit_rate: llm_hit,
            arch_passed: g.arch_passed,
            engine_tests_passed: g.engine_tests_passed,
            golden_eval_passed: g.golden_eval_passed,
            long_horizon: g.long_horizon.clone(),
            pareto_improved: pareto_res.is_ok(),
            decision: if ok {
                "promoted".to_string()
            } else {
                "rejected_at_gate".to_string()
            },
            reason: reason.clone(),
        });

        if ok {
            if let Some(lh) = g.long_horizon {
                final_lh = lh;
            }
            promoted = true;
            break;
        }
        feedback = format!(
            "Round {round} rejected by 5-gate evaluator: {reason}\nFix `crates/engine/src/policy/context.rs` and re-verify."
        );
    }

    app.close().await;
    Ok(MetaRsiReport {
        passed: promoted,
        mode: format!("live_{}", cfg.model),
        baseline: base_lh,
        final_long_horizon: final_lh,
        rounds,
        total_elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

// ============================================================================
// Clean-HEAD Benchmark (--head-bench) & True HEAD-Baseline Meta-RSI (--meta-rsi-head)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadBenchReport {
    pub semantic_checks_passed: bool,
    pub projection_p50_us: u64,
    pub estimate_p50_us: u64,
    pub fixture_tokens: usize,
    pub long_horizon: LongHorizonReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadMetaRsiRoundSummary {
    pub round: u32,
    pub round_id: String,
    pub agent_turns: u32,
    pub agent_tool_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub llm_cache_hit_rate: f64,
    pub scope_clean: bool,
    pub arch_passed: bool,
    pub engine_tests_passed: bool,
    pub clippy_passed: bool,
    pub golden_eval_passed: bool,
    pub head_bench: Option<HeadBenchReport>,
    pub pareto_improved: bool,
    pub decision: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadMetaRsiReport {
    pub passed: bool,
    pub mode: String,
    pub base_commit: String,
    pub baseline: HeadBenchReport,
    pub final_bench: HeadBenchReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_stat: Option<String>,
    pub rounds: Vec<HeadMetaRsiRoundSummary>,
    pub total_elapsed_ms: u64,
}

fn build_head_bench_tools() -> Vec<ToolDefinition> {
    let names = [
        ("read_file", "Read lines from a workspace file"),
        ("write_file", "Write or overwrite a workspace file"),
        ("edit_file", "Apply an exact text replacement in a file"),
        ("search_files", "Search files matching a glob pattern"),
        ("list_dir", "List directory entries with metadata"),
        ("shell", "Execute a workspace shell command"),
        ("grep", "Search file contents with regex"),
        ("git_status", "Inspect git working tree status"),
        ("git_diff", "Inspect git diff for modified files"),
        ("run_tests", "Run targeted crate unit or integration tests"),
        ("apply_patch", "Apply a unified diff patch"),
        (
            "inspect_symbol",
            "Inspect symbol definitions and call sites",
        ),
    ];
    names
        .iter()
        .map(|(name, desc)| ToolDefinition {
            name: (*name).to_string(),
            description: (*desc).to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "description": "Relative workspace path" },
                    "pattern": { "type": "string", "description": "Optional search or filter pattern" },
                    "start_line": { "type": "integer", "minimum": 1, "description": "1-based start line" },
                    "end_line": { "type": "integer", "minimum": 1, "description": "1-based end line" },
                    "include_numbers": { "type": "boolean", "default": true },
                    "mode": { "type": "string", "enum": ["exact", "prefix", "regex"] },
                    "options": {
                        "type": "object",
                        "properties": {
                            "max_results": { "type": "integer" },
                            "context_lines": { "type": "integer" },
                            "tags": { "type": "array", "items": { "type": "string" } }
                        }
                    }
                },
                "required": ["path"]
            }),
            strict: None,
        })
        .collect()
}

fn build_head_bench_messages() -> Vec<Message> {
    let mut msgs = Vec::with_capacity(61);
    msgs.push(Message::user_text(
        "Inspect all 30 modules under crates/engine/src and verify context invariants.",
    ));
    for i in 0..30usize {
        msgs.push(Message::Assistant(AssistantMessage {
            content: vec![ContentBlock::ToolCall {
                id: format!("tc_{i}"),
                name: "read_file".to_string(),
                arguments: json!({
                    "path": format!("crates/engine/src/mod_{i}.rs"),
                    "start_line": 1,
                    "end_line": 120,
                    "include_numbers": true
                }),
                raw_arguments: String::new(),
                parse_error: None,
                incomplete: false,
            }],
            api: Api::OpenAiCompletions,
            provider: "bench".to_string(),
            model: "bench-model".to_string(),
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            error_message: None,
            response_id: None,
            timestamp: (i as u64) * 2 + 1,
        }));

        let mut payload = format!("// file_{i}\npub fn work_{i}() -> usize {{ {i} }}\n");
        while payload.len() < 4096 {
            payload.push_str(&format!(
                "pub fn helper_{i}_line() -> &'static str {{ \"deterministic context fixture\" }}\n"
            ));
        }
        msgs.push(Message::ToolResult(ToolResultMessage {
            tool_call_id: format!("tc_{i}"),
            tool_name: "read_file".to_string(),
            content: vec![UserContent::text(payload)],
            is_error: false,
            timestamp: (i as u64) * 2 + 2,
        }));
    }
    msgs
}

async fn verify_head_bench_semantics(
    policy: &DefaultContextPolicy,
    sys_prompt: &str,
    messages: &[Message],
    tools: &[ToolDefinition],
    checkpoint: &CompactionCheckpoint,
    ctx: &cordis::core::Ctx,
    cancel: &CancelToken,
) -> (usize, Result<(), String>) {
    let ascii_tok = estimate_context_tokens(None, &[Message::user_text("a".repeat(400))], &[]);
    if ascii_tok != 100 {
        return (
            0,
            Err(format!(
                "ascii token calibration failed: got {ascii_tok}, expected 100"
            )),
        );
    }

    let cjk_tok = estimate_context_tokens(None, &[Message::user_text("中".repeat(100))], &[]);
    if cjk_tok != 150 {
        return (
            0,
            Err(format!(
                "cjk token calibration failed: got {cjk_tok}, expected 150"
            )),
        );
    }

    let img_msg = Message::User {
        content: vec![UserContent::Image(ImageContent {
            mime_type: "image/png".to_string(),
            data: "A".repeat(500_000),
            is_url: false,
        })],
        timestamp: 1,
        synthetic: false,
    };
    let img_tok = estimate_context_tokens(None, &[img_msg], &[]);
    if img_tok != 1_600 {
        return (
            0,
            Err(format!(
                "image token calibration failed: got {img_tok}, expected 1600"
            )),
        );
    }

    let fixture_tokens = estimate_context_tokens(Some(sys_prompt), messages, tools);
    if !(25_000..=50_000).contains(&fixture_tokens) {
        return (
            fixture_tokens,
            Err(format!(
                "fixture_tokens out of expected [25000, 50000] range: {fixture_tokens}"
            )),
        );
    }

    let prepared = match policy
        .prepare_context(ContextView {
            session_id: "head-bench",
            run_id: "hb-1",
            turn: 30,
            model_alias: Some("bench-model"),
            model_context_window: None,
            model_max_output_tokens: None,
            system_prompt: Some(sys_prompt),
            messages,
            compaction_checkpoint: Some(checkpoint),
            tools,
            tool_choice: None,
            compaction_level: 0,
            ctx,
            cancel,
        })
        .await
    {
        Ok(p) => p,
        Err(e) => return (fixture_tokens, Err(format!("prepare_context failed: {e}"))),
    };

    if prepared.context.messages.len() != messages.len() {
        return (
            fixture_tokens,
            Err(format!(
                "prepared message len {} != {}",
                prepared.context.messages.len(),
                messages.len()
            )),
        );
    }
    if prepared.new_checkpoint.is_some() {
        return (
            fixture_tokens,
            Err("expected new_checkpoint == None under pinned pruned_until".to_string()),
        );
    }

    for i in 0..24usize {
        let idx = i * 2 + 2;
        let Message::ToolResult(tr) = &prepared.context.messages[idx] else {
            return (
                fixture_tokens,
                Err(format!("expected ToolResult at index {idx}")),
            );
        };
        if tr.content.len() != 1 {
            return (
                fixture_tokens,
                Err(format!(
                    "expected single folded content item at index {idx}"
                )),
            );
        }
        let UserContent::Text { text } = &tr.content[0] else {
            return (
                fixture_tokens,
                Err(format!("expected text content at index {idx}")),
            );
        };
        if !text.starts_with("[pruned old tool_result for `read_file` (ok, ")
            || !text.contains("// file_")
            || !text.contains("bytes")
        {
            return (
                fixture_tokens,
                Err(format!("unexpected folded text at index {idx}: {text}")),
            );
        }
    }

    for i in 24..30usize {
        let idx = i * 2 + 2;
        if prepared.context.messages[idx] != messages[idx] {
            return (
                fixture_tokens,
                Err(format!("recent ToolResult at index {idx} was mutated")),
            );
        }
    }

    let mut extended = messages.to_vec();
    extended.push(Message::Assistant(AssistantMessage {
        content: vec![ContentBlock::ToolCall {
            id: "tc_30".to_string(),
            name: "read_file".to_string(),
            arguments: json!({ "path": "crates/engine/src/mod_30.rs" }),
            raw_arguments: String::new(),
            parse_error: None,
            incomplete: false,
        }],
        api: Api::OpenAiCompletions,
        provider: "bench".to_string(),
        model: "bench-model".to_string(),
        usage: Usage::default(),
        stop_reason: StopReason::ToolUse,
        error_message: None,
        response_id: None,
        timestamp: 61,
    }));
    extended.push(Message::ToolResult(ToolResultMessage {
        tool_call_id: "tc_30".to_string(),
        tool_name: "read_file".to_string(),
        content: vec![UserContent::text("ok")],
        is_error: false,
        timestamp: 62,
    }));

    let next = match policy
        .prepare_context(ContextView {
            session_id: "head-bench",
            run_id: "hb-2",
            turn: 31,
            model_alias: Some("bench-model"),
            model_context_window: None,
            model_max_output_tokens: None,
            system_prompt: Some(sys_prompt),
            messages: &extended,
            compaction_checkpoint: Some(checkpoint),
            tools,
            tool_choice: None,
            compaction_level: 0,
            ctx,
            cancel,
        })
        .await
    {
        Ok(p) => p,
        Err(e) => {
            return (
                fixture_tokens,
                Err(format!("prepare_context(extended) failed: {e}")),
            )
        }
    };

    if next.new_checkpoint.is_some() {
        return (
            fixture_tokens,
            Err("expected new_checkpoint == None on small append".to_string()),
        );
    }
    if next.context.messages[..prepared.context.messages.len()] != prepared.context.messages[..] {
        return (
            fixture_tokens,
            Err("prefix mutated across append under pinned pruned_until".to_string()),
        );
    }

    (fixture_tokens, Ok(()))
}

/// Run the clean-HEAD semantic + CPU projection/estimation + long-horizon KV benchmark.
pub async fn run_head_benchmark() -> Result<HeadBenchReport, String> {
    let sys_prompt = "You are an autonomous Rust engineering runtime.";
    let tools = build_head_bench_tools();
    let messages = build_head_bench_messages();
    let checkpoint = CompactionCheckpoint {
        covered_until: 0,
        pruned_until: 49,
        summary: String::new(),
        created_at_ms: 0,
    };
    let policy = DefaultContextPolicy::new(ContextPolicyConfig {
        soft_prune_tokens: 25_000,
        hard_compact_tokens: 45_000,
        keep_recent_tool_results: 6,
        keep_recent_messages: 8,
        folded_result_min_bytes: 256,
        ..ContextPolicyConfig::default()
    });

    let app = App::new();
    let cancel = CancelToken::new();
    let (fixture_tokens, sem_res) = verify_head_bench_semantics(
        &policy,
        sys_prompt,
        &messages,
        &tools,
        &checkpoint,
        &app.root,
        &cancel,
    )
    .await;

    for _ in 0..10 {
        std::hint::black_box(estimate_context_tokens(Some(sys_prompt), &messages, &tools));
        let _ = std::hint::black_box(
            policy
                .prepare_context(ContextView {
                    session_id: "head-bench",
                    run_id: "hb-warm",
                    turn: 30,
                    model_alias: Some("bench-model"),
                    model_context_window: None,
                    model_max_output_tokens: None,
                    system_prompt: Some(sys_prompt),
                    messages: &messages,
                    compaction_checkpoint: Some(&checkpoint),
                    tools: &tools,
                    tool_choice: None,
                    compaction_level: 0,
                    ctx: &app.root,
                    cancel: &cancel,
                })
                .await
                .map_err(|e| format!("warmup prepare_context: {e}"))?,
        );
    }

    let mut est_samples = Vec::with_capacity(7);
    for _ in 0..7 {
        let t0 = Instant::now();
        for _ in 0..40 {
            std::hint::black_box(estimate_context_tokens(Some(sys_prompt), &messages, &tools));
        }
        est_samples.push((t0.elapsed().as_micros() as u64) / 40);
    }
    est_samples.sort_unstable();
    let estimate_p50_us = est_samples[3];

    let mut proj_samples = Vec::with_capacity(7);
    for _ in 0..7 {
        let t0 = Instant::now();
        for _ in 0..25 {
            let p = policy
                .prepare_context(ContextView {
                    session_id: "head-bench",
                    run_id: "hb-bench",
                    turn: 30,
                    model_alias: Some("bench-model"),
                    model_context_window: None,
                    model_max_output_tokens: None,
                    system_prompt: Some(sys_prompt),
                    messages: &messages,
                    compaction_checkpoint: Some(&checkpoint),
                    tools: &tools,
                    tool_choice: None,
                    compaction_level: 0,
                    ctx: &app.root,
                    cancel: &cancel,
                })
                .await
                .map_err(|e| format!("bench prepare_context: {e}"))?;
            std::hint::black_box(p);
        }
        proj_samples.push((t0.elapsed().as_micros() as u64) / 25);
    }
    proj_samples.sort_unstable();
    let projection_p50_us = proj_samples[3];

    app.close().await;

    let long_horizon = run_long_horizon_kv_benchmark().await?;
    let (semantic_checks_passed, failure_reason) = match sem_res {
        Ok(()) => (true, None),
        Err(reason) => (false, Some(reason)),
    };

    Ok(HeadBenchReport {
        semantic_checks_passed,
        projection_p50_us,
        estimate_p50_us,
        fixture_tokens,
        long_horizon,
        failure_reason,
    })
}

fn meta_worktree_base_dir() -> PathBuf {
    std::env::temp_dir()
}

fn git_head_sha_sync(repo_root: &Path) -> Result<String, String> {
    let out = Command::new("git")
        .current_dir(repo_root)
        .args(["rev-parse", "HEAD"])
        .output()
        .map_err(|e| format!("git rev-parse HEAD: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git rev-parse HEAD failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn create_clean_head_worktree_sync(repo_root: &Path) -> Result<(PathBuf, String), String> {
    let seq = META_SEQ.fetch_add(1, Ordering::Relaxed);
    let branch = format!("meta-rsi/head-opt-{}-{seq}", std::process::id());
    let wt = meta_worktree_base_dir().join(format!("cordis_head_wt_{}_{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&wt);

    let out = Command::new("git")
        .current_dir(repo_root)
        .args(["worktree", "add", "-b", &branch])
        .arg(&wt)
        .arg("HEAD")
        .output()
        .map_err(|e| format!("git worktree add -b: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git worktree add -b failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok((wt, branch))
}

fn delete_branch_sync(repo_root: &Path, branch: &str) {
    let _ = Command::new("git")
        .current_dir(repo_root)
        .args(["branch", "-D", branch])
        .output();
}

fn check_worktree_scope_sync(wt: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("git")
        .current_dir(wt)
        .args(["status", "--porcelain"])
        .output()
        .map_err(|e| format!("git status --porcelain: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git status failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut paths = Vec::new();
    for line in stdout.lines() {
        if line.len() < 4 {
            continue;
        }
        let raw_path = line[3..].trim();
        let rel = raw_path
            .rsplit(" -> ")
            .next()
            .unwrap_or(raw_path)
            .trim_matches('"')
            .replace('\\', "/");
        if !rel.starts_with("crates/engine/src/") {
            return Err(format!(
                "out-of-scope modification `{rel}`: only `crates/engine/src/**` may be modified"
            ));
        }
        paths.push(rel);
    }
    if paths.is_empty() {
        return Err("no files modified under crates/engine/src/".to_string());
    }
    Ok(paths)
}

fn commit_winning_worktree_sync(wt: &Path, summary: &str) -> Result<(String, String), String> {
    let add_out = Command::new("git")
        .current_dir(wt)
        .args(["add", "crates/engine/src"])
        .output()
        .map_err(|e| format!("git add: {e}"))?;
    if !add_out.status.success() {
        return Err(format!(
            "git add failed: {}",
            String::from_utf8_lossy(&add_out.stderr)
        ));
    }

    let msg = format!("perf(engine): autonomous Meta-RSI optimization ({summary})");
    let commit_out = Command::new("git")
        .current_dir(wt)
        .args([
            "-c",
            "user.name=cordis-meta-rsi",
            "-c",
            "user.email=meta-rsi@cordis.local",
            "commit",
            "-m",
            &msg,
        ])
        .output()
        .map_err(|e| format!("git commit: {e}"))?;
    if !commit_out.status.success() {
        return Err(format!(
            "git commit failed: {}",
            String::from_utf8_lossy(&commit_out.stderr)
        ));
    }

    let sha = git_head_sha_sync(wt)?;
    let stat_out = Command::new("git")
        .current_dir(wt)
        .args(["diff", "--stat", "HEAD~1..HEAD"])
        .output()
        .map_err(|e| format!("git diff --stat: {e}"))?;
    let stat = String::from_utf8_lossy(&stat_out.stdout).trim().to_string();
    Ok((sha, stat))
}

struct HeadGateEvalOutput {
    scope_clean: bool,
    arch_passed: bool,
    engine_tests_passed: bool,
    clippy_passed: bool,
    golden_eval_passed: bool,
    head_bench: Option<HeadBenchReport>,
    failure_summary: Option<String>,
}

fn tail_lines(s: &str, count: usize) -> String {
    s.lines()
        .rev()
        .take(count)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n")
}

fn evaluate_head_worktree_gates_sync(wt: &Path, target_dir: &Path) -> HeadGateEvalOutput {
    if let Err(reason) = check_worktree_scope_sync(wt) {
        return HeadGateEvalOutput {
            scope_clean: false,
            arch_passed: false,
            engine_tests_passed: false,
            clippy_passed: false,
            golden_eval_passed: false,
            head_bench: None,
            failure_summary: Some(reason),
        };
    }

    let arch_res = run_cargo_in_worktree(
        wt,
        target_dir,
        &["run", "--locked", "--offline", "-p", "xtask", "--", "arch"],
    );
    if let Err(e) = arch_res {
        return HeadGateEvalOutput {
            scope_clean: true,
            arch_passed: false,
            engine_tests_passed: false,
            clippy_passed: false,
            golden_eval_passed: false,
            head_bench: None,
            failure_summary: Some(format!("xtask arch guard failed:\n{}", tail_lines(&e, 15))),
        };
    }

    let engine_res = run_cargo_in_worktree(
        wt,
        target_dir,
        &["test", "--locked", "--offline", "-p", "cordis-agent-engine"],
    );
    if let Err(e) = engine_res {
        return HeadGateEvalOutput {
            scope_clean: true,
            arch_passed: true,
            engine_tests_passed: false,
            clippy_passed: false,
            golden_eval_passed: false,
            head_bench: None,
            failure_summary: Some(format!(
                "engine tests/compile failed:\n{}",
                tail_lines(&e, 30)
            )),
        };
    }

    let clippy_res = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "clippy",
            "--locked",
            "--offline",
            "-p",
            "cordis-agent-engine",
            "-p",
            "cordis-agent-eval",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
    );
    if let Err(e) = clippy_res {
        return HeadGateEvalOutput {
            scope_clean: true,
            arch_passed: true,
            engine_tests_passed: true,
            clippy_passed: false,
            golden_eval_passed: false,
            head_bench: None,
            failure_summary: Some(format!("clippy failed:\n{}", tail_lines(&e, 25))),
        };
    }

    let golden_res = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "run",
            "--locked",
            "--offline",
            "-p",
            "cordis-agent-eval",
            "--",
            "--bench-iters",
            "0",
        ],
    );
    let golden_eval_passed = golden_res.is_ok();

    let hb_res = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "run",
            "--locked",
            "--offline",
            "-p",
            "cordis-agent-eval",
            "--",
            "--head-bench",
            "--json",
        ],
    );
    let head_bench = hb_res
        .as_ref()
        .ok()
        .and_then(|s| serde_json::from_str::<HeadBenchReport>(s.trim()).ok());

    let mut failures = Vec::new();
    if let Err(e) = golden_res {
        failures.push(format!("golden eval failed:\n{}", tail_lines(&e, 12)));
    }
    if let Err(e) = hb_res {
        failures.push(format!("--head-bench failed:\n{}", tail_lines(&e, 12)));
    } else if head_bench.is_none() {
        failures.push("failed parsing HeadBenchReport JSON".to_string());
    }

    HeadGateEvalOutput {
        scope_clean: true,
        arch_passed: true,
        engine_tests_passed: true,
        clippy_passed: true,
        golden_eval_passed,
        head_bench,
        failure_summary: if failures.is_empty() {
            None
        } else {
            Some(failures.join("; "))
        },
    }
}

fn check_head_pareto_improvement(
    base: &HeadBenchReport,
    cand: &HeadBenchReport,
) -> Result<String, String> {
    if !cand.semantic_checks_passed {
        return Err(format!(
            "semantic checks failed: {}",
            cand.failure_reason.as_deref().unwrap_or("unknown")
        ));
    }
    if !cand.long_horizon.task_passed {
        return Err(format!(
            "long_horizon task failed: {}",
            cand.long_horizon
                .failure_reason
                .as_deref()
                .unwrap_or("unknown")
        ));
    }
    if cand.long_horizon.max_turn_tokens > 10_000 {
        return Err(format!(
            "max_turn_tokens {} exceeded 10000",
            cand.long_horizon.max_turn_tokens
        ));
    }
    if cand.long_horizon.prefix_break_turns > base.long_horizon.prefix_break_turns {
        return Err(format!(
            "prefix_break_turns regressed: cand={} > base={}",
            cand.long_horizon.prefix_break_turns, base.long_horizon.prefix_break_turns
        ));
    }
    if cand.long_horizon.cache_hit_rate + 1e-6 < base.long_horizon.cache_hit_rate {
        return Err(format!(
            "cache_hit_rate regressed: cand={:.4} < base={:.4}",
            cand.long_horizon.cache_hit_rate, base.long_horizon.cache_hit_rate
        ));
    }
    if cand.long_horizon.total_uncached_tokens > base.long_horizon.total_uncached_tokens {
        return Err(format!(
            "total_uncached_tokens regressed: cand={} > base={}",
            cand.long_horizon.total_uncached_tokens, base.long_horizon.total_uncached_tokens
        ));
    }
    if cand.projection_p50_us > base.projection_p50_us {
        return Err(format!(
            "projection_p50_us regressed: cand={}us > base={}us",
            cand.projection_p50_us, base.projection_p50_us
        ));
    }

    let cpu_improved = base.projection_p50_us > 0
        && cand.projection_p50_us.saturating_mul(100) <= base.projection_p50_us.saturating_mul(70)
        && cand.estimate_p50_us <= base.estimate_p50_us;
    let kv_improved = cand.long_horizon.prefix_break_turns < base.long_horizon.prefix_break_turns
        && cand.long_horizon.cache_hit_rate > base.long_horizon.cache_hit_rate + 0.01
        && cand.long_horizon.total_uncached_tokens < base.long_horizon.total_uncached_tokens;

    if !cpu_improved && !kv_improved {
        return Err(format!(
            "Pareto threshold not met (need >=30% faster projection_p50_us without estimate regression, OR fewer prefix breaks + >1% higher cache_hit_rate): cand(proj={}us, est={}us, hit={:.2}%, breaks={}) vs base(proj={}us, est={}us, hit={:.2}%, breaks={})",
            cand.projection_p50_us,
            cand.estimate_p50_us,
            cand.long_horizon.cache_hit_rate * 100.0,
            cand.long_horizon.prefix_break_turns,
            base.projection_p50_us,
            base.estimate_p50_us,
            base.long_horizon.cache_hit_rate * 100.0,
            base.long_horizon.prefix_break_turns,
        ));
    }

    Ok(format!(
        "proj_p50 {}us -> {}us, est_p50 {}us -> {}us, kv_hit {:.1}% -> {:.1}%, breaks {} -> {}, uncached {} -> {}",
        base.projection_p50_us,
        cand.projection_p50_us,
        base.estimate_p50_us,
        cand.estimate_p50_us,
        base.long_horizon.cache_hit_rate * 100.0,
        cand.long_horizon.cache_hit_rate * 100.0,
        base.long_horizon.prefix_break_turns,
        cand.long_horizon.prefix_break_turns,
        base.long_horizon.total_uncached_tokens,
        cand.long_horizon.total_uncached_tokens,
    ))
}

/// Live Second-Order Meta-RSI starting directly from clean `HEAD` (zero synthetic regressions)
/// under 5-gate Pareto governance, retaining the verified winning patch on a local git branch.
pub async fn run_meta_rsi_head_live(cfg: LiveRsiConfig) -> Result<HeadMetaRsiReport, String> {
    let api_key_ref = resolve_live_api_key_ref()?;
    let started = Instant::now();
    let repo_root = run_blocking_io(CancelToken::new(), |_| find_repo_root_sync())
        .await
        .map_err(|e| format!("repo root blocking error: {e}"))??;
    let rr_sha = repo_root.clone();
    let base_commit = run_blocking_io(CancelToken::new(), move |_| git_head_sha_sync(&rr_sha))
        .await
        .map_err(|e| format!("head sha blocking error: {e}"))??;

    let rr_wt = repo_root.clone();
    let (wt, branch) = run_blocking_io(CancelToken::new(), move |_| {
        create_clean_head_worktree_sync(&rr_wt)
    })
    .await
    .map_err(|e| format!("clean worktree blocking error: {e}"))??;

    let res =
        run_meta_rsi_head_live_in_wt(&cfg, api_key_ref, &base_commit, &wt, &branch, started).await;

    let rr_c = repo_root.clone();
    let wt_c = wt.clone();
    let branch_c = branch.clone();
    let delete_branch = !res.as_ref().map(|r| r.passed).unwrap_or(false);
    let _ = run_blocking_io(CancelToken::new(), move |_| {
        cleanup_worktree_sync(&rr_c, &wt_c);
        if delete_branch {
            delete_branch_sync(&rr_c, &branch_c);
        }
    })
    .await;

    res
}

async fn run_meta_rsi_head_live_in_wt(
    cfg: &LiveRsiConfig,
    api_key_ref: &str,
    base_commit: &str,
    wt: &Path,
    branch: &str,
    started: Instant,
) -> Result<HeadMetaRsiReport, String> {
    let target_dir = meta_target_dir();
    let wt_b = wt.to_path_buf();
    let td_b = target_dir.clone();
    let base_bench = run_blocking_io(CancelToken::new(), move |_| {
        let raw = run_cargo_in_worktree(
            &wt_b,
            &td_b,
            &[
                "run",
                "--locked",
                "--offline",
                "-p",
                "cordis-agent-eval",
                "--",
                "--head-bench",
                "--json",
            ],
        )?;
        serde_json::from_str::<HeadBenchReport>(raw.trim())
            .map_err(|e| format!("parse baseline HeadBenchReport: {e}"))
    })
    .await
    .map_err(|e| format!("head baseline blocking error: {e}"))??;

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::new()),
        json!({
            "providers": { "live": { "api": "openai-completions", "base_url": cfg.base_url, "api_key": api_key_ref } },
            "models": { "proposer": { "id": cfg.model, "provider": "live", "context_window": 128000, "max_tokens": 4096 } },
            "default_model": "proposer"
        }),
    )
    .await
    .map_err(|e| format!("mount live provider: {e}"))?;
    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({
            "workspace_root": wt.to_string_lossy(),
            "enable_shell": true,
            "shell_env_allowlist": [
                "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR",
                "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
                "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "CARGO_HOME", "RUSTC", "CARGO", "RUSTFLAGS",
                "CARGO_TARGET_DIR", "LOCALAPPDATA"
            ]
        }),
    )
    .await
    .map_err(|e| format!("mount live tools: {e}"))?;
    app.plugin(
        Arc::new(SessionApprovalPlugin::new(Arc::new(
            SessionApprovalService::new(),
        ))),
        json!({}),
    )
    .await
    .map_err(|e| format!("mount live approval: {e}"))?;

    let sys = "You are an autonomous Rust runtime performance engineer optimizing clean `cordis-agent` HEAD (zero synthetic regressions).\n\
        Rules:\n\
        1. Only modify files under `crates/engine/src/` (never edit `crates/eval/`, tests, `Cargo.toml`, or `xtask/`).\n\
        2. Read `crates/engine/src/policy/context.rs` lines 240-760 (`DefaultContextPolicy`, `project_messages`, `estimate_context_tokens`, `estimate_text_tokens`, `message_byte_len`, `fold_tool_result`) to diagnose real hot-path CPU allocations, repeated JSON serialization, and redundant scans/clones.\n\
        3. Prefer simple, stateless, zero-allocation hot-path optimizations (e.g., ASCII fast paths, zero-alloc JSON value traversal, avoiding redundant scans/clones/allocations) over complex stateful caches or global locks.\n\
        4. Keep ALL semantic invariants intact: exact ASCII/CJK/image token calibration, exact `[pruned old tool_result ...]` formatting, `pruned_until` hysteresis watermark, `compaction_level` escalation, and zero `std::fs` / `Command::output()` / `.spawn()` inside `async fn`.\n\
        5. Make clean incremental edits and verify via `shell` with `CARGO_TARGET_DIR` set to the pre-warmed target dir using `cargo test --locked --offline -p cordis-agent-engine` and `cargo clippy --locked --offline -p cordis-agent-engine --all-targets -- -D warnings` before finishing.";

    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({ "default_model": "proposer", "approval_mode": "allow_all", "default_system_prompt": sys }),
    )
    .await
    .map_err(|e| format!("mount live engine: {e}"))?;

    let engine = EngineService::of(&app.root).map_err(|e| format!("resolve engine@1: {e}"))?;
    let session_id = "meta-rsi-head";
    let mut rounds = Vec::new();
    let mut promoted = false;
    let mut final_bench = base_bench.clone();
    let mut winning_branch = None;
    let mut winning_commit = None;
    let mut diff_stat = None;

    let est_pct = if base_bench.projection_p50_us > 0 {
        (base_bench.estimate_p50_us as f64 / base_bench.projection_p50_us as f64) * 100.0
    } else {
        0.0
    };
    let mut feedback = format!(
        "Clean HEAD baseline (`{base_commit}`):\n\
         - `projection_p50_us`: {} us\n\
         - `estimate_p50_us`: {} us (~{est_pct:.0}% of `projection_p50_us`)\n\
         - `fixture_tokens`: {}\n\
         - `long_horizon`: task_passed={}, turns={}, cache_hit_rate={:.2}%, prefix_break_turns={}, total_uncached_tokens={}\n\
         Pre-warmed CARGO_TARGET_DIR: `{}`\n\
         Goal: optimize `crates/engine/src/` so `projection_p50_us` drops by >=30% (with `estimate_p50_us` <= baseline and zero KV-cache regression) OR `long_horizon` improves Pareto cleanly, while passing all 5 gates (`scope`, `xtask arch`, full `cordis-agent-engine` tests, `clippy -D warnings`, golden eval 6/6, and `--head-bench` semantic checks).",
        base_bench.projection_p50_us,
        base_bench.estimate_p50_us,
        base_bench.fixture_tokens,
        base_bench.long_horizon.task_passed,
        base_bench.long_horizon.turns,
        base_bench.long_horizon.cache_hit_rate * 100.0,
        base_bench.long_horizon.prefix_break_turns,
        base_bench.long_horizon.total_uncached_tokens,
        target_dir.display(),
    );

    for round in 1..=cfg.max_rounds.max(1) {
        let mut req = RunRequest::user_text(session_id, feedback.clone());
        req.budget = Some(TurnBudget {
            max_turns: 26,
            max_tool_calls: 36,
            max_wall_time_ms: Some(240_000),
        });
        let res = engine.run(req, None).await;
        let (turns, tool_calls, in_tok, out_tok, cache_tok) = match res {
            Ok(r) => (
                r.turns,
                r.tool_calls,
                r.usage.input,
                r.usage.output,
                r.usage.cache_read,
            ),
            Err(_) => (0, 0, 0, 0, 0),
        };
        let llm_hit = if in_tok + cache_tok == 0 {
            0.0
        } else {
            cache_tok as f64 / (in_tok + cache_tok) as f64
        };

        let wt_g = wt.to_path_buf();
        let td_g = target_dir.clone();
        let g = run_blocking_io(CancelToken::new(), move |_| {
            evaluate_head_worktree_gates_sync(&wt_g, &td_g)
        })
        .await
        .map_err(|e| format!("head gate blocking error: {e}"))?;

        let pareto_res = g
            .head_bench
            .as_ref()
            .ok_or_else(|| {
                g.failure_summary
                    .clone()
                    .unwrap_or_else(|| "missing head_bench".to_string())
            })
            .and_then(|hb| check_head_pareto_improvement(&base_bench, hb));

        let ok = g.scope_clean
            && g.arch_passed
            && g.engine_tests_passed
            && g.clippy_passed
            && g.golden_eval_passed
            && pareto_res.is_ok();

        let reason = if ok {
            pareto_res.as_ref().unwrap().clone()
        } else {
            g.failure_summary
                .clone()
                .or_else(|| pareto_res.as_ref().err().cloned())
                .unwrap_or_else(|| "gate failed".to_string())
        };

        rounds.push(HeadMetaRsiRoundSummary {
            round,
            round_id: format!("head-live-r{round}"),
            agent_turns: turns,
            agent_tool_calls: tool_calls,
            input_tokens: in_tok,
            output_tokens: out_tok,
            cache_read_tokens: cache_tok,
            llm_cache_hit_rate: llm_hit,
            scope_clean: g.scope_clean,
            arch_passed: g.arch_passed,
            engine_tests_passed: g.engine_tests_passed,
            clippy_passed: g.clippy_passed,
            golden_eval_passed: g.golden_eval_passed,
            head_bench: g.head_bench.clone(),
            pareto_improved: pareto_res.is_ok(),
            decision: if ok {
                "promoted".to_string()
            } else {
                "rejected_at_gate".to_string()
            },
            reason: reason.clone(),
        });

        if ok {
            if let Some(hb) = g.head_bench {
                final_bench = hb;
            }
            let wt_c = wt.to_path_buf();
            let reason_c = reason.clone();
            let (sha, stat) = run_blocking_io(CancelToken::new(), move |_| {
                commit_winning_worktree_sync(&wt_c, &reason_c)
            })
            .await
            .map_err(|e| format!("commit winning blocking error: {e}"))??;
            winning_branch = Some(branch.to_string());
            winning_commit = Some(sha);
            diff_stat = Some(stat);
            promoted = true;
            break;
        }

        feedback = format!(
            "Round {round} rejected by 5-gate Pareto controller: {reason}\n\
             Inspect and refine your optimization under `crates/engine/src/` and re-verify."
        );
    }

    app.close().await;
    Ok(HeadMetaRsiReport {
        passed: promoted,
        mode: format!("head_live_{}", cfg.model),
        base_commit: base_commit.to_string(),
        baseline: base_bench,
        final_bench,
        winning_branch,
        winning_commit,
        diff_stat,
        rounds,
        total_elapsed_ms: started.elapsed().as_millis() as u64,
    })
}
