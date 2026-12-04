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
use cordis_agent_engine::{
    ContextPolicyConfig, DefaultContextPolicy, EnginePlugin, EngineService, RunRequest, RunStatus,
    SessionApprovalPlugin, SessionApprovalService, TurnBudget,
};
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
