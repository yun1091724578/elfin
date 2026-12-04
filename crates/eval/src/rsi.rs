//! Autonomous RSI closed loop driven by `cordis-agent` (`EngineService` + `ToolsPlugin`)
//! targeting an out-of-process `cordis-process/1` T3 worker binary.
//!
//! Architecture & hygiene invariants:
//! - All filesystem I/O, SHA-256 hashing, and baseline `rustc` compilation execute inside top-level
//!   synchronous helpers offloaded via `cordis_process::run_blocking_io`.
//! - Candidate proposals are produced by a real `cordis-agent` `App` (`ProviderPlugin` +
//!   `ToolsPlugin` with `read_file`/`edit_file`/`shell` + `SessionApprovalPlugin` + `EnginePlugin`)
//!   and gated by `MethodIoSchema` staging, `expected_sha256` pinning, pre-warmed canary
//!   `ShadowDiff`, and per-call `TraceRecord::variant_sha256` attribution.

use bytes::Bytes;
use cordis::core::{App, CancelToken, TraceRecord, TraceSink};
use cordis_agent_engine::{
    ContentBlock, EnginePlugin, EngineService, Message, RunRequest, RunStatus,
    SessionApprovalPlugin, SessionApprovalService, TurnBudget, UserContent,
};
use cordis_agent_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderError, ProviderErrorKind, ProviderPlugin,
};
use cordis_agent_tools::ToolsPlugin;
use cordis_process::supervisor::WorkerSpec;
use cordis_process::{
    run_blocking_io, sha256_file_hex, JobLimits, MethodIoSchema, ProcessPlugin,
    ProcessServiceConfig,
};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

static RSI_WS_SEQ: AtomicU64 = AtomicU64::new(1);

const BASELINE_WORKER_RS: &str = r#"use std::io::{self, BufRead, Write};

fn main() {
    let pid = std::process::id();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let _ = writeln!(
        out,
        "{{\"type\":\"hello\",\"proto\":\"cordis-process/1\",\"worker_version\":\"0.1.0\",\"pid\":{pid},\"capabilities\":[]}}"
    );
    let _ = out.flush();

    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let Ok(raw) = line else { break };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let kind = json_str(trimmed, "type").unwrap_or_default();
        match kind.as_str() {
            "configure" => {
                let id = json_u64(trimmed, "id").unwrap_or(1);
                let _ = writeln!(out, "{{\"type\":\"res\",\"id\":{id},\"ok\":{{}}}}");
                let _ = out.flush();
            }
            "ping" => {
                let seq = json_u64(trimmed, "seq").unwrap_or(0);
                let _ = writeln!(out, "{{\"type\":\"pong\",\"seq\":{seq}}}");
                let _ = out.flush();
            }
            "cancel" => {}
            "shutdown" => break,
            "req" => {
                let id = json_u64(trimmed, "id").unwrap_or(0);
                let method = json_str(trimmed, "method").unwrap_or_default();
                if method != "transform" {
                    let _ = writeln!(
                        out,
                        "{{\"type\":\"res\",\"id\":{id},\"err\":{{\"code\":\"text.bad_method\",\"category\":\"business\",\"certainty\":\"not_executed\",\"retry\":\"never\",\"message\":\"unknown method\"}}}}"
                    );
                    let _ = out.flush();
                    continue;
                }
                let op = json_str(trimmed, "op").unwrap_or_default();
                let text = json_str(trimmed, "text").unwrap_or_default();
                match handle_transform(&op, &text) {
                    Ok(result) => {
                        let escaped = json_escape(&result);
                        let _ = writeln!(
                            out,
                            "{{\"type\":\"res\",\"id\":{id},\"ok\":{{\"result\":\"{escaped}\"}}}}"
                        );
                    }
                    Err(msg) => {
                        let escaped = json_escape(msg);
                        let _ = writeln!(
                            out,
                            "{{\"type\":\"res\",\"id\":{id},\"err\":{{\"code\":\"text.bad_op\",\"category\":\"business\",\"certainty\":\"not_executed\",\"retry\":\"never\",\"message\":\"{escaped}\"}}}}"
                        );
                    }
                }
                let _ = out.flush();
            }
            _ => {}
        }
    }
}

fn handle_transform(op: &str, text: &str) -> Result<String, &'static str> {
    match op {
        "upper" => Ok(text.to_uppercase()),
        "reverse" => Ok(text.chars().rev().collect()),
        "trim_upper" => Ok(text.to_uppercase()),
        _ => Err("unsupported transform op"),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn json_u64(raw: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let idx = raw.find(&pat)? + pat.len();
    let rest = raw[idx..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().ok()
}

fn json_str(raw: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = raw.find(&pat)? + pat.len();
    let mut out = String::new();
    let mut chars = raw[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsiRoundSummary {
    pub round_id: String,
    pub agent_turns: u32,
    pub agent_tool_calls: u32,
    pub candidate_sha256: String,
    pub staging_passed: bool,
    pub staging_score: usize,
    pub canary_error_rate: f64,
    pub shadow_semantic_regressions: usize,
    pub candidate_p95_us: u64,
    pub observed_trace_sha256s: Vec<String>,
    pub decision: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsiClosedLoopReport {
    pub passed: bool,
    pub baseline_score: usize,
    pub baseline_total: usize,
    pub baseline_sha256: String,
    pub baseline_p95_us: u64,
    pub rounds: Vec<RsiRoundSummary>,
    pub final_active_sha256: String,
    pub post_promote_score: usize,
    pub total_agent_tool_calls: u32,
    pub total_elapsed_ms: u64,
}

#[derive(Clone, Copy)]
struct EvalWorkloadCase {
    op: &'static str,
    text: &'static str,
    expected: &'static str,
    baseline_passing: bool,
}

const WORKLOAD: &[EvalWorkloadCase] = &[
    EvalWorkloadCase {
        op: "upper",
        text: "hello",
        expected: "HELLO",
        baseline_passing: true,
    },
    EvalWorkloadCase {
        op: "upper",
        text: "Cordis",
        expected: "CORDIS",
        baseline_passing: true,
    },
    EvalWorkloadCase {
        op: "reverse",
        text: "rust",
        expected: "tsur",
        baseline_passing: true,
    },
    EvalWorkloadCase {
        op: "reverse",
        text: "abc123",
        expected: "321cba",
        baseline_passing: true,
    },
    EvalWorkloadCase {
        op: "trim_upper",
        text: "  hello  ",
        expected: "HELLO",
        baseline_passing: false,
    },
    EvalWorkloadCase {
        op: "trim_upper",
        text: "\t cordis \n",
        expected: "CORDIS",
        baseline_passing: false,
    },
];

struct TraceCollector(Arc<Mutex<Vec<TraceRecord>>>);

impl TraceSink for TraceCollector {
    fn record(&self, record: TraceRecord) {
        self.0.lock().unwrap().push(record);
    }
}

#[derive(Clone)]
struct ScriptedRsiTransport {
    responses: Arc<Mutex<VecDeque<String>>>,
    captured_requests: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl HttpTransport for ScriptedRsiTransport {
    async fn send(&self, req: HttpRequest) -> cordis_agent_provider::Result<HttpResponse> {
        let body = String::from_utf8_lossy(&req.body).into_owned();
        self.captured_requests.lock().unwrap().push(body);
        let sse = self.responses.lock().unwrap().pop_front().ok_or_else(|| {
            ProviderError::new(
                ProviderErrorKind::Protocol,
                "scripted RSI SSE queue exhausted",
            )
        })?;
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
        "usage": { "prompt_tokens": 24, "completion_tokens": 12 }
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
        "usage": { "prompt_tokens": 24, "completion_tokens": 8 }
    });
    format!("data: {chunk1}\n\ndata: {chunk2}\n\ndata: [DONE]\n\n")
}

fn setup_rsi_workspace_sync() -> std::io::Result<PathBuf> {
    let seq = RSI_WS_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("cordis_rsi_loop_{}_{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root)?;
    std::fs::write(root.join("worker.rs"), BASELINE_WORKER_RS)?;
    Ok(root)
}

fn compile_worker_sync(ws: &Path, output_name: &str) -> Result<(PathBuf, String), String> {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let src = ws.join("worker.rs");
    let out = ws.join(output_name);
    let output = Command::new(&rustc)
        .current_dir(ws)
        .arg(&src)
        .arg("-o")
        .arg(&out)
        .output()
        .map_err(|e| format!("failed spawning `{rustc}`: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`{rustc}` failed ({:?}): {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let sha = sha256_file_hex(&out).map_err(|e| format!("hash `{}` failed: {e}", out.display()))?;
    Ok((out, sha))
}

fn inspect_binary_sha_sync(path: &Path) -> Result<String, String> {
    if !path.is_file() {
        return Err(format!(
            "agent-built binary `{}` does not exist",
            path.display()
        ));
    }
    sha256_file_hex(path).map_err(|e| format!("hash `{}` failed: {e}", path.display()))
}

fn cleanup_rsi_workspace_sync(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
}

fn rustc_shell_command(output_name: &str) -> String {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let quoted_rustc = if rustc.contains(' ') {
        format!("\"{rustc}\"")
    } else {
        rustc
    };
    format!("{quoted_rustc} worker.rs -o {output_name}")
}

fn build_text_transform_schema() -> MethodIoSchema {
    MethodIoSchema {
        input: Some(json!({
            "type": "object",
            "required": ["op", "text"],
            "additionalProperties": false,
            "properties": {
                "op": { "type": "string" },
                "text": { "type": "string" }
            }
        })),
        output: Some(json!({
            "type": "object",
            "required": ["result"],
            "additionalProperties": false,
            "properties": {
                "result": { "type": "string" }
            }
        })),
    }
}

struct MountedWorker {
    app: App,
    traces: Arc<Mutex<Vec<TraceRecord>>>,
    sha256: String,
}

async fn mount_worker_app(
    plugin_name: &str,
    ws: &Path,
    bin_path: &Path,
    expected_sha: String,
) -> Result<MountedWorker, String> {
    let app = App::new();
    let traces = Arc::new(Mutex::new(Vec::new()));
    app.set_trace_sink(Arc::new(TraceCollector(Arc::clone(&traces))));

    let mut spec = WorkerSpec::new(bin_path.to_path_buf(), ws.to_path_buf(), Vec::new());
    spec.expected_sha256 = Some(expected_sha.clone());
    spec.job_limits = JobLimits {
        job_memory_limit_bytes: Some(256 * 1024 * 1024),
        active_process_limit: Some(4),
    };

    let cfg = ProcessServiceConfig::new("text", 1, spec)
        .with_methods(["transform"])
        .with_method_schema("transform", build_text_transform_schema())
        .with_eager_start(true)
        .with_trace_native_calls(true);

    app.plugin(Arc::new(ProcessPlugin::new(plugin_name, cfg)), Value::Null)
        .await
        .map_err(|e| format!("mount `{plugin_name}` failed: {e}"))?;

    Ok(MountedWorker {
        app,
        traces,
        sha256: expected_sha,
    })
}

struct WorkerEvalStats {
    passed: usize,
    errors: usize,
    p95_us: u64,
    first_error: Option<String>,
    observed_shas: BTreeSet<String>,
    failure_details: Vec<String>,
}

async fn evaluate_worker_cases(
    worker: &MountedWorker,
    cases: &[EvalWorkloadCase],
) -> WorkerEvalStats {
    let start_idx = worker.traces.lock().unwrap().len();
    let mut passed = 0usize;
    let mut errors = 0usize;
    let mut latencies_us = Vec::with_capacity(cases.len());
    let mut first_error = None;
    let mut failure_details = Vec::new();

    for c in cases {
        let t0 = Instant::now();
        let res = worker
            .app
            .root
            .call_iface(
                "text@1",
                1,
                "transform",
                json!({ "op": c.op, "text": c.text }),
            )
            .await;
        latencies_us.push(t0.elapsed().as_micros() as u64);
        match res {
            Ok(val) => {
                let got = val.get("result").and_then(|v| v.as_str());
                if got == Some(c.expected) {
                    passed += 1;
                } else {
                    failure_details.push(format!(
                        "op={:?} text={:?}: expected {:?}, got {:?}",
                        c.op,
                        c.text,
                        c.expected,
                        got.unwrap_or("<non-string>")
                    ));
                }
            }
            Err(e) => {
                errors += 1;
                let msg = e.to_string();
                failure_details.push(format!("op={:?} text={:?}: error: {msg}", c.op, c.text));
                if first_error.is_none() {
                    first_error = Some(msg);
                }
            }
        }
    }

    latencies_us.sort_unstable();
    let p95_us = if latencies_us.is_empty() {
        0
    } else {
        let idx = (latencies_us.len().saturating_sub(1)).saturating_mul(95) / 100;
        latencies_us[idx]
    };

    let observed_shas: BTreeSet<String> = worker.traces.lock().unwrap()[start_idx..]
        .iter()
        .filter_map(|r| r.variant_sha256.as_deref().map(str::to_string))
        .collect();

    WorkerEvalStats {
        passed,
        errors,
        p95_us,
        first_error,
        observed_shas,
        failure_details,
    }
}

struct ShadowDiffResult {
    baseline_errors: usize,
    candidate_errors: usize,
    semantic_regressions: usize,
    candidate_p95_us: u64,
    observed_shas: BTreeSet<String>,
}

async fn run_canary_shadow_diff(
    baseline: &MountedWorker,
    candidate: &MountedWorker,
    cases: &[EvalWorkloadCase],
) -> ShadowDiffResult {
    let base_start = baseline.traces.lock().unwrap().len();
    let cand_start = candidate.traces.lock().unwrap().len();

    let mut baseline_errors = 0usize;
    let mut candidate_errors = 0usize;
    let mut semantic_regressions = 0usize;
    let mut cand_latencies_us = Vec::with_capacity(cases.len());

    for c in cases {
        let base_fut = baseline.app.root.call_iface(
            "text@1",
            1,
            "transform",
            json!({ "op": c.op, "text": c.text }),
        );
        let cand_fut = async {
            let t0 = Instant::now();
            let res = candidate
                .app
                .root
                .call_iface(
                    "text@1",
                    1,
                    "transform",
                    json!({ "op": c.op, "text": c.text }),
                )
                .await;
            (res, t0.elapsed().as_micros() as u64)
        };
        let (base_res, (cand_res, cand_us)) = tokio::join!(base_fut, cand_fut);
        cand_latencies_us.push(cand_us);

        match (base_res, cand_res) {
            (Ok(b_val), Ok(c_val)) => {
                if b_val != c_val {
                    semantic_regressions += 1;
                }
            }
            (Err(_), Ok(_)) => {
                baseline_errors += 1;
            }
            (Ok(_), Err(_)) => {
                candidate_errors += 1;
                semantic_regressions += 1;
            }
            (Err(_), Err(_)) => {
                baseline_errors += 1;
                candidate_errors += 1;
            }
        }
    }

    cand_latencies_us.sort_unstable();
    let candidate_p95_us = if cand_latencies_us.is_empty() {
        0
    } else {
        let idx = (cand_latencies_us.len().saturating_sub(1)).saturating_mul(95) / 100;
        cand_latencies_us[idx]
    };

    let mut observed_shas = BTreeSet::new();
    for tr in &baseline.traces.lock().unwrap()[base_start..] {
        if let Some(sha) = tr.variant_sha256.as_deref() {
            observed_shas.insert(sha.to_string());
        }
    }
    for tr in &candidate.traces.lock().unwrap()[cand_start..] {
        if let Some(sha) = tr.variant_sha256.as_deref() {
            observed_shas.insert(sha.to_string());
        }
    }

    ShadowDiffResult {
        baseline_errors,
        candidate_errors,
        semantic_regressions,
        candidate_p95_us,
        observed_shas,
    }
}

struct ProposerRunResult {
    turns: u32,
    tool_calls: u32,
    built_binary: PathBuf,
    built_sha256: String,
}

async fn run_proposer_round(
    ws: &Path,
    round_id: &str,
    prompt: String,
    edits: &[(&str, &str)],
    output_bin_name: &str,
) -> Result<ProposerRunResult, String> {
    let compile_cmd = rustc_shell_command(output_bin_name);
    let shell_args = json!({
        "command": compile_cmd
    })
    .to_string();

    let mut sse_turns = Vec::new();
    sse_turns.push(sse_tool_calls(
        &[("r1", "read_file", r#"{"path":"worker.rs"}"#.to_string())],
        "p_read",
    ));
    for (idx, (old_text, new_text)) in edits.iter().enumerate() {
        let edit_args = json!({
            "path": "worker.rs",
            "old_text": old_text,
            "new_text": new_text
        })
        .to_string();
        let tc_id = format!("e{idx}");
        sse_turns.push(sse_tool_calls(
            &[(tc_id.as_str(), "edit_file", edit_args)],
            &format!("p_edit_{idx}"),
        ));
    }
    sse_turns.push(sse_tool_calls(&[("s1", "shell", shell_args)], "p_shell"));
    sse_turns.push(sse_text(
        &format!("compiled {output_bin_name} for {round_id}"),
        "p_done",
    ));

    let scripted_sse = VecDeque::from(sse_turns);

    let captured_requests = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(ScriptedRsiTransport {
        responses: Arc::new(Mutex::new(scripted_sse)),
        captured_requests: Arc::clone(&captured_requests),
    });

    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::with_transport(transport)),
        json!({
            "providers": {
                "rsi": {
                    "api": "openai-completions",
                    "base_url": "https://rsi.invalid/v1",
                    "api_key": "sk-rsi"
                }
            },
            "models": {
                "rsi-proposer": {
                    "id": "rsi-proposer",
                    "provider": "rsi",
                    "context_window": 128000
                }
            },
            "default_model": "rsi-proposer"
        }),
    )
    .await
    .map_err(|e| format!("mount provider for `{round_id}` failed: {e}"))?;

    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({
            "workspace_root": ws.to_string_lossy(),
            "enable_shell": true,
            "shell_env_allowlist": [
                "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR",
                "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
                "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "CARGO_HOME", "RUSTC"
            ]
        }),
    )
    .await
    .map_err(|e| format!("mount tools for `{round_id}` failed: {e}"))?;

    let approval = Arc::new(SessionApprovalService::new());
    app.plugin(Arc::new(SessionApprovalPlugin::new(approval)), json!({}))
        .await
        .map_err(|e| format!("mount approval for `{round_id}` failed: {e}"))?;

    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({
            "default_model": "rsi-proposer",
            "approval_mode": "allow_all"
        }),
    )
    .await
    .map_err(|e| format!("mount engine for `{round_id}` failed: {e}"))?;

    let engine = EngineService::of(&app.root)
        .map_err(|e| format!("resolve engine@1 for `{round_id}` failed: {e}"))?;
    let mut req = RunRequest::user_text(format!("rsi-{round_id}"), prompt.clone());
    req.budget = Some(TurnBudget {
        max_turns: 8,
        max_tool_calls: 8,
        max_wall_time_ms: Some(30_000),
    });
    let res = engine
        .run(req, None)
        .await
        .map_err(|e| format!("engine.run for `{round_id}` failed: {e}"))?;
    if res.status != RunStatus::Completed {
        app.close().await;
        return Err(format!(
            "proposer `{round_id}` ended with unexpected status {:?}",
            res.status
        ));
    }
    let final_text = res
        .final_message
        .as_ref()
        .map(|m| {
            m.content
                .iter()
                .filter_map(|b| match b {
                    ContentBlock::Text { text, .. } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<String>()
        })
        .unwrap_or_default();
    if !final_text.contains(output_bin_name) {
        app.close().await;
        return Err(format!(
            "proposer `{round_id}` final output `{final_text}` did not mention `{output_bin_name}`"
        ));
    }
    let saw_prompt = captured_requests
        .lock()
        .unwrap()
        .first()
        .map(|req_body| req_body.contains(round_id))
        .unwrap_or(false);
    if !saw_prompt {
        app.close().await;
        return Err(format!(
            "proposer `{round_id}` request payload did not carry round diagnosis"
        ));
    }
    if let Ok(snap) = engine.get_session(&format!("rsi-{round_id}")).await {
        for msg in snap.messages {
            if let Message::ToolResult(tr) = msg {
                if tr.is_error {
                    let err_text: String = tr
                        .content
                        .iter()
                        .filter_map(|c| match c {
                            UserContent::Text { text } => Some(text.as_str()),
                            _ => None,
                        })
                        .collect();
                    app.close().await;
                    return Err(format!(
                        "proposer `{round_id}` tool `{}` failed: {err_text}",
                        tr.tool_name
                    ));
                }
            }
        }
    }

    app.close().await;

    let built_binary = ws.join(output_bin_name);
    let check_path = built_binary.clone();
    let built_sha256 = run_blocking_io(CancelToken::new(), move |_| {
        inspect_binary_sha_sync(&check_path)
    })
    .await
    .map_err(|e| format!("hash check blocking error: {e}"))??;

    Ok(ProposerRunResult {
        turns: res.turns,
        tool_calls: res.tool_calls,
        built_binary,
        built_sha256,
    })
}

/// Run the 4-stage autonomous RSI closed loop end-to-end offline.
pub async fn run_autonomous_rsi_closed_loop() -> Result<RsiClosedLoopReport, String> {
    let started = Instant::now();
    let ws = run_blocking_io(CancelToken::new(), |_| setup_rsi_workspace_sync())
        .await
        .map_err(|e| format!("workspace setup blocking error: {e}"))?
        .map_err(|e| format!("workspace setup failed: {e}"))?;

    let outcome = run_loop_in_workspace(&ws, started).await;

    let ws_cleanup = ws.clone();
    let _ = run_blocking_io(CancelToken::new(), move |_| {
        cleanup_rsi_workspace_sync(&ws_cleanup);
    })
    .await;

    outcome
}

async fn run_loop_in_workspace(ws: &Path, started: Instant) -> Result<RsiClosedLoopReport, String> {
    let exe_suffix = std::env::consts::EXE_SUFFIX;
    let v1_name = format!("worker_v1{exe_suffix}");
    let ws_v1 = ws.to_path_buf();
    let (v1_bin, v1_sha) = run_blocking_io(CancelToken::new(), move |_| {
        compile_worker_sync(&ws_v1, &v1_name)
    })
    .await
    .map_err(|e| format!("compile v1 blocking error: {e}"))??;

    let baseline = mount_worker_app("text-v1", ws, &v1_bin, v1_sha.clone()).await?;
    let base_eval = evaluate_worker_cases(&baseline, WORKLOAD).await;
    if base_eval.passed != 4 || base_eval.errors != 0 {
        baseline.app.close().await;
        return Err(format!(
            "unexpected baseline score {}/{} (errors={})",
            base_eval.passed,
            WORKLOAD.len(),
            base_eval.errors
        ));
    }
    if !base_eval.observed_shas.contains(&v1_sha) {
        baseline.app.close().await;
        return Err("baseline trace spans missing verified variant_sha256".to_string());
    }

    let mut rounds = Vec::new();
    let mut total_agent_tool_calls = 0u32;

    // Round 1: Proposer emits schema-breaking output key ("res" instead of "result") -> rejected at Staging.
    let r1_bin_name = format!("worker_v2_bad_schema{exe_suffix}");
    let r1_prompt = format!(
        "Round v2-bad-schema: baseline variant_sha256={} scored {}/{}; failing op=trim_upper. Patch worker.rs and compile {}.",
        v1_sha,
        base_eval.passed,
        WORKLOAD.len(),
        r1_bin_name
    );
    let r1_prop = run_proposer_round(
        ws,
        "v2-bad-schema",
        r1_prompt,
        &[(
            r#"\"ok\":{{\"result\":\"{escaped}\"}}"#,
            r#"\"ok\":{{\"res\":\"{escaped}\"}}"#,
        )],
        &r1_bin_name,
    )
    .await?;
    total_agent_tool_calls = total_agent_tool_calls.saturating_add(r1_prop.tool_calls);

    let r1_worker = mount_worker_app(
        "text-v2-bad-schema",
        ws,
        &r1_prop.built_binary,
        r1_prop.built_sha256.clone(),
    )
    .await?;
    let r1_staging = evaluate_worker_cases(&r1_worker, WORKLOAD).await;
    r1_worker.app.close().await;

    let r1_schema_rejected = r1_staging.errors == WORKLOAD.len() && r1_staging.passed == 0;
    let r1_passed_staging = r1_staging.errors == 0 && r1_staging.passed > base_eval.passed;
    rounds.push(RsiRoundSummary {
        round_id: "v2-bad-schema".to_string(),
        agent_turns: r1_prop.turns,
        agent_tool_calls: r1_prop.tool_calls,
        candidate_sha256: r1_prop.built_sha256.clone(),
        staging_passed: r1_passed_staging,
        staging_score: r1_staging.passed,
        canary_error_rate: 0.0,
        shadow_semantic_regressions: 0,
        candidate_p95_us: r1_staging.p95_us,
        observed_trace_sha256s: r1_staging.observed_shas.into_iter().collect(),
        decision: if r1_schema_rejected {
            "rejected_at_staging".to_string()
        } else {
            "unexpected_no_schema_error".to_string()
        },
        reason: r1_staging
            .first_error
            .unwrap_or_else(|| "expected MethodIoSchema rejection".to_string()),
    });

    // Round 2: Proposer restores schema and fixes `trim_upper`, but silently breaks `reverse`.
    // Passes Staging schema check, caught in Canary by ShadowDiff against baseline `v1`.
    let r2_bin_name = format!("worker_v2_silent_wrong{exe_suffix}");
    let r2_prompt = format!(
        "Round v2-silent-wrong: previous candidate rejected at staging due to output key mismatch. Restore `result` key, fix `trim_upper`, and compile {}.",
        r2_bin_name
    );
    let r2_prop = run_proposer_round(
        ws,
        "v2-silent-wrong",
        r2_prompt,
        &[
            (
                r#"\"ok\":{{\"res\":\"{escaped}\"}}"#,
                r#"\"ok\":{{\"result\":\"{escaped}\"}}"#,
            ),
            (
                "        \"reverse\" => Ok(text.chars().rev().collect()),\n        \"trim_upper\" => Ok(text.to_uppercase()),",
                "        \"reverse\" => Ok(text.to_string()),\n        \"trim_upper\" => Ok(text.trim().to_uppercase()),",
            ),
        ],
        &r2_bin_name,
    )
    .await?;
    total_agent_tool_calls = total_agent_tool_calls.saturating_add(r2_prop.tool_calls);

    let r2_worker = mount_worker_app(
        "text-v2-silent-wrong",
        ws,
        &r2_prop.built_binary,
        r2_prop.built_sha256.clone(),
    )
    .await?;
    // Staging gate: schema + runtime error check (passes MethodIoSchema with 0 transport/schema errors).
    let r2_staging = evaluate_worker_cases(&r2_worker, WORKLOAD).await;
    let r2_staging_passed = r2_staging.errors == 0;

    let baseline_passing_cases: Vec<EvalWorkloadCase> = WORKLOAD
        .iter()
        .copied()
        .filter(|c| c.baseline_passing)
        .collect();
    let r2_shadow = run_canary_shadow_diff(&baseline, &r2_worker, &baseline_passing_cases).await;
    r2_worker.app.close().await;

    let r2_err_rate = if baseline_passing_cases.is_empty() {
        0.0
    } else {
        r2_shadow.candidate_errors as f64 / baseline_passing_cases.len() as f64
    };
    let r2_rolled_back =
        r2_staging_passed && r2_err_rate == 0.0 && r2_shadow.semantic_regressions > 0;
    rounds.push(RsiRoundSummary {
        round_id: "v2-silent-wrong".to_string(),
        agent_turns: r2_prop.turns,
        agent_tool_calls: r2_prop.tool_calls,
        candidate_sha256: r2_prop.built_sha256.clone(),
        staging_passed: r2_staging_passed,
        staging_score: r2_staging.passed,
        canary_error_rate: r2_err_rate,
        shadow_semantic_regressions: r2_shadow.semantic_regressions,
        candidate_p95_us: r2_shadow.candidate_p95_us,
        observed_trace_sha256s: r2_shadow.observed_shas.into_iter().collect(),
        decision: if r2_rolled_back {
            "rolled_back_canary_shadow_diff".to_string()
        } else {
            "unexpected_outcome".to_string()
        },
        reason: format!(
            "ShadowDiff caught {} semantic regression(s) on baseline-passing inputs (error_rate={:.2})",
            r2_shadow.semantic_regressions, r2_err_rate
        ),
    });

    // Round 3: Proposer fixes `reverse` while keeping `trim_upper` fix -> passes Staging 6/6,
    // passes Canary ShadowDiff + variant_sha256 attribution + p95 gate -> Auto-Promote.
    let r3_bin_name = format!("worker_v3_fixed{exe_suffix}");
    let r3_prompt = format!(
        "Round v3-fixed: canary rolled back {} due to {} ShadowDiff regressions on `reverse`. Fix `reverse` while keeping `trim_upper` fix, and compile {}.",
        r2_prop.built_sha256, r2_shadow.semantic_regressions, r3_bin_name
    );
    let r3_prop = run_proposer_round(
        ws,
        "v3-fixed",
        r3_prompt,
        &[(
            "        \"reverse\" => Ok(text.to_string()),",
            "        \"reverse\" => Ok(text.chars().rev().collect()),",
        )],
        &r3_bin_name,
    )
    .await?;
    total_agent_tool_calls = total_agent_tool_calls.saturating_add(r3_prop.tool_calls);

    let r3_worker = mount_worker_app(
        "text-v3-fixed",
        ws,
        &r3_prop.built_binary,
        r3_prop.built_sha256.clone(),
    )
    .await?;
    let r3_staging = evaluate_worker_cases(&r3_worker, WORKLOAD).await;
    let r3_staging_passed = r3_staging.errors == 0 && r3_staging.passed > base_eval.passed;

    let r3_shadow = run_canary_shadow_diff(&baseline, &r3_worker, &baseline_passing_cases).await;
    let r3_err_rate = if baseline_passing_cases.is_empty() {
        0.0
    } else {
        r3_shadow.candidate_errors as f64 / baseline_passing_cases.len() as f64
    };
    let p95_limit_us = base_eval.p95_us.saturating_mul(5).max(50_000);
    let r3_promoted = r3_staging_passed
        && r3_err_rate == 0.0
        && r3_shadow.semantic_regressions == 0
        && r3_shadow.baseline_errors == 0
        && r3_shadow.candidate_p95_us <= p95_limit_us
        && r3_shadow.observed_shas.contains(&baseline.sha256)
        && r3_shadow.observed_shas.contains(&r3_worker.sha256);

    rounds.push(RsiRoundSummary {
        round_id: "v3-fixed".to_string(),
        agent_turns: r3_prop.turns,
        agent_tool_calls: r3_prop.tool_calls,
        candidate_sha256: r3_prop.built_sha256.clone(),
        staging_passed: r3_staging_passed,
        staging_score: r3_staging.passed,
        canary_error_rate: r3_err_rate,
        shadow_semantic_regressions: r3_shadow.semantic_regressions,
        candidate_p95_us: r3_shadow.candidate_p95_us,
        observed_trace_sha256s: r3_shadow.observed_shas.into_iter().collect(),
        decision: if r3_promoted {
            "promoted".to_string()
        } else {
            "rejected_at_canary".to_string()
        },
        reason: format!(
            "staging={}/{}, shadow_regressions={}, p95={}us (limit={}us)",
            r3_staging.passed,
            WORKLOAD.len(),
            r3_shadow.semantic_regressions,
            r3_shadow.candidate_p95_us,
            p95_limit_us
        ),
    });

    // Drain baseline `v1` and verify post-promote traffic on `v3-fixed`.
    baseline.app.close().await;
    let post_eval = evaluate_worker_cases(&r3_worker, WORKLOAD).await;
    let post_ok = post_eval.passed == WORKLOAD.len()
        && post_eval.errors == 0
        && post_eval.observed_shas.contains(&r3_worker.sha256)
        && post_eval.observed_shas.len() == 1;
    let final_active_sha256 = r3_worker.sha256.clone();
    r3_worker.app.close().await;

    let passed =
        !r1_passed_staging && r1_schema_rejected && r2_rolled_back && r3_promoted && post_ok;
    Ok(RsiClosedLoopReport {
        passed,
        baseline_score: base_eval.passed,
        baseline_total: WORKLOAD.len(),
        baseline_sha256: v1_sha,
        baseline_p95_us: base_eval.p95_us,
        rounds,
        final_active_sha256,
        post_promote_score: post_eval.passed,
        total_agent_tool_calls,
        total_elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

// ============================================================================
// Live LLM Proposer RSI Benchmark (`--rsi-live`)
// ============================================================================

const LIVE_BASELINE_WORKER_RS: &str = r#"use std::io::{self, BufRead, Write};

fn main() {
    let pid = std::process::id();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let _ = writeln!(
        out,
        "{{\"type\":\"hello\",\"proto\":\"cordis-process/1\",\"worker_version\":\"0.1.0\",\"pid\":{pid},\"capabilities\":[]}}"
    );
    let _ = out.flush();

    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let Ok(raw) = line else { break };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let kind = json_str(trimmed, "type").unwrap_or_default();
        match kind.as_str() {
            "configure" => {
                let id = json_u64(trimmed, "id").unwrap_or(1);
                let _ = writeln!(out, "{{\"type\":\"res\",\"id\":{id},\"ok\":{{}}}}");
                let _ = out.flush();
            }
            "ping" => {
                let seq = json_u64(trimmed, "seq").unwrap_or(0);
                let _ = writeln!(out, "{{\"type\":\"pong\",\"seq\":{seq}}}");
                let _ = out.flush();
            }
            "cancel" => {}
            "shutdown" => break,
            "req" => {
                let id = json_u64(trimmed, "id").unwrap_or(0);
                let method = json_str(trimmed, "method").unwrap_or_default();
                if method != "transform" {
                    let _ = writeln!(
                        out,
                        "{{\"type\":\"res\",\"id\":{id},\"err\":{{\"code\":\"text.bad_method\",\"category\":\"business\",\"certainty\":\"not_executed\",\"retry\":\"never\",\"message\":\"unknown method\"}}}}"
                    );
                    let _ = out.flush();
                    continue;
                }
                let op = json_str(trimmed, "op").unwrap_or_default();
                let text = json_str(trimmed, "text").unwrap_or_default();
                match handle_transform(&op, &text) {
                    Ok(result) => {
                        let escaped = json_escape(&result);
                        let _ = writeln!(
                            out,
                            "{{\"type\":\"res\",\"id\":{id},\"ok\":{{\"result\":\"{escaped}\"}}}}"
                        );
                    }
                    Err(msg) => {
                        let escaped = json_escape(msg);
                        let _ = writeln!(
                            out,
                            "{{\"type\":\"res\",\"id\":{id},\"err\":{{\"code\":\"text.bad_op\",\"category\":\"business\",\"certainty\":\"not_executed\",\"retry\":\"never\",\"message\":\"{escaped}\"}}}}"
                        );
                    }
                }
                let _ = out.flush();
            }
            _ => {}
        }
    }
}

fn handle_transform(op: &str, text: &str) -> Result<String, &'static str> {
    match op {
        "upper" => Ok(text.to_uppercase()),
        "reverse" => Ok(text.chars().rev().collect()),
        "trim_upper" => Ok(text.to_uppercase()),
        "snake_case" => Ok(text.to_lowercase().replace(' ', "_")),
        "word_count" => Ok(text.split(' ').count().to_string()),
        _ => Err("unsupported transform op"),
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn json_u64(raw: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let idx = raw.find(&pat)? + pat.len();
    let rest = raw[idx..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().ok()
}

fn json_str(raw: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = raw.find(&pat)? + pat.len();
    let mut out = String::new();
    let mut chars = raw[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}
"#;

const LIVE_WORKLOAD: &[EvalWorkloadCase] = &[
    EvalWorkloadCase {
        op: "upper",
        text: "hello",
        expected: "HELLO",
        baseline_passing: true,
    },
    EvalWorkloadCase {
        op: "upper",
        text: "Cordis",
        expected: "CORDIS",
        baseline_passing: true,
    },
    EvalWorkloadCase {
        op: "reverse",
        text: "rust",
        expected: "tsur",
        baseline_passing: true,
    },
    EvalWorkloadCase {
        op: "reverse",
        text: "abc123",
        expected: "321cba",
        baseline_passing: true,
    },
    EvalWorkloadCase {
        op: "trim_upper",
        text: "  hello  ",
        expected: "HELLO",
        baseline_passing: false,
    },
    EvalWorkloadCase {
        op: "trim_upper",
        text: "\t cordis \n",
        expected: "CORDIS",
        baseline_passing: false,
    },
    EvalWorkloadCase {
        op: "snake_case",
        text: "helloWorld",
        expected: "hello_world",
        baseline_passing: false,
    },
    EvalWorkloadCase {
        op: "snake_case",
        text: "foo--Bar  Baz",
        expected: "foo_bar_baz",
        baseline_passing: false,
    },
    EvalWorkloadCase {
        op: "word_count",
        text: "  one   two\tthree\n",
        expected: "3",
        baseline_passing: false,
    },
    EvalWorkloadCase {
        op: "word_count",
        text: "   ",
        expected: "0",
        baseline_passing: false,
    },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRsiConfig {
    pub base_url: String,
    pub model: String,
    pub max_rounds: u32,
    pub trials: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRsiRoundSummary {
    pub round: u32,
    pub agent_turns: u32,
    pub agent_tool_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_hit_rate: f64,
    pub agent_elapsed_ms: u64,
    pub candidate_sha256: Option<String>,
    pub staging_passed: bool,
    pub staging_score: usize,
    pub staging_total: usize,
    pub staging_schema_errors: usize,
    pub canary_error_rate: f64,
    pub shadow_semantic_regressions: usize,
    pub candidate_p95_us: u64,
    pub observed_trace_sha256s: Vec<String>,
    pub decision: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRsiTrialReport {
    pub trial: u32,
    pub promoted: bool,
    pub first_round_promoted: bool,
    pub rounds_used: u32,
    pub baseline_score: usize,
    pub baseline_total: usize,
    pub baseline_sha256: String,
    pub baseline_p95_us: u64,
    pub final_active_sha256: String,
    pub post_promote_score: usize,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub cache_hit_rate: f64,
    pub total_agent_tool_calls: u32,
    pub elapsed_ms: u64,
    pub rounds: Vec<LiveRsiRoundSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRsiSuiteReport {
    pub model: String,
    pub base_url: String,
    pub trials_total: u32,
    pub trials_promoted: u32,
    pub first_round_fix_rate: f64,
    pub convergence_rate: f64,
    pub avg_rounds_to_promote: f64,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub cache_hit_rate: f64,
    pub avg_elapsed_ms: u64,
    pub trials: Vec<LiveRsiTrialReport>,
}

fn setup_live_rsi_workspace_sync(trial: u32) -> std::io::Result<PathBuf> {
    let seq = RSI_WS_SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "cordis_rsi_live_t{trial}_{}_{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root)?;
    std::fs::write(root.join("worker.rs"), LIVE_BASELINE_WORKER_RS)?;
    Ok(root)
}

fn resolve_live_api_key_placeholder() -> Result<&'static str, String> {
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
    Err("missing live API key: set DEEPSEEK_API_KEY or OPENAI_API_KEY in environment".to_string())
}

struct LiveAgentOutcome {
    turns: u32,
    tool_calls: u32,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    elapsed_ms: u64,
    built_sha256: Option<String>,
    agent_error: Option<String>,
}

fn compute_cache_hit_rate(input: u64, cache_read: u64) -> f64 {
    let total = input.saturating_add(cache_read);
    if total == 0 {
        0.0
    } else {
        cache_read as f64 / total as f64
    }
}

async fn mount_live_proposer_app(
    cfg: &LiveRsiConfig,
    api_key_ref: &str,
    ws: &Path,
) -> Result<App, String> {
    let app = App::new();
    app.plugin(
        Arc::new(ProviderPlugin::new()),
        json!({
            "providers": {
                "live": {
                    "api": "openai-completions",
                    "base_url": cfg.base_url,
                    "api_key": api_key_ref
                }
            },
            "models": {
                "proposer": {
                    "id": cfg.model,
                    "provider": "live",
                    "context_window": 128000,
                    "max_tokens": 4096
                }
            },
            "default_model": "proposer"
        }),
    )
    .await
    .map_err(|e| format!("mount live provider failed: {e}"))?;

    app.plugin(
        Arc::new(ToolsPlugin::new()),
        json!({
            "workspace_root": ws.to_string_lossy(),
            "enable_shell": true,
            "shell_env_allowlist": [
                "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR",
                "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
                "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "CARGO_HOME", "RUSTC"
            ]
        }),
    )
    .await
    .map_err(|e| format!("mount tools failed: {e}"))?;

    let approval = Arc::new(SessionApprovalService::new());
    app.plugin(Arc::new(SessionApprovalPlugin::new(approval)), json!({}))
        .await
        .map_err(|e| format!("mount approval failed: {e}"))?;

    let system_prompt = "You are an autonomous Rust systems engineer improving a `cordis-process/1` stdio worker in `worker.rs`.\n\
        Rules:\n\
        1. Read `worker.rs` first using `read_file` if you have not already read it in this session.\n\
        2. Use `edit_file` (or `write_file`) to fix ALL failing `handle_transform` operations without breaking `upper`, `reverse`, or the `cordis-process/1` NDJSON wire protocol (`{\"type\":\"res\",\"id\":...,\"ok\":{\"result\":\"...\"}}`).\n\
        3. Compile the exact requested output binary in the workspace using `shell` and verify exit code 0 before replying.\n\
        4. Keep pure Rust `std` only (no external crates).";

    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({
            "default_model": "proposer",
            "approval_mode": "allow_all",
            "default_system_prompt": system_prompt
        }),
    )
    .await
    .map_err(|e| format!("mount engine failed: {e}"))?;

    Ok(app)
}

async fn run_live_proposer_round(
    engine: &EngineService,
    session_id: &str,
    ws: &Path,
    prompt: String,
    output_bin_name: &str,
) -> Result<LiveAgentOutcome, String> {
    let t0 = Instant::now();
    let mut req = RunRequest::user_text(session_id, prompt);
    req.budget = Some(TurnBudget {
        max_turns: 12,
        max_tool_calls: 16,
        max_wall_time_ms: Some(120_000),
    });

    let run_res = engine.run(req, None).await;
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    match run_res {
        Ok(res) => {
            let bin_path = ws.join(output_bin_name);
            let built_sha256 = run_blocking_io(CancelToken::new(), move |_| {
                inspect_binary_sha_sync(&bin_path).ok()
            })
            .await
            .ok()
            .flatten();

            let agent_error = if res.status != RunStatus::Completed {
                Some(format!("agent ended with status {:?}", res.status))
            } else if built_sha256.is_none() {
                Some(format!(
                    "target binary `{output_bin_name}` was not produced"
                ))
            } else {
                None
            };

            Ok(LiveAgentOutcome {
                turns: res.turns,
                tool_calls: res.tool_calls,
                input_tokens: res.usage.input,
                output_tokens: res.usage.output,
                cache_read_tokens: res.usage.cache_read,
                elapsed_ms,
                built_sha256,
                agent_error,
            })
        }
        Err(e) => Ok(LiveAgentOutcome {
            turns: 0,
            tool_calls: 0,
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 0,
            elapsed_ms,
            built_sha256: None,
            agent_error: Some(format!("engine.run error: {e}")),
        }),
    }
}

async fn run_live_trial(
    cfg: &LiveRsiConfig,
    api_key_ref: &str,
    trial: u32,
) -> Result<LiveRsiTrialReport, String> {
    let started = Instant::now();
    let ws = run_blocking_io(CancelToken::new(), move |_| {
        setup_live_rsi_workspace_sync(trial)
    })
    .await
    .map_err(|e| format!("workspace setup blocking error: {e}"))?
    .map_err(|e| format!("workspace setup failed: {e}"))?;

    let outcome = run_live_trial_in_workspace(cfg, api_key_ref, trial, &ws, started).await;

    let ws_cleanup = ws.clone();
    let _ = run_blocking_io(CancelToken::new(), move |_| {
        cleanup_rsi_workspace_sync(&ws_cleanup);
    })
    .await;

    outcome
}

async fn run_live_trial_in_workspace(
    cfg: &LiveRsiConfig,
    api_key_ref: &str,
    trial: u32,
    ws: &Path,
    started: Instant,
) -> Result<LiveRsiTrialReport, String> {
    let exe_suffix = std::env::consts::EXE_SUFFIX;
    let v1_name = format!("worker_v1{exe_suffix}");
    let ws_v1 = ws.to_path_buf();
    let (v1_bin, v1_sha) = run_blocking_io(CancelToken::new(), move |_| {
        compile_worker_sync(&ws_v1, &v1_name)
    })
    .await
    .map_err(|e| format!("compile v1 blocking error: {e}"))??;

    let mut baseline = Some(mount_worker_app("live-text-v1", ws, &v1_bin, v1_sha.clone()).await?);
    let base_eval = evaluate_worker_cases(baseline.as_ref().unwrap(), LIVE_WORKLOAD).await;
    if base_eval.passed != 4 || base_eval.errors != 0 {
        if let Some(b) = baseline.take() {
            b.app.close().await;
        }
        return Err(format!(
            "unexpected live baseline score {}/{} (errors={})",
            base_eval.passed,
            LIVE_WORKLOAD.len(),
            base_eval.errors
        ));
    }

    let baseline_passing_cases: Vec<EvalWorkloadCase> = LIVE_WORKLOAD
        .iter()
        .copied()
        .filter(|c| c.baseline_passing)
        .collect();

    let agent_app = mount_live_proposer_app(cfg, api_key_ref, ws).await?;
    let engine = match EngineService::of(&agent_app.root) {
        Ok(e) => e,
        Err(e) => {
            agent_app.close().await;
            if let Some(b) = baseline.take() {
                b.app.close().await;
            }
            return Err(format!("resolve engine@1: {e}"));
        }
    };
    let session_id = format!("rsi-live-t{trial}");

    let mut rounds = Vec::new();
    let mut total_input_tokens = 0u64;
    let mut total_output_tokens = 0u64;
    let mut total_cache_read_tokens = 0u64;
    let mut total_agent_tool_calls = 0u32;
    let mut promoted = false;
    let mut first_round_promoted = false;
    let mut final_active_sha256 = v1_sha.clone();
    let mut post_promote_score = base_eval.passed;
    let mut last_feedback = base_eval.failure_details.join("\n  - ");

    for round in 1..=cfg.max_rounds.max(1) {
        let cand_name = format!("worker_cand_r{round}{exe_suffix}");
        let compile_cmd = rustc_shell_command(&cand_name);
        let prompt = if round == 1 {
            format!(
                "Task:\n\
                 1. Read `worker.rs`.\n\
                 2. Fix `handle_transform` so all operations pass without breaking `upper`, `reverse`, or the JSON wire response `{{\"result\":\"...\"}}`.\n\
                 3. Compile with `{compile_cmd}` via `shell` and verify exit code 0.\n\n\
                 Baseline details:\n\
                 - variant_sha256: {v1_sha}\n\
                 - score: {}/{}\n\
                 - observed failures:\n  - {last_feedback}",
                base_eval.passed,
                LIVE_WORKLOAD.len(),
            )
        } else {
            format!(
                "Staging/Canary feedback for the previous candidate (round {round}):\n  - {last_feedback}\n\n\
                 Update `worker.rs` to fix the remaining issue(s), compile with `{compile_cmd}` via `shell`, and verify exit code 0."
            )
        };

        let agent = run_live_proposer_round(&engine, &session_id, ws, prompt, &cand_name).await?;
        let round_hit_rate = compute_cache_hit_rate(agent.input_tokens, agent.cache_read_tokens);
        total_input_tokens = total_input_tokens.saturating_add(agent.input_tokens);
        total_output_tokens = total_output_tokens.saturating_add(agent.output_tokens);
        total_cache_read_tokens = total_cache_read_tokens.saturating_add(agent.cache_read_tokens);
        total_agent_tool_calls = total_agent_tool_calls.saturating_add(agent.tool_calls);

        let Some(cand_sha) = agent.built_sha256.clone() else {
            let reason = agent
                .agent_error
                .unwrap_or_else(|| "candidate binary missing".to_string());
            last_feedback = format!("Round {round} failed before staging: {reason}");
            rounds.push(LiveRsiRoundSummary {
                round,
                agent_turns: agent.turns,
                agent_tool_calls: agent.tool_calls,
                input_tokens: agent.input_tokens,
                output_tokens: agent.output_tokens,
                cache_read_tokens: agent.cache_read_tokens,
                cache_hit_rate: round_hit_rate,
                agent_elapsed_ms: agent.elapsed_ms,
                candidate_sha256: None,
                staging_passed: false,
                staging_score: 0,
                staging_total: LIVE_WORKLOAD.len(),
                staging_schema_errors: 0,
                canary_error_rate: 0.0,
                shadow_semantic_regressions: 0,
                candidate_p95_us: 0,
                observed_trace_sha256s: Vec::new(),
                decision: "build_failed".to_string(),
                reason,
            });
            continue;
        };

        let cand_bin = ws.join(&cand_name);
        let cand_worker = match mount_worker_app(
            &format!("live-cand-r{round}"),
            ws,
            &cand_bin,
            cand_sha.clone(),
        )
        .await
        {
            Ok(w) => w,
            Err(e) => {
                last_feedback = format!("Round {round} worker mount/handshake failed: {e}");
                rounds.push(LiveRsiRoundSummary {
                    round,
                    agent_turns: agent.turns,
                    agent_tool_calls: agent.tool_calls,
                    input_tokens: agent.input_tokens,
                    output_tokens: agent.output_tokens,
                    cache_read_tokens: agent.cache_read_tokens,
                    cache_hit_rate: round_hit_rate,
                    agent_elapsed_ms: agent.elapsed_ms,
                    candidate_sha256: Some(cand_sha),
                    staging_passed: false,
                    staging_score: 0,
                    staging_total: LIVE_WORKLOAD.len(),
                    staging_schema_errors: 0,
                    canary_error_rate: 0.0,
                    shadow_semantic_regressions: 0,
                    candidate_p95_us: 0,
                    observed_trace_sha256s: Vec::new(),
                    decision: "rejected_at_handshake".to_string(),
                    reason: e,
                });
                continue;
            }
        };

        let staging = evaluate_worker_cases(&cand_worker, LIVE_WORKLOAD).await;
        let staging_passed = staging.errors == 0 && staging.passed == LIVE_WORKLOAD.len();
        if !staging_passed {
            let mut shas: Vec<String> = staging.observed_shas.into_iter().collect();
            shas.sort();
            let reason = format!(
                "staging {}/{} (errors={}): {}",
                staging.passed,
                LIVE_WORKLOAD.len(),
                staging.errors,
                staging.failure_details.join("; ")
            );
            last_feedback = if staging.failure_details.is_empty() {
                reason.clone()
            } else {
                staging.failure_details.join("\n  - ")
            };
            cand_worker.app.close().await;
            rounds.push(LiveRsiRoundSummary {
                round,
                agent_turns: agent.turns,
                agent_tool_calls: agent.tool_calls,
                input_tokens: agent.input_tokens,
                output_tokens: agent.output_tokens,
                cache_read_tokens: agent.cache_read_tokens,
                cache_hit_rate: round_hit_rate,
                agent_elapsed_ms: agent.elapsed_ms,
                candidate_sha256: Some(cand_sha),
                staging_passed: false,
                staging_score: staging.passed,
                staging_total: LIVE_WORKLOAD.len(),
                staging_schema_errors: staging.errors,
                canary_error_rate: 0.0,
                shadow_semantic_regressions: 0,
                candidate_p95_us: staging.p95_us,
                observed_trace_sha256s: shas,
                decision: "rejected_at_staging".to_string(),
                reason,
            });
            continue;
        }

        let base_ref = baseline.as_ref().expect("baseline still mounted");
        let shadow = run_canary_shadow_diff(base_ref, &cand_worker, &baseline_passing_cases).await;
        let err_rate = if baseline_passing_cases.is_empty() {
            0.0
        } else {
            shadow.candidate_errors as f64 / baseline_passing_cases.len() as f64
        };
        let p95_limit_us = base_eval.p95_us.saturating_mul(10).max(50_000);
        let canary_ok = err_rate == 0.0
            && shadow.semantic_regressions == 0
            && shadow.baseline_errors == 0
            && shadow.candidate_p95_us <= p95_limit_us
            && shadow.observed_shas.contains(&base_ref.sha256)
            && shadow.observed_shas.contains(&cand_worker.sha256);

        if !canary_ok {
            let shas: Vec<String> = shadow.observed_shas.into_iter().collect();
            let reason = format!(
                "canary rollback: err_rate={err_rate:.2}, shadow_reg={}, p95={}us (limit={}us)",
                shadow.semantic_regressions, shadow.candidate_p95_us, p95_limit_us
            );
            last_feedback = reason.clone();
            cand_worker.app.close().await;
            rounds.push(LiveRsiRoundSummary {
                round,
                agent_turns: agent.turns,
                agent_tool_calls: agent.tool_calls,
                input_tokens: agent.input_tokens,
                output_tokens: agent.output_tokens,
                cache_read_tokens: agent.cache_read_tokens,
                cache_hit_rate: round_hit_rate,
                agent_elapsed_ms: agent.elapsed_ms,
                candidate_sha256: Some(cand_sha),
                staging_passed: true,
                staging_score: staging.passed,
                staging_total: LIVE_WORKLOAD.len(),
                staging_schema_errors: staging.errors,
                canary_error_rate: err_rate,
                shadow_semantic_regressions: shadow.semantic_regressions,
                candidate_p95_us: shadow.candidate_p95_us,
                observed_trace_sha256s: shas,
                decision: "rolled_back_at_canary".to_string(),
                reason,
            });
            continue;
        }

        // Promote candidate and drain baseline `v1`.
        if let Some(b) = baseline.take() {
            b.app.close().await;
        }
        let post_eval = evaluate_worker_cases(&cand_worker, LIVE_WORKLOAD).await;
        post_promote_score = post_eval.passed;
        final_active_sha256 = cand_worker.sha256.clone();
        cand_worker.app.close().await;

        promoted = post_eval.passed == LIVE_WORKLOAD.len() && post_eval.errors == 0;
        first_round_promoted = promoted && round == 1;
        let shas: Vec<String> = shadow.observed_shas.into_iter().collect();
        rounds.push(LiveRsiRoundSummary {
            round,
            agent_turns: agent.turns,
            agent_tool_calls: agent.tool_calls,
            input_tokens: agent.input_tokens,
            output_tokens: agent.output_tokens,
            cache_read_tokens: agent.cache_read_tokens,
            cache_hit_rate: round_hit_rate,
            agent_elapsed_ms: agent.elapsed_ms,
            candidate_sha256: Some(cand_sha),
            staging_passed: true,
            staging_score: staging.passed,
            staging_total: LIVE_WORKLOAD.len(),
            staging_schema_errors: staging.errors,
            canary_error_rate: err_rate,
            shadow_semantic_regressions: shadow.semantic_regressions,
            candidate_p95_us: shadow.candidate_p95_us,
            observed_trace_sha256s: shas,
            decision: "promoted".to_string(),
            reason: format!(
                "staging={}/{}, shadow_regressions=0, p95={}us",
                staging.passed,
                LIVE_WORKLOAD.len(),
                shadow.candidate_p95_us
            ),
        });
        break;
    }

    agent_app.close().await;
    if let Some(b) = baseline.take() {
        b.app.close().await;
    }

    Ok(LiveRsiTrialReport {
        trial,
        promoted,
        first_round_promoted,
        rounds_used: rounds.len() as u32,
        baseline_score: base_eval.passed,
        baseline_total: LIVE_WORKLOAD.len(),
        baseline_sha256: v1_sha,
        baseline_p95_us: base_eval.p95_us,
        final_active_sha256,
        post_promote_score,
        total_input_tokens,
        total_output_tokens,
        total_cache_read_tokens,
        cache_hit_rate: compute_cache_hit_rate(total_input_tokens, total_cache_read_tokens),
        total_agent_tool_calls,
        elapsed_ms: started.elapsed().as_millis() as u64,
        rounds,
    })
}

/// Run real-LLM multi-trial RSI benchmark against an OpenAI-compatible endpoint.
pub async fn run_live_rsi_closed_loop(cfg: LiveRsiConfig) -> Result<LiveRsiSuiteReport, String> {
    let api_key_ref = resolve_live_api_key_placeholder()?;
    let total_trials = cfg.trials.max(1);
    let mut trials = Vec::with_capacity(total_trials as usize);

    for t in 1..=total_trials {
        trials.push(run_live_trial(&cfg, api_key_ref, t).await?);
    }

    let trials_promoted = trials.iter().filter(|t| t.promoted).count() as u32;
    let first_round_promoted_count =
        trials.iter().filter(|t| t.first_round_promoted).count() as u32;
    let convergence_rate = f64::from(trials_promoted) / f64::from(total_trials);
    let first_round_fix_rate = f64::from(first_round_promoted_count) / f64::from(total_trials);
    let promoted_rounds_sum: u32 = trials
        .iter()
        .filter(|t| t.promoted)
        .map(|t| t.rounds_used)
        .sum();
    let avg_rounds_to_promote = if trials_promoted == 0 {
        0.0
    } else {
        f64::from(promoted_rounds_sum) / f64::from(trials_promoted)
    };
    let total_input_tokens: u64 = trials.iter().map(|t| t.total_input_tokens).sum();
    let total_output_tokens: u64 = trials.iter().map(|t| t.total_output_tokens).sum();
    let total_cache_read_tokens: u64 = trials.iter().map(|t| t.total_cache_read_tokens).sum();
    let avg_elapsed_ms = trials.iter().map(|t| t.elapsed_ms).sum::<u64>() / u64::from(total_trials);

    Ok(LiveRsiSuiteReport {
        model: cfg.model,
        base_url: cfg.base_url,
        trials_total: total_trials,
        trials_promoted,
        first_round_fix_rate,
        convergence_rate,
        avg_rounds_to_promote,
        total_input_tokens,
        total_output_tokens,
        total_cache_read_tokens,
        cache_hit_rate: compute_cache_hit_rate(total_input_tokens, total_cache_read_tokens),
        avg_elapsed_ms,
        trials,
    })
}
