use crate::app::close_on_error;
use bytes::Bytes;
use cordis::core::run_blocking_io;
use cordis::core::{App, CallOptions, CancelToken};
use elfin_contracts::EngineContractClient;
use elfin_engine::{
    ContentBlock, EnginePlugin, Message, RunRequest, RunStatus, SessionApprovalPlugin,
    SessionApprovalService, TurnBudget, UserContent,
};
use elfin_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderError, ProviderErrorKind, ProviderPlugin,
};
use elfin_tools::ToolsPlugin;
use futures_util::stream;
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use super::harness::{
    cleanup_rsi_workspace_sync, compile_worker_sync, evaluate_worker_cases,
    inspect_binary_sha_sync, mount_worker_app, run_canary_shadow_diff, rustc_shell_command,
    setup_rsi_workspace_sync, EvalWorkloadCase, WORKLOAD,
};
use super::types::{RsiClosedLoopReport, RsiRoundSummary};

#[derive(Clone)]
struct ScriptedRsiTransport {
    responses: Arc<Mutex<VecDeque<String>>>,
    captured_requests: Arc<Mutex<Vec<String>>>,
}

#[async_trait::async_trait]
impl HttpTransport for ScriptedRsiTransport {
    async fn send(&self, req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        let body = String::from_utf8_lossy(&req.body).into_owned();
        self.captured_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(body);
        let sse = self
            .responses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
            .ok_or_else(|| {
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
    let (app, _) = close_on_error(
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
        .map_err(|e| format!("mount provider for `{round_id}` failed: {e}")),
        app,
    )
    .await?;

    let (app, _) = close_on_error(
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
        .map_err(|e| format!("mount tools for `{round_id}` failed: {e}")),
        app,
    )
    .await?;

    let approval = Arc::new(SessionApprovalService::new());
    let (app, _) = close_on_error(
        app.plugin(Arc::new(SessionApprovalPlugin::new(approval)), json!({}))
            .await
            .map_err(|e| format!("mount approval for `{round_id}` failed: {e}")),
        app,
    )
    .await?;

    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({
                "default_model": "rsi-proposer",
                "approval_mode": "allow_all"
            }),
        )
        .await
        .map_err(|e| format!("mount engine for `{round_id}` failed: {e}")),
        app,
    )
    .await?;

    let engine = EngineContractClient::new(&app.root);
    let mut req = RunRequest::user_text(format!("rsi-{round_id}"), prompt.clone());
    req.budget = Some(TurnBudget {
        max_turns: Some(8),
        max_tool_calls: Some(8),
        max_wall_time_ms: Some(30_000),
        max_cost_usd: None,
    });
    let (app, res) = close_on_error(
        engine
            .run_with(req, CallOptions::new())
            .await
            .map_err(|e| format!("engine.run for `{round_id}` failed: {e}")),
        app,
    )
    .await?;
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
        .unwrap_or_else(|e| e.into_inner())
        .first()
        .map(|req_body| req_body.contains(round_id))
        .unwrap_or(false);
    if !saw_prompt {
        app.close().await;
        return Err(format!(
            "proposer `{round_id}` request payload did not carry round diagnosis"
        ));
    }
    if let Ok(snap) = engine
        .get_session_with(
            elfin_ir::SessionRequest {
                session_id: format!("rsi-{round_id}"),
            },
            CallOptions::new(),
        )
        .await
    {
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
    let r1_prop = match run_proposer_round(
        ws,
        "v2-bad-schema",
        r1_prompt,
        &[(
            r#"\"ok\":{{\"result\":\"{escaped}\"}}"#,
            r#"\"ok\":{{\"res\":\"{escaped}\"}}"#,
        )],
        &r1_bin_name,
    )
    .await
    {
        Ok(prop) => prop,
        Err(err) => {
            baseline.app.close().await;
            return Err(err);
        }
    };
    total_agent_tool_calls = total_agent_tool_calls.saturating_add(r1_prop.tool_calls);

    let r1_worker = match mount_worker_app(
        "text-v2-bad-schema",
        ws,
        &r1_prop.built_binary,
        r1_prop.built_sha256.clone(),
    )
    .await
    {
        Ok(worker) => worker,
        Err(err) => {
            baseline.app.close().await;
            return Err(err);
        }
    };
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
    let r2_prop = match run_proposer_round(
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
    .await
    {
        Ok(prop) => prop,
        Err(err) => {
            baseline.app.close().await;
            return Err(err);
        }
    };
    total_agent_tool_calls = total_agent_tool_calls.saturating_add(r2_prop.tool_calls);

    let r2_worker = match mount_worker_app(
        "text-v2-silent-wrong",
        ws,
        &r2_prop.built_binary,
        r2_prop.built_sha256.clone(),
    )
    .await
    {
        Ok(worker) => worker,
        Err(err) => {
            baseline.app.close().await;
            return Err(err);
        }
    };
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
    let r3_prop = match run_proposer_round(
        ws,
        "v3-fixed",
        r3_prompt,
        &[(
            "        \"reverse\" => Ok(text.to_string()),",
            "        \"reverse\" => Ok(text.chars().rev().collect()),",
        )],
        &r3_bin_name,
    )
    .await
    {
        Ok(prop) => prop,
        Err(err) => {
            baseline.app.close().await;
            return Err(err);
        }
    };
    total_agent_tool_calls = total_agent_tool_calls.saturating_add(r3_prop.tool_calls);

    let r3_worker = match mount_worker_app(
        "text-v3-fixed",
        ws,
        &r3_prop.built_binary,
        r3_prop.built_sha256.clone(),
    )
    .await
    {
        Ok(worker) => worker,
        Err(err) => {
            baseline.app.close().await;
            return Err(err);
        }
    };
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
