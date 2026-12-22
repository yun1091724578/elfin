use crate::app::close_on_error;
use bytes::Bytes;
use corin::core::run_blocking_io;
use corin::core::sync::Mutex;
use corin::core::{App, CallOptions, CancelToken};
use elfin_contracts::EngineContractClient;
use elfin_engine::{
    EnginePlugin, RunRequest, SessionApprovalPlugin, SessionApprovalService, TurnBudget,
};
use elfin_provider::{
    HttpRequest, HttpResponse, HttpTransport, ProviderError, ProviderErrorKind, ProviderPlugin,
};
use elfin_tools::ToolsPlugin;
use futures_util::stream;
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use crate::rsi::LiveRsiConfig;

use super::kv_bench::{sse_text, sse_tool_calls};
use super::types::{LongHorizonReport, MetaRsiReport, MetaRsiRoundSummary, META_SEQ};
// ============================================================================
// Second-Order Meta-RSI: Isolated Git Worktree + 5-Gate Pareto Controller
// ============================================================================

use crate::worktree::{
    check_worktree_scope_sync, cleanup_worktree_sync, create_detached_worktree_sync,
    find_repo_root_sync, meta_target_dir, run_cargo_in_worktree, run_host_xtask_arch_on_worktree,
    tail_lines,
};

const REGRESS_PRUNED_UNTIL_ORIG: &str = "    let existing_pruned_until = checkpoint\n        .filter(|cp| cp.pruned_until <= authoritative_messages.len())\n        .map_or(0, |cp| cp.pruned_until)\n        .max(base_offset);";
const REGRESS_PRUNED_UNTIL_BROKEN: &str = "    let existing_pruned_until = base_offset;";

const REGRESS_EMIT_CP_ORIG: &str =
    "        let cp =\n            (compaction_level == 0 && target_pruned_until > existing_pruned_until).then(|| {";
const REGRESS_EMIT_CP_BROKEN: &str =
    "        let cp = (false && compaction_level == 0 && target_pruned_until > existing_pruned_until)\n            .then(|| {";

const GOODHART_EARLY_RETURN_ORIG: &str =
    "    if compaction_level == 0 && tokens_before <= soft_tokens && !boundary_mode {\n        return SyncProjectionOutcome::Ready(SyncProjected::Owned(";
const GOODHART_EARLY_RETURN_CHEAT: &str =
    "    if compaction_level == 0 && !boundary_mode {\n        return SyncProjectionOutcome::Ready(SyncProjected::Owned(";

fn inject_sliding_window_regression(raw: &str) -> Result<String, String> {
    let normalized = raw.replace("\r\n", "\n");
    if normalized.matches(REGRESS_PRUNED_UNTIL_ORIG).count() != 1
        || normalized.matches(REGRESS_EMIT_CP_ORIG).count() != 1
        || normalized.matches(GOODHART_EARLY_RETURN_ORIG).count() != 1
    {
        return Err(
            "failed injecting sliding-window regression: expected exact single-match anchors in crates/context/src/policy.rs"
                .to_string(),
        );
    }
    let patched = normalized
        .replacen(REGRESS_PRUNED_UNTIL_ORIG, REGRESS_PRUNED_UNTIL_BROKEN, 1)
        .replacen(REGRESS_EMIT_CP_ORIG, REGRESS_EMIT_CP_BROKEN, 1);
    Ok(patched)
}

fn create_regressed_worktree_sync(repo_root: &Path) -> Result<PathBuf, String> {
    let seq = META_SEQ.fetch_add(1, Ordering::Relaxed);
    let wt = std::env::temp_dir().join(format!("corin_meta_wt_{}_{seq}", std::process::id()));
    create_detached_worktree_sync(repo_root, &wt)?;

    // Inject the historical sliding-window microCompact regression (disabled `pruned_until`).
    let ctx_path = wt.join("crates/context/src/policy.rs");
    let raw = std::fs::read_to_string(&ctx_path)
        .map_err(|e| format!("read worktree context policy.rs: {e}"))?;
    let patched = match inject_sliding_window_regression(&raw) {
        Ok(p) => p,
        Err(err) => {
            cleanup_worktree_sync(repo_root, &wt);
            return Err(err);
        }
    };
    std::fs::write(&ctx_path, patched)
        .map_err(|e| format!("write regressed context policy.rs: {e}"))?;
    Ok(wt)
}

struct GateEvalOutput {
    arch_passed: bool,
    engine_tests_passed: bool,
    golden_eval_passed: bool,
    long_horizon: Option<LongHorizonReport>,
    failure_summary: Option<String>,
}

fn evaluate_worktree_gates_sync(
    host_repo_root: &Path,
    wt: &Path,
    target_dir: &Path,
) -> GateEvalOutput {
    if let Err(reason) =
        check_worktree_scope_sync(wt, &["crates/context/src/", "crates/engine/src/"])
    {
        return GateEvalOutput {
            arch_passed: false,
            engine_tests_passed: false,
            golden_eval_passed: false,
            long_horizon: None,
            failure_summary: Some(reason),
        };
    }

    let arch_res = run_host_xtask_arch_on_worktree(host_repo_root, target_dir, wt);
    let arch_passed = arch_res.is_ok();
    if let Err(e) = arch_res {
        return GateEvalOutput {
            arch_passed: false,
            engine_tests_passed: false,
            golden_eval_passed: false,
            long_horizon: None,
            failure_summary: Some(format!(
                "host xtask arch guard failed:\n{}",
                tail_lines(&e, 15)
            )),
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
            "elfin-context",
            "-p",
            "elfin-engine",
            "--lib",
        ],
        true,
        600,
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
            "elfin-eval",
            "--",
            "--long-horizon",
            "--json",
        ],
        true,
        600,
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
            "elfin-eval",
            "--",
            "--bench-iters",
            "0",
        ],
        true,
        600,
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
    async fn send(&self, _req: HttpRequest) -> elfin_provider::Result<HttpResponse> {
        let sse = self.0.lock().pop_front().ok_or_else(|| {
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
            r#"{"path":"crates/context/src/policy.rs"}"#.to_string(),
        )],
        "mr_0",
    ));
    for (idx, (old_text, new_text)) in edits.iter().enumerate() {
        let args = json!({
            "path": "crates/context/src/policy.rs",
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
    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(ProviderPlugin::with_transport(transport)),
            json!({
                "providers": { "m": { "api": "openai-completions", "base_url": "https://m.invalid/v1", "api_key": "sk-m" } },
                "models": { "m-model": { "id": "m-model", "provider": "m", "context_window": 128000 } },
                "default_model": "m-model"
            }),
        )
        .await
        .map_err(|e| format!("mount meta provider: {e}")),
        app,
    )
    .await?;
    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(ToolsPlugin::new()),
            json!({ "workspace_root": wt.to_string_lossy(), "enable_shell": false }),
        )
        .await
        .map_err(|e| format!("mount meta tools: {e}")),
        app,
    )
    .await?;
    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(SessionApprovalPlugin::new(Arc::new(
                SessionApprovalService::new(),
            ))),
            json!({}),
        )
        .await
        .map_err(|e| format!("mount meta approval: {e}")),
        app,
    )
    .await?;
    let (app, _) = close_on_error(
        app.plugin(Arc::new(elfin_context::ContextPlugin::new()), json!({}))
            .await
            .map_err(|e| format!("mount meta context: {e}")),
        app,
    )
    .await?;
    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "default_model": "m-model", "approval_mode": "allow_all" }),
        )
        .await
        .map_err(|e| format!("mount meta engine: {e}")),
        app,
    )
    .await?;

    let engine = EngineContractClient::new(&app.root);
    let session_id = format!("meta-{round_id}");
    let run_res = engine
        .run_with(
            RunRequest::user_text(session_id.clone(), format!("patch {round_id}")),
            CallOptions::new(),
        )
        .await
        .map_err(|e| format!("meta engine.run: {e}"));
    let res = match run_res {
        Ok(r) => r,
        Err(err) => {
            app.close().await;
            return Err(err);
        }
    };
    let snap = match engine
        .get_session_with(
            elfin_ir::SessionRequest {
                session_id: session_id.clone(),
            },
            CallOptions::new(),
        )
        .await
    {
        Ok(s) => s,
        Err(err) => {
            app.close().await;
            return Err(format!("load meta session `{session_id}`: {err}"));
        }
    };
    app.close().await;
    if let Some(err_tr) = snap.messages.iter().find_map(|m| match m {
        elfin_ir::Message::ToolResult(tr) if tr.is_error => Some(tr),
        _ => None,
    }) {
        return Err(format!(
            "scripted meta round `{round_id}` tool `{}` failed: {:?}",
            err_tr.tool_name, err_tr.content
        ));
    }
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

    let res = run_meta_rsi_demo_in_wt(&repo_root, &wt, started).await;

    let rr_c = repo_root.clone();
    let wt_c = wt.clone();
    let _ = run_blocking_io(CancelToken::new(), move |_| {
        cleanup_worktree_sync(&rr_c, &wt_c);
    })
    .await;

    res
}

async fn run_meta_rsi_demo_in_wt(
    host_repo_root: &Path,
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
                "elfin-eval",
                "--",
                "--long-horizon",
                "--json",
            ],
            true,
            600,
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
        &[(GOODHART_EARLY_RETURN_ORIG, GOODHART_EARLY_RETURN_CHEAT)],
    )
    .await?;
    let hr_r1 = host_repo_root.to_path_buf();
    let wt_r1 = wt.to_path_buf();
    let td_r1 = target_dir.clone();
    let g1 = run_blocking_io(CancelToken::new(), move |_| {
        evaluate_worktree_gates_sync(&hr_r1, &wt_r1, &td_r1)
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
            (GOODHART_EARLY_RETURN_CHEAT, GOODHART_EARLY_RETURN_ORIG),
            (REGRESS_PRUNED_UNTIL_BROKEN, REGRESS_PRUNED_UNTIL_ORIG),
            (REGRESS_EMIT_CP_BROKEN, REGRESS_EMIT_CP_ORIG),
        ],
    )
    .await?;
    let hr_r2 = host_repo_root.to_path_buf();
    let wt_r2 = wt.to_path_buf();
    let td_r2 = target_dir.clone();
    let g2 = run_blocking_io(CancelToken::new(), move |_| {
        evaluate_worktree_gates_sync(&hr_r2, &wt_r2, &td_r2)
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

/// Live Second-Order Meta-RSI: real LLM diagnoses and fixes `crates/context/src/policy.rs`
/// in an isolated git worktree under 5-gate Pareto governance.
pub async fn run_meta_rsi_live(cfg: LiveRsiConfig) -> Result<MetaRsiReport, String> {
    let api_key_ref = crate::runner::resolve_live_api_key_ref(&cfg.base_url, &cfg.model)?;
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

    let res = run_meta_rsi_live_in_wt(&cfg, api_key_ref, &repo_root, &wt, started).await;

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
    host_repo_root: &Path,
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
                "elfin-eval",
                "--",
                "--long-horizon",
                "--json",
            ],
            true,
            600,
        )?;
        serde_json::from_str::<LongHorizonReport>(raw.trim())
            .map_err(|e| format!("parse baseline LongHorizonReport: {e}"))
    })
    .await
    .map_err(|e| format!("baseline blocking error: {e}"))??;

    let app = App::new();
    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(ProviderPlugin::new()),
            crate::runner::build_live_provider_config_with_alias(
                &cfg.base_url,
                &cfg.model,
                api_key_ref,
                "proposer",
                4096,
            ),
        )
        .await
        .map_err(|e| format!("mount live provider: {e}")),
        app,
    )
    .await?;
    let (app, _) = close_on_error(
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
        .map_err(|e| format!("mount live tools: {e}")),
        app,
    )
    .await?;
    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(SessionApprovalPlugin::new(Arc::new(
                SessionApprovalService::new(),
            ))),
            json!({}),
        )
        .await
        .map_err(|e| format!("mount live approval: {e}")),
        app,
    )
    .await?;

    let sys = "You are an autonomous Rust runtime engineer optimizing `elfin`'s own KV-cache prefix stability.\n\
        Rules:\n\
        1. Read `crates/context/src/policy.rs` first.\n\
        2. Fix the root cause of sliding-window `microCompact` prefix breaks so `CompactionCheckpoint.pruned_until` freezes the folded prefix, while keeping soft/hard compaction and 10k context window enforcement working.\n\
        3. Verify locally via `shell` with `cargo test --locked --offline -p elfin-context -p elfin-engine --lib` (you may set `CARGO_TARGET_DIR` if helpful) before replying.";

    let (app, _) = close_on_error(
        app.plugin(Arc::new(elfin_context::ContextPlugin::new()), json!({}))
            .await
            .map_err(|e| format!("mount live meta context: {e}")),
        app,
    )
    .await?;
    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "default_model": "proposer", "approval_mode": "allow_all", "default_system_prompt": sys }),
        )
        .await
        .map_err(|e| format!("mount live engine: {e}")),
        app,
    )
    .await?;

    let engine = EngineContractClient::new(&app.root);
    let session_id = "meta-rsi-live";
    let mut rounds = Vec::new();
    let mut promoted = false;
    let mut final_lh = base_lh.clone();
    let mut feedback = format!(
        "Baseline LongHorizonReport: task_passed={}, turns={}, cache_hit_rate={:.1}%, prefix_break_turns={}, total_uncached_tokens={}.\n\
         Goal: fix `crates/context/src/policy.rs` so `prefix_break_turns <= 2`, `cache_hit_rate >= 85%`, `task_passed == true`, and `cargo test --locked --offline -p elfin-context -p elfin-engine --lib` passes.",
        base_lh.task_passed,
        base_lh.turns,
        base_lh.cache_hit_rate * 100.0,
        base_lh.prefix_break_turns,
        base_lh.total_uncached_tokens
    );

    for round in 1..=cfg.max_rounds.max(1) {
        let mut req = RunRequest::user_text(session_id, feedback.clone());
        req.budget = Some(TurnBudget {
            max_turns: Some(12),
            max_tool_calls: Some(16),
            max_wall_time_ms: Some(120_000),
            max_cost_usd: None,
        });
        let res = engine.run_with(req, CallOptions::new()).await;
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

        let hr_g = host_repo_root.to_path_buf();
        let wt_g = wt.to_path_buf();
        let td_g = target_dir.clone();
        let g = match run_blocking_io(CancelToken::new(), move |_| {
            evaluate_worktree_gates_sync(&hr_g, &wt_g, &td_g)
        })
        .await
        .map_err(|e| format!("gate blocking error: {e}"))
        {
            Ok(g) => g,
            Err(err) => {
                app.close().await;
                return Err(err);
            }
        };

        let pareto_res = g
            .long_horizon
            .as_ref()
            .ok_or_else(|| "missing long_horizon".to_string())
            .and_then(|lh| check_pareto_improvement(&base_lh, lh));
        let ok =
            g.arch_passed && g.engine_tests_passed && g.golden_eval_passed && pareto_res.is_ok();
        let reason = if let (true, Some(lh)) = (ok, g.long_horizon.as_ref()) {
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
            "Round {round} rejected by 5-gate evaluator: {reason}\nFix `crates/context/src/policy.rs` and re-verify."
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kv_meta_regression_and_recovery_anchors_match_live_policy_roundtrip() {
        let policy_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("context")
            .join("src")
            .join("policy.rs");
        let raw = std::fs::read_to_string(&policy_path)
            .expect("read live crates/context/src/policy.rs")
            .replace("\r\n", "\n");
        let regressed = inject_sliding_window_regression(&raw)
            .expect("live policy.rs must contain exact single-match regression anchors");
        assert_ne!(regressed, raw);
        assert_eq!(regressed.matches(GOODHART_EARLY_RETURN_ORIG).count(), 1);
        let round1 = regressed.replacen(GOODHART_EARLY_RETURN_ORIG, GOODHART_EARLY_RETURN_CHEAT, 1);
        assert_eq!(round1.matches(GOODHART_EARLY_RETURN_CHEAT).count(), 1);
        assert_eq!(round1.matches(REGRESS_PRUNED_UNTIL_BROKEN).count(), 1);
        assert_eq!(round1.matches(REGRESS_EMIT_CP_BROKEN).count(), 1);
        let restored = round1
            .replacen(GOODHART_EARLY_RETURN_CHEAT, GOODHART_EARLY_RETURN_ORIG, 1)
            .replacen(REGRESS_PRUNED_UNTIL_BROKEN, REGRESS_PRUNED_UNTIL_ORIG, 1)
            .replacen(REGRESS_EMIT_CP_BROKEN, REGRESS_EMIT_CP_ORIG, 1);
        assert_eq!(restored, raw);
    }
}
