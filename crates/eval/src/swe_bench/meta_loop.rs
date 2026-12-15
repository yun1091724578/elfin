use crate::app::close_on_error;
use corin::core::run_blocking_io;
use corin::core::{App, CallOptions, CancelToken};
use elfin_contracts::EngineContractClient;
use elfin_engine::{
    EnginePlugin, RunRequest, SessionApprovalPlugin, SessionApprovalService, TurnBudget,
};
use elfin_provider::ProviderPlugin;
use elfin_tools::ToolsPlugin;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use crate::meta_rsi::LongHorizonReport;
use crate::rsi::LiveRsiConfig;

use super::types::{SweEvalReport, SweMetaRsiReport, SweMetaRsiRoundSummary, SWE_SEQ};
// ============================================================================
// Task-Success-Rate Second-Order Meta-RSI (--swe-meta-rsi)
// ============================================================================

use crate::worktree::{
    check_worktree_scope_sync, cleanup_worktree_sync, commit_worktree_paths_sync,
    create_branch_worktree_sync, delete_branch_sync, find_repo_root_sync, git_head_sha_sync,
    meta_target_dir, run_cargo_in_worktree, run_host_xtask_arch_on_worktree, tail_lines,
};

fn create_swe_worktree_sync(repo_root: &Path) -> Result<(PathBuf, String), String> {
    let seq = SWE_SEQ.fetch_add(1, Ordering::Relaxed);
    let branch = format!("meta-rsi/swe-opt-{}-{seq}", std::process::id());
    let wt = std::env::temp_dir().join(format!("elfin_swe_wt_{}_{seq}", std::process::id()));
    create_branch_worktree_sync(repo_root, &branch, &wt)?;
    Ok((wt, branch))
}

const SWE_META_SCOPE_PREFIXES: &[&str] = &[
    "crates/tools/src/",
    "crates/engine/src/",
    "crates/context/src/",
];
const SWE_META_COMMIT_PATHS: &[&str] = &[
    "crates/tools/src",
    "crates/engine/src",
    "crates/context/src",
];

#[cfg(test)]
pub(crate) fn check_swe_scope_paths(paths: &[String]) -> Result<(), String> {
    crate::worktree::check_scope_paths(paths, SWE_META_SCOPE_PREFIXES)
}

fn check_swe_worktree_scope_sync(wt: &Path) -> Result<Vec<String>, String> {
    check_worktree_scope_sync(wt, SWE_META_SCOPE_PREFIXES)
}

fn has_infra_errors(rep: &SweEvalReport) -> bool {
    rep.tasks
        .iter()
        .any(|t| t.failure_category == "runtime_error")
}

fn check_delivery(base: &SweEvalReport, cand: &SweEvalReport) -> Result<(), String> {
    let ids = |r: &SweEvalReport| {
        r.tasks
            .iter()
            .map(|t| t.task_id.clone())
            .collect::<std::collections::BTreeSet<_>>()
    };
    if base.split != cand.split
        || base.tasks_total != cand.tasks_total
        || ids(base) != ids(cand)
        || base.require_new_branch != cand.require_new_branch
    {
        return Err("incomparable SWE tasks or delivery requirements".into());
    }
    match (base.tasks_delivered, cand.tasks_delivered) {
        (None, None) if !base.require_new_branch => Ok(()),
        (Some(b), Some(c)) if c >= b && c <= cand.tasks_resolved => Ok(()),
        _ => Err("required delivery regressed or cannot be verified".into()),
    }
}

pub(crate) fn check_swe_dev_improved(
    base: &SweEvalReport,
    cand: &SweEvalReport,
) -> Result<(), String> {
    if has_infra_errors(base) {
        return Err(
            "Dev baseline contains runtime_error tasks (infra noise); refusing promotion"
                .to_string(),
        );
    }
    if has_infra_errors(cand) {
        return Err(
            "Dev candidate contains runtime_error tasks (infra noise); refusing promotion"
                .to_string(),
        );
    }
    check_delivery(base, cand)?;
    if !cand.p2p_zero_regression {
        return Err("Dev P2P regression detected".to_string());
    }
    let resolved_up = cand.resolved_rate > base.resolved_rate;
    let f2p_up = cand.resolved_rate >= base.resolved_rate
        && cand.mean_f2p_pass_rate >= base.mean_f2p_pass_rate + 0.05;
    if !resolved_up && !f2p_up {
        return Err(format!(
            "Dev did not improve enough: cand(resolved={:.1}%, f2p={:.1}%) vs base(resolved={:.1}%, f2p={:.1}%)",
            cand.resolved_rate * 100.0,
            cand.mean_f2p_pass_rate * 100.0,
            base.resolved_rate * 100.0,
            base.mean_f2p_pass_rate * 100.0,
        ));
    }
    Ok(())
}

pub(crate) fn check_swe_heldout_no_regression(
    base: &SweEvalReport,
    cand: &SweEvalReport,
) -> Result<(), String> {
    if has_infra_errors(base) {
        return Err(
            "Held-out baseline contains runtime_error tasks (infra noise); refusing promotion"
                .to_string(),
        );
    }
    if has_infra_errors(cand) {
        return Err(
            "Held-out candidate contains runtime_error tasks (infra noise); refusing promotion"
                .to_string(),
        );
    }
    check_delivery(base, cand)?;
    if !cand.p2p_zero_regression {
        return Err("Held-out P2P regression detected".to_string());
    }
    if cand.resolved_rate < base.resolved_rate {
        return Err(format!(
            "Held-out resolved_rate regressed: {:.1}% < {:.1}%",
            cand.resolved_rate * 100.0,
            base.resolved_rate * 100.0
        ));
    }
    if cand.mean_f2p_pass_rate + 0.02 < base.mean_f2p_pass_rate {
        return Err(format!(
            "Held-out mean_f2p_pass_rate regressed: {:.1}% < {:.1}%",
            cand.mean_f2p_pass_rate * 100.0,
            base.mean_f2p_pass_rate * 100.0
        ));
    }
    Ok(())
}

fn commit_swe_winner_sync(wt: &Path, summary: &str) -> Result<(String, String), String> {
    let msg = format!("perf(agent): autonomous Task-Success Meta-RSI ({summary})");
    commit_worktree_paths_sync(wt, SWE_META_COMMIT_PATHS, &msg)
}

struct SweGateOutput {
    scope_clean: bool,
    arch_passed: bool,
    tests_passed: bool,
    clippy_passed: bool,
    golden_eval_passed: bool,
    dev_eval: Option<SweEvalReport>,
    heldout_eval: Option<SweEvalReport>,
    failure_summary: Option<String>,
}

fn run_split(
    wt: &Path,
    target: &Path,
    split: &str,
    model: &str,
    url: &str,
    delivery: Option<&str>,
) -> Result<String, String> {
    let mut args = vec![
        "run",
        "--locked",
        "--offline",
        "-p",
        "elfin-eval",
        "--",
        "--swe-eval",
        "--swe-split",
        split,
        "--model",
        model,
        "--base-url",
        url,
        "--json",
    ];
    args.extend(delivery);
    run_cargo_in_worktree(wt, target, &args, false, 1800)
}

fn evaluate_swe_gates_sync(
    host_repo_root: &Path,
    wt: &Path,
    target_dir: &Path,
    cfg: &LiveRsiConfig,
    delivery: Option<&str>,
    base_dev: &SweEvalReport,
    base_heldout: &SweEvalReport,
) -> SweGateOutput {
    if let Err(reason) = check_swe_worktree_scope_sync(wt) {
        return SweGateOutput {
            scope_clean: false,
            arch_passed: false,
            tests_passed: false,
            clippy_passed: false,
            golden_eval_passed: false,
            dev_eval: None,
            heldout_eval: None,
            failure_summary: Some(reason),
        };
    }

    if let Err(e) = run_host_xtask_arch_on_worktree(host_repo_root, target_dir, wt) {
        return SweGateOutput {
            scope_clean: true,
            arch_passed: false,
            tests_passed: false,
            clippy_passed: false,
            golden_eval_passed: false,
            dev_eval: None,
            heldout_eval: None,
            failure_summary: Some(format!("host xtask arch failed:\n{}", tail_lines(&e, 15))),
        };
    }

    if let Err(e) = run_cargo_in_worktree(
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
            "-p",
            "elfin-tools",
        ],
        true,
        600,
    ) {
        return SweGateOutput {
            scope_clean: true,
            arch_passed: true,
            tests_passed: false,
            clippy_passed: false,
            golden_eval_passed: false,
            dev_eval: None,
            heldout_eval: None,
            failure_summary: Some(format!(
                "context/engine/tools tests failed:\n{}",
                tail_lines(&e, 25)
            )),
        };
    }

    if let Err(e) = run_cargo_in_worktree(
        wt,
        target_dir,
        &[
            "clippy",
            "--locked",
            "--offline",
            "-p",
            "elfin-context",
            "-p",
            "elfin-engine",
            "-p",
            "elfin-tools",
            "-p",
            "elfin-eval",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        true,
        600,
    ) {
        return SweGateOutput {
            scope_clean: true,
            arch_passed: true,
            tests_passed: true,
            clippy_passed: false,
            golden_eval_passed: false,
            dev_eval: None,
            heldout_eval: None,
            failure_summary: Some(format!("clippy failed:\n{}", tail_lines(&e, 20))),
        };
    }

    let golden_ok = run_cargo_in_worktree(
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
    let lh_ok = run_cargo_in_worktree(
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
    )
    .ok()
    .and_then(|s| serde_json::from_str::<LongHorizonReport>(s.trim()).ok())
    .map(|lh| lh.task_passed && lh.cache_hit_rate >= 0.85 && lh.prefix_break_turns <= 3)
    .unwrap_or(false);
    if !golden_ok || !lh_ok {
        return SweGateOutput {
            scope_clean: true,
            arch_passed: true,
            tests_passed: true,
            clippy_passed: true,
            golden_eval_passed: false,
            dev_eval: None,
            heldout_eval: None,
            failure_summary: Some(format!("golden={golden_ok} long_horizon={lh_ok} failed")),
        };
    }

    let dev_res = run_split(wt, target_dir, "dev", &cfg.model, &cfg.base_url, delivery);
    let dev_eval = dev_res
        .as_ref()
        .ok()
        .and_then(|s| serde_json::from_str::<SweEvalReport>(s.trim()).ok());
    let Some(ref dev_rep) = dev_eval else {
        return SweGateOutput {
            scope_clean: true,
            arch_passed: true,
            tests_passed: true,
            clippy_passed: true,
            golden_eval_passed: true,
            dev_eval: None,
            heldout_eval: None,
            failure_summary: Some(format!(
                "dev --swe-eval failed: {}",
                dev_res.err().unwrap_or_else(|| "parse error".to_string())
            )),
        };
    };

    if let Err(reason) = check_swe_dev_improved(base_dev, dev_rep) {
        return SweGateOutput {
            scope_clean: true,
            arch_passed: true,
            tests_passed: true,
            clippy_passed: true,
            golden_eval_passed: true,
            dev_eval,
            heldout_eval: None,
            failure_summary: Some(reason),
        };
    }

    let held_res = run_split(
        wt,
        target_dir,
        "heldout",
        &cfg.model,
        &cfg.base_url,
        delivery,
    );
    let heldout_eval = held_res
        .as_ref()
        .ok()
        .and_then(|s| serde_json::from_str::<SweEvalReport>(s.trim()).ok());
    let failure_summary = match heldout_eval.as_ref() {
        Some(h) => check_swe_heldout_no_regression(base_heldout, h).err(),
        None => Some(format!(
            "heldout --swe-eval failed: {}",
            held_res.err().unwrap_or_else(|| "parse error".to_string())
        )),
    };

    SweGateOutput {
        scope_clean: true,
        arch_passed: true,
        tests_passed: true,
        clippy_passed: true,
        golden_eval_passed: true,
        dev_eval,
        heldout_eval,
        failure_summary,
    }
}

/// Live Second-Order Meta-RSI optimizing `elfin`'s coding-agent harness
/// (`crates/tools/src/**` and `crates/engine/src/**`) directly for DeepSWE task success rate.
pub async fn run_swe_meta_rsi_live(
    cfg: LiveRsiConfig,
    swe: &super::types::SweEvalConfig,
) -> Result<SweMetaRsiReport, String> {
    let api_key_ref = crate::runner::resolve_live_api_key_ref(&cfg.base_url, &cfg.model)?;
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
        create_swe_worktree_sync(&rr_wt)
    })
    .await
    .map_err(|e| format!("swe worktree blocking error: {e}"))??;

    let delivery = if swe.require_new_branch {
        Some("--swe-require-new-branch")
    } else {
        swe.require_commit.then_some("--swe-require-commit")
    };
    let res = run_swe_meta_rsi_in_wt(
        (&cfg, delivery),
        api_key_ref,
        &repo_root,
        &base_commit,
        &wt,
        &branch,
        started,
    )
    .await;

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

async fn run_swe_meta_rsi_in_wt(
    (cfg, delivery): (&LiveRsiConfig, Option<&'static str>),
    api_key_ref: &str,
    host_repo_root: &Path,
    base_commit: &str,
    wt: &Path,
    branch: &str,
    started: Instant,
) -> Result<SweMetaRsiReport, String> {
    let target_dir = meta_target_dir();
    let wt_b = wt.to_path_buf();
    let td_b = target_dir.clone();
    let model_b = cfg.model.clone();
    let url_b = cfg.base_url.clone();
    let (base_dev, base_heldout) = run_blocking_io(CancelToken::new(), move |_| {
        let dev_raw = run_split(&wt_b, &td_b, "dev", &model_b, &url_b, delivery)?;
        let dev = serde_json::from_str::<SweEvalReport>(dev_raw.trim())
            .map_err(|e| format!("parse base dev SweEvalReport: {e}"))?;
        let held_raw = run_split(&wt_b, &td_b, "heldout", &model_b, &url_b, delivery)?;
        let held = serde_json::from_str::<SweEvalReport>(held_raw.trim())
            .map_err(|e| format!("parse base heldout SweEvalReport: {e}"))?;
        Ok::<_, String>((dev, held))
    })
    .await
    .map_err(|e| format!("swe baseline blocking error: {e}"))??;

    let app = App::new();
    let provider_cfg = crate::runner::build_live_provider_config_with_alias(
        &cfg.base_url,
        &cfg.model,
        api_key_ref,
        "proposer",
        crate::catalog::default_max_tokens_for_model(&cfg.model, false),
    );
    let (app, _) = close_on_error(
        app.plugin(Arc::new(ProviderPlugin::new()), provider_cfg)
            .await
            .map_err(|e| format!("mount swe meta provider: {e}")),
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
                    "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "CARGO_HOME", "RUSTC", "CARGO", "RUSTFLAGS",
                    "CARGO_TARGET_DIR", "LOCALAPPDATA"
                ]
            }),
        )
        .await
        .map_err(|e| format!("mount swe meta tools: {e}")),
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
        .map_err(|e| format!("mount swe meta approval: {e}")),
        app,
    )
    .await?;

    let sys = "You are an autonomous Rust Agent-Harness Engineer improving `elfin`'s real-world software engineering task success rate.\n\
        Rules:\n\
        1. Only modify files under `crates/tools/src/`, `crates/engine/src/`, or `crates/context/src/` (never touch `crates/eval/`, tests, `Cargo.toml`, or `xtask/`).\n\
        2. Inspect `crates/tools/src/fs_tools/`, `crates/tools/src/shell/`, `crates/engine/src/policy/`, `crates/engine/src/run/`, and `crates/context/src/` to diagnose why the agent failed or timed out on Dev tasks (e.g., `read_file` line/byte budget, `edit_file` mismatch feedback, `search_files` ergonomics, tool error recovery, context compaction/pruning, or turn/convergence guidance).\n\
        3. Keep ALL existing tests, `xtask arch` guards, and KV-cache stability intact.\n\
        4. Verify locally via `shell` with `CARGO_TARGET_DIR` set to the pre-warmed target dir using `cargo test --locked --offline -p elfin-context -p elfin-engine -p elfin-tools` and `cargo clippy --locked --offline -p elfin-context -p elfin-engine -p elfin-tools --all-targets -- -D warnings` before finishing.";

    let (app, _) = close_on_error(
        app.plugin(Arc::new(elfin_context::ContextPlugin::new()), json!({}))
            .await
            .map_err(|e| format!("mount swe meta context: {e}")),
        app,
    )
    .await?;

    let (app, _) = close_on_error(
        app.plugin(
            Arc::new(EnginePlugin::new()),
            json!({ "default_model": "proposer", "approval_mode": "allow_all", "default_system_prompt": sys }),
        )
        .await
        .map_err(|e| format!("mount swe meta engine: {e}")),
        app,
    )
    .await?;

    let engine = EngineContractClient::new(&app.root);
    let session_id = "swe-meta-rsi";
    let mut rounds = Vec::new();
    let mut promoted = false;
    let mut final_dev = base_dev.clone();
    let mut final_heldout = base_heldout.clone();
    let mut winning_branch = None;
    let mut winning_commit = None;
    let mut diff_stat = None;

    let dev_diag: String = base_dev
        .tasks
        .iter()
        .map(|t| {
            let sh_errs: Vec<&str> = t
                .shell_error_samples
                .iter()
                .take(3)
                .map(String::as_str)
                .collect();
            let ed_errs: Vec<&str> = t
                .edit_error_samples
                .iter()
                .take(3)
                .map(String::as_str)
                .collect();
            format!(
                "- {} (resolved={}, status={}, cat={}, f2p={}/{}, p2p={}/{}, turns={}, calls={}, test_command_requests={}, edit_errs={}, multi_hunk={}, tools={:?}, tool_errs={:?}, sh_err_samples={:?}, ed_err_samples={:?}, patch={}B, failures={:?})",
                t.task_id,
                t.resolved,
                t.run_status,
                t.failure_category,
                t.f2p_passed,
                t.f2p_total,
                t.p2p_passed,
                t.p2p_total,
                t.agent_turns,
                t.agent_tool_calls,
                t.test_command_requests,
                t.edit_failures,
                t.edit_multi_hunk_calls,
                t.tool_calls_by_name,
                t.tool_errors_by_name,
                sh_errs,
                ed_errs,
                t.patch_bytes,
                t.top_failures
            )
        })
        .collect::<Vec<_>>()
        .join("\n");

    let mut feedback = format!(
        "Clean HEAD DeepSWE Baseline (`{base_commit}`):\n\
         - Dev: resolved={}/{} ({:.1}%), mean_f2p={:.1}%, p2p_zero_reg={}\n\
         {dev_diag}\n\
         - Held-out: resolved={}/{} ({:.1}%), mean_f2p={:.1}%\n\
         Pre-warmed CARGO_TARGET_DIR: `{}`\n\
         Goal: improve `crates/tools/src/`, `crates/engine/src/`, and/or `crates/context/src/` so Dev `resolved_rate` increases OR `mean_f2p_pass_rate` increases by >=5% with zero P2P/Held-out/KV-cache regression.",
        base_dev.tasks_resolved,
        base_dev.tasks_total,
        base_dev.resolved_rate * 100.0,
        base_dev.mean_f2p_pass_rate * 100.0,
        base_dev.p2p_zero_regression,
        base_heldout.tasks_resolved,
        base_heldout.tasks_total,
        base_heldout.resolved_rate * 100.0,
        base_heldout.mean_f2p_pass_rate * 100.0,
        target_dir.display(),
    );

    for round in 1..=cfg.max_rounds.max(1) {
        let mut req = RunRequest::user_text(session_id, feedback.clone());
        req.budget = Some(TurnBudget {
            max_turns: Some(26),
            max_tool_calls: Some(36),
            max_wall_time_ms: Some(240_000),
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
        let cfg_g = cfg.clone();
        let bd_g = base_dev.clone();
        let bh_g = base_heldout.clone();
        let g = match run_blocking_io(CancelToken::new(), move |_| {
            evaluate_swe_gates_sync(&hr_g, &wt_g, &td_g, &cfg_g, delivery, &bd_g, &bh_g)
        })
        .await
        .map_err(|e| format!("swe gate blocking error: {e}"))
        {
            Ok(g) => g,
            Err(err) => {
                app.close().await;
                return Err(err);
            }
        };

        let ok = g.scope_clean
            && g.arch_passed
            && g.tests_passed
            && g.clippy_passed
            && g.golden_eval_passed
            && g.dev_eval.is_some()
            && g.heldout_eval.is_some()
            && g.failure_summary.is_none();

        let reason = if let (true, Some(d), Some(h)) =
            (ok, g.dev_eval.as_ref(), g.heldout_eval.as_ref())
        {
            format!(
                "Dev resolved {:.1}%->{:.1}%, F2P {:.1}%->{:.1}%; Heldout resolved {:.1}%->{:.1}%, F2P {:.1}%->{:.1}%",
                base_dev.resolved_rate * 100.0,
                d.resolved_rate * 100.0,
                base_dev.mean_f2p_pass_rate * 100.0,
                d.mean_f2p_pass_rate * 100.0,
                base_heldout.resolved_rate * 100.0,
                h.resolved_rate * 100.0,
                base_heldout.mean_f2p_pass_rate * 100.0,
                h.mean_f2p_pass_rate * 100.0,
            )
        } else {
            g.failure_summary
                .clone()
                .unwrap_or_else(|| "gate failed".to_string())
        };

        rounds.push(SweMetaRsiRoundSummary {
            round,
            round_id: format!("swe-live-r{round}"),
            agent_turns: turns,
            agent_tool_calls: tool_calls,
            input_tokens: in_tok,
            output_tokens: out_tok,
            cache_read_tokens: cache_tok,
            llm_cache_hit_rate: llm_hit,
            scope_clean: g.scope_clean,
            arch_passed: g.arch_passed,
            tests_passed: g.tests_passed,
            clippy_passed: g.clippy_passed,
            golden_eval_passed: g.golden_eval_passed,
            dev_eval: g.dev_eval.clone(),
            heldout_eval: g.heldout_eval.clone(),
            pareto_improved: ok,
            decision: if ok {
                "promoted".to_string()
            } else {
                "rejected_at_gate".to_string()
            },
            reason: reason.clone(),
        });

        if ok {
            if let Some(d) = g.dev_eval {
                final_dev = d;
            }
            if let Some(h) = g.heldout_eval {
                final_heldout = h;
            }
            let wt_c = wt.to_path_buf();
            let r_c = reason.clone();
            let commit_result = run_blocking_io(CancelToken::new(), move |_| {
                commit_swe_winner_sync(&wt_c, &r_c)
            })
            .await
            .map_err(|e| format!("commit swe winner blocking error: {e}"))
            .and_then(|result| result);
            let (sha, stat) = match commit_result {
                Ok(committed) => committed,
                Err(err) => {
                    app.close().await;
                    return Err(err);
                }
            };
            winning_branch = Some(branch.to_string());
            winning_commit = Some(sha);
            diff_stat = Some(stat);
            promoted = true;
            break;
        }

        feedback = format!(
            "Round {round} rejected by 6-gate SWE Meta-RSI controller: {reason}\n\
             Refine your harness improvement under `crates/tools/src/`, `crates/engine/src/`, or `crates/context/src/` and re-verify."
        );
    }

    app.close().await;
    Ok(SweMetaRsiReport {
        passed: promoted,
        mode: format!("swe_live_{}", cfg.model),
        base_commit: base_commit.to_string(),
        baseline_dev: base_dev,
        baseline_heldout: base_heldout,
        final_dev,
        final_heldout,
        winning_branch,
        winning_commit,
        diff_stat,
        rounds,
        total_elapsed_ms: started.elapsed().as_millis() as u64,
    })
}
