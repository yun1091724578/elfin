use cordis::core::CancelToken;
use cordis_process::run_blocking_io;
use elfin_eval::{
    builtin_golden_suite, compare_reports, run_autonomous_rsi_closed_loop, run_head_benchmark,
    run_live_rsi_closed_loop, run_long_horizon_kv_benchmark, run_meta_rsi_demo,
    run_meta_rsi_head_live, run_meta_rsi_live, run_swe_eval, run_swe_meta_rsi_live,
    run_swe_smoke_cache, run_t3_soak_suite, EvalReport, EvalRunner, LiveRsiConfig, SoakConfig,
    SweEvalConfig, SweSplit, SweStrategyProfile,
};
use std::path::PathBuf;
use std::process::ExitCode;

fn write_text_sync(path: &str, raw: &str) -> std::io::Result<()> {
    std::fs::write(path, raw)
}

fn read_text_sync(path: &str) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut json_out = false;
    let mut rsi_demo = false;
    let mut rsi_live = false;
    let mut long_horizon = false;
    let mut head_bench = false;
    let mut meta_rsi = false;
    let mut meta_rsi_live = false;
    let mut meta_rsi_head = false;
    let mut swe_eval = false;
    let mut swe_smoke_cache = false;
    let mut swe_meta_rsi = false;
    let mut swe_cfg = SweEvalConfig::default();
    let mut swe_strategy_path: Option<String> = None;
    let mut cli_max_turns = false;
    let mut cli_max_tool_calls = false;
    let mut cli_max_wall_time_ms = false;
    let mut soak = false;
    let mut soak_cfg = SoakConfig::default();
    let mut live_base_url = "https://api.deepseek.com/v1".to_string();
    let mut live_model = "deepseek-flash".to_string();
    let mut live_max_rounds: u32 = 3;
    let mut live_trials: u32 = 1;
    let mut bench_iters: usize = 20;
    let mut baseline_path: Option<String> = None;
    let mut write_baseline_path: Option<String> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json_out = true,
            "--rsi-demo" => rsi_demo = true,
            "--rsi-live" => rsi_live = true,
            "--long-horizon" => long_horizon = true,
            "--head-bench" => head_bench = true,
            "--meta-rsi" => meta_rsi = true,
            "--meta-rsi-live" => meta_rsi_live = true,
            "--meta-rsi-head" => meta_rsi_head = true,
            "--swe-eval" => swe_eval = true,
            "--swe-smoke-cache" => swe_smoke_cache = true,
            "--swe-meta-rsi" => swe_meta_rsi = true,
            "--swe-bench-root" => {
                if let Some(v) = args.next() {
                    swe_cfg.bench_tasks_root = PathBuf::from(v);
                }
            }
            "--swe-split" => {
                if let Some(v) = args.next() {
                    swe_cfg.split = match v.as_str() {
                        "dev" => SweSplit::Dev,
                        "heldout" => SweSplit::Heldout,
                        _ => SweSplit::All,
                    };
                }
            }
            "--swe-tasks" => {
                if let Some(v) = args.next() {
                    swe_cfg.task_filter = v
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect();
                }
            }
            "--swe-max-turns" => {
                if let Some(v) = args.next() {
                    if let Ok(n) = v.parse::<u32>() {
                        swe_cfg.max_turns = n.max(1);
                        cli_max_turns = true;
                    }
                }
            }
            "--swe-max-tool-calls" => {
                if let Some(v) = args.next() {
                    if let Ok(n) = v.parse::<u32>() {
                        swe_cfg.max_tool_calls = n.max(1);
                        cli_max_tool_calls = true;
                    }
                }
            }
            "--swe-max-wall-time-ms" => {
                if let Some(v) = args.next() {
                    if let Ok(n) = v.parse::<u64>() {
                        swe_cfg.max_wall_time_ms = n.max(1_000);
                        cli_max_wall_time_ms = true;
                    }
                }
            }
            "--swe-strategy" => swe_strategy_path = args.next(),
            "--soak" => soak = true,
            "--soak-requests" => {
                if let Some(v) = args.next() {
                    if let Ok(n) = v.parse::<usize>() {
                        soak_cfg.sustained_requests = n.max(1);
                    }
                }
            }
            "--soak-concurrency" => {
                if let Some(v) = args.next() {
                    if let Ok(n) = v.parse::<usize>() {
                        soak_cfg.concurrency = n.max(1);
                    }
                }
            }
            "--base-url" => {
                if let Some(v) = args.next() {
                    live_base_url = v;
                }
            }
            "--model" => {
                if let Some(v) = args.next() {
                    live_model = v;
                }
            }
            "--max-rounds" => {
                if let Some(v) = args.next() {
                    if let Ok(n) = v.parse::<u32>() {
                        live_max_rounds = n.max(1);
                    }
                }
            }
            "--trials" => {
                if let Some(v) = args.next() {
                    if let Ok(n) = v.parse::<u32>() {
                        live_trials = n.max(1);
                    }
                }
            }
            "--bench-iters" => {
                if let Some(v) = args.next() {
                    if let Ok(n) = v.parse::<usize>() {
                        bench_iters = n;
                    }
                }
            }
            "--baseline" => baseline_path = args.next(),
            "--write-baseline" => write_baseline_path = args.next(),
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::from(2);
            }
        }
    }

    if let Some(path) = swe_strategy_path {
        let raw = match run_blocking_io(CancelToken::new(), move |_| read_text_sync(&path)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                eprintln!("failed to read --swe-strategy file: {e}");
                return ExitCode::from(2);
            }
            Err(e) => {
                eprintln!("failed to read --swe-strategy file: {e}");
                return ExitCode::from(2);
            }
        };
        let profile = match SweStrategyProfile::from_json_str(&raw) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        };
        if !cli_max_turns {
            if let Some(n) = profile.max_turns {
                swe_cfg.max_turns = n;
            }
        }
        if !cli_max_tool_calls {
            if let Some(n) = profile.max_tool_calls {
                swe_cfg.max_tool_calls = n;
            }
        }
        if !cli_max_wall_time_ms {
            if let Some(ms) = profile.max_wall_time_ms {
                swe_cfg.max_wall_time_ms = ms;
            }
        }
        swe_cfg.strategy = profile;
    }

    if long_horizon {
        match run_long_horizon_kv_benchmark().await {
            Ok(rep) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).expect("serialize LongHorizonReport")
                    );
                } else {
                    println!(
                        "long-horizon KV benchmark: passed={} turns={} cache_hit={:.1}% prefix_breaks={} cached={} uncached={} max_tokens={} p95={}us",
                        rep.task_passed,
                        rep.turns,
                        rep.cache_hit_rate * 100.0,
                        rep.prefix_break_turns,
                        rep.total_cached_tokens,
                        rep.total_uncached_tokens,
                        rep.max_turn_tokens,
                        rep.p95_turn_us
                    );
                }
                return if rep.task_passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
            }
            Err(e) => {
                eprintln!("long-horizon KV benchmark error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if swe_smoke_cache {
        match run_swe_smoke_cache(swe_cfg).await {
            Ok(rep) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).expect("serialize SweSmokeReport")
                    );
                } else {
                    println!(
                        "elfin DeepSWE smoke-cache: {}/{} passed (elapsed={}ms)",
                        rep.tasks_passed, rep.tasks_total, rep.total_elapsed_ms
                    );
                    for t in &rep.tasks {
                        println!(
                            "  [{}] {} ({}, {}) | p2p={}/{} f2p={}/{} | {}ms | {:?}",
                            if t.ok { "OK" } else { "FAIL" },
                            t.task_id,
                            t.split,
                            t.language,
                            t.p2p_passed,
                            t.p2p_total,
                            t.f2p_passed,
                            t.f2p_total,
                            t.elapsed_ms,
                            t.error
                        );
                    }
                }
                return if rep.tasks_passed == rep.tasks_total {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
            }
            Err(e) => {
                eprintln!("elfin DeepSWE smoke-cache error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if swe_eval {
        swe_cfg.base_url = live_base_url;
        swe_cfg.model = live_model;
        match run_swe_eval(swe_cfg).await {
            Ok(rep) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).expect("serialize SweEvalReport")
                    );
                } else {
                    println!(
                        "elfin DeepSWE ({}, {}): resolved={}/{} ({:.1}%), mean_f2p={:.1}%, p2p_zero_reg={}, llm_cache_hit={:.1}%, elapsed={}ms",
                        rep.split,
                        rep.model,
                        rep.tasks_resolved,
                        rep.tasks_total,
                        rep.resolved_rate * 100.0,
                        rep.mean_f2p_pass_rate * 100.0,
                        rep.p2p_zero_regression,
                        rep.llm_cache_hit_rate * 100.0,
                        rep.total_elapsed_ms
                    );
                    for t in &rep.tasks {
                        println!(
                            "  [{}] {} ({}) | status={} cat={} | f2p={}/{} ({:.1}%) p2p={}/{} | turns={} calls={} pytest={} edit_errs={} patch={}B | {:?}",
                            if t.resolved { "PASS" } else { "FAIL" },
                            t.task_id,
                            t.split,
                            t.run_status,
                            t.failure_category,
                            t.f2p_passed,
                            t.f2p_total,
                            t.f2p_pass_rate * 100.0,
                            t.p2p_passed,
                            t.p2p_total,
                            t.agent_turns,
                            t.agent_tool_calls,
                            t.shell_pytest_runs,
                            t.edit_failures,
                            t.patch_bytes,
                            t.top_failures
                        );
                    }
                }
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("elfin DeepSWE eval error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if swe_meta_rsi {
        match run_swe_meta_rsi_live(LiveRsiConfig {
            base_url: live_base_url,
            model: live_model,
            max_rounds: live_max_rounds,
            trials: 1,
        })
        .await
        {
            Ok(rep) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).expect("serialize SweMetaRsiReport")
                    );
                } else {
                    println!(
                        "elfin DeepSWE Meta-RSI ({}): passed={} dev_resolved={:.1}%->{:.1}% dev_f2p={:.1}%->{:.1}% branch={:?} elapsed={}ms",
                        rep.mode,
                        rep.passed,
                        rep.baseline_dev.resolved_rate * 100.0,
                        rep.final_dev.resolved_rate * 100.0,
                        rep.baseline_dev.mean_f2p_pass_rate * 100.0,
                        rep.final_dev.mean_f2p_pass_rate * 100.0,
                        rep.winning_branch,
                        rep.total_elapsed_ms
                    );
                    for r in &rep.rounds {
                        println!(
                            "  [{}] round {} ({}) | scope={} arch={} tests={} clippy={} golden={} pareto={} | {}",
                            r.decision,
                            r.round,
                            r.round_id,
                            r.scope_clean,
                            r.arch_passed,
                            r.tests_passed,
                            r.clippy_passed,
                            r.golden_eval_passed,
                            r.pareto_improved,
                            r.reason
                        );
                    }
                }
                return if rep.passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
            }
            Err(e) => {
                eprintln!("elfin DeepSWE Meta-RSI error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if head_bench {
        match run_head_benchmark().await {
            Ok(rep) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).expect("serialize HeadBenchReport")
                    );
                } else {
                    println!(
                        "head benchmark: semantic={} proj_p50={}us est_p50={}us fixture_tokens={} kv_hit={:.1}% breaks={} uncached={}",
                        rep.semantic_checks_passed,
                        rep.projection_p50_us,
                        rep.estimate_p50_us,
                        rep.fixture_tokens,
                        rep.long_horizon.cache_hit_rate * 100.0,
                        rep.long_horizon.prefix_break_turns,
                        rep.long_horizon.total_uncached_tokens
                    );
                }
                return if rep.semantic_checks_passed && rep.long_horizon.task_passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
            }
            Err(e) => {
                eprintln!("head benchmark error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if meta_rsi_head {
        match run_meta_rsi_head_live(LiveRsiConfig {
            base_url: live_base_url,
            model: live_model,
            max_rounds: live_max_rounds,
            trials: 1,
        })
        .await
        {
            Ok(rep) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).expect("serialize HeadMetaRsiReport")
                    );
                } else {
                    println!(
                        "elfin Clean-HEAD Meta-RSI ({}): passed={} base={} proj_p50={}us -> {}us est_p50={}us -> {}us branch={:?} elapsed={}ms",
                        rep.mode,
                        rep.passed,
                        &rep.base_commit[..12.min(rep.base_commit.len())],
                        rep.baseline.projection_p50_us,
                        rep.final_bench.projection_p50_us,
                        rep.baseline.estimate_p50_us,
                        rep.final_bench.estimate_p50_us,
                        rep.winning_branch,
                        rep.total_elapsed_ms
                    );
                    for r in &rep.rounds {
                        println!(
                            "  [{}] round {} ({}) | scope={} arch={} tests={} clippy={} golden={} pareto={} | {}",
                            r.decision,
                            r.round,
                            r.round_id,
                            r.scope_clean,
                            r.arch_passed,
                            r.engine_tests_passed,
                            r.clippy_passed,
                            r.golden_eval_passed,
                            r.pareto_improved,
                            r.reason
                        );
                    }
                }
                return if rep.passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
            }
            Err(e) => {
                eprintln!("elfin Clean-HEAD Meta-RSI error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if meta_rsi || meta_rsi_live {
        let res = if meta_rsi_live {
            run_meta_rsi_live(LiveRsiConfig {
                base_url: live_base_url,
                model: live_model,
                max_rounds: live_max_rounds,
                trials: 1,
            })
            .await
        } else {
            run_meta_rsi_demo().await
        };
        match res {
            Ok(rep) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).expect("serialize MetaRsiReport")
                    );
                } else {
                    println!(
                        "elfin Meta-RSI ({}): passed={} baseline_hit={:.1}% (breaks={}) -> final_hit={:.1}% (breaks={}) elapsed={}ms",
                        rep.mode,
                        rep.passed,
                        rep.baseline.cache_hit_rate * 100.0,
                        rep.baseline.prefix_break_turns,
                        rep.final_long_horizon.cache_hit_rate * 100.0,
                        rep.final_long_horizon.prefix_break_turns,
                        rep.total_elapsed_ms
                    );
                    for r in &rep.rounds {
                        println!(
                            "  [{}] round {} ({}) | arch={} tests={} golden={} pareto={} | {}",
                            r.decision,
                            r.round,
                            r.round_id,
                            r.arch_passed,
                            r.engine_tests_passed,
                            r.golden_eval_passed,
                            r.pareto_improved,
                            r.reason
                        );
                    }
                }
                return if rep.passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
            }
            Err(e) => {
                eprintln!("elfin Meta-RSI error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if soak {
        match run_t3_soak_suite(soak_cfg).await {
            Ok(rep) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).expect("serialize SoakReport")
                    );
                } else {
                    println!(
                        "elfin T3 soak: passed={} elapsed={}ms",
                        rep.passed, rep.total_elapsed_ms
                    );
                    println!(
                        "  sustained_rpc: {}/{} ok, {:.0} rps, p50={}us p95={}us p99={}us max={}us pid_preserved={} traced={}",
                        rep.sustained_rpc.ok_count,
                        rep.sustained_rpc.requests,
                        rep.sustained_rpc.throughput_rps,
                        rep.sustained_rpc.p50_us,
                        rep.sustained_rpc.p95_us,
                        rep.sustained_rpc.p99_us,
                        rep.sustained_rpc.max_us,
                        rep.sustained_rpc.pid_preserved,
                        rep.sustained_rpc.traced_sha_match_count
                    );
                    println!(
                        "  backpressure: ok={} capacity_rejected={} transport_err={} pid_preserved={} tripped={} post_health={}",
                        rep.backpressure.ok_count,
                        rep.backpressure.capacity_rejected,
                        rep.backpressure.transport_errors,
                        rep.backpressure.pid_preserved,
                        rep.backpressure.supervisor_tripped,
                        rep.backpressure.post_burst_health_ok
                    );
                    println!(
                        "  cancel_reconfigure: fast={}/{} not_exec={} unknown={} transport_err={} p95={}us final_tag={} converged={}",
                        rep.cancel_reconfigure.fast_ok,
                        rep.cancel_reconfigure.fast_expected,
                        rep.cancel_reconfigure.cancelled_not_executed,
                        rep.cancel_reconfigure.cancelled_unknown,
                        rep.cancel_reconfigure.transport_errors,
                        rep.cancel_reconfigure.fast_p95_us,
                        rep.cancel_reconfigure.final_tag,
                        rep.cancel_reconfigure.converged_to_final_gen
                    );
                    println!(
                        "  rolling_canary: gens={} promoted={} rolled_back={} active={} ({}..)",
                        rep.rolling_canary.generations_tested,
                        rep.rolling_canary.promoted_count,
                        rep.rolling_canary.rolled_back_count,
                        rep.rolling_canary.final_active_version,
                        &rep.rolling_canary.final_active_sha256[..12]
                    );
                }
                return if rep.passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
            }
            Err(e) => {
                eprintln!("elfin T3 soak error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if rsi_live {
        let cfg = LiveRsiConfig {
            base_url: live_base_url,
            model: live_model,
            max_rounds: live_max_rounds,
            trials: live_trials,
        };
        match run_live_rsi_closed_loop(cfg).await {
            Ok(rep) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).expect("serialize LiveRsiSuiteReport")
                    );
                } else {
                    println!(
                        "elfin live RSI ({}): promoted={}/{} (first_round={:.1}%, convergence={:.1}%, avg_rounds={:.2}) tokens(in={}, out={}, cache={}, hit={:.1}%) avg_elapsed={}ms",
                        rep.model,
                        rep.trials_promoted,
                        rep.trials_total,
                        rep.first_round_fix_rate * 100.0,
                        rep.convergence_rate * 100.0,
                        rep.avg_rounds_to_promote,
                        rep.total_input_tokens,
                        rep.total_output_tokens,
                        rep.total_cache_read_tokens,
                        rep.cache_hit_rate * 100.0,
                        rep.avg_elapsed_ms
                    );
                    for t in &rep.trials {
                        println!(
                            "  trial #{}: promoted={} rounds={} baseline={}/{} -> final={}/{} cache_hit={:.1}% calls={} elapsed={}ms",
                            t.trial,
                            t.promoted,
                            t.rounds_used,
                            t.baseline_score,
                            t.baseline_total,
                            t.post_promote_score,
                            t.baseline_total,
                            t.cache_hit_rate * 100.0,
                            t.total_agent_tool_calls,
                            t.elapsed_ms
                        );
                    }
                }
                return if rep.trials_promoted == rep.trials_total {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
            }
            Err(e) => {
                eprintln!("elfin live RSI error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    if rsi_demo {
        match run_autonomous_rsi_closed_loop().await {
            Ok(rep) => {
                if json_out {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&rep).expect("serialize RsiClosedLoopReport")
                    );
                } else {
                    println!(
                        "elfin RSI closed loop: passed={} baseline={}/{} (sha256={}.., p95={}us) -> final={}/{} (sha256={}..) agent_tool_calls={} elapsed={}ms",
                        rep.passed,
                        rep.baseline_score,
                        rep.baseline_total,
                        &rep.baseline_sha256[..12],
                        rep.baseline_p95_us,
                        rep.post_promote_score,
                        rep.baseline_total,
                        &rep.final_active_sha256[..12],
                        rep.total_agent_tool_calls,
                        rep.total_elapsed_ms
                    );
                    for r in &rep.rounds {
                        println!(
                            "  [{}] {} | sha={}.. | staging={} ({}/{}) | canary_err={:.2} | shadow_reg={} | p95={}us | traces={} | {}",
                            r.decision,
                            r.round_id,
                            &r.candidate_sha256[..12],
                            r.staging_passed,
                            r.staging_score,
                            rep.baseline_total,
                            r.canary_error_rate,
                            r.shadow_semantic_regressions,
                            r.candidate_p95_us,
                            r.observed_trace_sha256s.len(),
                            r.reason
                        );
                    }
                }
                return if rep.passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
            }
            Err(e) => {
                eprintln!("elfin RSI closed loop error: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let runner = EvalRunner::new();
    let suite = builtin_golden_suite();
    let mut report = runner.run_suite(&suite).await;
    if bench_iters > 0 {
        report.bench = Some(runner.run_dispatch_bench(bench_iters).await);
    }

    if let Some(path) = write_baseline_path {
        match serde_json::to_string_pretty(&report) {
            Ok(raw) => {
                let p = path.clone();
                match run_blocking_io(CancelToken::new(), move |_| write_text_sync(&p, &raw)).await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        eprintln!("failed writing baseline `{path}`: {e}");
                        return ExitCode::from(1);
                    }
                    Err(e) => {
                        eprintln!("failed writing baseline `{path}`: {e}");
                        return ExitCode::from(1);
                    }
                }
            }
            Err(e) => {
                eprintln!("failed serializing baseline: {e}");
                return ExitCode::from(1);
            }
        }
    }

    let mut regression_failed = false;
    if let Some(path) = baseline_path {
        let p = path.clone();
        let loaded = run_blocking_io(CancelToken::new(), move |_| read_text_sync(&p))
            .await
            .ok()
            .and_then(Result::ok)
            .and_then(|raw| serde_json::from_str::<EvalReport>(&raw).ok());
        match loaded {
            Some(base) => {
                let cmp = compare_reports(&base, &report, 2.5);
                if !cmp.passed {
                    regression_failed = true;
                    for reg in cmp.regressions {
                        eprintln!("REGRESSION: {reg}");
                    }
                }
            }
            None => {
                eprintln!("failed loading baseline `{path}`");
                return ExitCode::from(1);
            }
        }
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialize EvalReport")
        );
    } else {
        println!(
            "elfin eval: {}/{} passed ({:.1}%), p50={}ms, p95={}ms, tokens(in={}, out={})",
            report.passed_cases,
            report.total_cases,
            report.pass_rate * 100.0,
            report.p50_ms,
            report.p95_ms,
            report.total_input_tokens,
            report.total_output_tokens
        );
        if let Some(b) = &report.bench {
            println!(
                "dispatch bench ({} iters): total={}ms avg={:.1}us p50={}us p95={}us",
                b.iterations, b.total_ms, b.avg_us_per_run, b.p50_us, b.p95_us
            );
        }
        for c in &report.cases {
            let mark = if c.passed { "PASS" } else { "FAIL" };
            println!(
                "  [{mark}] {} ({}) {}ms spans={} {:?}",
                c.id, c.category, c.elapsed_ms, c.trace_spans, c.failure_reasons
            );
        }
    }

    if report.passed_cases == report.total_cases && !regression_failed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
