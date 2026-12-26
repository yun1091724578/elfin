#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod cli_args;

use cli_args::{parse_eval_args, EvalCliArgs};
use corin::core::run_blocking_io;
use corin::core::CancelToken;
use elfin_eval::{
    builtin_golden_suite, compare_reports, compare_swe_report_files, format_swe_comparison_lines,
    format_swe_repeated_lines, format_swe_report_lines, format_swe_smoke_lines,
    run_autonomous_rsi_closed_loop, run_head_benchmark, run_live_rsi_closed_loop,
    run_long_horizon_kv_benchmark, run_meta_rsi_demo, run_meta_rsi_head_live, run_meta_rsi_live,
    run_swe_eval, run_swe_eval_repeated, run_swe_meta_rsi_live, run_swe_smoke_cache,
    run_t3_soak_suite, EvalReport, EvalRunner, LiveRsiConfig, SweStrategyProfile,
};
use std::process::ExitCode;

fn short_sha(s: &str) -> &str {
    elfin_ir::short_sha_prefix(s)
}

fn write_text_sync(path: &str, raw: &str) -> std::io::Result<()> {
    std::fs::write(path, raw)
}

fn read_text_sync(path: &str) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

fn print_pretty_json<T: serde::Serialize>(val: &T, label: &str) -> Result<(), ExitCode> {
    match serde_json::to_string_pretty(val) {
        Ok(raw) => {
            println!("{raw}");
            Ok(())
        }
        Err(err) => {
            eprintln!("failed serializing {label}: {err}");
            Err(ExitCode::from(1))
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    #[cfg(feature = "driver-experiment")]
    if std::env::args_os()
        .skip(1)
        .eq([std::ffi::OsString::from("--driver-benchmark")])
    {
        return match elfin_host::driver_eval::benchmark().await {
            Ok(report) => print_pretty_json(&report, "driver benchmark")
                .map_or_else(|e| e, |_| ExitCode::SUCCESS),
            Err(e) => {
                eprintln!("driver benchmark failed: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if let Some(bridge_res) =
        elfin_eval::try_parse_internal_proxy_bridge_os(std::env::args_os().skip(1))
    {
        return match bridge_res {
            Ok(bridge) => match elfin_eval::run_internal_proxy_bridge(&bridge).await {
                Ok(code) => ExitCode::from(code),
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            },
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(2)
            }
        };
    }

    let EvalCliArgs {
        help,
        json_out,
        rsi_demo,
        rsi_live,
        long_horizon,
        head_bench,
        meta_rsi,
        meta_rsi_live,
        meta_rsi_head,
        swe_eval,
        swe_compare,
        swe_repeat,
        min_resolved,
        swe_smoke_cache,
        swe_meta_rsi,
        mut swe_cfg,
        swe_strategy_path,
        cli_max_turns,
        cli_max_tool_calls,
        cli_max_wall_time_ms,
        soak,
        soak_cfg,
        live_base_url,
        live_model,
        live_max_rounds,
        live_trials,
        bench_iters,
        baseline_path,
        write_baseline_path,
        prod_stack,
    } = match parse_eval_args(std::env::args().skip(1)) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(2);
        }
    };

    if help {
        print!("{}", elfin_eval::eval_usage_text());
        return ExitCode::SUCCESS;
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
                    if let Err(code) = print_pretty_json(&rep, "LongHorizonReport") {
                        return code;
                    }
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
                    if let Err(code) = print_pretty_json(&rep, "SweSmokeReport") {
                        return code;
                    }
                } else {
                    for line in format_swe_smoke_lines(&rep) {
                        println!("{line}");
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

    if let Some((base_path, cand_path)) = swe_compare {
        return match compare_swe_report_files(base_path, cand_path).await {
            Ok(cmp) => {
                if json_out {
                    if let Err(code) = print_pretty_json(&cmp, "SweReportComparison") {
                        return code;
                    }
                } else {
                    for line in format_swe_comparison_lines(&cmp) {
                        println!("{line}");
                    }
                }
                ExitCode::SUCCESS
            }
            Err(reason) => {
                eprintln!("--swe-compare rejected (fail-closed): {reason}");
                ExitCode::from(1)
            }
        };
    }

    if swe_eval {
        swe_cfg.base_url = live_base_url;
        swe_cfg.model = live_model;
        if swe_repeat > 1 {
            return match run_swe_eval_repeated(swe_cfg, swe_repeat).await {
                Ok(agg) => {
                    if json_out {
                        if let Err(code) = print_pretty_json(&agg, "SweRepeatedReport") {
                            return code;
                        }
                    } else {
                        for line in format_swe_repeated_lines(&agg) {
                            println!("{line}");
                        }
                    }
                    if min_resolved.is_some_and(|min_rate| agg.pass_at_1_mean < min_rate) {
                        return ExitCode::from(1);
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("elfin DeepSWE repeat error: {e}");
                    ExitCode::from(1)
                }
            };
        }
        match run_swe_eval(swe_cfg).await {
            Ok(rep) => {
                if json_out {
                    if let Err(code) = print_pretty_json(&rep, "SweEvalReport") {
                        return code;
                    }
                } else {
                    for line in format_swe_report_lines(&rep) {
                        println!("{line}");
                    }
                }
                if let Some(min_rate) = min_resolved {
                    let has_infra_err = rep
                        .tasks
                        .iter()
                        .any(|t| t.failure_category == "runtime_error");
                    if has_infra_err || rep.admission_rate() < min_rate {
                        return ExitCode::from(1);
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
        match run_swe_meta_rsi_live(
            LiveRsiConfig {
                base_url: live_base_url,
                model: live_model,
                max_rounds: live_max_rounds,
                trials: 1,
            },
            &swe_cfg,
        )
        .await
        {
            Ok(rep) => {
                if json_out {
                    if let Err(code) = print_pretty_json(&rep, "SweMetaRsiReport") {
                        return code;
                    }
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
                    if let Err(code) = print_pretty_json(&rep, "HeadBenchReport") {
                        return code;
                    }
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
                    if let Err(code) = print_pretty_json(&rep, "HeadMetaRsiReport") {
                        return code;
                    }
                } else {
                    println!(
                        "elfin Clean-HEAD Meta-RSI ({}): passed={} base={} proj_p50={}us -> {}us est_p50={}us -> {}us branch={:?} elapsed={}ms",
                        rep.mode,
                        rep.passed,
                        short_sha(&rep.base_commit),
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
                    if let Err(code) = print_pretty_json(&rep, "MetaRsiReport") {
                        return code;
                    }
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
                    if let Err(code) = print_pretty_json(&rep, "SoakReport") {
                        return code;
                    }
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
                        short_sha(&rep.rolling_canary.final_active_sha256)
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
                    if let Err(code) = print_pretty_json(&rep, "LiveRsiSuiteReport") {
                        return code;
                    }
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
                    if let Err(code) = print_pretty_json(&rep, "RsiClosedLoopReport") {
                        return code;
                    }
                } else {
                    println!(
                        "elfin RSI closed loop: passed={} baseline={}/{} (sha256={}.., p95={}us) -> final={}/{} (sha256={}..) agent_tool_calls={} elapsed={}ms",
                        rep.passed,
                        rep.baseline_score,
                        rep.baseline_total,
                        short_sha(&rep.baseline_sha256),
                        rep.baseline_p95_us,
                        rep.post_promote_score,
                        rep.baseline_total,
                        short_sha(&rep.final_active_sha256),
                        rep.total_agent_tool_calls,
                        rep.total_elapsed_ms
                    );
                    for r in &rep.rounds {
                        println!(
                            "  [{}] {} | sha={}.. | staging={} ({}/{}) | canary_err={:.2} | shadow_reg={} | p95={}us | traces={} | {}",
                            r.decision,
                            r.round_id,
                            short_sha(&r.candidate_sha256),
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

    let runner = EvalRunner::with_prod_stack(prod_stack);
    let suite = builtin_golden_suite();
    let mut report = runner.run_suite(&suite).await;
    if bench_iters > 0 {
        match runner.run_dispatch_bench(bench_iters).await {
            Ok(bench) => report.bench = Some(bench),
            Err(err) => {
                eprintln!("elfin dispatch bench error: {err}");
                return ExitCode::from(1);
            }
        }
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
        if let Err(code) = print_pretty_json(&report, "EvalReport") {
            return code;
        }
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
        if let Some(ps) = &report.prod_stack {
            println!(
                "prod-stack: rbac={} permission={} sandbox={} ({:?}) context_req={} session={}",
                ps.rbac_enforced,
                ps.permission_mode,
                ps.sandbox_status.backend,
                ps.sandbox_status.enforcement,
                ps.context_service_required,
                ps.session_enabled
            );
        }
        if let Some(b) = &report.bench {
            println!(
                "dispatch bench ({} iters): total={}ms avg={:.1}us p50={}us p95={}us",
                b.iterations, b.total_ms, b.avg_us_per_run, b.p50_us, b.p95_us
            );
        }
        for c in &report.cases {
            let mark = if c.passed { "PASS" } else { "FAIL" };
            println!(
                "  [{mark}] {} ({}) {}ms setup={}ms tools.mount={}ms run={}ms tools.list={}ms first_chunk={} spans={} {:?}",
                c.id, c.category, c.elapsed_ms, c.setup_ms, c.tools_mount_ms, c.run_ms, c.tool_list_ms,
                c.first_chunk_ms.map_or_else(|| "none".into(), |ms| format!("{ms}ms")),
                c.trace_spans, c.failure_reasons
            );
        }
    }

    if report.passed_cases == report.total_cases && !regression_failed {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
