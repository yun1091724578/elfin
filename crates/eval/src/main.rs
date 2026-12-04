use cordis::core::CancelToken;
use cordis_agent_eval::{
    builtin_golden_suite, compare_reports, run_autonomous_rsi_closed_loop,
    run_live_rsi_closed_loop, run_t3_soak_suite, EvalReport, EvalRunner, LiveRsiConfig, SoakConfig,
};
use cordis_process::run_blocking_io;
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
    let mut soak = false;
    let mut soak_cfg = SoakConfig::default();
    let mut live_base_url = "https://api.deepseek.com/v1".to_string();
    let mut live_model = "deepseek-chat".to_string();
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
                        "cordis-agent T3 soak: passed={} elapsed={}ms",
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
                eprintln!("cordis-agent T3 soak error: {e}");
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
                        "cordis-agent live RSI ({}): promoted={}/{} (first_round={:.1}%, convergence={:.1}%, avg_rounds={:.2}) tokens(in={}, out={}, cache={}, hit={:.1}%) avg_elapsed={}ms",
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
                eprintln!("cordis-agent live RSI error: {e}");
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
                        "cordis-agent RSI closed loop: passed={} baseline={}/{} (sha256={}.., p95={}us) -> final={}/{} (sha256={}..) agent_tool_calls={} elapsed={}ms",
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
                eprintln!("cordis-agent RSI closed loop error: {e}");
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
            "cordis-agent eval: {}/{} passed ({:.1}%), p50={}ms, p95={}ms, tokens(in={}, out={})",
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
