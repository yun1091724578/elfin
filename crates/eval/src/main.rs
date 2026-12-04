use cordis::core::CancelToken;
use cordis_agent_eval::{
    builtin_golden_suite, compare_reports, run_autonomous_rsi_closed_loop, EvalReport, EvalRunner,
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
    let mut bench_iters: usize = 20;
    let mut baseline_path: Option<String> = None;
    let mut write_baseline_path: Option<String> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json_out = true,
            "--rsi-demo" => rsi_demo = true,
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
