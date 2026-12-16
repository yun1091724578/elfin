#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use corin::core::run_blocking_io;
use corin::core::CancelToken;
use elfin_eval::{
    builtin_golden_suite, compare_reports, compare_swe_report_files, format_swe_comparison_lines,
    format_swe_repeated_lines, format_swe_report_lines, format_swe_smoke_lines,
    run_autonomous_rsi_closed_loop, run_head_benchmark, run_live_rsi_closed_loop,
    run_long_horizon_kv_benchmark, run_meta_rsi_demo, run_meta_rsi_head_live, run_meta_rsi_live,
    run_swe_eval, run_swe_eval_repeated, run_swe_meta_rsi_live, run_swe_smoke_cache,
    run_t3_soak_suite, EvalReport, EvalRunner, LiveRsiConfig, ProdStackCliOptions,
    ProdStackOptions, SoakConfig, SweEvalConfig, SweSplit, SweStrategyProfile,
};
use std::path::PathBuf;
use std::process::ExitCode;

fn short_sha(s: &str) -> &str {
    &s[..s.len().min(12)]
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

struct EvalCliArgs {
    help: bool,
    json_out: bool,
    rsi_demo: bool,
    rsi_live: bool,
    long_horizon: bool,
    head_bench: bool,
    meta_rsi: bool,
    meta_rsi_live: bool,
    meta_rsi_head: bool,
    swe_eval: bool,
    swe_compare: Option<(String, String)>,
    swe_repeat: usize,
    min_resolved: Option<f64>,
    swe_smoke_cache: bool,
    swe_meta_rsi: bool,
    swe_cfg: SweEvalConfig,
    swe_strategy_path: Option<String>,
    cli_max_turns: bool,
    cli_max_tool_calls: bool,
    cli_max_wall_time_ms: bool,
    soak: bool,
    soak_cfg: SoakConfig,
    live_base_url: String,
    live_model: String,
    live_max_rounds: u32,
    live_trials: u32,
    bench_iters: usize,
    baseline_path: Option<String>,
    write_baseline_path: Option<String>,
    prod_stack: ProdStackOptions,
}

fn next_arg_value<I: Iterator<Item = String>>(args: &mut I, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("option `{flag}` requires a value"))
}

fn parse_u32_min<I: Iterator<Item = String>>(
    args: &mut I,
    flag: &str,
    min: u32,
) -> Result<u32, String> {
    let raw = next_arg_value(args, flag)?;
    let val = raw
        .parse::<u32>()
        .map_err(|_| format!("invalid `{flag}` value `{raw}`: expected integer >= {min}"))?;
    if val < min {
        return Err(format!("invalid `{flag}` value `{raw}`: must be >= {min}"));
    }
    Ok(val)
}

fn parse_u64_min<I: Iterator<Item = String>>(
    args: &mut I,
    flag: &str,
    min: u64,
) -> Result<u64, String> {
    let raw = next_arg_value(args, flag)?;
    let val = raw
        .parse::<u64>()
        .map_err(|_| format!("invalid `{flag}` value `{raw}`: expected integer >= {min}"))?;
    if val < min {
        return Err(format!("invalid `{flag}` value `{raw}`: must be >= {min}"));
    }
    Ok(val)
}

fn parse_usize_min<I: Iterator<Item = String>>(
    args: &mut I,
    flag: &str,
    min: usize,
) -> Result<usize, String> {
    let raw = next_arg_value(args, flag)?;
    let val = raw
        .parse::<usize>()
        .map_err(|_| format!("invalid `{flag}` value `{raw}`: expected integer >= {min}"))?;
    if val < min {
        return Err(format!("invalid `{flag}` value `{raw}`: must be >= {min}"));
    }
    Ok(val)
}

fn parse_unit_f64<I: Iterator<Item = String>>(args: &mut I, flag: &str) -> Result<f64, String> {
    let raw = next_arg_value(args, flag)?;
    let val = raw
        .parse::<f64>()
        .map_err(|_| format!("invalid `{flag}` value `{raw}`: expected number in 0.0..=1.0"))?;
    if !val.is_finite() || !(0.0..=1.0).contains(&val) {
        return Err(format!(
            "invalid `{flag}` value `{raw}`: must be finite and within 0.0..=1.0"
        ));
    }
    Ok(val)
}

fn parse_eval_args<I: IntoIterator<Item = String>>(iter: I) -> Result<EvalCliArgs, String> {
    let mut cfg = EvalCliArgs {
        help: false,
        json_out: false,
        rsi_demo: false,
        rsi_live: false,
        long_horizon: false,
        head_bench: false,
        meta_rsi: false,
        meta_rsi_live: false,
        meta_rsi_head: false,
        swe_eval: false,
        swe_compare: None,
        swe_repeat: 1,
        min_resolved: None,
        swe_smoke_cache: false,
        swe_meta_rsi: false,
        swe_cfg: SweEvalConfig::default(),
        swe_strategy_path: None,
        cli_max_turns: false,
        cli_max_tool_calls: false,
        cli_max_wall_time_ms: false,
        soak: false,
        soak_cfg: SoakConfig::default(),
        live_base_url: "https://api.deepseek.com/v1".to_string(),
        live_model: "deepseek-flash".to_string(),
        live_max_rounds: 3,
        live_trials: 1,
        bench_iters: 20,
        baseline_path: None,
        write_baseline_path: None,
        prod_stack: ProdStackOptions::default(),
    };
    let mut prod_stack_cli = ProdStackCliOptions::default();

    let mut args = iter.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                cfg.help = true;
                return Ok(cfg);
            }
            "--json" => cfg.json_out = true,
            "--rsi-demo" => cfg.rsi_demo = true,
            "--rsi-live" => cfg.rsi_live = true,
            "--long-horizon" => cfg.long_horizon = true,
            "--head-bench" => cfg.head_bench = true,
            "--meta-rsi" => cfg.meta_rsi = true,
            "--meta-rsi-live" => cfg.meta_rsi_live = true,
            "--meta-rsi-head" => cfg.meta_rsi_head = true,
            "--swe-eval" => cfg.swe_eval = true,
            "--swe-compare" => {
                let base = next_arg_value(&mut args, "--swe-compare")?;
                let cand = next_arg_value(&mut args, "--swe-compare")?;
                cfg.swe_compare = Some((base, cand));
            }
            "--swe-repeat" => {
                cfg.swe_repeat = parse_usize_min(&mut args, "--swe-repeat", 1)?;
            }
            "--swe-full-manifest" => cfg.swe_cfg.full_manifest = true,
            "--swe-require-commit" => cfg.swe_cfg.require_commit = true,
            "--swe-require-new-branch" => cfg.swe_cfg.require_new_branch = true,
            "--swe-pi-cli" => {
                cfg.swe_cfg.pi_cli =
                    Some(PathBuf::from(next_arg_value(&mut args, "--swe-pi-cli")?));
            }
            "--swe-external-agent" => {
                cfg.swe_cfg.external_agent =
                    Some(next_arg_value(&mut args, "--swe-external-agent")?);
            }
            "--swe-replay" => {
                cfg.swe_eval = true;
                cfg.swe_cfg.replay_dir =
                    Some(PathBuf::from(next_arg_value(&mut args, "--swe-replay")?));
            }
            "--swe-artifacts" => {
                cfg.swe_cfg.artifact_dir =
                    Some(PathBuf::from(next_arg_value(&mut args, "--swe-artifacts")?));
            }
            "--min-resolved" => {
                cfg.min_resolved = Some(parse_unit_f64(&mut args, "--min-resolved")?)
            }
            "--swe-smoke-cache" => cfg.swe_smoke_cache = true,
            "--swe-meta-rsi" => cfg.swe_meta_rsi = true,
            "--swe-bench-root" => {
                cfg.swe_cfg.bench_tasks_root =
                    PathBuf::from(next_arg_value(&mut args, "--swe-bench-root")?);
            }
            "--swe-split" => {
                let raw = next_arg_value(&mut args, "--swe-split")?;
                cfg.swe_cfg.split = match raw.as_str() {
                    "all" => SweSplit::All,
                    "dev" => SweSplit::Dev,
                    "heldout" => SweSplit::Heldout,
                    other => {
                        return Err(format!(
                            "invalid `--swe-split` value `{other}` (expected all, dev, or heldout)"
                        ));
                    }
                };
            }
            "--swe-tasks" => {
                let raw = next_arg_value(&mut args, "--swe-tasks")?;
                let tasks: Vec<String> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect();
                if tasks.is_empty() {
                    return Err("`--swe-tasks` must contain at least one task id".to_string());
                }
                cfg.swe_cfg.task_filter = tasks;
            }
            "--swe-max-turns" => {
                cfg.swe_cfg.max_turns = parse_u32_min(&mut args, "--swe-max-turns", 1)?;
                cfg.cli_max_turns = true;
            }
            "--swe-max-tool-calls" => {
                cfg.swe_cfg.max_tool_calls = parse_u32_min(&mut args, "--swe-max-tool-calls", 1)?;
                cfg.cli_max_tool_calls = true;
            }
            "--swe-max-wall-time-ms" => {
                cfg.swe_cfg.max_wall_time_ms =
                    parse_u64_min(&mut args, "--swe-max-wall-time-ms", 1_000)?;
                cfg.cli_max_wall_time_ms = true;
            }
            "--swe-strategy" => {
                cfg.swe_strategy_path = Some(next_arg_value(&mut args, "--swe-strategy")?);
            }
            "--concurrency" => {
                cfg.swe_cfg.concurrency = parse_usize_min(&mut args, "--concurrency", 1)?;
            }
            "--soak" => cfg.soak = true,
            "--soak-requests" => {
                cfg.soak_cfg.sustained_requests = parse_usize_min(&mut args, "--soak-requests", 1)?;
            }
            "--soak-concurrency" => {
                cfg.soak_cfg.concurrency = parse_usize_min(&mut args, "--soak-concurrency", 1)?;
            }
            "--base-url" => cfg.live_base_url = next_arg_value(&mut args, "--base-url")?,
            "--model" => cfg.live_model = next_arg_value(&mut args, "--model")?,
            "--max-rounds" => cfg.live_max_rounds = parse_u32_min(&mut args, "--max-rounds", 1)?,
            "--trials" => cfg.live_trials = parse_u32_min(&mut args, "--trials", 1)?,
            "--bench-iters" => cfg.bench_iters = parse_usize_min(&mut args, "--bench-iters", 0)?,
            "--baseline" => cfg.baseline_path = Some(next_arg_value(&mut args, "--baseline")?),
            "--write-baseline" => {
                cfg.write_baseline_path = Some(next_arg_value(&mut args, "--write-baseline")?);
            }
            other => {
                if !prod_stack_cli.try_consume_arg(other, &mut args)? {
                    return Err(format!("unknown argument: {other}"));
                }
            }
        }
    }
    cfg.prod_stack = prod_stack_cli.finalize()?;
    cfg.swe_cfg.prod_stack = cfg.prod_stack.clone();
    Ok(cfg)
}

#[tokio::main]
async fn main() -> ExitCode {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eval_cli_parses_valid_flags_and_rejects_invalid_values() {
        let parsed = parse_eval_args([
            "--swe-eval".into(),
            "--swe-split".into(),
            "dev".into(),
            "--min-resolved".into(),
            "0.25".into(),
            "--max-rounds".into(),
            "4".into(),
            "--concurrency".into(),
            "3".into(),
        ])
        .expect("valid eval args");
        assert!(parsed.swe_eval);
        assert_eq!(parsed.swe_cfg.split, SweSplit::Dev);
        assert_eq!(parsed.min_resolved, Some(0.25));
        assert_eq!(parsed.live_max_rounds, 4);
        assert_eq!(parsed.swe_cfg.concurrency, 3);

        assert!(parse_eval_args(["--max-rounds".into(), "abc".into()]).is_err());
        assert!(parse_eval_args(["--max-rounds".into(), "0".into()]).is_err());
        assert!(parse_eval_args(["--concurrency".into(), "0".into()]).is_err());
        assert!(parse_eval_args(["--concurrency".into(), "abc".into()]).is_err());
        assert!(parse_eval_args(["--min-resolved".into(), "1.5".into()]).is_err());
        assert!(parse_eval_args(["--swe-split".into(), "bogus".into()]).is_err());
        assert!(parse_eval_args(["--model".into()]).is_err());

        let prod = parse_eval_args([
            "--prod-stack".into(),
            "--prod-sandbox-mode".into(),
            "workspace".into(),
            "--prod-permission-mode".into(),
            "accept-edits".into(),
            "--prod-allow-domain".into(),
            "crates.io".into(),
        ])
        .expect("valid prod-stack args");
        assert!(prod.prod_stack.enabled);
        assert!(prod.swe_cfg.prod_stack.enabled);
        assert_eq!(prod.prod_stack.allow_domains, vec!["crates.io"]);
        assert!(parse_eval_args(["--prod-sandbox-mode".into(), "off".into()]).is_err());

        let cmp = parse_eval_args([
            "--swe-compare".into(),
            "base.json".into(),
            "cand.json".into(),
            "--swe-repeat".into(),
            "3".into(),
        ])
        .expect("valid compare & repeat args");
        assert_eq!(
            cmp.swe_compare,
            Some(("base.json".to_string(), "cand.json".to_string()))
        );
        assert_eq!(cmp.swe_repeat, 3);
        assert!(parse_eval_args(["--swe-repeat".into(), "0".into()]).is_err());
        assert!(parse_eval_args(["--swe-compare".into(), "only-one.json".into()]).is_err());
    }
}
