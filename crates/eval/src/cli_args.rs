use elfin_eval::{ProdStackCliOptions, ProdStackOptions, SoakConfig, SweEvalConfig, SweSplit};
use std::path::PathBuf;

pub(crate) struct EvalCliArgs {
    pub(crate) help: bool,
    pub(crate) json_out: bool,
    pub(crate) rsi_demo: bool,
    pub(crate) rsi_live: bool,
    pub(crate) long_horizon: bool,
    pub(crate) head_bench: bool,
    pub(crate) meta_rsi: bool,
    pub(crate) meta_rsi_live: bool,
    pub(crate) meta_rsi_head: bool,
    pub(crate) swe_eval: bool,
    pub(crate) swe_compare: Option<(String, String)>,
    pub(crate) swe_repeat: usize,
    pub(crate) min_resolved: Option<f64>,
    pub(crate) swe_smoke_cache: bool,
    pub(crate) swe_meta_rsi: bool,
    pub(crate) swe_cfg: SweEvalConfig,
    pub(crate) swe_strategy_path: Option<String>,
    pub(crate) cli_max_turns: bool,
    pub(crate) cli_max_tool_calls: bool,
    pub(crate) cli_max_wall_time_ms: bool,
    pub(crate) soak: bool,
    pub(crate) soak_cfg: SoakConfig,
    pub(crate) live_base_url: String,
    pub(crate) live_model: String,
    pub(crate) live_max_rounds: u32,
    pub(crate) live_trials: u32,
    pub(crate) bench_iters: usize,
    pub(crate) baseline_path: Option<String>,
    pub(crate) write_baseline_path: Option<String>,
    pub(crate) prod_stack: ProdStackOptions,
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

pub(crate) fn parse_eval_args<I: IntoIterator<Item = String>>(
    iter: I,
) -> Result<EvalCliArgs, String> {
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
            "--swe-reasoning-effort" => {
                let raw = next_arg_value(&mut args, "--swe-reasoning-effort")?;
                cfg.swe_cfg.reasoning = elfin_ir::ReasoningSetting::parse_cli(&raw)?;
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
    cfg.swe_cfg.validate()?;
    Ok(cfg)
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
            "--swe-reasoning-effort".into(),
            "max".into(),
        ])
        .expect("valid eval args");
        assert!(parsed.swe_eval);
        assert_eq!(parsed.swe_cfg.split, SweSplit::Dev);
        assert_eq!(parsed.min_resolved, Some(0.25));
        assert_eq!(parsed.live_max_rounds, 4);
        assert_eq!(parsed.swe_cfg.concurrency, 3);
        assert_eq!(
            parsed.swe_cfg.reasoning,
            Some(elfin_ir::ReasoningSetting::Max)
        );

        assert!(parse_eval_args(["--max-rounds".into(), "abc".into()]).is_err());
        assert!(parse_eval_args(["--max-rounds".into(), "0".into()]).is_err());
        assert!(parse_eval_args(["--concurrency".into(), "0".into()]).is_err());
        assert!(parse_eval_args(["--concurrency".into(), "abc".into()]).is_err());
        assert!(parse_eval_args(["--min-resolved".into(), "1.5".into()]).is_err());
        assert!(parse_eval_args(["--swe-split".into(), "bogus".into()]).is_err());
        assert!(parse_eval_args(["--swe-reasoning-effort".into(), "bogus".into()]).is_err());
        assert!(parse_eval_args([
            "--swe-reasoning-effort".into(),
            "max".into(),
            "--swe-external-agent".into(),
            "dsh".into(),
        ])
        .is_err());
        assert!(parse_eval_args([
            "--swe-reasoning-effort".into(),
            "max".into(),
            "--swe-pi-cli".into(),
            "pi".into(),
        ])
        .is_err());
        assert!(parse_eval_args([
            "--swe-reasoning-effort".into(),
            "max".into(),
            "--swe-replay".into(),
            "replay".into(),
        ])
        .is_err());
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
