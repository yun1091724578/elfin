//! One source of truth for both sides of a paired optimization run.
use super::{
    runner::select_swe_tasks,
    types::{SweEvalConfig, SweSplit},
};
use crate::worktree::run_cargo_in_worktree;
use std::path::Path;

pub(super) fn validate(cfg: &SweEvalConfig) -> Result<(), String> {
    if cfg.replay_dir.is_some()
        || cfg.pi_cli.is_some()
        || cfg.external_agent.is_some()
        || cfg.artifact_dir.is_some()
        || cfg.split != SweSplit::All
    {
        return Err("meta evaluation requires native dev and heldout runs without a shared output directory".into());
    }
    cfg.strategy.validate()?;
    cfg.prod_stack.validate()?;
    if cfg.prod_stack.enabled
        && (!cfg.prod_stack.require_context_service || !cfg.prod_stack.enable_session)
    {
        return Err("cannot reproduce disabled production services in split runner".into());
    }
    for split in [SweSplit::Dev, SweSplit::Heldout] {
        select_swe_tasks(&SweEvalConfig {
            split,
            ..cfg.clone()
        })?;
    }
    Ok(())
}

fn plan(
    cfg: &SweEvalConfig,
    split: &str,
    model: &str,
    url: &str,
    strategy_path: &str,
) -> Result<(Vec<String>, u64), String> {
    let bucket = match split {
        "dev" => SweSplit::Dev,
        "heldout" => SweSplit::Heldout,
        _ => return Err("invalid paired split".into()),
    };
    let selected = select_swe_tasks(&SweEvalConfig {
        split: bucket,
        ..cfg.clone()
    })?;
    let root = std::path::absolute(&cfg.bench_tasks_root).map_err(|e| e.to_string())?;
    let mut args: Vec<String> = [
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
        "--swe-strategy",
        strategy_path,
        "--swe-bench-root",
        root.to_str().ok_or("non-UTF8 benchmark path")?,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let pairs = [
        (
            "--swe-tasks",
            selected
                .iter()
                .map(|s| s.task_id)
                .collect::<Vec<_>>()
                .join(","),
        ),
        ("--concurrency", cfg.concurrency.to_string()),
        ("--swe-max-turns", cfg.max_turns.to_string()),
        ("--swe-max-tool-calls", cfg.max_tool_calls.to_string()),
        ("--swe-max-wall-time-ms", cfg.max_wall_time_ms.to_string()),
    ];
    for (flag, value) in pairs {
        args.extend([flag.into(), value]);
    }
    if cfg.require_new_branch {
        args.push("--swe-require-new-branch".into());
    } else if cfg.require_commit {
        args.push("--swe-require-commit".into());
    }
    if cfg.full_manifest {
        args.push("--swe-full-manifest".into());
    }
    let prod = &cfg.prod_stack;
    if prod.enabled {
        args.extend(
            [
                "--prod-stack",
                "--prod-permission-mode",
                prod.permission_mode.as_str(),
                "--prod-sandbox-mode",
                prod.sandbox_mode.as_str(),
            ]
            .map(str::to_owned),
        );
        for (flag, items) in [
            ("--prod-allow-domain", &prod.allow_domains),
            ("--prod-allow-preset", &prod.allow_presets),
        ] {
            for item in items {
                args.extend([flag.into(), item.clone()]);
            }
        }
        if prod.allow_advisory_proxy {
            args.push("--prod-allow-advisory-proxy".into());
        }
        if prod.isolate_tools {
            args.push("--prod-isolate-tools".into());
        }
    }
    // Build and setup allowance, plus the agent and two independent test jobs per scheduling wave.
    let waves = selected.len().div_ceil(cfg.concurrency.max(1)) as u64;
    let per_wave = cfg
        .max_wall_time_ms
        .div_ceil(1000)
        .saturating_add(2 * 360 + 180);
    Ok((args, 600u64.saturating_add(waves.saturating_mul(per_wave))))
}

pub(super) fn run_split(
    wt: &Path,
    target: &Path,
    split: &str,
    model: &str,
    url: &str,
    cfg: &SweEvalConfig,
) -> Result<String, String> {
    let file = tempfile::NamedTempFile::new().map_err(|e| e.to_string())?;
    serde_json::to_writer(file.as_file(), &cfg.strategy).map_err(|e| e.to_string())?;
    let (args, seconds) = plan(
        cfg,
        split,
        model,
        url,
        file.path().to_str().ok_or("non-UTF8 strategy path")?,
    )?;
    let borrowed = args.iter().map(String::as_str).collect::<Vec<_>>();
    run_cargo_in_worktree(wt, target, &borrowed, false, seconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_inherit_the_same_nondefault_constraints() {
        let cfg = SweEvalConfig {
            max_turns: 37,
            max_tool_calls: 96,
            max_wall_time_ms: 812000,
            concurrency: 3,
            require_new_branch: true,
            prod_stack: crate::prod_stack::ProdStackOptions::enabled_defaults(),
            ..Default::default()
        };
        validate(&cfg).unwrap();
        let (args, secs) = plan(&cfg, "heldout", "m", "http://localhost", "p").unwrap();
        for (k, v) in [
            ("--concurrency", "3"),
            ("--swe-max-turns", "37"),
            ("--swe-max-tool-calls", "96"),
            ("--swe-max-wall-time-ms", "812000"),
            ("--swe-strategy", "p"),
        ] {
            assert!(args.windows(2).any(|w| w == [k, v]));
        }
        assert!(args.iter().any(|a| a == "--prod-stack"));
        assert!(args.iter().any(|a| a == "--swe-require-new-branch"));
        assert!(secs > 1800);
    }
}
