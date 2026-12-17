//! Interpret recorded evidence without influencing engine execution or acceptance.
use super::metrics::{looks_like_completion_claim, SweGovernanceSummary};
use super::types::{
    compact_excerpt, SweEvalConfig, SweEvalReport, SweReportAttributionSummary, SweSplit,
    SweTaskResult,
};
use elfin_engine::{
    AssistantMessage, BudgetExceededReason, ContentBlock, RunResult, RunStatus, UserContent,
};

pub(crate) fn shell_request(args: &serde_json::Value) -> Option<(String, bool)> {
    let command = args.get("command")?.as_str()?;
    let mut display = command.to_owned();
    if let Some(argv) = args.get("argv").and_then(|v| v.as_array()) {
        for arg in argv {
            display.push(' ');
            display.push_str(arg.as_str()?);
        }
    }
    let lower = display.to_ascii_lowercase();
    let words: Vec<_> = lower.split_whitespace().collect();
    let test = words
        .iter()
        .any(|w| matches!(w.rsplit(['/', '\\']).next(), Some("pytest" | "pytest.exe")))
        || words.windows(2).any(|w| w == ["cargo", "test"]);
    Some((display, test))
}

pub(crate) fn format_run_status(res: &RunResult) -> String {
    match res.status {
        RunStatus::Completed => "completed".to_string(),
        RunStatus::Cancelled => "cancelled".to_string(),
        RunStatus::Failed => "failed".to_string(),
        RunStatus::BudgetExceeded => match res.budget_reason {
            Some(BudgetExceededReason::MaxTurns) => "budget_exceeded:max_turns".to_string(),
            Some(BudgetExceededReason::MaxToolCalls) => {
                "budget_exceeded:max_tool_calls".to_string()
            }
            Some(BudgetExceededReason::WallTime) => "budget_exceeded:wall_time".to_string(),
            Some(BudgetExceededReason::MaxCostUsd) => "budget_exceeded:max_cost_usd".to_string(),
            None => "budget_exceeded".to_string(),
        },
    }
}

pub(crate) fn extract_tool_result_excerpt(content: &[UserContent], max_chars: usize) -> String {
    let mut combined = String::new();
    for part in content {
        if let UserContent::Text { text } = part {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                if !combined.is_empty() {
                    combined.push(' ');
                }
                combined.push_str(trimmed);
            }
        }
    }
    compact_excerpt(&combined, max_chars)
}

pub(crate) fn extract_final_excerpt(
    msg: Option<&AssistantMessage>,
    max_chars: usize,
) -> Option<String> {
    let msg = msg?;
    let mut combined = String::new();
    for block in &msg.content {
        if let ContentBlock::Text { text, .. } = block {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                if !combined.is_empty() {
                    combined.push(' ');
                }
                combined.push_str(trimmed);
            }
        }
    }
    let compact = compact_excerpt(&combined, max_chars);
    if compact.is_empty() {
        None
    } else {
        Some(compact)
    }
}

pub(crate) fn classify_swe_failure(
    resolved: bool,
    run_status: &str,
    patch_bytes: usize,
    f2p_passed: usize,
    p2p_regressed: bool,
    has_error: bool,
) -> &'static str {
    if resolved {
        "resolved"
    } else if has_error {
        "runtime_error"
    } else if run_status == "budget_exceeded:max_turns" {
        "budget_exhausted_turns"
    } else if run_status == "budget_exceeded:max_tool_calls" {
        "budget_exhausted_tool_calls"
    } else if run_status == "budget_exceeded:wall_time" {
        "budget_exhausted_wall_time"
    } else if patch_bytes == 0 {
        "empty_patch"
    } else if p2p_regressed {
        "p2p_regression"
    } else if f2p_passed > 0 {
        "partial_f2p"
    } else {
        "zero_f2p"
    }
}

#[test]
fn command_requests_cover_direct_argv_and_shell_forms() {
    use serde_json::json;
    assert!(
        shell_request(&json!({"command":"python", "argv":["-m", "pytest"]}))
            .unwrap()
            .1
    );
    assert!(
        shell_request(&json!({"command":"cargo test -q"}))
            .unwrap()
            .1
    );
    assert!(
        !shell_request(&json!({"command":"cat pytest.ini"}))
            .unwrap()
            .1
    );
}

#[test]
fn report_attribution_summary_splits_compaction_and_timeouts() {
    use super::types::SweTaskAttribution;
    let mk_task =
        |id: &str, resolved: bool, status: &str, turns: u32, calls: u32, cmp: u32| SweTaskResult {
            task_id: id.into(),
            split: "heldout".into(),
            language: "python".into(),
            resolved,
            f2p_passed: usize::from(resolved),
            f2p_total: 1,
            f2p_pass_rate: if resolved { 1.0 } else { 0.0 },
            p2p_passed: 1,
            p2p_total: 1,
            p2p_regressed: false,
            verification: "native_sample".into(),
            f2p_expected: None,
            p2p_expected: None,
            agent_turns: turns,
            agent_tool_calls: calls,
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 0,
            llm_cache_hit_rate: 0.0,
            patch_bytes: 10,
            elapsed_ms: 100,
            top_failures: Vec::new(),
            run_status: status.into(),
            failure_category: String::new(),
            tool_calls_by_name: Default::default(),
            tool_errors_by_name: Default::default(),
            test_command_requests: 0,
            edit_failures: 0,
            edit_multi_hunk_calls: 0,
            shell_error_samples: Vec::new(),
            edit_error_samples: Vec::new(),
            final_assistant_excerpt: None,
            attribution: Some(SweTaskAttribution {
                compaction_count: cmp,
                ..Default::default()
            }),
            prod_stack: None,
            error: None,
        };
    let tasks = vec![
        mk_task("a", true, "completed", 80, 100, 0),
        mk_task("b", true, "budget_exceeded:wall_time", 120, 140, 1),
        mk_task("c", false, "budget_exceeded:wall_time", 140, 160, 2),
    ];
    let summary = summarize_report_attribution(&tasks);
    assert_eq!(summary.median_turns, 120.0);
    assert_eq!(summary.total_tool_calls, 400);
    assert_eq!(summary.completed_tasks, 1);
    assert_eq!(summary.wall_time_timeout_tasks, 2);
    assert_eq!(summary.solved_but_timeout_tasks, 1);
    assert_eq!(summary.zero_compaction_total, 1);
    assert_eq!(summary.zero_compaction_resolved, 1);
    assert_eq!(summary.compacted_total, 2);
    assert_eq!(summary.compacted_resolved, 1);
}

/// Observe before patch extraction adds intent-to-add entries. Do not infer
/// repository state from an agent message or a successful command alone.
pub(super) fn delivery_snapshot(
    workspace: &std::path::Path,
    base: &str,
) -> Option<super::types::DeliverySnapshot> {
    let git = |args: &[&str]| {
        let mut cmd = std::process::Command::new("git");
        cmd.current_dir(workspace).args(args);
        let result = crate::proc_exec::run_command_with_timeout(
            &mut cmd,
            std::time::Duration::from_secs(15),
            "git delivery snapshot",
        )
        .ok()?;
        if !result.status.success() {
            return None;
        }
        String::from_utf8(result.stdout).ok()
    };
    let head = git(&["rev-parse", "--verify", "HEAD"])?.trim().to_owned();
    let branch = git(&["branch", "--show-current"])?.trim().to_owned();
    let clean = git(&[
        "--no-optional-locks",
        "status",
        "--porcelain",
        "--untracked-files=normal",
        "--ignore-submodules=none",
    ])?
    .is_empty();
    Some(super::types::DeliverySnapshot {
        head_changed: head != base,
        head,
        branch: (!branch.is_empty()).then_some(branch),
        clean,
    })
}

pub(super) fn local_branches(workspace: &std::path::Path) -> Result<Vec<String>, String> {
    let mut cmd = std::process::Command::new("git");
    cmd.current_dir(workspace)
        .args(["for-each-ref", "--format=%(refname:strip=2)", "refs/heads/"]);
    let out = crate::proc_exec::run_command_with_timeout(
        &mut cmd,
        std::time::Duration::from_secs(15),
        "list initial branches",
    )?;
    if !out.status.success() {
        return Err("could not enumerate initial branches".into());
    }
    Ok(String::from_utf8(out.stdout)
        .map_err(|e| e.to_string())?
        .lines()
        .map(str::to_owned)
        .collect())
}

pub(super) fn delivered(attr: &super::types::SweTaskAttribution, new_branch: bool) -> bool {
    attr.delivery.as_ref().is_some_and(|d| {
        d.clean
            && d.head_changed
            && d.branch.as_ref().is_some_and(|name| {
                !new_branch
                    || attr
                        .initial_branches
                        .as_ref()
                        .is_some_and(|branches| !branches.contains(name))
            })
    })
}

pub(super) fn detect_elfin_git_commit_sync() -> Option<String> {
    let mut cmd = std::process::Command::new("git");
    cmd.args(["rev-parse", "--short=12", "HEAD"]);
    let out = crate::proc_exec::run_command_with_timeout(
        &mut cmd,
        std::time::Duration::from_secs(5),
        "git rev-parse elfin HEAD",
    )
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let sha = String::from_utf8(out.stdout).ok()?.trim().to_string();
    if sha.is_empty() {
        return None;
    }
    let mut status_cmd = std::process::Command::new("git");
    status_cmd.args(["status", "--porcelain", "--untracked-files=no"]);
    let dirty = crate::proc_exec::run_command_with_timeout(
        &mut status_cmd,
        std::time::Duration::from_secs(5),
        "git status elfin",
    )
    .ok()
    .is_some_and(|s| s.status.success() && !s.stdout.is_empty());
    Some(if dirty { format!("{sha}-dirty") } else { sha })
}

pub(super) fn summarize_report_attribution(
    results: &[SweTaskResult],
) -> SweReportAttributionSummary {
    let mut turns: Vec<u32> = results.iter().map(|r| r.agent_turns).collect();
    turns.sort_unstable();
    let median_turns = if turns.is_empty() {
        0.0
    } else if turns.len() % 2 == 1 {
        turns[turns.len() / 2] as f64
    } else {
        (turns[turns.len() / 2 - 1] as f64 + turns[turns.len() / 2] as f64) / 2.0
    };
    let total_turns: u32 = results.iter().map(|r| r.agent_turns).sum();
    let total_tool_calls: u32 = results.iter().map(|r| r.agent_tool_calls).sum();
    let avg_calls_per_turn = if total_turns == 0 {
        0.0
    } else {
        total_tool_calls as f64 / total_turns as f64
    };
    let completed_tasks = results
        .iter()
        .filter(|r| r.run_status == "completed")
        .count();
    let wall_time_timeout_tasks = results
        .iter()
        .filter(|r| r.run_status == "budget_exceeded:wall_time")
        .count();
    let solved_but_timeout_tasks = results
        .iter()
        .filter(|r| r.resolved && r.run_status == "budget_exceeded:wall_time")
        .count();
    let mut zero_compaction_total = 0usize;
    let mut zero_compaction_resolved = 0usize;
    let mut compacted_total = 0usize;
    let mut compacted_resolved = 0usize;
    for r in results {
        let cmp = r
            .attribution
            .as_ref()
            .map(|a| a.compaction_count)
            .unwrap_or(0);
        if cmp == 0 {
            zero_compaction_total += 1;
            if r.resolved {
                zero_compaction_resolved += 1;
            }
        } else {
            compacted_total += 1;
            if r.resolved {
                compacted_resolved += 1;
            }
        }
    }
    SweReportAttributionSummary {
        median_turns,
        total_tool_calls,
        avg_calls_per_turn,
        completed_tasks,
        wall_time_timeout_tasks,
        solved_but_timeout_tasks,
        zero_compaction_total,
        zero_compaction_resolved,
        compacted_total,
        compacted_resolved,
    }
}

pub(crate) fn compute_governance_summary(
    results: &[SweTaskResult],
    full_manifest: bool,
    prod_stack_enabled: bool,
) -> SweGovernanceSummary {
    let f2p_sampled_total: usize = results.iter().map(|r| r.f2p_total).sum();
    let p2p_sampled_total: usize = results.iter().map(|r| r.p2p_total).sum();
    let f2p_expected_total = (!results.is_empty()
        && results.iter().all(|r| r.f2p_expected.is_some()))
    .then(|| results.iter().filter_map(|r| r.f2p_expected).sum::<usize>());
    let p2p_expected_total = (!results.is_empty()
        && results.iter().all(|r| r.p2p_expected.is_some()))
    .then(|| results.iter().filter_map(|r| r.p2p_expected).sum::<usize>());
    let f2p_coverage_rate = f2p_expected_total.map(|exp| {
        if exp == 0 {
            0.0
        } else {
            f2p_sampled_total as f64 / exp as f64
        }
    });
    let p2p_coverage_rate = p2p_expected_total.map(|exp| {
        if exp == 0 {
            0.0
        } else {
            p2p_sampled_total as f64 / exp as f64
        }
    });

    let mut green_after_last_edit_tasks = 0usize;
    let mut green_after_last_edit_resolved = 0usize;
    let mut failed_tasks = 0usize;
    let mut failed_claiming_done_tasks = 0usize;
    let mut discriminating_checks_passed = 0u32;
    let mut contract_regressions_observed = 0u32;

    for r in results {
        let attr = r.attribution.as_ref();
        if attr.and_then(|a| a.green_test_after_last_edit) == Some(true) {
            green_after_last_edit_tasks += 1;
            if r.resolved {
                green_after_last_edit_resolved += 1;
            }
        }
        if !r.resolved {
            failed_tasks += 1;
            let claimed = attr.and_then(|a| a.claimed_completion).unwrap_or_else(|| {
                r.final_assistant_excerpt
                    .as_deref()
                    .is_some_and(looks_like_completion_claim)
            });
            if claimed {
                failed_claiming_done_tasks += 1;
            }
        }
        if let Some(a) = attr {
            discriminating_checks_passed =
                discriminating_checks_passed.saturating_add(a.discriminating_checks_passed);
            contract_regressions_observed =
                contract_regressions_observed.saturating_add(a.contract_regressions_observed);
        }
    }

    let self_test_precision = (green_after_last_edit_tasks > 0)
        .then(|| green_after_last_edit_resolved as f64 / green_after_last_edit_tasks as f64);
    let false_done_rate =
        (failed_tasks > 0).then(|| failed_claiming_done_tasks as f64 / failed_tasks as f64);

    SweGovernanceSummary {
        prod_stack_enabled,
        full_manifest,
        f2p_sampled_total,
        f2p_expected_total,
        f2p_coverage_rate,
        p2p_sampled_total,
        p2p_expected_total,
        p2p_coverage_rate,
        green_after_last_edit_tasks,
        green_after_last_edit_resolved,
        self_test_precision,
        failed_tasks,
        failed_claiming_done_tasks,
        false_done_rate,
        discriminating_checks_passed,
        contract_regressions_observed,
    }
}

pub(super) fn report(
    cfg: SweEvalConfig,
    binary: String,
    mut results: Vec<SweTaskResult>,
    elapsed_ms: u64,
    elfin_git_commit: Option<String>,
) -> SweEvalReport {
    results.sort_by(|a, b| a.task_id.cmp(&b.task_id));

    let n = results.len();
    let resolved_cnt = results.iter().filter(|r| r.resolved).count();
    let resolved_rate = resolved_cnt as f64 / n as f64;
    let mean_f2p = results.iter().map(|r| r.f2p_pass_rate).sum::<f64>() / n as f64;
    let mean_p2p = results
        .iter()
        .map(|r| {
            if r.p2p_total == 0 {
                0.0
            } else {
                r.p2p_passed as f64 / r.p2p_total as f64
            }
        })
        .sum::<f64>()
        / n as f64;
    let p2p_zero_reg = results.iter().all(|r| r.p2p_total > 0 && !r.p2p_regressed);
    let in_tok: u64 = results.iter().map(|r| r.input_tokens).sum();
    let out_tok: u64 = results.iter().map(|r| r.output_tokens).sum();
    let cache_tok: u64 = results.iter().map(|r| r.cache_read_tokens).sum();
    let llm_hit = if in_tok + cache_tok == 0 {
        0.0
    } else {
        cache_tok as f64 / (in_tok + cache_tok) as f64
    };

    let require_commit = cfg.needs_commit();
    let is_native_runner = cfg.is_native_runner();
    let attribution_summary = Some(summarize_report_attribution(&results));
    let governance = Some(compute_governance_summary(
        &results,
        cfg.full_manifest,
        cfg.prod_stack.enabled,
    ));
    SweEvalReport {
        inputs: Some(super::provenance::capture(&cfg, binary)),
        patch_source: if cfg.replay_dir.is_some() {
            "replay"
        } else if require_commit {
            "commit"
        } else {
            "workspace"
        }
        .into(),
        tasks_completed_resolved: results
            .iter()
            .filter(|t| t.resolved && t.run_status == "completed" && t.error.is_none())
            .count(),
        elfin_git_commit,
        host_os: Some(format!(
            "{}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )),
        max_turns: Some(cfg.max_turns),
        max_tool_calls: Some(cfg.max_tool_calls),
        max_wall_time_ms: Some(cfg.max_wall_time_ms),
        approval_mode: if cfg.replay_dir.is_some() {
            "not_run".into()
        } else if cfg.external_agent.is_some() || cfg.pi_cli.is_some() {
            "external".into()
        } else if cfg.prod_stack.enabled {
            "fail_closed_writes".into()
        } else {
            "allow_all".into()
        },
        agent: if cfg.replay_dir.is_some() {
            "replay".into()
        } else {
            cfg.external_agent
                .clone()
                .unwrap_or_else(|| if cfg.pi_cli.is_some() { "pi" } else { "elfin" }.to_string())
        },
        split: match cfg.split {
            SweSplit::All => "all".to_string(),
            SweSplit::Dev => "dev".to_string(),
            SweSplit::Heldout => "heldout".to_string(),
        },
        model: if cfg.replay_dir.is_some() {
            String::new()
        } else {
            cfg.model
        },
        reasoning_effort: if is_native_runner {
            cfg.reasoning.map(|setting| setting.as_str().to_string())
        } else {
            None
        },
        tasks_total: n,
        tasks_resolved: resolved_cnt,
        require_new_branch: cfg.require_new_branch,
        tasks_delivered: require_commit.then(|| {
            results
                .iter()
                .filter(|t| {
                    t.resolved
                        && t.run_status == "completed"
                        && t.error.is_none()
                        && t.patch_bytes > 0
                        && t.attribution
                            .as_ref()
                            .is_some_and(|a| delivered(a, cfg.require_new_branch))
                })
                .count()
        }),
        resolved_rate,
        mean_f2p_pass_rate: mean_f2p,
        mean_p2p_pass_rate: mean_p2p,
        p2p_zero_regression: p2p_zero_reg,
        total_input_tokens: in_tok,
        total_output_tokens: out_tok,
        total_cache_read_tokens: cache_tok,
        llm_cache_hit_rate: llm_hit,
        total_elapsed_ms: elapsed_ms,
        attribution_summary,
        governance,
        prod_stack: crate::prod_stack::summarize_prod_stack_reports(
            results.iter().filter_map(|t| t.prod_stack.as_ref()),
        ),
        tasks: results,
    }
}
