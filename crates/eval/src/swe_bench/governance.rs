//! Fixed-ruler evaluation governance: hard provenance comparison gate (`--swe-compare`),
//! exact two-sided paired binomial sign test, repeated-run variance aggregation (`--swe-repeat`),
//! and honest report formatting surfacing P2P coverage, self-test precision, false-done rate,
//! and production-stack posture.

use super::metrics::SweGovernanceSummary;
use super::observation::compute_governance_summary;
use super::provenance;
use super::runner::run_swe_eval;
use super::types::{SweEvalConfig, SweEvalReport};
use corin::core::{run_blocking_io, CancelToken};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Exact paired comparison between two provenance-verified [`SweEvalReport`]s.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SweReportComparison {
    pub comparable: bool,
    pub tasks_compared: usize,
    pub base_resolved: usize,
    pub cand_resolved: usize,
    pub resolved_delta: i64,
    pub base_completed_resolved: usize,
    pub cand_completed_resolved: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_delivered: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cand_delivered: Option<usize>,
    pub base_mean_f2p: f64,
    pub cand_mean_f2p: f64,
    pub mean_f2p_delta: f64,
    pub base_mean_p2p: f64,
    pub cand_mean_p2p: f64,
    pub mean_p2p_delta: f64,
    pub wins: usize,
    pub losses: usize,
    pub both_pass: usize,
    pub both_fail: usize,
    pub won_tasks: Vec<String>,
    pub lost_tasks: Vec<String>,
    /// Exact two-sided binomial sign-test p-value over discordant pairs `(wins, losses)`.
    pub sign_test_p_value: f64,
    /// `"gain_significant"` (`p < 0.05 && wins > losses`), `"regression_significant"`
    /// (`p < 0.05 && losses > wins`), or `"inconclusive_or_flat"`.
    pub verdict: String,
    pub full_manifest: bool,
    pub prod_stack_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_p2p_coverage_rate: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cand_p2p_coverage_rate: Option<f64>,
}

/// Per-task consistency stats across `repeats` independent runs on the same frozen ruler.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SweTaskRepeatStats {
    pub task_id: String,
    pub split: String,
    pub language: String,
    pub passed_runs: usize,
    pub repeats: usize,
    pub pass_rate: f64,
    pub consistent_pass: bool,
    pub consistent_fail: bool,
}

/// Aggregated multi-run variance & consistency report (`--swe-repeat N`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SweRepeatedReport {
    pub repeats: usize,
    pub tasks_total: usize,
    pub split: String,
    pub agent: String,
    pub model: String,
    pub full_manifest: bool,
    pub prod_stack_enabled: bool,
    pub pass_at_1_mean: f64,
    pub pass_at_1_min: f64,
    pub pass_at_1_max: f64,
    pub pass_at_1_stddev: f64,
    pub pass_all_k_count: usize,
    pub pass_all_k_rate: f64,
    pub pass_any_k_count: usize,
    pub pass_any_k_rate: f64,
    pub mean_f2p_across_runs: f64,
    pub mean_p2p_across_runs: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p2p_coverage_rate: Option<f64>,
    pub per_task: Vec<SweTaskRepeatStats>,
    pub runs: Vec<SweEvalReport>,
}

/// Exact two-sided binomial sign-test p-value for `(wins, losses)` discordant pairs under H0: p = 0.5.
///
/// Uses log-space binomial probabilities so arbitrary discordant counts never overflow `u64`/`f64`.
pub fn two_sided_sign_test_p_value(wins: usize, losses: usize) -> f64 {
    let n = wins.saturating_add(losses);
    if n == 0 {
        return 1.0;
    }
    let k = wins.min(losses);
    // Compute exact `2 * sum_{i=0..=k} C(n, i) * 2^{-n}` in log space via incremental ratio.
    let ln_two_neg_n = -(n as f64) * std::f64::consts::LN_2;
    let mut log_term = ln_two_neg_n;
    let mut tail_prob = log_term.exp();
    for i in 1..=k {
        log_term += ((n - i + 1) as f64).ln() - (i as f64).ln();
        tail_prob += log_term.exp();
    }
    (2.0 * tail_prob).clamp(0.0, 1.0)
}

fn effective_governance(rep: &SweEvalReport) -> SweGovernanceSummary {
    if let Some(gov) = &rep.governance {
        return gov.clone();
    }
    let full = rep.inputs.as_ref().is_some_and(|i| i.full_manifest);
    let prod = rep.prod_stack.as_ref().is_some_and(|p| p.enabled);
    compute_governance_summary(&rep.tasks, full, prod)
}

/// Compare two SWE-bench reports under a strict fail-closed provenance gate.
///
/// Refuses comparison whenever [`provenance::comparable`] fails (missing provenance, changed
/// `full_manifest`, changed verifier/strategy/environment/budget, or changed F2P/P2P test node
/// identities).
pub fn compare_swe_reports(
    base: &SweEvalReport,
    cand: &SweEvalReport,
) -> Result<SweReportComparison, String> {
    provenance::comparable(base, cand)?;
    if base.split != cand.split || base.require_new_branch != cand.require_new_branch {
        return Err(format!(
            "incomparable SWE split or delivery requirement: base(split={}, require_new_branch={}) vs cand(split={}, require_new_branch={})",
            base.split, base.require_new_branch, cand.split, cand.require_new_branch
        ));
    }

    let base_map: BTreeMap<&str, bool> = base
        .tasks
        .iter()
        .map(|t| (t.task_id.as_str(), t.resolved))
        .collect();
    let cand_map: BTreeMap<&str, bool> = cand
        .tasks
        .iter()
        .map(|t| (t.task_id.as_str(), t.resolved))
        .collect();

    let mut wins = 0usize;
    let mut losses = 0usize;
    let mut both_pass = 0usize;
    let mut both_fail = 0usize;
    let mut won_tasks = Vec::new();
    let mut lost_tasks = Vec::new();

    for (task_id, &base_ok) in &base_map {
        let cand_ok = *cand_map
            .get(task_id)
            .ok_or_else(|| format!("task `{task_id}` missing from candidate report"))?;
        match (base_ok, cand_ok) {
            (false, true) => {
                wins += 1;
                won_tasks.push((*task_id).to_string());
            }
            (true, false) => {
                losses += 1;
                lost_tasks.push((*task_id).to_string());
            }
            (true, true) => both_pass += 1,
            (false, false) => both_fail += 1,
        }
    }

    let p_value = two_sided_sign_test_p_value(wins, losses);
    let verdict = if p_value < 0.05 && wins > losses {
        "gain_significant"
    } else if p_value < 0.05 && losses > wins {
        "regression_significant"
    } else {
        "inconclusive_or_flat"
    }
    .to_string();

    let base_gov = effective_governance(base);
    let cand_gov = effective_governance(cand);

    Ok(SweReportComparison {
        comparable: true,
        tasks_compared: base_map.len(),
        base_resolved: base.tasks_resolved,
        cand_resolved: cand.tasks_resolved,
        resolved_delta: cand.tasks_resolved as i64 - base.tasks_resolved as i64,
        base_completed_resolved: base.tasks_completed_resolved,
        cand_completed_resolved: cand.tasks_completed_resolved,
        base_delivered: base.tasks_delivered,
        cand_delivered: cand.tasks_delivered,
        base_mean_f2p: base.mean_f2p_pass_rate,
        cand_mean_f2p: cand.mean_f2p_pass_rate,
        mean_f2p_delta: cand.mean_f2p_pass_rate - base.mean_f2p_pass_rate,
        base_mean_p2p: base.mean_p2p_pass_rate,
        cand_mean_p2p: cand.mean_p2p_pass_rate,
        mean_p2p_delta: cand.mean_p2p_pass_rate - base.mean_p2p_pass_rate,
        wins,
        losses,
        both_pass,
        both_fail,
        won_tasks,
        lost_tasks,
        sign_test_p_value: p_value,
        verdict,
        full_manifest: cand_gov.full_manifest,
        prod_stack_enabled: cand_gov.prod_stack_enabled,
        base_p2p_coverage_rate: base_gov.p2p_coverage_rate,
        cand_p2p_coverage_rate: cand_gov.p2p_coverage_rate,
    })
}

/// Aggregate `N >= 1` repeated SWE runs into variance, `pass@1`, and `pass^N` consistency stats.
///
/// Fails closed if any repeat drifted in verifier, task inputs, or test node identities.
pub fn aggregate_repeated_reports(runs: &[SweEvalReport]) -> Result<SweRepeatedReport, String> {
    let Some(first) = runs.first() else {
        return Err("cannot aggregate zero SWE runs".into());
    };
    for (idx, run) in runs.iter().enumerate().skip(1) {
        provenance::comparable(first, run).map_err(|err| {
            format!(
                "repeat #{} provenance drifted from repeat #1: {err}",
                idx + 1
            )
        })?;
    }

    let k = runs.len();
    let rates: Vec<f64> = runs.iter().map(|r| r.resolved_rate).collect();
    let mean = rates.iter().sum::<f64>() / k as f64;
    let min = rates.iter().copied().fold(f64::INFINITY, f64::min);
    let max = rates.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let variance = rates.iter().map(|r| (r - mean).powi(2)).sum::<f64>() / k as f64;
    let stddev = variance.sqrt();

    let mean_f2p = runs.iter().map(|r| r.mean_f2p_pass_rate).sum::<f64>() / k as f64;
    let mean_p2p = runs.iter().map(|r| r.mean_p2p_pass_rate).sum::<f64>() / k as f64;

    let mut per_task_counts: BTreeMap<String, (String, String, usize)> = BTreeMap::new();
    for t in &first.tasks {
        per_task_counts.insert(
            t.task_id.clone(),
            (t.split.clone(), t.language.clone(), 0usize),
        );
    }
    for run in runs {
        for t in &run.tasks {
            if let Some(slot) = per_task_counts.get_mut(&t.task_id) {
                if t.resolved {
                    slot.2 += 1;
                }
            }
        }
    }

    let mut per_task = Vec::with_capacity(per_task_counts.len());
    let mut pass_all_k_count = 0usize;
    let mut pass_any_k_count = 0usize;
    for (task_id, (split, language, passed_runs)) in per_task_counts {
        let consistent_pass = passed_runs == k;
        let consistent_fail = passed_runs == 0;
        if consistent_pass {
            pass_all_k_count += 1;
        }
        if passed_runs > 0 {
            pass_any_k_count += 1;
        }
        per_task.push(SweTaskRepeatStats {
            task_id,
            split,
            language,
            passed_runs,
            repeats: k,
            pass_rate: passed_runs as f64 / k as f64,
            consistent_pass,
            consistent_fail,
        });
    }

    let tasks_total = first.tasks_total;
    let gov = effective_governance(first);

    Ok(SweRepeatedReport {
        repeats: k,
        tasks_total,
        split: first.split.clone(),
        agent: first.agent.clone(),
        model: first.model.clone(),
        full_manifest: gov.full_manifest,
        prod_stack_enabled: gov.prod_stack_enabled,
        pass_at_1_mean: mean,
        pass_at_1_min: min,
        pass_at_1_max: max,
        pass_at_1_stddev: stddev,
        pass_all_k_count,
        pass_all_k_rate: if tasks_total == 0 {
            0.0
        } else {
            pass_all_k_count as f64 / tasks_total as f64
        },
        pass_any_k_count,
        pass_any_k_rate: if tasks_total == 0 {
            0.0
        } else {
            pass_any_k_count as f64 / tasks_total as f64
        },
        mean_f2p_across_runs: mean_f2p,
        mean_p2p_across_runs: mean_p2p,
        p2p_coverage_rate: gov.p2p_coverage_rate,
        per_task,
        runs: runs.to_vec(),
    })
}

/// Format an honest, governance-annotated human summary of a single [`SweEvalReport`].
pub fn format_swe_report_lines(rep: &SweEvalReport) -> Vec<String> {
    let gov = effective_governance(rep);
    let mut lines = Vec::new();
    let mode_label = if gov.full_manifest {
        "full manifest"
    } else {
        "native sample"
    };
    lines.push(format!(
        "{} DeepSWE {} ({}, {}, prod_stack={}): resolved={}/{} ({:.1}%), mean_f2p={:.1}%, p2p_zero_reg={}, llm_cache_hit={:.1}%, elapsed={}ms",
        rep.agent,
        mode_label,
        rep.split,
        rep.model,
        gov.prod_stack_enabled,
        rep.tasks_resolved,
        rep.tasks_total,
        rep.resolved_rate * 100.0,
        rep.mean_f2p_pass_rate * 100.0,
        rep.p2p_zero_regression,
        rep.llm_cache_hit_rate * 100.0,
        rep.total_elapsed_ms
    ));
    let p2p_cov = match (gov.p2p_expected_total, gov.p2p_coverage_rate) {
        (Some(exp), Some(rate)) => {
            format!("{}/{} ({:.2}%)", gov.p2p_sampled_total, exp, rate * 100.0)
        }
        _ => format!("{}/unknown", gov.p2p_sampled_total),
    };
    let precision = gov
        .self_test_precision
        .map(|p| {
            format!(
                "{}/{} ({:.1}%)",
                gov.green_after_last_edit_resolved,
                gov.green_after_last_edit_tasks,
                p * 100.0
            )
        })
        .unwrap_or_else(|| "n/a".to_string());
    let false_done = gov
        .false_done_rate
        .map(|r| {
            format!(
                "{}/{} ({:.1}%)",
                gov.failed_claiming_done_tasks,
                gov.failed_tasks,
                r * 100.0
            )
        })
        .unwrap_or_else(|| "n/a".to_string());
    lines.push(format!(
        "Governance: source={} completed_and_resolved={}/{} delivered={} p2p_coverage={} self_test_precision={} false_done_rate={} discriminating_checks={}",
        rep.patch_source,
        rep.tasks_completed_resolved,
        rep.tasks_total,
        rep.tasks_delivered
            .map(|n| format!("{n}/{}", rep.tasks_total))
            .unwrap_or_else(|| "unchecked".to_string()),
        p2p_cov,
        precision,
        false_done,
        gov.discriminating_checks_passed
    ));
    if !gov.full_manifest && gov.p2p_coverage_rate.is_some_and(|rate| rate < 0.999) {
        lines.push(format!(
            "WARNING: sampled P2P coverage is {p2p_cov} (--swe-full-manifest is OFF); do not treat sampled scores as full regression proof."
        ));
    }
    for t in &rep.tasks {
        lines.push(format!(
            "  [{}] {} ({}) | status={} cat={} | f2p={}/{} ({:.1}%) p2p={}/{} | turns={} calls={} test_requests={} edit_errs={} patch={}B | {:?}",
            if t.verification == "unknown" || t.verification == "not_run" {
                "UNKNOWN"
            } else if t.resolved {
                "PASS"
            } else {
                "FAIL"
            },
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
            t.test_command_requests,
            t.edit_failures,
            t.patch_bytes,
            t.top_failures
        ));
    }
    lines
}

/// Format a fixed-ruler paired comparison for terminal display.
pub fn format_swe_comparison_lines(cmp: &SweReportComparison) -> Vec<String> {
    let mut lines = vec![
        format!(
            "DeepSWE fixed-ruler compare (n={}, full_manifest={}, prod_stack={}): verdict={}",
            cmp.tasks_compared, cmp.full_manifest, cmp.prod_stack_enabled, cmp.verdict
        ),
        format!(
            "  resolved: {}/{} -> {}/{} (delta {:+}) | wins={} losses={} both_pass={} both_fail={} | two-sided sign test p={:.4}",
            cmp.base_resolved,
            cmp.tasks_compared,
            cmp.cand_resolved,
            cmp.tasks_compared,
            cmp.resolved_delta,
            cmp.wins,
            cmp.losses,
            cmp.both_pass,
            cmp.both_fail,
            cmp.sign_test_p_value
        ),
        format!(
            "  mean_f2p: {:.2}% -> {:.2}% ({:+.2}pp) | mean_p2p: {:.2}% -> {:.2}% ({:+.2}pp)",
            cmp.base_mean_f2p * 100.0,
            cmp.cand_mean_f2p * 100.0,
            cmp.mean_f2p_delta * 100.0,
            cmp.base_mean_p2p * 100.0,
            cmp.cand_mean_p2p * 100.0,
            cmp.mean_p2p_delta * 100.0
        ),
    ];
    if !cmp.won_tasks.is_empty() {
        lines.push(format!("  wins: {}", cmp.won_tasks.join(", ")));
    }
    if !cmp.lost_tasks.is_empty() {
        lines.push(format!("  losses: {}", cmp.lost_tasks.join(", ")));
    }
    lines
}

/// Format repeated-run variance & consistency stats for terminal display.
pub fn format_swe_repeated_lines(rep: &SweRepeatedReport) -> Vec<String> {
    let mut lines = vec![format!(
        "{} DeepSWE repeat x{} ({}, {}, full_manifest={}, prod_stack={}): pass@1={:.1}% (min={:.1}%, max={:.1}%, sd={:.1}pp) | pass^{}={}/{} ({:.1}%) | pass_any={}/{} ({:.1}%)",
        rep.agent,
        rep.repeats,
        rep.split,
        rep.model,
        rep.full_manifest,
        rep.prod_stack_enabled,
        rep.pass_at_1_mean * 100.0,
        rep.pass_at_1_min * 100.0,
        rep.pass_at_1_max * 100.0,
        rep.pass_at_1_stddev * 100.0,
        rep.repeats,
        rep.pass_all_k_count,
        rep.tasks_total,
        rep.pass_all_k_rate * 100.0,
        rep.pass_any_k_count,
        rep.tasks_total,
        rep.pass_any_k_rate * 100.0
    )];
    for t in &rep.per_task {
        lines.push(format!(
            "  [{}/{}] {} ({})",
            t.passed_runs, t.repeats, t.task_id, t.split
        ));
    }
    lines
}

/// Load two saved [`SweEvalReport`] JSON files off the Tokio runtime and compare them under the
/// fail-closed provenance gate.
pub async fn compare_swe_report_files(
    base_path: String,
    cand_path: String,
) -> Result<SweReportComparison, String> {
    let (base_raw, cand_raw) = run_blocking_io(CancelToken::new(), move |_| {
        let b = std::fs::read_to_string(&base_path)
            .map_err(|e| format!("read base `{base_path}`: {e}"))?;
        let c = std::fs::read_to_string(&cand_path)
            .map_err(|e| format!("read candidate `{cand_path}`: {e}"))?;
        Ok::<_, String>((b, c))
    })
    .await
    .map_err(|e| format!("blocking error: {e}"))??;
    let base_rep: SweEvalReport =
        serde_json::from_str(&base_raw).map_err(|e| format!("invalid base JSON: {e}"))?;
    let cand_rep: SweEvalReport =
        serde_json::from_str(&cand_raw).map_err(|e| format!("invalid candidate JSON: {e}"))?;
    compare_swe_reports(&base_rep, &cand_rep)
}

/// Execute `repeats >= 1` independent SWE passes and aggregate variance and `pass^N` metrics.
pub async fn run_swe_eval_repeated(
    cfg: SweEvalConfig,
    repeats: usize,
) -> Result<SweRepeatedReport, String> {
    if repeats == 0 {
        return Err("repeats must be >= 1".into());
    }
    let mut runs = Vec::with_capacity(repeats);
    for idx in 0..repeats {
        let mut run_cfg = cfg.clone();
        if let Some(dir) = &cfg.artifact_dir {
            run_cfg.artifact_dir = Some(dir.join(format!("repeat-{}", idx + 1)));
        }
        let rep = run_swe_eval(run_cfg)
            .await
            .map_err(|e| format!("repeat #{} failed: {e}", idx + 1))?;
        runs.push(rep);
    }
    aggregate_repeated_reports(&runs)
}
