//! Pure DTOs and baseline regression comparison logic for `elfin-eval`.

use crate::prod_stack::ProdStackReport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const EVAL_REPORT_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalAssertion {
    FinalOutputContains(String),
    WorkspaceFileContains { path: String, needle: String },
    TraceRecorded { name: String },
    ToolResultErrorContains { tool_name: String, needle: String },
    SessionMessageContainsImage,
    MaxTurnsAtMost(u32),
    SessionForkSafe,
    VariantSha256Recorded,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalCase {
    pub id: String,
    pub category: String,
    pub workspace_files: BTreeMap<String, Vec<u8>>,
    pub enable_shell: bool,
    pub approval_mode: String,
    pub pre_allowed_tools: Vec<String>,
    pub use_persistent_session: bool,
    pub prompts: Vec<String>,
    pub scripted_sse: Vec<String>,
    pub assertions: Vec<EvalAssertion>,
    pub max_turns: u32,
    pub max_tool_calls: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EvalCaseResult {
    pub id: String,
    pub category: String,
    pub passed: bool,
    /// End-to-end, including workspace creation, worker startup and cleanup.
    pub elapsed_ms: u64,
    #[serde(default)]
    pub setup_ms: u64,
    /// Part of setup_ms spent mounting tools, including any eager worker.
    #[serde(default)]
    pub tools_mount_ms: u64,
    #[serde(default)]
    pub run_ms: u64,
    /// Time from the first engine.run to the first scripted response body chunk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_chunk_ms: Option<u64>,
    /// Cumulative tools@1.list latency within runs.
    #[serde(default)]
    pub tool_list_ms: u64,
    pub turns: u32,
    pub tool_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub trace_spans: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variant_sha256s: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prod_stack: Option<ProdStackReport>,
    pub failure_reasons: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CategorySummary {
    pub total: usize,
    pub passed: usize,
    pub pass_rate: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DispatchBenchResult {
    pub iterations: usize,
    pub total_ms: u64,
    pub avg_us_per_run: f64,
    pub p50_us: u64,
    pub p95_us: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalReport {
    pub schema_version: u32,
    pub total_cases: usize,
    pub passed_cases: usize,
    pub pass_rate: f64,
    pub total_elapsed_ms: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub by_category: BTreeMap<String, CategorySummary>,
    pub cases: Vec<EvalCaseResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bench: Option<DispatchBenchResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prod_stack: Option<ProdStackReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineComparison {
    pub passed: bool,
    pub regressions: Vec<String>,
}

pub fn percentile_u64(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_sub(1)).saturating_mul(pct) / 100;
    sorted[idx]
}

pub fn compare_reports(
    baseline: &EvalReport,
    current: &EvalReport,
    max_p95_regression_ratio: f64,
) -> BaselineComparison {
    let mut regressions = Vec::new();
    if current.pass_rate + f64::EPSILON < baseline.pass_rate {
        regressions.push(format!(
            "pass_rate regressed: baseline={:.3} > current={:.3}",
            baseline.pass_rate, current.pass_rate
        ));
    }

    let current_map: BTreeMap<&str, &EvalCaseResult> =
        current.cases.iter().map(|c| (c.id.as_str(), c)).collect();
    for base_case in &baseline.cases {
        if base_case.passed {
            match current_map.get(base_case.id.as_str()) {
                Some(cur_case) if !cur_case.passed => {
                    regressions.push(format!(
                        "case `{}` flipped from PASS to FAIL: {:?}",
                        base_case.id, cur_case.failure_reasons
                    ));
                }
                None => {
                    regressions.push(format!(
                        "previously passing case `{}` is missing",
                        base_case.id
                    ));
                }
                _ => {}
            }
        }
    }

    if baseline.p95_ms >= 20 {
        let limit = (baseline.p95_ms as f64) * max_p95_regression_ratio;
        if (current.p95_ms as f64) > limit {
            regressions.push(format!(
                "p95_ms regressed: baseline={}ms, current={}ms (limit={:.1}ms)",
                baseline.p95_ms, current.p95_ms, limit
            ));
        }
    }

    BaselineComparison {
        passed: regressions.is_empty(),
        regressions,
    }
}
