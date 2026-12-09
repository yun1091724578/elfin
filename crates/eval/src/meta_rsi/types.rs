use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicU64;

pub(crate) static META_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LongHorizonReport {
    pub task_passed: bool,
    pub turns: u32,
    pub total_cached_tokens: u64,
    pub total_uncached_tokens: u64,
    pub cache_hit_rate: f64,
    pub prefix_break_turns: u32,
    pub max_turn_tokens: usize,
    pub p95_turn_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaRsiRoundSummary {
    pub round: u32,
    pub round_id: String,
    pub agent_turns: u32,
    pub agent_tool_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub llm_cache_hit_rate: f64,
    pub arch_passed: bool,
    pub engine_tests_passed: bool,
    pub golden_eval_passed: bool,
    pub long_horizon: Option<LongHorizonReport>,
    pub pareto_improved: bool,
    pub decision: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetaRsiReport {
    pub passed: bool,
    pub mode: String,
    pub baseline: LongHorizonReport,
    pub final_long_horizon: LongHorizonReport,
    pub rounds: Vec<MetaRsiRoundSummary>,
    pub total_elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadBenchReport {
    pub semantic_checks_passed: bool,
    pub projection_p50_us: u64,
    pub estimate_p50_us: u64,
    #[serde(default)]
    pub provider_canonical_json_p50_us: u64,
    pub fixture_tokens: usize,
    pub long_horizon: LongHorizonReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadMetaRsiRoundSummary {
    pub round: u32,
    pub round_id: String,
    pub agent_turns: u32,
    pub agent_tool_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub llm_cache_hit_rate: f64,
    pub scope_clean: bool,
    pub arch_passed: bool,
    pub engine_tests_passed: bool,
    pub clippy_passed: bool,
    pub golden_eval_passed: bool,
    pub head_bench: Option<HeadBenchReport>,
    pub pareto_improved: bool,
    pub decision: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadMetaRsiReport {
    pub passed: bool,
    pub mode: String,
    pub base_commit: String,
    pub baseline: HeadBenchReport,
    pub final_bench: HeadBenchReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winning_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_stat: Option<String>,
    pub rounds: Vec<HeadMetaRsiRoundSummary>,
    pub total_elapsed_ms: u64,
}
