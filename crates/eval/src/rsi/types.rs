use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsiRoundSummary {
    pub round_id: String,
    pub agent_turns: u32,
    pub agent_tool_calls: u32,
    pub candidate_sha256: String,
    pub staging_passed: bool,
    pub staging_score: usize,
    pub canary_error_rate: f64,
    pub shadow_semantic_regressions: usize,
    pub candidate_p95_us: u64,
    pub observed_trace_sha256s: Vec<String>,
    pub decision: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsiClosedLoopReport {
    pub passed: bool,
    pub baseline_score: usize,
    pub baseline_total: usize,
    pub baseline_sha256: String,
    pub baseline_p95_us: u64,
    pub rounds: Vec<RsiRoundSummary>,
    pub final_active_sha256: String,
    pub post_promote_score: usize,
    pub total_agent_tool_calls: u32,
    pub total_elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRsiConfig {
    pub base_url: String,
    pub model: String,
    pub max_rounds: u32,
    pub trials: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRsiRoundSummary {
    pub round: u32,
    pub agent_turns: u32,
    pub agent_tool_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_hit_rate: f64,
    pub agent_elapsed_ms: u64,
    pub candidate_sha256: Option<String>,
    pub staging_passed: bool,
    pub staging_score: usize,
    pub staging_total: usize,
    pub staging_schema_errors: usize,
    pub canary_error_rate: f64,
    pub shadow_semantic_regressions: usize,
    pub candidate_p95_us: u64,
    pub observed_trace_sha256s: Vec<String>,
    pub decision: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRsiTrialReport {
    pub trial: u32,
    pub promoted: bool,
    pub first_round_promoted: bool,
    pub rounds_used: u32,
    pub baseline_score: usize,
    pub baseline_total: usize,
    pub baseline_sha256: String,
    pub baseline_p95_us: u64,
    pub final_active_sha256: String,
    pub post_promote_score: usize,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub cache_hit_rate: f64,
    pub total_agent_tool_calls: u32,
    pub elapsed_ms: u64,
    pub rounds: Vec<LiveRsiRoundSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveRsiSuiteReport {
    pub model: String,
    pub base_url: String,
    pub trials_total: u32,
    pub trials_promoted: u32,
    pub first_round_fix_rate: f64,
    pub convergence_rate: f64,
    pub avg_rounds_to_promote: f64,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cache_read_tokens: u64,
    pub cache_hit_rate: f64,
    pub avg_elapsed_ms: u64,
    pub trials: Vec<LiveRsiTrialReport>,
}
