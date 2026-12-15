//! Zero-Docker native DeepSWE task-success-rate evaluator (`--swe-eval`) and
//! Task-Success-Rate Second-Order Meta-RSI loop (`--swe-meta-rsi`) optimizing
//! `elfin`'s own `crates/tools/src/**` and `crates/engine/src/**`.
//!
//! Architecture & hygiene invariants:
//! - All filesystem, `git`, `uv`, `pytest`, and `cargo` calls execute inside top-level
//!   synchronous helpers offloaded via `corin::core::run_blocking_io`.
//! - Zero `.spawn()` / `tokio::spawn()` / `tokio::task::spawn_blocking()` calls.

mod external;
pub mod governance;
mod meta_loop;
pub mod metrics;
mod observation;
mod pi;
mod provenance;
mod runner;
mod smoke;
mod split_plan;
pub use types::RunInputs;
#[cfg(test)]
mod tests;
mod types;
mod verify;

pub use governance::{
    aggregate_repeated_reports, compare_swe_report_files, compare_swe_reports,
    format_swe_comparison_lines, format_swe_repeated_lines, format_swe_report_lines,
    run_swe_eval_repeated, two_sided_sign_test_p_value, SweRepeatedReport, SweReportComparison,
    SweTaskRepeatStats,
};
pub use meta_loop::run_swe_meta_rsi_live;
pub use metrics::{looks_like_completion_claim, SweGovernanceSummary};
pub use provenance::comparable as check_swe_reports_comparable;
pub use runner::run_swe_eval;
pub use smoke::{format_swe_smoke_lines, run_swe_smoke_cache, SweSmokeReport, SweSmokeTaskResult};
pub use types::{
    SweEvalConfig, SweEvalReport, SweMetaRsiReport, SweMetaRsiRoundSummary,
    SweReportAttributionSummary, SweSplit, SweStrategyProfile, SweTaskResult, SweTaskSpec,
};
