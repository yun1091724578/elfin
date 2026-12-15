#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Deterministic offline evaluation & dispatch benchmark harness for `elfin`.

mod app;
pub(crate) mod catalog;
pub mod meta_rsi;
pub(crate) mod proc_exec;
pub mod prod_stack;
pub mod rsi;
pub mod runner;
pub mod soak;
pub mod suite;
pub mod swe_bench;
pub mod types;
pub(crate) mod worktree;

pub use meta_rsi::{
    run_head_benchmark, run_long_horizon_kv_benchmark, run_meta_rsi_demo, run_meta_rsi_head_live,
    run_meta_rsi_live, HeadBenchReport, HeadMetaRsiReport, HeadMetaRsiRoundSummary,
    LongHorizonReport, MetaRsiReport, MetaRsiRoundSummary,
};
pub use prod_stack::{
    apply_prod_stack_engine_defaults, eval_usage_text, grant_eval_fail_closed_write_ask_rule,
    mount_prod_stack_on_app, parse_prod_permission_mode, parse_prod_preset,
    parse_prod_sandbox_mode, parse_prod_stack_args, run_internal_proxy_bridge,
    summarize_prod_stack_reports, try_parse_internal_proxy_bridge_os, InternalProxyBridgeArgs,
    ProdStackCliOptions, ProdStackGuard, ProdStackOptions, ProdStackReport,
    EVAL_FAIL_CLOSED_WRITE_TOOLS,
};
pub use rsi::{
    run_autonomous_rsi_closed_loop, run_live_rsi_closed_loop, LiveRsiConfig, LiveRsiRoundSummary,
    LiveRsiSuiteReport, LiveRsiTrialReport, RsiClosedLoopReport, RsiRoundSummary,
};
pub use runner::EvalRunner;
pub use soak::{run_t3_soak_suite, SoakConfig, SoakReport};
pub use suite::builtin_golden_suite;
pub use swe_bench::{
    aggregate_repeated_reports, check_swe_reports_comparable, compare_swe_report_files,
    compare_swe_reports, format_swe_comparison_lines, format_swe_repeated_lines,
    format_swe_report_lines, format_swe_smoke_lines, looks_like_completion_claim, run_swe_eval,
    run_swe_eval_repeated, run_swe_meta_rsi_live, run_swe_smoke_cache, two_sided_sign_test_p_value,
    SweEvalConfig, SweEvalReport, SweGovernanceSummary, SweMetaRsiReport, SweMetaRsiRoundSummary,
    SweRepeatedReport, SweReportComparison, SweSmokeReport, SweSmokeTaskResult, SweSplit,
    SweStrategyProfile, SweTaskRepeatStats, SweTaskResult,
};
pub use types::{
    compare_reports, BaselineComparison, CategorySummary, DispatchBenchResult, EvalAssertion,
    EvalCase, EvalCaseResult, EvalReport, EVAL_REPORT_SCHEMA_VERSION,
};
