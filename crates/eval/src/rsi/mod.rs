//! Autonomous RSI closed loop driven by `elfin` (`EngineContractClient` + `ToolsPlugin`)
//! targeting an out-of-process `cordis-process/1` T3 worker binary.
//!
//! Architecture & hygiene invariants:
//! - All filesystem I/O, SHA-256 hashing, and baseline `rustc` compilation execute inside top-level
//!   synchronous helpers offloaded via `cordis::core::run_blocking_io`.
//! - Candidate proposals are produced by a real `elfin` `App` (`ProviderPlugin` +
//!   `ToolsPlugin` with `read_file`/`edit_file`/`shell` + `SessionApprovalPlugin` + `EnginePlugin`)
//!   and gated by `MethodIoSchema` staging, `expected_sha256` pinning, pre-warmed canary
//!   `ShadowDiff`, and per-call `TraceRecord::variant_sha256` attribution.

mod harness;
mod live_loop;
mod mock_loop;
mod types;

pub use harness::{build_text_transform_schema, rustc_shell_command};
pub use live_loop::{compute_cache_hit_rate, run_live_rsi_closed_loop};
pub use mock_loop::run_autonomous_rsi_closed_loop;
pub use types::{
    LiveRsiConfig, LiveRsiRoundSummary, LiveRsiSuiteReport, LiveRsiTrialReport,
    RsiClosedLoopReport, RsiRoundSummary,
};
