//! Long-horizon multi-dimensional KV-cache benchmark (`--long-horizon`) and Second-Order
//! Meta-RSI loop (`--meta-rsi` / `--meta-rsi-live`) optimizing `elfin`'s own
//! `crates/context/src/policy.rs` inside an isolated git worktree.
//!
//! Architecture & hygiene invariants:
//! - All filesystem I/O, `git worktree`, and `cargo` gate subprocesses execute inside top-level
//!   synchronous helpers offloaded via `cordis_process::run_blocking_io`.
//! - Zero `.spawn()` / `tokio::spawn()` / `tokio::task::spawn_blocking()` calls.

mod head_meta;
mod kv_bench;
mod kv_meta;
mod types;

pub use head_meta::{run_head_benchmark, run_meta_rsi_head_live};
pub use kv_bench::run_long_horizon_kv_benchmark;
pub use kv_meta::{run_meta_rsi_demo, run_meta_rsi_live};
pub use types::{
    HeadBenchReport, HeadMetaRsiReport, HeadMetaRsiRoundSummary, LongHorizonReport, MetaRsiReport,
    MetaRsiRoundSummary,
};
