# Contributing to Elfin

## Local Development Workflow

- **Interactive dev launcher (Windows)**: run `.\dev` (`cargo run --locked -p elfin-cli --bin elfin`) to build and launch the CLI without producing release artifacts.
- **Toolchain & Cargo wrapper**: this workspace pins Rust `1.98.1` via `rust-toolchain.toml`. Standard environments run `cargo ... --locked` directly; on Windows GNU with non-ASCII workspace paths, `.\cargo.cmd` is provided as an optional wrapper (override cache root via `CORIN_CACHE_BASE`, add `--offline` when using a pre-warmed cache).
- **Dependency lock hygiene (`windows-sys < 0.61` sunset policy)**: never run an unfiltered `cargo update` against `Cargo.lock` (keep `windows-sys <= 0.59` and `parking_lot_core 0.9.10` compatible with self-contained Windows GNU linking). **Sunset criteria**: drop this pin once `x86_64-pc-windows-gnu` self-contained import libraries support `windows-sys >= 0.61` or Windows GNU is retired; **review trigger**: every `rust-toolchain.toml` channel bump.

## Verification Gates

Before opening a PR, all of the following checks must pass (on Windows GNU with non-ASCII paths, substitute `.\cargo.cmd` for `cargo`):

```sh
cargo fmt --all -- --check
cargo run --locked -p xtask -- arch
cargo run --locked -p xtask -- doc
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo run --locked -p xtask -- test
# Or run all five gates in one command:
cargo run --locked -p xtask -- ci
```

## Coding & Architecture Rules

- **Unsafe code policy (enforced by `xtask arch`)**: all workspace crates enforce `#![forbid(unsafe_code)]`, except `elfin-session` and `elfin-tools` which use `#![deny(unsafe_code)]` solely for 3 audited OS FFI files (`crates/session/src/lock.rs`, `crates/tools/src/shell/platform.rs`, `crates/tools/src/fs_tools/common.rs`). Every `#[allow(unsafe_code)]` site is liveness-pinned in `xtask/src/arch_hygiene/governance.rs::UNSAFE_ALLOW_SITES`.
- **Sync discipline & test handshakes (Corin ADR 0016, enforced by `xtask arch`)**: production code in T1/host crates must use `corin::core::sync::{Mutex, RwLock, Condvar}` (poison-free with debug/`corin/lock-audit` lock-order detection) instead of `std::sync::{Mutex, RwLock, Condvar, PoisonError}`. Test code (`tests/` and `#[cfg(test)]`) must use level-triggered handshakes (`Latch` / `tokio::sync::watch` or `notify_one()`) instead of edge-triggered `notify_waiters()`.
- **Corin mental model (ADR 0015, enforced by `xtask arch`)**: every `#[corin::service]` contract must declare `envelope = "object"` and return structured `ErrorPayload`; cross-service calls in production code must use `<Trait>Client` (raw `call_iface*`/`require_as`/`local_direct` and advanced weak-event/`hook_*` APIs are liveness-pinned in `xtask/src/arch_hygiene/mental_model.rs`).
- **Lint & file-size discipline**: all crates enforce `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`. Keep source/example files under the `xtask arch` size cap (`1100` lines), do not add `#[allow(clippy::too_many_arguments)]` exemptions (0 allowed; use parameter structs), and obey the crate-tier & intra-crate DAGs enforced by `xtask arch`.
- **Test naming**: name new integration tests after the domain contract they verify (e.g., `t3_contract_equivalence.rs`), not audit batch labels (`p0_`/`p1_`). Existing historical regression filenames are kept stable to preserve `git log` history.
