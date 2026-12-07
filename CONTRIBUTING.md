# Contributing to Elfin

## Local Development Workflow

- **Interactive dev launcher (Windows)**: run `.\dev` (`cargo run --locked --offline -p elfin-cli --bin elfin`) to build and launch the CLI without producing release artifacts.
- **Toolchain & Cargo wrapper**: this workspace pins Rust `1.98.1` via `rust-toolchain.toml`. On Windows GNU, run Cargo commands through `.\cargo.cmd ... --locked --offline` (set `CORDIS_CACHE_BASE` to override the default cache directory).
- **Dependency lock hygiene**: never run an unfiltered `cargo update` against `Cargo.lock` (keep `windows-sys < 0.61` and `parking_lot_core 0.9.10` compatible with self-contained Windows GNU).

## Verification Gates

Before opening a PR, all of the following checks must pass:

```powershell
.\cargo.cmd fmt --all -- --check
.\cargo.cmd run --locked --offline -p xtask -- arch
.\cargo.cmd clippy --workspace --all-targets --locked --offline -- -D warnings
$env:RUSTDOCFLAGS = "-D warnings"; .\cargo.cmd doc --workspace --no-deps --locked --offline
.\cargo.cmd run --locked --offline -p xtask -- test
```

## Coding & Architecture Rules

- All crates enforce `#![forbid(unsafe_code)]` (except explicitly audited OS lock FFI in `crates/session/src/lock.rs`) and `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`.
- Keep new source files concise and obey the crate-tier DAG and ratchet limits enforced by `xtask arch`.
