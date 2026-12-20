# Contributing to Elfin

## Independent builds

Elfin consumes Corin 1.5.0 from crates.io. No sibling checkout is required.
Use the committed lockfile with `--locked`. Keep local Corin overrides out of
the manifest and lockfile. For upgrades, publish the Corin packages first, then
update the workspace versions, regenerate the lockfile and rerun the T1 and T3 checks below.

Build `elfin-tools-worker` with the host. Each worker generation must advertise
`release_session` and `elfin.execution_scope.v1` before configuration. A missing
capability rejects the worker. Retain the isolation setting on failure.

Use a generated client with `ctx.child_options()` inside managed permission
calls. Corin owns the transport deadline and cancellation. Elfin owns the
overall tool budget, hooks, approval policy, session identity and commit checks.
An unknown outcome requires checking actual state before replay.

## Local Development Workflow

- **Interactive dev launcher (Windows)**: run `.\dev` (`cargo run --locked -p elfin-cli --bin elfin`) to build and launch the CLI without producing release artifacts.
- **Toolchain and wrapper**  Use Rust `1.98.1` and Cargo's `--locked` flag. On Windows GNU, run `rustup component add llvm-tools --toolchain 1.98.1-x86_64-pc-windows-gnu` once and build with `.\cargo.cmd`. The wrapper exposes the Rust distribution's `llvm-ar` as `dlltool.exe` in a toolchain-specific cache for raw DLL imports. A full MinGW installation with GNU `as.exe` also works with the bundled GNU `dlltool`. Set `CORIN_CACHE_BASE` to relocate the cache. Run `.\cargo.cmd fetch --locked` after a lockfile change before using the offline launcher.
- **Dependency updates**  Use targeted `cargo update -p <crate> --precise <version>` commands. Keep `parking_lot_core` at `0.9.10`. For `windows-sys` versions starting with 0.61, the lockfile guard accepts only the tested `0.61.2` release. Recheck both binaries with the Windows GNU launcher on each toolchain or import library upgrade.

## Windows offline integration

Build the CLI and tools worker together. Supply a trusted fixture to exercise
the composite MCP path alongside the worker. Run from the Elfin root with
the workspace's Rust toolchain. Adjust the target directory if overridden.

```powershell
.\cargo.cmd build --locked -p elfin-cli -p elfin-tools --bins
$cli = Join-Path ((.\cargo.cmd metadata --locked --no-deps --format-version 1 | ConvertFrom-Json).target_directory) "debug/elfin.exe"
$fixture = Join-Path $env:TEMP "elfin-mcp-$PID.exe"
rustc +stable-x86_64-pc-windows-gnu --edition 2021 -C link-self-contained=yes eval-harness/sandbox_mcp_fixture.rs -o $fixture
python -B eval-harness/probe_sandbox.py $cli --mcp-fixture $fixture
```

The probe uses a temporary workspace, a loopback model stub and synthetic
credentials. Keep the host settings and executable directory outside the
writable workspace. Use the matched worker beside the CLI for provisioning.

Run `python -B eval-harness/probe_review.py $cli` to verify import, review, conflicts, rollback and offline request rejection. Pass `--online` to additionally fetch a SHA-256 pinned Debian package twice, first with a deliberately incorrect digest. The package is never installed or executed by this probe.

Run `python -B eval-harness/probe_batch.py $cli` to check project locking, approval integrity, compensation, rollback and repeated revisions with temporary projects. Add `--interrupt` to terminate a dedicated test CLI during a 128-file batch and verify recovery from a fresh process. This optional test needs a scheduling window between the first and last writes.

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

- **Unsafe code policy (enforced by `xtask arch`)**: all workspace crates enforce `#![forbid(unsafe_code)]`, except `elfin-tools` and `elfin-sandbox` which use `#![deny(unsafe_code)]` solely for 4 audited OS FFI files (`crates/tools/src/windows_path.rs` for read-only final path and drive mapping queries, `crates/tools/src/shell/platform.rs` for Windows console codepage FFI; `crates/sandbox/src/inplace/windows_acl.rs` and `crates/sandbox/src/inplace/windows.rs` for Win32 AppContainer / NTFS ACL FFI). Every `#[allow(unsafe_code)]` site is liveness-pinned in `xtask/src/arch_hygiene/governance.rs::UNSAFE_ALLOW_SITES`.
- **Sync discipline & test handshakes (Corin ADR 0016, enforced by `xtask arch`)**: production code in T1/host crates must use `corin::core::sync::{Mutex, RwLock, Condvar}` (poison-free with debug/`corin/lock-audit` lock-order detection) instead of `std::sync::{Mutex, RwLock, Condvar, PoisonError}`. Test code (`tests/` and `#[cfg(test)]`) must use level-triggered handshakes (`Latch` / `tokio::sync::watch` or `notify_one()`) instead of edge-triggered `notify_waiters()`.
- **Corin mental model (ADR 0015, enforced by `xtask arch`)**: every `#[corin::service]` contract must declare `envelope = "object"` and return structured `ErrorPayload`; cross-service calls in production code must use `<Trait>Client` (raw `call_iface*`/`require_as`/`local_direct` and advanced weak-event/`hook_*` APIs are liveness-pinned in `xtask/src/arch_hygiene/mental_model.rs`).
- **Lint & file-size discipline**: root `Cargo.toml` defines `[workspace.lints]` (`unsafe_op_in_unsafe_fn = "deny"`, `clippy::undocumented_unsafe_blocks = "deny"`, `clippy::too_many_arguments = "deny"`) inherited by every crate via `[lints] workspace = true`, and every crate/bin root enforces `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]` (both verified by `xtask arch`). Keep source/example files under the `xtask arch` size cap (`1100` lines), do not add `#[allow(clippy::too_many_arguments)]` exemptions (0 allowed across workspace crates and `xtask`; use parameter structs), and obey the crate-tier DAG plus automatic Corin 4-role intra-crate layering (`domain` → `service::core` → `service` → `plugin/interceptor`) and 3-color cycle detection enforced by `xtask arch`.
- **Test naming**: name new integration tests after the domain contract they verify (e.g., `t3_contract_equivalence.rs`), not audit batch labels (`p0_`/`p1_`). Existing historical regression filenames are kept stable to preserve `git log` history.

## Session and tool lifecycle checks

The crate graph must remain acyclic including development dependencies. Put cross-plugin tests that would introduce a reverse edge in `crates/integration-tests`. Run the chat example with `cargo run --locked -p elfin-integration-tests --example chat_repl`.

Build the CLI and its isolated worker from the same revision. Implement `ToolsContract::release_session` for each carrier, including delegates without session state. A successful call acknowledges cleanup and repeated calls must be safe. The optional wire fields `instance`, `scope` and `latest` retain support for old JSON. Rust struct literals and contract implementations need updating when migrating.

Run the same offline provider stub against both tool carriers after building `elfin` and `elfin-tools-worker`. Use the actual binary path for your target directory.

```sh
python -B eval-harness/probe_cli.py target/debug/elfin
python -B eval-harness/probe_cli.py target/debug/elfin --isolate-tools
```


Custom ephemeral stores using `LruIdle` must implement `SessionStore::idle_candidate`.
Return a candidate without removing it. The engine reserves the victim, releases
session resources outside the admission gate and deletes the record only after
all owners acknowledge cleanup. The default implementation declines eviction.

When project instructions are enabled, send `ToolExecutionScope::projected`
from the exact model input. Clients without receipts can discover guidance on
reads, but writes requiring guidance remain paused until a capable client retries.
