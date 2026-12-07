//! Executable architecture & supply-chain governance for `elfin`.
//!
//! Guards enforced:
//! 1. Workspace crate tier DAG & Tier-0 (`elfin-ir`) strict dependency allowlist.
//! 2. Module boundary AST guard (`syn`): `crates/provider/src/adapters/*` must never reference
//!    `crate::service` or `crate::plugin`.
//! 3. Production task/thread spawn inventory (`syn`) with liveness-pinned allowlist.
//! 4. `Cargo.lock` Windows-GNU hygiene guard (rejects `windows-sys >= 0.61`).
//! 5. `rust-toolchain.toml` exact patch pin + GitHub Actions 40-char SHA pins + explicit
//!    `permissions:` + liveness-pinned write allowlist + CI egress guard enforcement.
//!
//! Every guard is backed by negative counter-example unit tests proving it goes red.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use syn::ext::IdentExt;

/// Normalize a `syn::Ident` by stripping any `r#` raw-identifier prefix so `r#service` and
/// `r#spawn` cannot bypass AST boundary or spawn inventory guards.
pub(crate) fn ident_name(ident: &syn::Ident) -> String {
    ident.unraw().to_string()
}

pub(crate) const WORKFLOW_WRITE_GRANTS: &[(&str, &str)] = &[];
pub(crate) const JOB_WRITE_GRANTS: &[(&str, &str, &str)] = &[];

#[derive(Debug, Clone, Copy)]
pub(crate) struct SpawnAllowEntry {
    file: &'static str,
    enclosing_fn: &'static str,
    call_kind: &'static str,
    count: usize,
    boundary: &'static str,
}

/// Liveness-pinned call-site inventory of production task/thread/process spawns under `crates/*/src/`.
///
/// Keyed by `(file, enclosing_symbol, call_kind)` rather than file totals, so replacing an
/// allowlisted spawn with an unregistered one elsewhere in the same file always fails CI.
/// Background async tasks still run exclusively via fiber-scoped `Ctx::spawn_scoped`; the single
/// pinned entry below is `std::process::Command::spawn()` for OS subprocess execution inside
/// `elfin-tools` (reaped via RAII `ChildGuard` + process-tree termination on cancel/timeout).
pub(crate) const PRODUCTION_SPAWN_ALLOWLIST: &[SpawnAllowEntry] = &[
    SpawnAllowEntry {
        file: "crates/tools/src/shell.rs",
        enclosing_fn: "spawn_shell_child",
        call_kind: ".spawn()",
        count: 1,
        boundary: "std::process::Command::spawn for workspace shell tool; reaped by RAII ChildGuard + Job Object / process-tree kill on cancel/timeout",
    },
    SpawnAllowEntry {
        file: "crates/tools/src/mcp.rs",
        enclosing_fn: "spawn_mcp_child",
        call_kind: ".spawn()",
        count: 1,
        boundary: "std::process::Command::spawn for stdio MCP server subprocess; reaped by ManagedChild Job Object / process-tree kill on cancel, timeout, or App::close",
    },
    SpawnAllowEntry {
        file: "crates/tools/src/bin/elfin-tools-worker.rs",
        enclosing_fn: "spawn_worker_io_thread",
        call_kind: ".spawn()",
        count: 1,
        boundary: "dedicated bounded stdin reader and priority stdout writer threads inside standalone T3 worker process; exit cleanly on host EOF or Shutdown",
    },
    SpawnAllowEntry {
        file: "crates/tools/src/bin/elfin-tools-worker.rs",
        enclosing_fn: "spawn_worker_request",
        call_kind: "tokio::spawn()",
        count: 1,
        boundary: "per-request async task inside standalone T3 worker process; tracked in in_flight CancelToken map and cancelled on Cancel/Shutdown/EOF",
    },
    SpawnAllowEntry {
        file: "crates/session/src/blocking.rs",
        enclosing_fn: "run_blocking_io",
        call_kind: "tokio::task::spawn_blocking()",
        count: 1,
        boundary: "single audited blocking-I/O offload for session@1 JSONL/lock/fsync operations with CancelToken cancellation",
    },
    SpawnAllowEntry {
        file: "crates/engine/src/policy/tool.rs",
        enclosing_fn: "run_blocking_io",
        call_kind: "tokio::task::spawn_blocking()",
        count: 1,
        boundary: "single audited blocking-I/O offload for opt-in tool output spill write/prune with CancelToken cancellation",
    },
    SpawnAllowEntry {
        file: "crates/eval/src/proc_exec.rs",
        enclosing_fn: "spawn_eval_child",
        call_kind: ".spawn()",
        count: 1,
        boundary: "std::process::Command::spawn for bounded eval subprocesses; reaped by ManagedChild Job Object / process-tree kill on wall-clock timeout",
    },
];

#[derive(Debug, Clone, Copy)]
pub(crate) struct CrateRule {
    pub(crate) name: &'static str,
    pub(crate) dir_name: &'static str,
    pub(crate) crate_ident: &'static str,
    tier: u8,
    /// If `Some`, ONLY these normal/build dependencies are permitted (Tier-0 exact purity).
    allowed_deps_only: Option<&'static [&'static str]>,
    forbidden_deps: &'static [&'static str],
    forbidden_tokio_features: &'static [&'static str],
}

pub(crate) const CRATE_RULES: &[CrateRule] = &[
    CrateRule {
        name: "elfin-ir",
        dir_name: "agent-ir",
        crate_ident: "elfin_ir",
        tier: 0,
        allowed_deps_only: Some(&["serde", "serde_json", "thiserror"]),
        forbidden_deps: &[
            "tokio",
            "reqwest",
            "rust-cordis-sdk",
            "rust-cordis-core",
            "rust-cordis-abi",
            "rust-cordis-host",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-context",
        dir_name: "context",
        crate_ident: "elfin_context",
        tier: 1,
        allowed_deps_only: None,
        forbidden_deps: &[
            "rust-cordis-host",
            "elfin-invoker",
            "elfin-provider",
            "elfin-tools",
            "elfin-session",
            "elfin-engine",
            "elfin-cli",
            "elfin-tui",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-provider",
        dir_name: "provider",
        crate_ident: "elfin_provider",
        tier: 1,
        allowed_deps_only: None,
        forbidden_deps: &[
            "rust-cordis-host",
            "elfin-invoker",
            "elfin-context",
            "elfin-engine",
            "elfin-tools",
            "elfin-session",
            "elfin-cli",
            "elfin-tui",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-tools",
        dir_name: "tools",
        crate_ident: "elfin_tools",
        tier: 1,
        allowed_deps_only: None,
        forbidden_deps: &[
            "rust-cordis-host",
            "elfin-invoker",
            "elfin-context",
            "elfin-provider",
            "elfin-engine",
            "elfin-session",
            "elfin-cli",
            "elfin-tui",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-session",
        dir_name: "session",
        crate_ident: "elfin_session",
        tier: 1,
        allowed_deps_only: None,
        forbidden_deps: &[
            "rust-cordis-host",
            "elfin-invoker",
            "elfin-context",
            "elfin-provider",
            "elfin-tools",
            "elfin-engine",
            "elfin-cli",
            "elfin-tui",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-engine",
        dir_name: "engine",
        crate_ident: "elfin_engine",
        tier: 2,
        allowed_deps_only: None,
        forbidden_deps: &[
            "rust-cordis-host",
            "elfin-context",
            "elfin-provider",
            "elfin-tools",
            "elfin-session",
            "elfin-cli",
            "elfin-tui",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-cli",
        dir_name: "cli",
        crate_ident: "elfin_cli",
        tier: 3,
        allowed_deps_only: None,
        forbidden_deps: &["rust-cordis-host", "elfin-eval", "elfin-tui"],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-eval",
        dir_name: "eval",
        crate_ident: "elfin_eval",
        tier: 3,
        allowed_deps_only: None,
        forbidden_deps: &["rust-cordis-host", "elfin-cli", "elfin-tui"],
        forbidden_tokio_features: &["full"],
    },
];

mod boundaries;
mod dag;
mod spawns;
#[cfg(test)]
mod tests;
mod workflows;

pub(crate) use boundaries::{collect_rs_files, module_parts_for_src_file, rel_posix};
pub use dag::check_lockfile;
pub(crate) use spawns::has_cfg_test;

pub fn check_repo(repo_root: &Path) -> Vec<String> {
    let mut violations = Vec::new();
    let workflows_dir = repo_root.join(".github").join("workflows");
    let wf_allow: BTreeSet<(String, String)> = WORKFLOW_WRITE_GRANTS
        .iter()
        .map(|(f, s)| ((*f).to_string(), (*s).to_string()))
        .collect();
    let job_allow: BTreeSet<(String, String, String)> = JOB_WRITE_GRANTS
        .iter()
        .map(|(f, j, s)| ((*f).to_string(), (*j).to_string(), (*s).to_string()))
        .collect();
    let spawn_allow: BTreeMap<(String, String, String), (usize, String)> =
        PRODUCTION_SPAWN_ALLOWLIST
            .iter()
            .map(|e| {
                (
                    (
                        e.file.to_string(),
                        e.enclosing_fn.to_string(),
                        e.call_kind.to_string(),
                    ),
                    (e.count, e.boundary.to_string()),
                )
            })
            .collect();

    violations.extend(dag::check_all_workspace_crates_registered(
        repo_root,
        CRATE_RULES,
    ));
    violations.extend(dag::check_workspace_crate_dag(repo_root));
    violations.extend(boundaries::check_adapter_boundaries(repo_root));
    violations.extend(boundaries::check_engine_boundaries(repo_root));
    violations.extend(boundaries::check_remote_carrier_boundaries(repo_root));

    // Single-pass `syn` parse shared across intra-crate module DAG, direction rules, and
    // async blocking-I/O guards (iCode-style single-parse sweep).
    let (parsed_src, parse_errors) = crate::arch_hygiene::parse_workspace_src_once(repo_root);
    violations.extend(parse_errors);
    violations.extend(crate::arch_hygiene::check_intra_crate_module_dags(
        &parsed_src,
    ));
    violations.extend(crate::arch_hygiene::check_async_blocking_io(
        &parsed_src,
        crate::arch_hygiene::ASYNC_BLOCKING_IO_ALLOWLIST,
    ));
    violations.extend(crate::arch_hygiene::check_test_file_size_cap(repo_root));
    violations.extend(crate::arch_hygiene::check_src_file_size_cap(repo_root));
    violations.extend(workflows::check_workspace_rust_version_matches_toolchain(
        repo_root,
    ));

    let spawn_meta: Vec<(&str, &str, &str, &str)> = PRODUCTION_SPAWN_ALLOWLIST
        .iter()
        .map(|e| (e.file, e.enclosing_fn, e.call_kind, e.boundary))
        .collect();
    violations.extend(crate::arch_hygiene::check_allowlist_hygiene(
        &spawn_meta,
        crate::arch_hygiene::ASYNC_BLOCKING_IO_ALLOWLIST,
        crate::arch_hygiene::OVERSIZED_TEST_EXEMPTIONS,
    ));

    violations.extend(spawns::check_production_spawns(repo_root, &spawn_allow));
    violations.extend(dag::check_lockfile(&repo_root.join("Cargo.lock")));
    violations.extend(workflows::check_workflow_action_pins(&workflows_dir));
    violations.extend(workflows::check_workflow_permissions(
        &workflows_dir,
        &wf_allow,
        &job_allow,
    ));
    violations.extend(workflows::check_toolchain_and_ci_egress(
        repo_root,
        &workflows_dir,
    ));
    violations
}
