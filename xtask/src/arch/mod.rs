//! Executable architecture & supply-chain governance for `elfin`.
//!
//! Guards enforced:
//! 1. Workspace crate tier DAG & Tier-0 (`elfin-ir`) strict dependency allowlist.
//! 2. Module boundary AST guard (`syn`): `crates/provider/src/adapters/*` must never reference
//!    `crate::service` or `crate::plugin`.
//! 3. Production task/thread spawn inventory (`syn`) with liveness-pinned allowlist.
//! 4. `Cargo.lock` Windows GNU compatibility guard for raw-dylib imports.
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
/// Production tools delegate process creation to Corin. Evaluation runs separate host binaries.
pub(crate) const PRODUCTION_SPAWN_ALLOWLIST: &[SpawnAllowEntry] = &[
    SpawnAllowEntry {
        file: "crates/eval/src/proc_exec.rs",
        enclosing_fn: "spawn_eval_child",
        call_kind: ".spawn()",
        count: 1,
        boundary: "std::process::Command::spawn for bounded eval subprocesses; reaped by ManagedChild Job Object / process-tree kill on wall-clock timeout",
    },
    SpawnAllowEntry {
        file: "crates/hooks/src/runner.rs",
        enclosing_fn: "execute_hook_rule_sync",
        call_kind: "std::thread::spawn()",
        count: 3,
        boundary: "Bounded stdin writer and stdout/stderr pipe-drainer threads for a single ManagedChild hook invocation; all three JoinHandles are joined before execute_hook_rule_sync returns",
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
        name: "elfin-fs",
        dir_name: "fs-util",
        crate_ident: "elfin_fs",
        tier: 0,
        allowed_deps_only: Some(&[]),
        forbidden_deps: &[
            "tokio",
            "reqwest",
            "corin",
            "corin-core",
            "serde",
            "serde_json",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-ir",
        dir_name: "agent-ir",
        crate_ident: "elfin_ir",
        tier: 0,
        allowed_deps_only: Some(&["serde", "serde_json", "thiserror", "zeroize", "base64"]),
        forbidden_deps: &["tokio", "reqwest", "corin", "corin-core"],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-contracts",
        dir_name: "contracts",
        crate_ident: "elfin_contracts",
        tier: 0,
        allowed_deps_only: Some(&["elfin-ir", "corin", "serde", "serde_json"]),
        forbidden_deps: &[
            "tokio",
            "reqwest",
            "corin-process",
            "elfin-context",
            "elfin-permission",
            "elfin-provider",
            "elfin-tools",
            "elfin-web",
            "elfin-session",
            "elfin-engine",
            "elfin-cli",
            "elfin-eval",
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
            "elfin-permission",
            "elfin-provider",
            "elfin-tools",
            "elfin-web",
            "elfin-session",
            "elfin-engine",
            "elfin-cli",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-permission",
        dir_name: "permission",
        crate_ident: "elfin_permission",
        tier: 1,
        allowed_deps_only: None,
        forbidden_deps: &[
            "elfin-context",
            "elfin-provider",
            "elfin-tools",
            "elfin-web",
            "elfin-session",
            "elfin-engine",
            "elfin-cli",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-hooks",
        dir_name: "hooks",
        crate_ident: "elfin_hooks",
        tier: 1,
        allowed_deps_only: None,
        forbidden_deps: &[
            "elfin-context",
            "elfin-permission",
            "elfin-provider",
            "elfin-tools",
            "elfin-web",
            "elfin-session",
            "elfin-engine",
            "elfin-cli",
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
            "elfin-context",
            "elfin-permission",
            "elfin-engine",
            "elfin-tools",
            "elfin-web",
            "elfin-session",
            "elfin-cli",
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
            "elfin-context",
            "elfin-permission",
            "elfin-provider",
            "elfin-web",
            "elfin-engine",
            "elfin-session",
            "elfin-cli",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-web",
        dir_name: "web",
        crate_ident: "elfin_web",
        tier: 1,
        allowed_deps_only: None,
        forbidden_deps: &[
            "elfin-context",
            "elfin-permission",
            "elfin-provider",
            "elfin-tools",
            "elfin-session",
            "elfin-engine",
            "elfin-sandbox",
            "elfin-cli",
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
            "elfin-context",
            "elfin-permission",
            "elfin-provider",
            "elfin-tools",
            "elfin-web",
            "elfin-engine",
            "elfin-cli",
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
            "elfin-context",
            "elfin-permission",
            "elfin-provider",
            "elfin-tools",
            "elfin-web",
            "elfin-session",
            "elfin-cli",
            "elfin-sandbox",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-sandbox",
        dir_name: "sandbox",
        crate_ident: "elfin_sandbox",
        tier: 2,
        allowed_deps_only: None,
        forbidden_deps: &[
            "elfin-engine",
            "elfin-cli",
            "elfin-eval",
            "elfin-provider",
            "elfin-web",
            "elfin-session",
            "elfin-permission",
            "elfin-context",
        ],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-host",
        dir_name: "host",
        crate_ident: "elfin_host",
        tier: 3,
        allowed_deps_only: None,
        forbidden_deps: &["elfin-cli", "elfin-eval", "elfin-integration-tests"],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-cli",
        dir_name: "cli",
        crate_ident: "elfin_cli",
        tier: 4,
        allowed_deps_only: None,
        forbidden_deps: &["elfin-eval"],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-integration-tests",
        dir_name: "integration-tests",
        crate_ident: "elfin_integration_tests",
        tier: 5,
        allowed_deps_only: Some(&[]),
        forbidden_deps: &[],
        forbidden_tokio_features: &["full"],
    },
    CrateRule {
        name: "elfin-eval",
        dir_name: "eval",
        crate_ident: "elfin_eval",
        tier: 4,
        allowed_deps_only: None,
        forbidden_deps: &["elfin-cli"],
        forbidden_tokio_features: &["full"],
    },
];

mod boundaries;
mod dag;
mod spawns;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod workflow_tests;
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
    violations.extend(crate::arch_hygiene::check_unsafe_code_policy(&parsed_src));
    violations.extend(crate::arch_hygiene::check_sync_primitive_discipline(
        &parsed_src,
    ));
    violations.extend(crate::arch_hygiene::check_test_level_triggered_handshakes(
        repo_root,
        &parsed_src,
    ));
    violations.extend(crate::arch_hygiene::check_corin_service_contracts(
        &parsed_src,
    ));
    violations.extend(crate::arch_hygiene::check_corin_mental_model_bypasses(
        &parsed_src,
    ));
    violations.extend(crate::arch_hygiene::check_too_many_arguments_ratchet(
        repo_root,
        &parsed_src,
    ));
    violations.extend(crate::arch_hygiene::check_workspace_lints_inheritance(
        repo_root,
    ));
    violations.extend(crate::arch_hygiene::check_root_unwrap_deny_lint(
        repo_root,
        &parsed_src,
    ));
    violations.extend(crate::arch_hygiene::check_readme_corin_version_sync(
        repo_root,
    ));
    violations.extend(crate::arch_hygiene::check_adr_numbering_unique(repo_root));
    violations.extend(crate::arch_hygiene::check_readme_doc_links(repo_root));
    violations.extend(crate::arch_hygiene::check_contributing_governance_sync(
        repo_root,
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
