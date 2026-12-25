//! Executable architecture & supply-chain governance orchestrator for `elfin`.
//!
//! Pure top-down façade depending strictly on leaf `crate::rules`, `crate::arch_hygiene`, and
//! independent sibling guard submodules (`boundaries`, `dag`, `spawns`, `workflows`).
//!
//! Guards enforced:
//! 1. Workspace crate tier DAG & Tier-0 (`elfin-ir`) strict dependency allowlist.
//! 2. Universal intra-crate module DAG (file cycles, top-level subtree cycles, child->parent
//!    `mod.rs` back-edges, production `#[path]` remapping, and Corin role layering) across all
//!    workspace crates AND `xtask` itself.
//! 3. Module boundary AST guard (`syn`): adapters, engine, and T3 carrier boundaries.
//! 4. Production task/thread spawn inventory (`syn`) with liveness-pinned allowlist.
//! 5. `Cargo.lock` Windows GNU compatibility guard for raw-dylib imports.
//! 6. `rust-toolchain.toml` exact patch pin + GitHub Actions 40-char SHA pins + explicit
//!    `permissions:` + liveness-pinned write allowlist + CI egress guard enforcement.
//!
//! Every guard is backed by negative counter-example unit tests proving it goes red.

use crate::rules::{
    ASYNC_BLOCKING_IO_ALLOWLIST, CRATE_RULES, JOB_WRITE_GRANTS, OVERSIZED_TEST_EXEMPTIONS,
    PRODUCTION_SPAWN_ALLOWLIST, WORKFLOW_WRITE_GRANTS,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

mod boundaries;
mod dag;
mod spawns;
#[cfg(test)]
mod tests;
mod workflows;

pub use dag::check_lockfile;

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
    violations.extend(dag::check_deny_toml_workspace_sync(repo_root, CRATE_RULES));
    violations.extend(dag::check_workspace_crate_dag(repo_root));
    violations.extend(boundaries::check_adapter_boundaries(repo_root));
    violations.extend(boundaries::check_engine_boundaries(repo_root));
    violations.extend(boundaries::check_remote_carrier_boundaries(repo_root));
    violations.extend(boundaries::check_sandbox_tools_seam_boundary(repo_root));

    // Single-pass `syn` parse shared across intra-crate module DAG, direction rules, and
    // async blocking-I/O guards (iCode-style single-parse sweep).
    let (parsed_src, parse_errors) = crate::arch_hygiene::parse_workspace_src_once(repo_root);
    violations.extend(parse_errors);
    violations.extend(crate::arch_hygiene::check_intra_crate_module_dags(
        &parsed_src,
    ));
    // Dogfood the exact same unidirectional acyclic DAG guard on `xtask/src` itself.
    let (xtask_src, xtask_parse_errors) = crate::arch_hygiene::parse_xtask_src(repo_root);
    violations.extend(xtask_parse_errors);
    if let Some(bundle) = &xtask_src {
        violations.extend(crate::arch_hygiene::check_crate_module_dag_and_tiers(
            bundle,
            &[],
            true,
        ));
    }
    violations.extend(crate::arch_hygiene::check_async_blocking_io(
        &parsed_src,
        ASYNC_BLOCKING_IO_ALLOWLIST,
    ));
    violations.extend(crate::arch_hygiene::check_streaming_log_io_hygiene(
        &parsed_src,
    ));
    violations.extend(crate::arch_hygiene::check_unsafe_code_policy(&parsed_src));
    violations.extend(crate::arch_hygiene::check_windows_ffi_soundness_boundaries(
        &parsed_src,
    ));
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
        ASYNC_BLOCKING_IO_ALLOWLIST,
        OVERSIZED_TEST_EXEMPTIONS,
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
