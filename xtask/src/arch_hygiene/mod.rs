//! iCode-inspired executable anti-decay architecture guards for `elfin`:
//! 1. Universal intra-crate module DAG cycle detection (3-color DFS), top-level subtree cycle
//!    detection, child->parent `mod.rs` back-edge prevention, production `#[path = ...]`
//!    remapping prohibition, and automatic coarse Corin role layering (`domain=0`,
//!    `service::core=1`, `service=2`, `plugin/interceptor/tests=3`);
//! 2. `async fn` / `async {}` blocking-I/O AST guard;
//! 3. Test-file and production-file size ratchets (`MAX_TEST_FILE_LINES = 2000`,
//!    `MAX_SRC_FILE_LINES = 1100`);
//! 4. Meta-guards validating allowlist hygiene across all governance tables.
//!
//! Pure façade module: leaf types and specs live in `crate::rules` and `arch_hygiene::model`,
//! so no child submodule ever reaches back up into `arch_hygiene/mod.rs`.

mod async_io;
mod docs_lints;
mod ffi_policy;
mod governance;
mod inherent_impls;
mod mental_model;
mod model;
mod path_resolve;
#[cfg(test)]
mod tests;
mod tiers;

pub(crate) use async_io::{
    check_allowlist_hygiene, check_async_blocking_io, check_src_file_size_cap,
    check_streaming_log_io_hygiene, check_test_file_size_cap,
};
pub(crate) use docs_lints::{
    check_adr_numbering_unique, check_readme_doc_links, check_root_unwrap_deny_lint,
    check_workspace_lints_inheritance,
};
pub(crate) use governance::{
    check_contributing_governance_sync, check_readme_corin_version_sync,
    check_sync_primitive_discipline, check_test_level_triggered_handshakes,
    check_too_many_arguments_ratchet, check_unsafe_code_policy,
    check_windows_ffi_soundness_boundaries,
};
pub(crate) use mental_model::{check_corin_mental_model_bypasses, check_corin_service_contracts};
pub(crate) use model::{parse_workspace_src_once, parse_xtask_src};
pub(crate) use tiers::{check_crate_module_dag_and_tiers, check_intra_crate_module_dags};
