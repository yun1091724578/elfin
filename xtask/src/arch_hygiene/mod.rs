//! iCode-inspired executable anti-decay architecture guards for `elfin`:
//! 1. Universal intra-crate module DAG cycle detection (3-color DFS) + automatic coarse Corin
//!    role layering (`domain=0`, `service::core=1`, `service=2`, `plugin/interceptor/tests=3`,
//!    plus minimal liveness-pinned overrides for non-standard plugin entrypoints — zero per-file
//!    registration bureaucracy so new domain modules never get stuffed into existing Tier-0 files);
//! 2. `async fn` / `async {}` blocking-I/O AST guard (two-pass alias pre-collection + AST scan
//!    forbidding direct `std::fs::*`, `File::open/create`, `OpenOptions::new`,
//!    `std::thread::sleep`, and `Command::new(...).status()/output()` on Tokio worker threads
//!    unless liveness-pinned in `ASYNC_BLOCKING_IO_ALLOWLIST`);
//! 3. Test-file size ratchet (`MAX_TEST_FILE_LINES = 2000`) with high-water-mark liveness-pinned
//!    exemptions so legacy suites can only shrink and never grow;
//! 4. Meta-guards validating allowlist hygiene (non-empty reasons, no duplicate keys) across all
//!    governance tables.
//!
//! Accepted boundaries (documented explicitly, iCode-style):
//! - `AsyncBlockingVisitor` detects chained `Command::new(...).status()/output()` and direct
//!   `std::fs`/`std::thread::sleep` paths/imports; without type inference it does not flag
//!   arbitrary `.status()` calls on local variables (which would false-positive on
//!   `reqwest::Response::status()`).
//!
//! Every guard is backed by red-path negative counter-example unit tests proving it goes red.

use crate::arch::{collect_rs_files, module_parts_for_src_file, rel_posix};
use std::path::{Path, PathBuf};
mod async_io;
mod docs_lints;
mod governance;
mod mental_model;
#[cfg(test)]
mod tests;
mod tiers;

pub(crate) use async_io::{
    check_allowlist_hygiene, check_async_blocking_io, check_src_file_size_cap,
    check_test_file_size_cap,
};
pub(crate) use docs_lints::{
    check_adr_numbering_unique, check_readme_doc_links, check_root_unwrap_deny_lint,
    check_workspace_lints_inheritance,
};
pub(crate) use governance::{
    check_contributing_governance_sync, check_readme_corin_version_sync,
    check_sync_primitive_discipline, check_test_level_triggered_handshakes,
    check_too_many_arguments_ratchet, check_unsafe_code_policy,
};
pub(crate) use mental_model::{check_corin_mental_model_bypasses, check_corin_service_contracts};
pub(crate) use tiers::check_intra_crate_module_dags;

pub const MAX_TEST_FILE_LINES: usize = 2000;
pub const MAX_SRC_FILE_LINES: usize = 1100;

#[derive(Debug, Clone, Copy)]
pub(crate) struct WorkspaceCrateSpec {
    pub dir_name: &'static str,
    pub crate_ident: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ModuleTierSpec {
    pub crate_dir: &'static str,
    pub module_prefix: &'static str,
    /// When `true`, assigns this tier to `module_prefix` and any descendant `module_prefix::*`
    /// unless a more specific exact/subtree entry matches.
    pub subtree: bool,
    pub tier: u8,
}

/// Explicit coarse role overrides for non-standard Corin plugin/entrypoint modules that sit
/// above `service` (tier 2) without being named `plugin` or `interceptor`.
///
/// Every other module in the workspace resolves automatically without manual registration:
/// - domain / core modules => role 0 (acyclic via 3-color DFS);
/// - `service::core` => role 1 (service state core);
/// - `service` / `service::*` => role 2 (Corin service façade & handlers);
/// - `plugin` / `plugin::*` / `interceptor` / `interceptor::*` / `tests` / `*::tests` => role 3
///   (Corin plugin / interceptor / test wiring).
const fn mod_tier(
    crate_dir: &'static str,
    module_prefix: &'static str,
    tier: u8,
) -> ModuleTierSpec {
    ModuleTierSpec {
        crate_dir,
        module_prefix,
        subtree: false,
        tier,
    }
}

const INTRA_CRATE_ROLE_OVERRIDES: &[ModuleTierSpec] = &[
    // Tools plugin carriers wrapping `ToolsService` (`service` tier 2):
    mod_tier("tools", "composite", 3),
    mod_tier("tools", "remote", 3),
    // CLI binary bootstrap wiring `CliPlugin` (`plugin` tier 3):
    mod_tier("cli", "app", 3),
];

#[derive(Debug, Clone, Copy)]
pub(crate) struct AsyncBlockingAllowEntry {
    pub file: &'static str,
    pub enclosing_fn: &'static str,
    pub count: usize,
    pub reason: &'static str,
}

/// Liveness-pinned allowlist for synchronous blocking I/O calls directly inside `async fn` or
/// `async { ... }` blocks under `crates/*/src/`. Every entry must carry a non-empty reason and
/// match the exact live count; stale entries fail CI immediately.
pub(crate) const ASYNC_BLOCKING_IO_ALLOWLIST: &[AsyncBlockingAllowEntry] = &[];

#[derive(Debug, Clone, Copy)]
pub(crate) struct OversizedTestExemption {
    pub file: &'static str,
    pub max_lines: usize,
    pub reason: &'static str,
}

/// Liveness-pinned ratchet exemptions for legacy test files currently above `MAX_TEST_FILE_LINES`.
/// Rules:
/// - Existing exempted files may NEVER grow past `max_lines` (high-water-mark ratchet);
/// - Once split back to `<= MAX_TEST_FILE_LINES`, CI fails until the stale exemption is removed;
/// - New test files over `MAX_TEST_FILE_LINES` are rejected unconditionally.
pub(crate) const OVERSIZED_TEST_EXEMPTIONS: &[OversizedTestExemption] = &[];

/// Liveness-pinned ratchet exemptions for legacy production/example source files currently above
/// `MAX_SRC_FILE_LINES` (`crates/*/src/**`, `crates/*/examples/**`, and `xtask/src/**`).
pub(crate) const OVERSIZED_SRC_EXEMPTIONS: &[OversizedTestExemption] = &[OversizedTestExemption {
    file: "crates/provider/examples/eval_deepseek.rs",
    max_lines: 2069,
    reason: "Legacy standalone DeepSeek eval example; freeze at high-water mark until superseded or split into crates/eval",
}];

/// Audited blocking-offload / OS-thread launcher function names whose closure arguments run off
/// the Tokio async executor (so blocking I/O inside those closures is intentional and safe).
const BLOCKING_OFFLOAD_CALLEES: &[&str] = &[
    "run_blocking_io",
    "run_tracked_blocking_io",
    "spawn_blocking",
    "spawn_io_thread",
    "spawn_worker_io_thread",
];

/// Single-parse source bundle shared across AST hygiene guards within one `xtask arch` run.
pub(crate) struct ParsedSrcFile {
    pub rel_posix: String,
    pub module_id: String,
    pub module_parts: Vec<String>,
    pub is_bin: bool,
    pub is_lib_rs: bool,
    pub ast: syn::File,
}

pub(crate) struct ParsedCrateSources {
    pub spec: WorkspaceCrateSpec,
    pub files: Vec<ParsedSrcFile>,
}

/// Read and `syn::parse_file` every production `.rs` file under `crates/*/src/` exactly once so
/// multiple AST guards share the parsed syntax trees without repeated disk I/O or parsing.
pub(crate) fn parse_workspace_src_once(repo_root: &Path) -> (Vec<ParsedCrateSources>, Vec<String>) {
    let mut crates = Vec::new();
    let mut errors = Vec::new();
    for rule in crate::arch::CRATE_RULES {
        let spec = WorkspaceCrateSpec {
            dir_name: rule.dir_name,
            crate_ident: rule.crate_ident,
        };
        let src_root = repo_root.join("crates").join(spec.dir_name).join("src");
        let mut paths: Vec<PathBuf> = Vec::new();
        collect_rs_files(&src_root, &mut paths);
        if paths.is_empty() {
            errors.push(format!(
                "crates/{}/src 下未发现任何 .rs 文件（fail closed）",
                spec.dir_name
            ));
            continue;
        }
        let mut parsed_files = Vec::with_capacity(paths.len());
        for path in paths {
            let label = rel_posix(&path, repo_root);
            let rel_from_src = rel_posix(&path, &src_root);
            let source = match std::fs::read_to_string(&path) {
                Ok(s) => s,
                Err(err) => {
                    errors.push(format!("{label}: 读取失败: {err}"));
                    continue;
                }
            };
            let ast = match syn::parse_file(&source) {
                Ok(f) => f,
                Err(err) => {
                    errors.push(format!("{label}: syn AST 解析失败: {err}"));
                    continue;
                }
            };
            let is_bin = rel_from_src.starts_with("bin/") || rel_from_src == "main.rs";
            let is_lib_rs = rel_from_src == "lib.rs";
            let module_parts = module_parts_for_src_file(&src_root, &path);
            let module_id = module_parts.join("::");
            parsed_files.push(ParsedSrcFile {
                rel_posix: label,
                module_id,
                module_parts,
                is_bin,
                is_lib_rs,
                ast,
            });
        }
        crates.push(ParsedCrateSources {
            spec,
            files: parsed_files,
        });
    }
    (crates, errors)
}
