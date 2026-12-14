//! iCode-inspired executable anti-decay architecture guards for `elfin`:
//! 1. Universal intra-crate module DAG cycle detection + fail-closed per-crate `TIER_ORDER`
//!    integer layering across all workspace crates (single-pass `syn` AST parse, closing
//!    `lib.rs` re-export and declaration-order `extern crate` alias bypasses);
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
mod governance;
mod mental_model;
#[cfg(test)]
mod tests;
mod tiers;

pub(crate) use async_io::{
    check_allowlist_hygiene, check_async_blocking_io, check_src_file_size_cap,
    check_test_file_size_cap,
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

/// Fail-closed intra-crate `TIER_ORDER` table (modeled on iCode's `TIER_ORDER` in
/// `tests/architecture/test_layering.py`):
/// - Every production module in every workspace crate MUST resolve to a registered tier (new
///   unregistered modules fail closed, forcing explicit architectural placement);
/// - Any dependency edge `source -> target` where `tier(target) > tier(source)` is forbidden;
/// - Combined with universal 3-color DFS cycle detection below, every crate is strictly acyclic
///   and strictly downward-layered.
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

const INTRA_CRATE_MODULE_TIERS: &[ModuleTierSpec] = &[
    // --- fs-util ---
    mod_tier("fs-util", "env_path", 0),
    mod_tier("fs-util", "path", 0),
    mod_tier("fs-util", "private", 0),
    mod_tier("fs-util", "sha256", 0),
    mod_tier("fs-util", "atomic", 1),
    mod_tier("fs-util", "lock", 1),
    // --- agent-ir ---
    mod_tier("agent-ir", "net", 0),
    mod_tier("agent-ir", "path_policy", 0),
    mod_tier("agent-ir", "sandbox_types", 0),
    ModuleTierSpec {
        crate_dir: "agent-ir",
        module_prefix: "error",
        subtree: false,
        tier: 0,
    },
    ModuleTierSpec {
        crate_dir: "agent-ir",
        module_prefix: "secret",
        subtree: false,
        tier: 0,
    },
    ModuleTierSpec {
        crate_dir: "agent-ir",
        module_prefix: "redact",
        subtree: false,
        tier: 0,
    },
    ModuleTierSpec {
        crate_dir: "agent-ir",
        module_prefix: "types",
        subtree: false,
        tier: 1,
    },
    ModuleTierSpec {
        crate_dir: "agent-ir",
        module_prefix: "context",
        subtree: false,
        tier: 2,
    },
    mod_tier("agent-ir", "catalog", 2),
    mod_tier("agent-ir", "tool_result", 2),
    ModuleTierSpec {
        crate_dir: "agent-ir",
        module_prefix: "engine",
        subtree: false,
        tier: 3,
    },
    mod_tier("agent-ir", "permission", 4),
    // --- contracts ---
    mod_tier("contracts", "approval", 0),
    mod_tier("contracts", "context", 0),
    mod_tier("contracts", "engine", 0),
    mod_tier("contracts", "permission", 0),
    mod_tier("contracts", "provider", 0),
    mod_tier("contracts", "session", 0),
    mod_tier("contracts", "tools", 0),
    // --- permission ---
    mod_tier("permission", "approval", 0),
    mod_tier("permission", "config", 0),
    mod_tier("permission", "rules::path", 0),
    mod_tier("permission", "rules::shell_lex", 1),
    mod_tier("permission", "rules::shell", 2),
    mod_tier("permission", "rules::readonly", 3),
    mod_tier("permission", "rules", 4),
    mod_tier("permission", "rules::tests", 5),
    mod_tier("permission", "classifier", 5),
    mod_tier("permission", "store", 5),
    mod_tier("permission", "service", 6),
    mod_tier("permission", "plugin", 7),
    mod_tier("permission", "interceptor", 7),
    // --- context ---
    mod_tier("context", "error", 0),
    mod_tier("context", "config", 1),
    mod_tier("context", "estimate", 2),
    mod_tier("context", "prune", 3),
    mod_tier("context", "artifacts", 4),
    mod_tier("context", "summarizer", 4),
    mod_tier("context", "policy", 5),
    mod_tier("context", "service", 6),
    mod_tier("context", "plugin", 7),
    mod_tier("context", "tests", 7),
    // --- provider ---
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "error",
        subtree: false,
        tier: 0,
    },
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "secret",
        subtree: false,
        tier: 0,
    },
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "partial_json",
        subtree: false,
        tier: 0,
    },
    mod_tier("provider", "transport::rate_limit", 0),
    mod_tier("provider", "transport::tls", 0),
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "sse",
        subtree: false,
        tier: 1,
    },
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "transport",
        subtree: false,
        tier: 1,
    },
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "types",
        subtree: false,
        tier: 2,
    },
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "transform",
        subtree: false,
        tier: 3,
    },
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "stream",
        subtree: false,
        tier: 3,
    },
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "adapters",
        subtree: true,
        tier: 4,
    },
    mod_tier("provider", "executor_policy", 4),
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "executor",
        subtree: false,
        tier: 5,
    },
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "config",
        subtree: false,
        tier: 5,
    },
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "service",
        subtree: false,
        tier: 6,
    },
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "plugin",
        subtree: false,
        tier: 7,
    },
    // --- tools ---
    mod_tier("tools", "ownership", 0),
    mod_tier("tools", "coerce", 0),
    mod_tier("tools", "error", 0),
    mod_tier("tools", "gitignore", 0),
    mod_tier("tools", "config", 1),
    mod_tier("tools", "checks", 1),
    mod_tier("tools", "comparison", 1),
    mod_tier("tools", "sandbox", 1),
    mod_tier("tools", "wire_dispatch", 1),
    mod_tier("tools", "fs_tools::common", 2),
    mod_tier("tools", "fs_tools::regex_engine::compiler", 1),
    mod_tier("tools", "fs_tools::regex_engine", 2),
    mod_tier("tools", "shell::platform", 2),
    mod_tier("tools", "shell::diagnostics", 0),
    mod_tier("tools", "shell::sandbox_seam", 0),
    mod_tier("tools", "registry", 2),
    mod_tier("tools", "fs_tools::read", 3),
    mod_tier("tools", "fs_tools::edit", 3),
    mod_tier("tools", "fs_tools::targets", 2),
    mod_tier("tools", "fs_tools::search", 3),
    mod_tier("tools", "shell::bg", 3),
    mod_tier("tools", "fs_tools", 4),
    mod_tier("tools", "fs_tools::tests", 4),
    mod_tier("tools", "shell", 4),
    mod_tier("tools", "mcp::launch", 4),
    mod_tier("tools", "mcp::wire", 4),
    mod_tier("tools", "mcp", 5),
    mod_tier("tools", "verification", 5),
    mod_tier("tools", "write_tool", 5),
    mod_tier("tools", "fs_tools::patch_commit", 3),
    mod_tier("tools", "patch", 5),
    mod_tier("tools", "instructions", 5),
    mod_tier("tools", "builtins", 6),
    mod_tier("tools", "service", 7),
    mod_tier("tools", "composite", 8),
    mod_tier("tools", "plugin", 8),
    mod_tier("tools", "remote", 8),
    // --- session ---
    mod_tier("session", "error", 0),
    mod_tier("session", "config", 0),
    mod_tier("session", "lock", 1),
    mod_tier("session", "jsonl::codec", 1),
    mod_tier("session", "jsonl::artifacts", 2),
    mod_tier("session", "jsonl::upgrade", 2),
    mod_tier("session", "jsonl::reader", 3),
    mod_tier("session", "jsonl::index", 3),
    mod_tier("session", "jsonl::vacuum", 4),
    mod_tier("session", "jsonl::meta_cache", 4),
    mod_tier("session", "jsonl::ops_fork", 5),
    mod_tier("session", "jsonl", 6),
    mod_tier("session", "workspace", 7),
    mod_tier("session", "service", 7),
    mod_tier("session", "plugin", 8),
    // --- engine ---
    mod_tier("engine", "error", 0),
    mod_tier("engine", "config", 1),
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "session",
        subtree: true,
        tier: 2,
    },
    mod_tier("engine", "budget", 2),
    mod_tier("engine", "policy::doom_loop", 2),
    mod_tier("engine", "policy::context", 3),
    mod_tier("engine", "policy::observer", 3),
    mod_tier("engine", "policy::tool", 3),
    mod_tier("engine", "policy::approval", 4),
    mod_tier("engine", "policy", 5),
    mod_tier("engine", "session_cleanup", 7),
    mod_tier("engine", "event", 6),
    mod_tier("engine", "tools::output", 5),
    mod_tier("engine", "tools", 6),
    mod_tier("engine", "tools::tests", 7),
    mod_tier("engine", "run::recovery", 7),
    mod_tier("engine", "run::route", 7),
    mod_tier("engine", "run::accumulator", 8),
    mod_tier("engine", "run::journal", 8),
    mod_tier("engine", "run::settle", 8),
    mod_tier("engine", "run::state", 9),
    mod_tier("engine", "run::tool_phase", 10),
    mod_tier("engine", "run::turn_context", 10),
    mod_tier("engine", "run::turn", 11),
    mod_tier("engine", "run", 12),
    mod_tier("engine", "stream_bridge", 12),
    mod_tier("engine", "service", 13),
    mod_tier("engine", "plugin", 14),
    // --- sandbox ---
    mod_tier("sandbox", "error", 0),
    mod_tier("sandbox", "command", 0),
    mod_tier("sandbox", "worker", 0),
    mod_tier("sandbox", "files", 1),
    mod_tier("sandbox", "snapshot", 2),
    mod_tier("sandbox", "fetch", 2),
    mod_tier("sandbox", "journal", 3),
    mod_tier("sandbox", "review", 3),
    mod_tier("sandbox", "batch", 4),
    mod_tier("sandbox", "status", 4),
    mod_tier("sandbox", "admin", 5),
    mod_tier("sandbox", "inplace::config", 0),
    mod_tier("sandbox", "inplace::policy", 1),
    mod_tier("sandbox", "inplace::linux", 2),
    mod_tier("sandbox", "inplace::macos", 2),
    mod_tier("sandbox", "inplace::windows_acl", 2),
    mod_tier("sandbox", "inplace::windows", 3),
    mod_tier("sandbox", "inplace", 4),
    mod_tier("sandbox", "proxy::config", 0),
    mod_tier("sandbox", "proxy::http", 1),
    mod_tier("sandbox", "proxy::ssrf", 1),
    mod_tier("sandbox", "proxy::bridge", 2),
    mod_tier("sandbox", "proxy::client", 2),
    mod_tier("sandbox", "proxy::broker", 3),
    mod_tier("sandbox", "proxy::server", 4),
    mod_tier("sandbox", "proxy", 5),
    mod_tier("sandbox", "plugin", 6),
    // --- host ---
    mod_tier("host", "rbac", 0),
    mod_tier("host", "jsonl_writer", 0),
    mod_tier("host", "lifecycle", 0),
    mod_tier("host", "stack", 1),
    // --- cli ---
    mod_tier("cli", "catalog", 0),
    mod_tier("cli", "config", 0),
    mod_tier("cli", "prompt", 0),
    ModuleTierSpec {
        crate_dir: "cli",
        module_prefix: "editor",
        subtree: true,
        tier: 0,
    },
    mod_tier("cli", "commands", 1),
    mod_tier("cli", "fold", 1),
    mod_tier("cli", "settings", 1),
    mod_tier("cli", "trust", 1),
    mod_tier("cli", "sandbox_command", 0),
    mod_tier("cli", "sandbox", 1),
    mod_tier("cli", "io", 1),
    mod_tier("cli", "markdown", 1),
    mod_tier("cli", "tool_display", 1),
    mod_tier("cli", "render", 2),
    mod_tier("cli", "service::core", 3),
    mod_tier("cli", "service::interactive", 4),
    mod_tier("cli", "service::quick_actions", 4),
    mod_tier("cli", "service::settings_flow", 4),
    mod_tier("cli", "service", 5),
    mod_tier("cli", "plugin", 6),
    mod_tier("cli", "app", 7),
    // --- eval ---
    mod_tier("eval", "catalog", 0),
    mod_tier("eval", "app", 0),
    mod_tier("eval", "prod_stack", 0),
    ModuleTierSpec {
        crate_dir: "eval",
        module_prefix: "proc_exec",
        subtree: false,
        tier: 0,
    },
    ModuleTierSpec {
        crate_dir: "eval",
        module_prefix: "types",
        subtree: false,
        tier: 0,
    },
    ModuleTierSpec {
        crate_dir: "eval",
        module_prefix: "runner",
        subtree: false,
        tier: 1,
    },
    ModuleTierSpec {
        crate_dir: "eval",
        module_prefix: "worktree",
        subtree: false,
        tier: 1,
    },
    ModuleTierSpec {
        crate_dir: "eval",
        module_prefix: "suite",
        subtree: false,
        tier: 2,
    },
    ModuleTierSpec {
        crate_dir: "eval",
        module_prefix: "rsi",
        subtree: true,
        tier: 3,
    },
    ModuleTierSpec {
        crate_dir: "eval",
        module_prefix: "soak",
        subtree: false,
        tier: 3,
    },
    ModuleTierSpec {
        crate_dir: "eval",
        module_prefix: "meta_rsi",
        subtree: true,
        tier: 3,
    },
    ModuleTierSpec {
        crate_dir: "eval",
        module_prefix: "swe_bench",
        subtree: true,
        tier: 4,
    },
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
