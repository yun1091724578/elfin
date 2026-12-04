//! iCode-inspired executable anti-decay architecture guards for `cordis-agent`:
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

use crate::arch::{
    collect_rs_files, has_cfg_test, ident_name, module_parts_for_src_file, rel_posix,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use syn::visit::{self, Visit};

pub const MAX_TEST_FILE_LINES: usize = 2000;

#[derive(Debug, Clone, Copy)]
pub(crate) struct WorkspaceCrateSpec {
    pub dir_name: &'static str,
    pub crate_ident: &'static str,
}

const WORKSPACE_CRATES: &[WorkspaceCrateSpec] = &[
    WorkspaceCrateSpec {
        dir_name: "agent-ir",
        crate_ident: "cordis_agent_ir",
    },
    WorkspaceCrateSpec {
        dir_name: "provider",
        crate_ident: "cordis_agent_provider",
    },
    WorkspaceCrateSpec {
        dir_name: "tools",
        crate_ident: "cordis_agent_tools",
    },
    WorkspaceCrateSpec {
        dir_name: "session",
        crate_ident: "cordis_agent_session",
    },
    WorkspaceCrateSpec {
        dir_name: "engine",
        crate_ident: "cordis_agent_engine",
    },
    WorkspaceCrateSpec {
        dir_name: "eval",
        crate_ident: "cordis_agent_eval",
    },
];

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
const INTRA_CRATE_MODULE_TIERS: &[ModuleTierSpec] = &[
    // --- agent-ir ---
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
        module_prefix: "engine",
        subtree: false,
        tier: 2,
    },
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
        tier: 6,
    },
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "service",
        subtree: false,
        tier: 7,
    },
    ModuleTierSpec {
        crate_dir: "provider",
        module_prefix: "plugin",
        subtree: false,
        tier: 8,
    },
    // --- tools ---
    ModuleTierSpec {
        crate_dir: "tools",
        module_prefix: "error",
        subtree: false,
        tier: 0,
    },
    ModuleTierSpec {
        crate_dir: "tools",
        module_prefix: "gitignore",
        subtree: false,
        tier: 0,
    },
    ModuleTierSpec {
        crate_dir: "tools",
        module_prefix: "config",
        subtree: false,
        tier: 1,
    },
    ModuleTierSpec {
        crate_dir: "tools",
        module_prefix: "sandbox",
        subtree: false,
        tier: 1,
    },
    ModuleTierSpec {
        crate_dir: "tools",
        module_prefix: "fs_tools",
        subtree: false,
        tier: 2,
    },
    ModuleTierSpec {
        crate_dir: "tools",
        module_prefix: "shell",
        subtree: false,
        tier: 2,
    },
    ModuleTierSpec {
        crate_dir: "tools",
        module_prefix: "mcp",
        subtree: false,
        tier: 3,
    },
    ModuleTierSpec {
        crate_dir: "tools",
        module_prefix: "service",
        subtree: false,
        tier: 4,
    },
    ModuleTierSpec {
        crate_dir: "tools",
        module_prefix: "composite",
        subtree: false,
        tier: 5,
    },
    ModuleTierSpec {
        crate_dir: "tools",
        module_prefix: "plugin",
        subtree: false,
        tier: 5,
    },
    ModuleTierSpec {
        crate_dir: "tools",
        module_prefix: "remote",
        subtree: false,
        tier: 5,
    },
    // --- session ---
    ModuleTierSpec {
        crate_dir: "session",
        module_prefix: "error",
        subtree: false,
        tier: 0,
    },
    ModuleTierSpec {
        crate_dir: "session",
        module_prefix: "config",
        subtree: false,
        tier: 0,
    },
    ModuleTierSpec {
        crate_dir: "session",
        module_prefix: "lock",
        subtree: false,
        tier: 1,
    },
    ModuleTierSpec {
        crate_dir: "session",
        module_prefix: "blocking",
        subtree: false,
        tier: 1,
    },
    ModuleTierSpec {
        crate_dir: "session",
        module_prefix: "jsonl",
        subtree: false,
        tier: 2,
    },
    ModuleTierSpec {
        crate_dir: "session",
        module_prefix: "service",
        subtree: false,
        tier: 3,
    },
    ModuleTierSpec {
        crate_dir: "session",
        module_prefix: "plugin",
        subtree: false,
        tier: 4,
    },
    // --- engine ---
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "error",
        subtree: false,
        tier: 0,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "config",
        subtree: false,
        tier: 1,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "session",
        subtree: false,
        tier: 2,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "run::budget",
        subtree: false,
        tier: 2,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "policy",
        subtree: true,
        tier: 3,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "event",
        subtree: false,
        tier: 4,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "tools",
        subtree: false,
        tier: 4,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "run::route",
        subtree: false,
        tier: 5,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "run::journal",
        subtree: false,
        tier: 6,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "run::settle",
        subtree: false,
        tier: 6,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "run::state",
        subtree: false,
        tier: 7,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "run::tool_phase",
        subtree: false,
        tier: 8,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "run::turn",
        subtree: false,
        tier: 9,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "run",
        subtree: false,
        tier: 10,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "service",
        subtree: false,
        tier: 11,
    },
    ModuleTierSpec {
        crate_dir: "engine",
        module_prefix: "plugin",
        subtree: false,
        tier: 12,
    },
    // --- eval ---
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
        module_prefix: "suite",
        subtree: false,
        tier: 2,
    },
    ModuleTierSpec {
        crate_dir: "eval",
        module_prefix: "rsi",
        subtree: false,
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
        subtree: false,
        tier: 3,
    },
    ModuleTierSpec {
        crate_dir: "eval",
        module_prefix: "swe_bench",
        subtree: false,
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
pub(crate) const OVERSIZED_TEST_EXEMPTIONS: &[OversizedTestExemption] = &[
    OversizedTestExemption {
        file: "crates/engine/tests/engine_mvp_e2e.rs",
        max_lines: 6700,
        reason: "legacy consolidated engine E2E suite predating the 2000-line test file cap; split new engine E2E suites into dedicated single-subject test files under crates/engine/tests/",
    },
    OversizedTestExemption {
        file: "crates/provider/tests/protocol_compat_and_robustness.rs",
        max_lines: 2870,
        reason: "legacy multi-adapter wire-compatibility matrix predating the 2000-line test file cap; place new adapter regressions in single-subject test files",
    },
];

/// Audited blocking-offload / OS-thread launcher function names whose closure arguments run off
/// the Tokio async executor (so blocking I/O inside those closures is intentional and safe).
const BLOCKING_OFFLOAD_CALLEES: &[&str] = &[
    "run_blocking_io",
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
    for &spec in WORKSPACE_CRATES {
        let src_root = repo_root.join("crates").join(spec.dir_name).join("src");
        let mut paths = Vec::new();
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

// ============================================================================
// 1. Universal Intra-Crate Module DAG & Fail-Closed Per-Crate TIER_ORDER
// ============================================================================

fn flatten_use_tree(prefix: &mut Vec<String>, tree: &syn::UseTree, out: &mut Vec<Vec<String>>) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(ident_name(&p.ident));
            flatten_use_tree(prefix, &p.tree, out);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            let mut full = prefix.clone();
            full.push(ident_name(&n.ident));
            out.push(full);
        }
        syn::UseTree::Rename(r) => {
            let mut full = prefix.clone();
            full.push(ident_name(&r.ident));
            out.push(full);
        }
        syn::UseTree::Glob(_) => {
            out.push(prefix.clone());
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                flatten_use_tree(prefix, item, out);
            }
        }
    }
}

fn normalize_internal_path(
    segments: &[String],
    module_parts: &[String],
    crate_aliases: &BTreeSet<String>,
) -> Option<Vec<String>> {
    let first = segments.first()?.as_str();
    if first == "crate" || crate_aliases.contains(first) {
        return Some(segments[1..].to_vec());
    }
    match first {
        "self" => {
            let mut out = module_parts.to_vec();
            out.extend_from_slice(&segments[1..]);
            Some(out)
        }
        "super" => {
            let mut depth = 0usize;
            while segments.get(depth).map(String::as_str) == Some("super") {
                depth += 1;
            }
            if depth > module_parts.len() {
                return None;
            }
            let mut out = module_parts[..module_parts.len() - depth].to_vec();
            out.extend_from_slice(&segments[depth..]);
            Some(out)
        }
        _ => None,
    }
}

/// Map crate-root `use` re-exports in `lib.rs` (symbol -> owning module_id) so importing
/// `crate::ReexportedType` still resolves to the true owning module in the DAG.
fn collect_lib_reexport_owners(
    lib_ast: &syn::File,
    known_modules: &BTreeSet<String>,
) -> BTreeMap<String, String> {
    let mut owners = BTreeMap::new();
    for item in &lib_ast.items {
        let syn::Item::Use(item_use) = item else {
            continue;
        };
        if has_cfg_test(&item_use.attrs) {
            continue;
        }
        fn walk(
            prefix: &mut Vec<String>,
            tree: &syn::UseTree,
            known: &BTreeSet<String>,
            owners: &mut BTreeMap<String, String>,
        ) {
            let trimmed: &[String] = match prefix.first().map(String::as_str) {
                Some("crate") | Some("self") => &prefix[1..],
                _ => prefix.as_slice(),
            };
            match tree {
                syn::UseTree::Path(p) => {
                    prefix.push(ident_name(&p.ident));
                    walk(prefix, &p.tree, known, owners);
                    prefix.pop();
                }
                syn::UseTree::Name(n) => {
                    let sym = ident_name(&n.ident);
                    if let Some(owner) = longest_matching_module(trimmed, known) {
                        owners.entry(sym).or_insert(owner);
                    }
                }
                syn::UseTree::Rename(r) => {
                    let sym = ident_name(&r.rename);
                    if let Some(owner) = longest_matching_module(trimmed, known) {
                        owners.entry(sym).or_insert(owner);
                    }
                }
                syn::UseTree::Group(g) => {
                    for item in &g.items {
                        walk(prefix, item, known, owners);
                    }
                }
                syn::UseTree::Glob(_) => {}
            }
        }
        let mut prefix = Vec::new();
        walk(&mut prefix, &item_use.tree, known_modules, &mut owners);
    }
    owners
}

fn longest_matching_module(
    segments: &[String],
    known_modules: &BTreeSet<String>,
) -> Option<String> {
    for len in (1..=segments.len()).rev() {
        let candidate = segments[..len].join("::");
        if known_modules.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Pre-pass collecting every `extern crate self as ...;` / `extern crate <crate_ident> as ...;`
/// regardless of declaration order so bottom-of-file aliases cannot evade top-of-file `use` checks.
fn collect_extern_crate_aliases(ast: &syn::File, crate_ident: &str) -> BTreeSet<String> {
    struct AliasPreCollector<'a> {
        crate_ident: &'a str,
        aliases: BTreeSet<String>,
    }
    impl<'ast> Visit<'ast> for AliasPreCollector<'_> {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if has_cfg_test(&node.attrs) {
                return;
            }
            visit::visit_item_mod(self, node);
        }
        fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
            if has_cfg_test(&node.attrs) {
                return;
            }
            let orig = ident_name(&node.ident);
            if orig == "self" || orig == self.crate_ident {
                let alias = node
                    .rename
                    .as_ref()
                    .map(|(_, id)| ident_name(id))
                    .unwrap_or(orig);
                self.aliases.insert(alias);
            }
        }
    }
    let mut pre = AliasPreCollector {
        crate_ident,
        aliases: BTreeSet::from([crate_ident.to_string()]),
    };
    pre.visit_file(ast);
    pre.aliases
}

struct ModuleDepCollector<'a> {
    module_id: &'a str,
    module_parts: Vec<String>,
    crate_aliases: BTreeSet<String>,
    known_modules: &'a BTreeSet<String>,
    root_reexport_owners: &'a BTreeMap<String, String>,
    targets: BTreeSet<String>,
}

impl ModuleDepCollector<'_> {
    fn record_segments(&mut self, segments: &[String]) {
        let resolved = if let Some(norm) =
            normalize_internal_path(segments, &self.module_parts, &self.crate_aliases)
        {
            norm
        } else if let Some(first) = segments.first() {
            // Bare relative submodule import inside a `mod.rs` (e.g. `pub use tool::ToolPolicy;`
            // inside `policy/mod.rs`) resolves to `<current_module>::<first>` if that child module
            // exists in `known_modules`.
            let mut candidate = self.module_parts.clone();
            candidate.push(first.clone());
            if self.known_modules.contains(&candidate.join("::")) {
                let mut full = self.module_parts.clone();
                full.extend_from_slice(segments);
                full
            } else {
                return;
            }
        } else {
            return;
        };
        if resolved.is_empty() {
            return;
        }
        let target = longest_matching_module(&resolved, self.known_modules).or_else(|| {
            resolved
                .first()
                .and_then(|sym| self.root_reexport_owners.get(sym).cloned())
        });
        if let Some(target_mod) = target {
            if target_mod != self.module_id {
                self.targets.insert(target_mod);
            }
        }
    }
}

impl<'ast> Visit<'ast> for ModuleDepCollector<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        if node.content.is_some() {
            self.module_parts.push(ident_name(&node.ident));
            visit::visit_item_mod(self, node);
            self.module_parts.pop();
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_enum(self, node);
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_const(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_static(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        let mut prefix = Vec::new();
        let mut paths = Vec::new();
        flatten_use_tree(&mut prefix, &node.tree, &mut paths);
        for segs in paths {
            self.record_segments(&segs);
        }
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let segs: Vec<String> = node.segments.iter().map(|s| ident_name(&s.ident)).collect();
        self.record_segments(&segs);
        visit::visit_path(self, node);
    }
}

/// Resolve the most specific registered intra-crate tier for `module_id` (exact match beats
/// subtree prefix; longest subtree prefix beats shorter prefix).
fn resolve_module_tier(crate_dir: &str, module_id: &str, tiers: &[ModuleTierSpec]) -> Option<u8> {
    let mut best: Option<(usize, bool, u8)> = None;
    for spec in tiers {
        if spec.crate_dir != crate_dir {
            continue;
        }
        let exact = module_id == spec.module_prefix;
        let in_subtree = spec.subtree
            && module_id
                .strip_prefix(spec.module_prefix)
                .is_some_and(|rest| rest.starts_with("::"));
        if !exact && !in_subtree {
            continue;
        }
        let score = (spec.module_prefix.len(), exact);
        if best.is_none_or(|(len, ex, _)| score > (len, ex)) {
            best = Some((spec.module_prefix.len(), exact, spec.tier));
        }
    }
    best.map(|(_, _, tier)| tier)
}

fn detect_module_cycles(crate_dir: &str, adj: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        Unvisited,
        Visiting,
        Visited,
    }

    let mut color: BTreeMap<String, Color> =
        adj.keys().map(|k| (k.clone(), Color::Unvisited)).collect();
    let mut stack: Vec<String> = Vec::new();
    let mut reported: BTreeSet<String> = BTreeSet::new();
    let mut violations = Vec::new();

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        crate_dir: &str,
        node: &str,
        adj: &BTreeMap<String, BTreeSet<String>>,
        color: &mut BTreeMap<String, Color>,
        stack: &mut Vec<String>,
        reported: &mut BTreeSet<String>,
        violations: &mut Vec<String>,
    ) {
        color.insert(node.to_string(), Color::Visiting);
        stack.push(node.to_string());
        if let Some(neighbors) = adj.get(node) {
            for next in neighbors {
                match color.get(next).copied().unwrap_or(Color::Unvisited) {
                    Color::Visiting => {
                        if let Some(pos) = stack.iter().position(|n| n == next) {
                            let mut chain = stack[pos..].to_vec();
                            chain.push(next.clone());
                            let rendered = chain.join(" -> ");
                            if reported.insert(rendered.clone()) {
                                violations.push(format!(
                                    "crates/{crate_dir}/src: 检测到 crate 内部模块依赖环 `{rendered}`。\
                                     Fix: 将双向共享的类型/常量下沉到更低层的独立模块（如 error/config/state），恢复单向无环 DAG"
                                ));
                            }
                        }
                    }
                    Color::Unvisited => {
                        dfs(crate_dir, next, adj, color, stack, reported, violations);
                    }
                    Color::Visited => {}
                }
            }
        }
        stack.pop();
        color.insert(node.to_string(), Color::Visited);
    }

    let nodes: Vec<String> = adj.keys().cloned().collect();
    for node in nodes {
        if color.get(&node).copied().unwrap_or(Color::Unvisited) == Color::Unvisited {
            dfs(
                crate_dir,
                &node,
                adj,
                &mut color,
                &mut stack,
                &mut reported,
                &mut violations,
            );
        }
    }
    violations
}

pub(crate) fn check_crate_module_dag_and_tiers(
    parsed_crate: &ParsedCrateSources,
    tiers: &[ModuleTierSpec],
    enforce_tier_registration: bool,
) -> Vec<String> {
    let mut known_modules = BTreeSet::new();
    for file in &parsed_crate.files {
        if !file.is_bin && !file.is_lib_rs && !file.module_id.is_empty() {
            known_modules.insert(file.module_id.clone());
        }
    }

    let root_reexport_owners = parsed_crate
        .files
        .iter()
        .find(|f| f.is_lib_rs)
        .map(|lib| collect_lib_reexport_owners(&lib.ast, &known_modules))
        .unwrap_or_default();

    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut file_for_module: BTreeMap<String, String> = BTreeMap::new();
    for file in &parsed_crate.files {
        if file.is_bin || file.is_lib_rs || file.module_id.is_empty() {
            continue;
        }
        file_for_module.insert(file.module_id.clone(), file.rel_posix.clone());
        let crate_aliases = collect_extern_crate_aliases(&file.ast, parsed_crate.spec.crate_ident);
        let mut collector = ModuleDepCollector {
            module_id: &file.module_id,
            module_parts: file.module_parts.clone(),
            crate_aliases,
            known_modules: &known_modules,
            root_reexport_owners: &root_reexport_owners,
            targets: BTreeSet::new(),
        };
        collector.visit_file(&file.ast);
        adj.insert(file.module_id.clone(), collector.targets);
    }

    let mut violations = detect_module_cycles(parsed_crate.spec.dir_name, &adj);

    if enforce_tier_registration {
        let mut tier_by_mod: BTreeMap<String, u8> = BTreeMap::new();
        for src_mod in adj.keys() {
            let file_label = file_for_module
                .get(src_mod)
                .map(String::as_str)
                .unwrap_or(src_mod.as_str());
            match resolve_module_tier(parsed_crate.spec.dir_name, src_mod, tiers) {
                Some(t) => {
                    tier_by_mod.insert(src_mod.clone(), t);
                }
                None => {
                    violations.push(format!(
                        "{file_label}: 未在 INTRA_CRATE_MODULE_TIERS 登记的新模块 `{}`::`{src_mod}`（fail closed）。\
                         Fix: 在 xtask/src/arch_hygiene.rs::INTRA_CRATE_MODULE_TIERS 中为该模块明确分配层级",
                        parsed_crate.spec.dir_name
                    ));
                }
            }
        }

        for (src_mod, targets) in &adj {
            let Some(&src_tier) = tier_by_mod.get(src_mod) else {
                continue;
            };
            let file_label = file_for_module
                .get(src_mod)
                .map(String::as_str)
                .unwrap_or(src_mod.as_str());
            for target_mod in targets {
                let Some(&target_tier) = tier_by_mod.get(target_mod) else {
                    continue;
                };
                if target_tier > src_tier {
                    violations.push(format!(
                        "{file_label}: 内部模块逆向跨层依赖 `{src_mod}` (tier {src_tier}) -> `{target_mod}` (tier {target_tier})。\
                         Fix: 将共享定义下沉到 <= tier {src_tier} 的模块，或通过参数/trait 反转依赖方向"
                    ));
                }
            }
        }

        // Liveness check: reject stale non-subtree tier specs that match no live module.
        for spec in tiers {
            if spec.crate_dir != parsed_crate.spec.dir_name {
                continue;
            }
            let matched = known_modules.iter().any(|m| {
                m == spec.module_prefix
                    || (spec.subtree
                        && m.strip_prefix(spec.module_prefix)
                            .is_some_and(|rest| rest.starts_with("::")))
            });
            if !matched {
                violations.push(format!(
                    "INTRA_CRATE_MODULE_TIERS 存在过期条目 (`{}`, `{}`)，磁盘上无对应模块。\
                     Fix: 删除该过期层级登记条目",
                    spec.crate_dir, spec.module_prefix
                ));
            }
        }
    }

    violations
}

pub(crate) fn check_intra_crate_module_dags(parsed: &[ParsedCrateSources]) -> Vec<String> {
    let mut violations = Vec::new();
    for crate_src in parsed {
        violations.extend(check_crate_module_dag_and_tiers(
            crate_src,
            INTRA_CRATE_MODULE_TIERS,
            true,
        ));
    }
    violations
}

// ============================================================================
// 2. Async Blocking-I/O AST Guard (Two-Pass Alias Pre-Collection + Liveness)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct AsyncBlockingHit {
    file: String,
    enclosing_fn: String,
    kind: String,
}

#[derive(Default)]
struct BlockingImportAliases {
    fs_module_aliases: BTreeSet<String>,
    fs_fn_aliases: BTreeSet<String>,
    file_type_aliases: BTreeSet<String>,
    open_options_aliases: BTreeSet<String>,
    thread_module_aliases: BTreeSet<String>,
    thread_sleep_aliases: BTreeSet<String>,
}

impl BlockingImportAliases {
    fn collect_use_tree(&mut self, tree: &syn::UseTree) {
        fn walk(prefix: &mut Vec<String>, tree: &syn::UseTree, out: &mut BlockingImportAliases) {
            match tree {
                syn::UseTree::Path(p) => {
                    prefix.push(ident_name(&p.ident));
                    walk(prefix, &p.tree, out);
                    prefix.pop();
                }
                syn::UseTree::Name(n) => {
                    let name = ident_name(&n.ident);
                    out.register_import(prefix, &name, &name);
                }
                syn::UseTree::Rename(r) => {
                    let orig = ident_name(&r.ident);
                    let alias = ident_name(&r.rename);
                    out.register_import(prefix, &orig, &alias);
                }
                syn::UseTree::Group(g) => {
                    for item in &g.items {
                        walk(prefix, item, out);
                    }
                }
                syn::UseTree::Glob(_) => {}
            }
        }
        let mut prefix = Vec::new();
        walk(&mut prefix, tree, self);
    }

    fn register_import(&mut self, prefix: &[String], orig: &str, alias: &str) {
        let p: Vec<&str> = prefix.iter().map(String::as_str).collect();
        match (p.as_slice(), orig) {
            (["std"], "fs") => {
                self.fs_module_aliases.insert(alias.to_string());
            }
            (["std", "fs"], "File") => {
                self.file_type_aliases.insert(alias.to_string());
            }
            (["std", "fs"], "OpenOptions") => {
                self.open_options_aliases.insert(alias.to_string());
            }
            (
                ["std", "fs"],
                "read" | "read_to_string" | "write" | "create_dir" | "create_dir_all" | "read_dir"
                | "remove_file" | "remove_dir" | "remove_dir_all" | "rename" | "copy"
                | "canonicalize" | "metadata" | "symlink_metadata" | "hard_link",
            ) => {
                self.fs_fn_aliases.insert(alias.to_string());
            }
            (["std"], "thread") => {
                self.thread_module_aliases.insert(alias.to_string());
            }
            (["std", "thread"], "sleep") => {
                self.thread_sleep_aliases.insert(alias.to_string());
            }
            _ => {}
        }
    }

    fn classify_path(&self, segs: &[String]) -> Option<String> {
        let parts: Vec<&str> = segs.iter().map(String::as_str).collect();
        match parts.as_slice() {
            ["std", "fs", op, ..] => Some(format!("std::fs::{op}")),
            ["std", "thread", "sleep"] => Some("std::thread::sleep".to_string()),
            [m, op] if self.fs_module_aliases.contains(*m) => Some(format!("std::fs::{op}")),
            [m, "File", op] if self.fs_module_aliases.contains(*m) => {
                Some(format!("std::fs::File::{op}"))
            }
            [m, "OpenOptions", "new"] if self.fs_module_aliases.contains(*m) => {
                Some("std::fs::OpenOptions::new".to_string())
            }
            [ty, op @ ("open" | "create" | "create_new")]
                if self.file_type_aliases.contains(*ty) =>
            {
                Some(format!("std::fs::File::{op}"))
            }
            [ty, "new"] if self.open_options_aliases.contains(*ty) => {
                Some("std::fs::OpenOptions::new".to_string())
            }
            [func] if self.fs_fn_aliases.contains(*func) => Some(format!("std::fs::{func}")),
            [m, "sleep"] if self.thread_module_aliases.contains(*m) => {
                Some("std::thread::sleep".to_string())
            }
            [func] if self.thread_sleep_aliases.contains(*func) => {
                Some("std::thread::sleep".to_string())
            }
            _ => None,
        }
    }
}

/// Pre-collect all non-`#[cfg(test)]` top-level `use` items so a `use std::fs::...` placed at the
/// bottom of a file still binds for `async fn` definitions above it.
fn precollect_top_level_blocking_aliases(ast: &syn::File) -> BlockingImportAliases {
    let mut aliases = BlockingImportAliases::default();
    for item in &ast.items {
        if let syn::Item::Use(u) = item {
            if !has_cfg_test(&u.attrs) {
                aliases.collect_use_tree(&u.tree);
            }
        }
    }
    aliases
}

struct AsyncBlockingVisitor<'a> {
    file_label: &'a str,
    fn_stack: Vec<String>,
    async_depth: usize,
    offload_depth: usize,
    aliases: BlockingImportAliases,
    hits: Vec<AsyncBlockingHit>,
}

impl<'a> AsyncBlockingVisitor<'a> {
    fn new(file_label: &'a str, aliases: BlockingImportAliases) -> Self {
        Self {
            file_label,
            fn_stack: Vec::new(),
            async_depth: 0,
            offload_depth: 0,
            aliases,
            hits: Vec::new(),
        }
    }

    fn current_fn(&self) -> String {
        self.fn_stack
            .last()
            .cloned()
            .unwrap_or_else(|| "<module>".to_string())
    }

    fn record_hit(&mut self, kind: impl Into<String>) {
        if self.async_depth > 0 && self.offload_depth == 0 {
            self.hits.push(AsyncBlockingHit {
                file: self.file_label.to_string(),
                enclosing_fn: self.current_fn(),
                kind: kind.into(),
            });
        }
    }
}

fn expr_contains_command_new(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Call(call) => {
            if let syn::Expr::Path(ep) = call.func.as_ref() {
                let segs: Vec<String> = ep
                    .path
                    .segments
                    .iter()
                    .map(|s| ident_name(&s.ident))
                    .collect();
                if matches!(
                    segs.iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .as_slice(),
                    ["Command", "new"] | ["std", "process", "Command", "new"]
                ) {
                    return true;
                }
            }
            false
        }
        syn::Expr::MethodCall(mc) => expr_contains_command_new(&mc.receiver),
        syn::Expr::Paren(p) => expr_contains_command_new(&p.expr),
        _ => false,
    }
}

impl<'ast> Visit<'ast> for AsyncBlockingVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        self.aliases.collect_use_tree(&node.tree);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        let name = ident_name(&node.sig.ident);
        self.fn_stack.push(name);
        let prev_async = self.async_depth;
        if node.sig.asyncness.is_some() {
            self.async_depth += 1;
        } else {
            self.async_depth = 0;
        }
        visit::visit_block(self, &node.block);
        self.async_depth = prev_async;
        self.fn_stack.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        let name = ident_name(&node.sig.ident);
        self.fn_stack.push(name);
        let prev_async = self.async_depth;
        if node.sig.asyncness.is_some() {
            self.async_depth += 1;
        } else {
            self.async_depth = 0;
        }
        visit::visit_block(self, &node.block);
        self.async_depth = prev_async;
        self.fn_stack.pop();
    }

    fn visit_expr_async(&mut self, node: &'ast syn::ExprAsync) {
        self.async_depth += 1;
        visit::visit_expr_async(self, node);
        self.async_depth -= 1;
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        let mut is_offload = false;
        if let syn::Expr::Path(ep) = node.func.as_ref() {
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| ident_name(&s.ident))
                .collect();
            if let Some(last) = segs.last() {
                if BLOCKING_OFFLOAD_CALLEES.contains(&last.as_str()) {
                    is_offload = true;
                }
            }
            if let Some(kind) = self.aliases.classify_path(&segs) {
                self.record_hit(kind);
            }
        }
        if is_offload {
            for arg in &node.args {
                if matches!(arg, syn::Expr::Closure(_)) {
                    self.offload_depth += 1;
                    self.visit_expr(arg);
                    self.offload_depth -= 1;
                } else {
                    self.visit_expr(arg);
                }
            }
        } else {
            visit::visit_expr_call(self, node);
        }
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = ident_name(&node.method);
        if matches!(method.as_str(), "status" | "output")
            && expr_contains_command_new(&node.receiver)
        {
            self.record_hit(format!("Command::{method}()"));
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn scan_async_blocking_in_ast(ast: &syn::File, file_label: &str) -> Vec<AsyncBlockingHit> {
    let aliases = precollect_top_level_blocking_aliases(ast);
    let mut visitor = AsyncBlockingVisitor::new(file_label, aliases);
    visitor.visit_file(ast);
    visitor.hits
}

pub(crate) fn check_async_blocking_io(
    parsed: &[ParsedCrateSources],
    allowlist: &[AsyncBlockingAllowEntry],
) -> Vec<String> {
    let mut actual_counts: BTreeMap<(String, String), (usize, Vec<String>)> = BTreeMap::new();
    for crate_src in parsed {
        for file in &crate_src.files {
            for hit in scan_async_blocking_in_ast(&file.ast, &file.rel_posix) {
                let entry = actual_counts
                    .entry((hit.file, hit.enclosing_fn))
                    .or_insert_with(|| (0, Vec::new()));
                entry.0 += 1;
                entry.1.push(hit.kind);
            }
        }
    }

    let mut allow_map: BTreeMap<(String, String), AsyncBlockingAllowEntry> = BTreeMap::new();
    for &entry in allowlist {
        allow_map.insert(
            (entry.file.to_string(), entry.enclosing_fn.to_string()),
            entry,
        );
    }

    let mut violations = Vec::new();
    for ((file, fn_name), (count, kinds)) in &actual_counts {
        match allow_map.get(&(file.clone(), fn_name.clone())) {
            None => {
                violations.push(format!(
                    "{file}::{fn_name}: 在 async 上下文中直接调用同步阻塞 I/O ({count} 处: {})。\
                     Fix: 改用 audited `run_blocking_io` / 独立 OS 线程卸载阻塞调用，避免饿死 Tokio worker 线程",
                    kinds.join(", ")
                ));
            }
            Some(entry) if entry.count != *count => {
                violations.push(format!(
                    "{file}::{fn_name}: ASYNC_BLOCKING_IO_ALLOWLIST 计数漂移（期望 {}，实际 {count}；调用: {}）。\
                     Fix: 若已迁移出阻塞 I/O 请收缩或删除白名单条目，若新增调用请改为 offload",
                    entry.count,
                    kinds.join(", ")
                ));
            }
            Some(_) => {}
        }
    }

    for ((file, fn_name), entry) in &allow_map {
        if !actual_counts.contains_key(&(file.clone(), fn_name.clone())) {
            violations.push(format!(
                "{file}::{fn_name}: ASYNC_BLOCKING_IO_ALLOWLIST 存在过期条目（原因: {}），实际已无阻塞调用。\
                 Fix: 删除该过期豁免条目，保持守卫活体棘轮",
                entry.reason
            ));
        }
    }

    violations
}

// ============================================================================
// 3. Test File Size Ratchet Guard (iCode MAX_TEST_FILE_LINES = 2000)
// ============================================================================

pub(crate) fn check_test_file_size_cap_with(
    repo_root: &Path,
    max_lines: usize,
    exemptions: &[OversizedTestExemption],
) -> Vec<String> {
    let mut test_files = Vec::new();
    let crates_dir = repo_root.join("crates");
    if let Ok(entries) = std::fs::read_dir(&crates_dir) {
        let mut dirs: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        dirs.sort();
        for crate_dir in dirs {
            let tests_dir = crate_dir.join("tests");
            if tests_dir.is_dir() {
                collect_rs_files(&tests_dir, &mut test_files);
            }
        }
    }

    let mut line_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut violations = Vec::new();
    for path in test_files {
        let label = rel_posix(&path, repo_root);
        let source = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                violations.push(format!("{label}: 读取测试文件失败: {err}"));
                continue;
            }
        };
        line_counts.insert(label, source.lines().count());
    }

    let mut exemption_map: BTreeMap<String, OversizedTestExemption> = BTreeMap::new();
    for &ex in exemptions {
        exemption_map.insert(ex.file.to_string(), ex);
    }

    for (file, &lines) in &line_counts {
        if lines > max_lines {
            match exemption_map.get(file) {
                None => {
                    violations.push(format!(
                        "{file}: 测试文件共 {lines} 行，超过单文件红线 {max_lines} 行。\
                         Fix: 按单一主题拆分为独立的集成测试文件（共享 helper 抽到 tests/common/），避免测试巨无霸文件腐化"
                    ));
                }
                Some(ex) if lines > ex.max_lines => {
                    violations.push(format!(
                        "{file}: 已豁免的超大测试文件增长至 {lines} 行，突破高水位棘轮上限 {} 行。\
                         Fix: 将新增测试拆分到新的单主题测试文件，不得继续向历史超大文件追加用例",
                        ex.max_lines
                    ));
                }
                Some(_) => {}
            }
        }
    }

    for (file, ex) in &exemption_map {
        match line_counts.get(file) {
            None => {
                violations.push(format!(
                    "{file}: OVERSIZED_TEST_EXEMPTIONS 引用了不存在的测试文件。\
                     Fix: 清理过期豁免条目"
                ));
            }
            Some(&lines) if lines <= max_lines => {
                violations.push(format!(
                    "{file}: 测试文件已降至 {lines} 行（<= {max_lines}），OVERSIZED_TEST_EXEMPTIONS 条目已过期。\
                     Fix: 删除该豁免条目以收紧棘轮"
                ));
            }
            Some(_) => {
                if ex.reason.trim().is_empty() {
                    violations.push(format!(
                        "{file}: OVERSIZED_TEST_EXEMPTIONS 缺少非空 reason 说明。\
                         Fix: 写明暂留原因与拆分方向"
                    ));
                }
            }
        }
    }

    violations
}

pub(crate) fn check_test_file_size_cap(repo_root: &Path) -> Vec<String> {
    check_test_file_size_cap_with(repo_root, MAX_TEST_FILE_LINES, OVERSIZED_TEST_EXEMPTIONS)
}

// ============================================================================
// 4. Meta-Guards (Guards Watching the Guards)
// ============================================================================

pub(crate) fn check_allowlist_hygiene(
    spawn_keys_and_reasons: &[(&str, &str, &str, &str)],
    async_allow: &[AsyncBlockingAllowEntry],
    test_size_allow: &[OversizedTestExemption],
) -> Vec<String> {
    let mut violations = Vec::new();

    let mut seen_spawn = BTreeSet::new();
    for &(file, func, kind, boundary) in spawn_keys_and_reasons {
        let key = (file, func, kind);
        if !seen_spawn.insert(key) {
            violations.push(format!(
                "PRODUCTION_SPAWN_ALLOWLIST 存在重复条目 ({file}, {func}, {kind})。Fix: 合并重复条目"
            ));
        }
        if boundary.trim().is_empty() {
            violations.push(format!(
                "PRODUCTION_SPAWN_ALLOWLIST 条目 ({file}, {func}, {kind}) 缺少非空 boundary 说明。Fix: 补全生命周期归属说明"
            ));
        }
    }

    let mut seen_async = BTreeSet::new();
    for entry in async_allow {
        let key = (entry.file, entry.enclosing_fn);
        if !seen_async.insert(key) {
            violations.push(format!(
                "ASYNC_BLOCKING_IO_ALLOWLIST 存在重复条目 ({}, {})。Fix: 合并重复条目",
                entry.file, entry.enclosing_fn
            ));
        }
        if entry.reason.trim().is_empty() || entry.count == 0 {
            violations.push(format!(
                "ASYNC_BLOCKING_IO_ALLOWLIST 条目 ({}, {}) 必须有非空 reason 且 count >= 1。Fix: 修正或删除该条目",
                entry.file, entry.enclosing_fn
            ));
        }
    }

    let mut seen_test = BTreeSet::new();
    for entry in test_size_allow {
        if !seen_test.insert(entry.file) {
            violations.push(format!(
                "OVERSIZED_TEST_EXEMPTIONS 存在重复条目 ({})。Fix: 合并重复条目",
                entry.file
            ));
        }
        if entry.reason.trim().is_empty() || entry.max_lines <= MAX_TEST_FILE_LINES {
            violations.push(format!(
                "OVERSIZED_TEST_EXEMPTIONS 条目 ({}) 必须有非空 reason 且 max_lines > {MAX_TEST_FILE_LINES}。Fix: 修正或删除该条目",
                entry.file
            ));
        }
    }

    violations
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_crate(
        dir_name: &'static str,
        crate_ident: &'static str,
        files: &[(&str, &str)],
    ) -> ParsedCrateSources {
        let parsed = files
            .iter()
            .map(|(rel_from_src, src)| {
                let path = PathBuf::from(rel_from_src);
                let parts = module_parts_for_src_file(Path::new(""), &path);
                let module_id = parts.join("::");
                ParsedSrcFile {
                    rel_posix: format!("crates/{dir_name}/src/{rel_from_src}"),
                    module_id,
                    module_parts: parts,
                    is_bin: rel_from_src.starts_with("bin/"),
                    is_lib_rs: *rel_from_src == "lib.rs",
                    ast: syn::parse_file(src).expect("valid synthetic rust source"),
                }
            })
            .collect();
        ParsedCrateSources {
            spec: WorkspaceCrateSpec {
                dir_name,
                crate_ident,
            },
            files: parsed,
        }
    }

    #[test]
    fn intra_crate_dag_guard_catches_2_and_3_node_cycles_including_reexport_and_bottom_alias() {
        // 2-node direct cycle: a -> b -> a
        let c2 = synthetic_crate(
            "engine",
            "cordis_agent_engine",
            &[
                ("a.rs", "use crate::b::B; pub struct A(pub B);"),
                ("b.rs", "use crate::a::A; pub struct B(pub A);"),
            ],
        );
        let v2 = check_crate_module_dag_and_tiers(&c2, &[], false);
        assert!(
            v2.iter().any(|m| m.contains("依赖环")),
            "2-node cycle must be caught: {v2:?}"
        );

        // 3-node cycle via crate-root re-export + bottom-of-file `extern crate self as alias;`:
        let c3 = synthetic_crate(
            "engine",
            "cordis_agent_engine",
            &[
                ("lib.rs", "pub use config::Cfg;"),
                (
                    "run/a.rs",
                    "use alias::policy::b::B;\nextern crate self as alias;",
                ),
                ("policy/b.rs", "use crate::Cfg;"),
                ("config.rs", "use crate::run::a::X; pub struct Cfg;"),
            ],
        );
        let v3 = check_crate_module_dag_and_tiers(&c3, &[], false);
        assert!(
            v3.iter().any(|m| m.contains("依赖环")),
            "3-node cycle through lib.rs re-export + bottom extern crate alias must be caught: {v3:?}"
        );

        // Bare child submodule re-export cycle inside `mod.rs`:
        // `tools` -> `policy` (`mod.rs`) -> bare `pub use tool::T;` -> `policy::tool` -> `tools`
        let c4 = synthetic_crate(
            "engine",
            "cordis_agent_engine",
            &[
                ("policy/mod.rs", "pub use tool::T;"),
                (
                    "policy/tool.rs",
                    "pub struct T; fn f() { crate::tools::x(); }",
                ),
                ("tools.rs", "use crate::policy::T; pub fn x() {}"),
            ],
        );
        let v4 = check_crate_module_dag_and_tiers(&c4, &[], false);
        assert!(
            v4.iter().any(|m| m.contains("依赖环")),
            "bare mod.rs child re-export cycle must be caught: {v4:?}"
        );
    }

    #[test]
    fn intra_crate_tier_order_blocks_upward_edges_unregistered_modules_and_stale_specs() {
        let tiers = &[
            ModuleTierSpec {
                crate_dir: "demo",
                module_prefix: "error",
                subtree: false,
                tier: 0,
            },
            ModuleTierSpec {
                crate_dir: "demo",
                module_prefix: "policy",
                subtree: true,
                tier: 1,
            },
            ModuleTierSpec {
                crate_dir: "demo",
                module_prefix: "run",
                subtree: true,
                tier: 2,
            },
            ModuleTierSpec {
                crate_dir: "demo",
                module_prefix: "ghost",
                subtree: false,
                tier: 3,
            },
        ];

        // 1. Upward edge (policy tier 1 -> run tier 2), unregistered module (`orphan`),
        //    and stale tier spec (`ghost`) all fail closed.
        let bad = synthetic_crate(
            "demo",
            "demo",
            &[
                ("error.rs", "pub struct Err;"),
                ("policy/context.rs", "use crate::run::turn::T;"),
                ("run/turn.rs", "use crate::error::Err; pub struct T;"),
                ("orphan.rs", "pub struct Unregistered;"),
            ],
        );
        let v = check_crate_module_dag_and_tiers(&bad, tiers, true);
        assert!(
            v.iter().any(|m| m.contains("逆向跨层依赖")),
            "upward tier edge must fail: {v:?}"
        );
        assert!(
            v.iter()
                .any(|m| m.contains("未在 INTRA_CRATE_MODULE_TIERS 登记") && m.contains("orphan")),
            "unregistered module must fail closed: {v:?}"
        );
        assert!(
            v.iter()
                .any(|m| m.contains("过期条目") && m.contains("ghost")),
            "stale tier entry must fail: {v:?}"
        );

        // 2. Clean downward DAG with exact tier coverage passes.
        let clean_tiers = &tiers[..3];
        let clean = synthetic_crate(
            "demo",
            "demo",
            &[
                ("error.rs", "pub struct Err;"),
                ("policy/context.rs", "use crate::error::Err;"),
                ("run/turn.rs", "use crate::policy::context;"),
            ],
        );
        let v_ok = check_crate_module_dag_and_tiers(&clean, clean_tiers, true);
        assert!(v_ok.is_empty(), "clean tiered DAG must pass: {v_ok:?}");
    }

    #[test]
    fn async_blocking_io_guard_catches_direct_and_bottom_imported_calls_and_allows_offload() {
        let bad = synthetic_crate(
            "tools",
            "cordis_agent_tools",
            &[(
                "bad.rs",
                r#"
                async fn top_uses_bottom_import() {
                    let _ = read_to_string("a");
                    let _ = File::open("a");
                    sleep(std::time::Duration::from_millis(1));
                    let _ = std::process::Command::new("echo").arg("hi").status();
                }

                fn boxed_async() {
                    let _ = Box::pin(async move {
                        let _ = std::fs::metadata("a");
                    });
                }

                async fn properly_offloaded() {
                    let _ = run_blocking_io(tok, |_| {
                        let _ = std::fs::read("ok");
                        sleep(std::time::Duration::from_millis(1));
                    }).await;
                }

                #[cfg(test)]
                impl Foo {
                    async fn test_only_fs() {
                        let _ = std::fs::write("ok_in_test", b"x");
                    }
                }

                use std::fs::{File, read_to_string};
                use std::thread::sleep;
                "#,
            )],
        );

        let violations = check_async_blocking_io(&[bad], &[]);
        assert_eq!(
            violations.len(),
            2,
            "expected exactly 2 violating functions (top_uses_bottom_import & boxed_async), got: {violations:?}"
        );
        assert!(violations
            .iter()
            .any(|v| v.contains("top_uses_bottom_import") && v.contains("4 处")));
        assert!(violations
            .iter()
            .any(|v| v.contains("boxed_async") && v.contains("1 处")));
        assert!(!violations.iter().any(|v| v.contains("properly_offloaded")));
        assert!(!violations.iter().any(|v| v.contains("test_only_fs")));

        // Stale allowlist entry must fail CI.
        let clean = synthetic_crate(
            "tools",
            "cordis_agent_tools",
            &[("clean.rs", "async fn ok() {}")],
        );
        let stale = check_async_blocking_io(
            &[clean],
            &[AsyncBlockingAllowEntry {
                file: "crates/tools/src/clean.rs",
                enclosing_fn: "ok",
                count: 1,
                reason: "no longer needed",
            }],
        );
        assert!(
            stale.iter().any(|v| v.contains("过期条目")),
            "stale async allowlist entry must fail CI: {stale:?}"
        );
    }

    #[test]
    fn test_file_size_ratchet_catches_oversized_growth_and_stale_exemptions() {
        let tmp = std::env::temp_dir().join(format!(
            "cordis_arch_test_size_ratchet_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let tests_dir = tmp.join("crates").join("demo").join("tests");
        std::fs::create_dir_all(&tests_dir).unwrap();
        std::fs::write(tests_dir.join("too_big.rs"), "fn a() {}\n".repeat(25)).unwrap();
        std::fs::write(tests_dir.join("now_small.rs"), "fn b() {}\n".repeat(5)).unwrap();

        let v1 = check_test_file_size_cap_with(&tmp, 10, &[]);
        assert!(v1
            .iter()
            .any(|m| m.contains("too_big.rs") && m.contains("超过单文件红线")));

        let v2 = check_test_file_size_cap_with(
            &tmp,
            10,
            &[
                OversizedTestExemption {
                    file: "crates/demo/tests/too_big.rs",
                    max_lines: 20,
                    reason: "legacy",
                },
                OversizedTestExemption {
                    file: "crates/demo/tests/now_small.rs",
                    max_lines: 15,
                    reason: "legacy shrunk",
                },
            ],
        );
        assert!(v2
            .iter()
            .any(|m| m.contains("too_big.rs") && m.contains("高水位棘轮")));
        assert!(v2
            .iter()
            .any(|m| m.contains("now_small.rs") && m.contains("已过期")));

        let v3 = check_test_file_size_cap_with(
            &tmp,
            10,
            &[OversizedTestExemption {
                file: "crates/demo/tests/too_big.rs",
                max_lines: 25,
                reason: "legacy capped at 25",
            }],
        );
        assert!(v3.is_empty(), "valid high-water ratchet must pass: {v3:?}");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn meta_guard_rejects_empty_reasons_and_duplicate_allowlist_keys() {
        let v = check_allowlist_hygiene(
            &[
                ("a.rs", "f", ".spawn()", "valid"),
                ("a.rs", "f", ".spawn()", ""),
            ],
            &[AsyncBlockingAllowEntry {
                file: "b.rs",
                enclosing_fn: "g",
                count: 0,
                reason: "   ",
            }],
            &[OversizedTestExemption {
                file: "c.rs",
                max_lines: 100,
                reason: "",
            }],
        );
        assert!(v
            .iter()
            .any(|m| m.contains("PRODUCTION_SPAWN_ALLOWLIST 存在重复")));
        assert!(v.iter().any(|m| m.contains("缺少非空 boundary")));
        assert!(v.iter().any(|m| m.contains("ASYNC_BLOCKING_IO_ALLOWLIST")));
        assert!(v.iter().any(|m| m.contains("OVERSIZED_TEST_EXEMPTIONS")));
    }
}
