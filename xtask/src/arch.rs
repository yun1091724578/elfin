//! Executable architecture & supply-chain governance for `cordis-agent`.
//!
//! Guards enforced:
//! 1. Workspace crate tier DAG & Tier-0 (`cordis-agent-ir`) strict dependency allowlist.
//! 2. Module boundary AST guard (`syn`): `crates/provider/src/adapters/*` must never reference
//!    `crate::service` or `crate::plugin`.
//! 3. Production task/thread spawn inventory (`syn`) with liveness-pinned allowlist.
//! 4. `Cargo.lock` Windows-GNU hygiene guard (rejects `windows-sys >= 0.61`).
//! 5. `rust-toolchain.toml` exact patch pin + GitHub Actions 40-char SHA pins + explicit
//!    `permissions:` + liveness-pinned write allowlist + CI egress guard enforcement.
//!
//! Every guard is backed by negative counter-example unit tests proving it goes red.

use serde_json::Value as JsonValue;
use serde_yaml::Value as YamlValue;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use syn::visit::{self, Visit};

const WORKFLOW_WRITE_GRANTS: &[(&str, &str)] = &[];
const JOB_WRITE_GRANTS: &[(&str, &str, &str)] = &[];

/// Liveness-pinned inventory of production task/thread spawn sites under `crates/*/src/`.
///
/// Format: `(repo-relative POSIX path, exact production spawn call count)`.
/// Stage 2 will migrate `service.rs` onto `Ctx::spawn_scoped` and remove this entry;
/// liveness pinning guarantees the allowlist turns red the moment the count drops or grows.
const PRODUCTION_SPAWN_ALLOWLIST: &[(&str, usize)] = &[("crates/provider/src/service.rs", 2)];

#[derive(Debug, Clone, Copy)]
struct CrateRule {
    name: &'static str,
    tier: u8,
    /// If `Some`, ONLY these normal/build dependencies are permitted (Tier-0 exact purity).
    allowed_deps_only: Option<&'static [&'static str]>,
    forbidden_deps: &'static [&'static str],
    forbidden_tokio_features: &'static [&'static str],
}

const CRATE_RULES: &[CrateRule] = &[
    CrateRule {
        name: "cordis-agent-ir",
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
        name: "cordis-agent-provider",
        tier: 1,
        allowed_deps_only: None,
        forbidden_deps: &[
            "rust-cordis-host",
            "cordis-agent-invoker",
            "cordis-agent-engine",
            "cordis-agent-tools",
            "cordis-agent-session",
            "cordis-agent-cli",
            "cordis-agent-tui",
        ],
        forbidden_tokio_features: &["full"],
    },
];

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
    let spawn_allow: BTreeMap<String, usize> = PRODUCTION_SPAWN_ALLOWLIST
        .iter()
        .map(|(p, n)| ((*p).to_string(), *n))
        .collect();

    violations.extend(check_workspace_crate_dag(repo_root));
    violations.extend(check_adapter_boundaries(repo_root));
    violations.extend(check_production_spawns(repo_root, &spawn_allow));
    violations.extend(check_lockfile(&repo_root.join("Cargo.lock")));
    violations.extend(check_workflow_action_pins(&workflows_dir));
    violations.extend(check_workflow_permissions(
        &workflows_dir,
        &wf_allow,
        &job_allow,
    ));
    violations.extend(check_toolchain_and_ci_egress(repo_root, &workflows_dir));
    violations
}

// ============================================================================
// 1. Crate DAG & Tier-0 Purity
// ============================================================================

fn check_workspace_crate_dag(repo_root: &Path) -> Vec<String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let output = match Command::new(&cargo)
        .args(["metadata", "--no-deps", "--format-version", "1", "--locked"])
        .current_dir(repo_root)
        .output()
    {
        Ok(o) => o,
        Err(err) => return vec![format!("执行 cargo metadata 失败: {err}")],
    };
    if !output.status.success() {
        return vec![format!(
            "cargo metadata 退出失败 ({:?}): {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        )];
    }
    let metadata: JsonValue = match serde_json::from_slice(&output.stdout) {
        Ok(v) => v,
        Err(err) => return vec![format!("解析 cargo metadata JSON 失败: {err}")],
    };
    check_metadata_dag(&metadata, repo_root, CRATE_RULES)
}

fn is_under_crates_dir(manifest_path: &str, repo_root: &Path) -> bool {
    let norm_manifest = manifest_path.replace('\\', "/").to_ascii_lowercase();
    let norm_crates = repo_root
        .join("crates")
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let prefix = if norm_crates.ends_with('/') {
        norm_crates
    } else {
        format!("{norm_crates}/")
    };
    norm_manifest.starts_with(&prefix)
}

fn check_metadata_dag(metadata: &JsonValue, repo_root: &Path, rules: &[CrateRule]) -> Vec<String> {
    let mut violations = Vec::new();
    let rule_map: BTreeMap<&str, &CrateRule> = rules.iter().map(|r| (r.name, r)).collect();
    let Some(packages) = metadata.get("packages").and_then(JsonValue::as_array) else {
        return vec!["cargo metadata 缺少 packages 数组".to_string()];
    };

    let mut seen_crates: BTreeSet<String> = BTreeSet::new();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for pkg in packages {
        let (Some(name), Some(manifest_path)) = (
            pkg.get("name").and_then(JsonValue::as_str),
            pkg.get("manifest_path").and_then(JsonValue::as_str),
        ) else {
            continue;
        };
        if !is_under_crates_dir(manifest_path, repo_root) {
            continue;
        }
        seen_crates.insert(name.to_string());
        let Some(rule) = rule_map.get(name) else {
            violations.push(format!(
                "crates/* 下存在未登记分层的 workspace crate `{name}`（{manifest_path}）— 请在 xtask/src/arch.rs 的 CRATE_RULES 中登记"
            ));
            continue;
        };
        let Some(deps) = pkg.get("dependencies").and_then(JsonValue::as_array) else {
            continue;
        };
        for dep in deps {
            if dep.get("kind").and_then(JsonValue::as_str) == Some("dev") {
                continue;
            }
            let Some(dep_name) = dep.get("name").and_then(JsonValue::as_str) else {
                continue;
            };
            if let Some(allowed) = rule.allowed_deps_only {
                if !allowed.contains(&dep_name) {
                    violations.push(format!(
                        "Tier-0 纯度违规：{name} 仅允许依赖 {allowed:?}，发现未授权依赖 `{dep_name}`"
                    ));
                }
            }
            if rule.forbidden_deps.contains(&dep_name) {
                violations.push(format!("{name} (tier {}) 禁止依赖 `{dep_name}`", rule.tier));
            }
            if dep_name == "tokio" {
                if let Some(features) = dep.get("features").and_then(JsonValue::as_array) {
                    for feat in features.iter().filter_map(JsonValue::as_str) {
                        if rule.forbidden_tokio_features.contains(&feat) {
                            violations.push(format!(
                                "{name} (tier {}) 禁止开启 tokio 的 `{feat}` feature",
                                rule.tier
                            ));
                        }
                    }
                }
            }
            if let Some(target_rule) = rule_map.get(dep_name) {
                adj.entry(name.to_string())
                    .or_default()
                    .push(dep_name.to_string());
                if target_rule.tier > rule.tier {
                    violations.push(format!(
                        "逆向跨层依赖：{name} (tier {}) 不得依赖 {dep_name} (tier {})",
                        rule.tier, target_rule.tier
                    ));
                }
            }
        }
    }

    for registered in rule_map.keys() {
        if !seen_crates.contains(*registered) {
            violations.push(format!(
                "CRATE_RULES 中的 `{registered}` 在 crates/ 下不存在（请清理过期条目）"
            ));
        }
    }

    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    for node in adj.keys() {
        if !visited.contains(node) {
            detect_cycle(node, &adj, &mut visiting, &mut visited, &mut violations);
        }
    }
    violations
}

fn detect_cycle(
    node: &str,
    adj: &BTreeMap<String, Vec<String>>,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
    violations: &mut Vec<String>,
) {
    visiting.insert(node.to_string());
    if let Some(neighbors) = adj.get(node) {
        for next in neighbors {
            if visiting.contains(next) {
                violations.push(format!("检测到 workspace crate 依赖环: {node} -> {next}"));
            } else if !visited.contains(next) {
                detect_cycle(next, adj, visiting, visited, violations);
            }
        }
    }
    visiting.remove(node);
    visited.insert(node.to_string());
}

// ============================================================================
// 2. Module Boundary AST Guard (`syn`)
// ============================================================================

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn rel_posix(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Resolve a `crate::` / `super::` / `self::` path segment list relative to `module_parts`
/// (e.g. `["adapters", "openai_completions"]` or `["adapters"]` for `adapters/mod.rs`).
fn normalize_crate_path(segments: &[String], module_parts: &[String]) -> Option<Vec<String>> {
    let first = segments.first()?.as_str();
    match first {
        "crate" => Some(segments[1..].to_vec()),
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

fn flatten_use_tree(prefix: &mut Vec<String>, tree: &syn::UseTree, out: &mut Vec<Vec<String>>) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            flatten_use_tree(prefix, &p.tree, out);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            let mut full = prefix.clone();
            full.push(n.ident.to_string());
            out.push(full);
        }
        syn::UseTree::Rename(r) => {
            let mut full = prefix.clone();
            full.push(r.ident.to_string());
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

struct AdapterBoundaryVisitor<'a> {
    file_label: &'a str,
    module_parts: Vec<String>,
    forbidden_roots: &'a [&'a str],
    violations: Vec<String>,
}

impl<'a> AdapterBoundaryVisitor<'a> {
    fn check_segments(&mut self, segments: &[String]) {
        let Some(resolved) = normalize_crate_path(segments, &self.module_parts) else {
            return;
        };
        if let Some(root) = resolved.first() {
            if self.forbidden_roots.contains(&root.as_str()) {
                self.violations.push(format!(
                    "{}: adapter 层禁止引用 `crate::{}`（命中路径 `{}`）",
                    self.file_label,
                    resolved.join("::"),
                    segments.join("::")
                ));
            }
        }
    }
}

impl<'ast> Visit<'ast> for AdapterBoundaryVisitor<'_> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut paths = Vec::new();
        let mut prefix = Vec::new();
        flatten_use_tree(&mut prefix, &node.tree, &mut paths);
        for segs in paths {
            self.check_segments(&segs);
        }
        visit::visit_item_use(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let segs: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
        self.check_segments(&segs);
        visit::visit_path(self, node);
    }
}

fn check_adapter_source(source: &str, file_label: &str, module_parts: Vec<String>) -> Vec<String> {
    let ast = match syn::parse_file(source) {
        Ok(f) => f,
        Err(err) => return vec![format!("{file_label}: syn AST 解析失败: {err}")],
    };
    let mut visitor = AdapterBoundaryVisitor {
        file_label,
        module_parts,
        forbidden_roots: &["service", "plugin"],
        violations: Vec::new(),
    };
    visitor.visit_file(&ast);
    visitor.violations
}

fn module_parts_for_src_file(src_root: &Path, file: &Path) -> Vec<String> {
    let rel = file.strip_prefix(src_root).unwrap_or(file);
    let mut parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if let Some(last) = parts.last_mut() {
        if let Some(stem) = last.strip_suffix(".rs") {
            if stem == "mod" || stem == "lib" || stem == "main" {
                parts.pop();
            } else {
                *last = stem.to_string();
            }
        }
    }
    parts
}

fn check_adapter_boundaries(repo_root: &Path) -> Vec<String> {
    let src_root = repo_root.join("crates").join("provider").join("src");
    let adapters_dir = src_root.join("adapters");
    let mut files = Vec::new();
    collect_rs_files(&adapters_dir, &mut files);
    if files.is_empty() {
        return vec![format!(
            "未在 {} 下发现 adapter 源文件（fail closed）",
            adapters_dir.display()
        )];
    }
    let mut violations = Vec::new();
    for file in files {
        let label = rel_posix(&file, repo_root);
        let source = match std::fs::read_to_string(&file) {
            Ok(s) => s,
            Err(err) => {
                violations.push(format!("{label}: 读取失败: {err}"));
                continue;
            }
        };
        let parts = module_parts_for_src_file(&src_root, &file);
        violations.extend(check_adapter_source(&source, &label, parts));
    }
    violations
}

// ============================================================================
// 3. Production Task / Thread Spawn Inventory (`syn` AST + Liveness Pinning)
// ============================================================================

/// Returns `true` iff `attrs` contains a `#[cfg(...)]` predicate that is ONLY active under
/// `cfg(test)` (e.g. `#[cfg(test)]` or `#[cfg(all(test, unix))]`). Notably returns `false`
/// for `#[cfg(not(test))]` and `#[cfg(any(test, feature = "x"))]` so production code is never skipped.
fn has_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if !attr.path().is_ident("cfg") {
            return false;
        }
        let mut is_test_only = false;
        let _ = attr.parse_nested_meta(|meta| {
            is_test_only = eval_cfg_test_only(&meta);
            Ok(())
        });
        is_test_only
    })
}

fn eval_cfg_test_only(meta: &syn::meta::ParseNestedMeta<'_>) -> bool {
    if meta.path.is_ident("test") {
        return true;
    }
    if meta.path.is_ident("all") {
        let mut any_test = false;
        let _ = meta.parse_nested_meta(|nested| {
            if eval_cfg_test_only(&nested) {
                any_test = true;
            }
            Ok(())
        });
        return any_test;
    }
    if meta.path.is_ident("any") {
        let mut count = 0usize;
        let mut all_test = true;
        let _ = meta.parse_nested_meta(|nested| {
            count += 1;
            if !eval_cfg_test_only(&nested) {
                all_test = false;
            }
            Ok(())
        });
        return count > 0 && all_test;
    }
    // `not(...)`, `feature = "..."`, etc. are not test-only.
    false
}

const SPAWN_FN_NAMES: &[&str] = &["spawn", "spawn_blocking", "spawn_local", "spawn_pinned"];
const SPAWN_METHOD_NAMES: &[&str] = &["spawn", "spawn_blocking", "spawn_local", "spawn_on"];

struct SpawnInventoryVisitor {
    imported_spawn_idents: BTreeSet<String>,
    spawns: Vec<String>,
}

impl SpawnInventoryVisitor {
    fn new() -> Self {
        Self {
            imported_spawn_idents: BTreeSet::new(),
            spawns: Vec::new(),
        }
    }

    fn record_use_tree(&mut self, prefix: &mut Vec<String>, tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.record_use_tree(prefix, &p.tree);
                prefix.pop();
            }
            syn::UseTree::Name(n) => {
                let name = n.ident.to_string();
                if is_spawn_import(prefix, &name) {
                    self.imported_spawn_idents.insert(name);
                }
            }
            syn::UseTree::Rename(r) => {
                let orig = r.ident.to_string();
                if is_spawn_import(prefix, &orig) {
                    self.imported_spawn_idents.insert(r.rename.to_string());
                }
            }
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    self.record_use_tree(prefix, item);
                }
            }
            syn::UseTree::Glob(_) => {
                if prefix
                    .iter()
                    .any(|s| s == "tokio" || s == "task" || s == "thread")
                {
                    for name in SPAWN_FN_NAMES {
                        self.imported_spawn_idents.insert((*name).to_string());
                    }
                }
            }
        }
    }
}

fn is_spawn_import(prefix: &[String], leaf: &str) -> bool {
    SPAWN_FN_NAMES.contains(&leaf)
        && prefix
            .iter()
            .any(|s| s == "tokio" || s == "task" || s == "thread")
}

impl<'ast> Visit<'ast> for SpawnInventoryVisitor {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_impl_item_fn(self, node);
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
        let mut prefix = Vec::new();
        self.record_use_tree(&mut prefix, &node.tree);
        visit::visit_item_use(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(expr_path) = &*node.func {
            let segs: Vec<String> = expr_path
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            if let Some(last) = segs.last() {
                let is_qualified_spawn = segs.len() > 1
                    && SPAWN_FN_NAMES.contains(&last.as_str())
                    && segs
                        .iter()
                        .any(|s| s == "tokio" || s == "task" || s == "thread");
                let is_imported_spawn =
                    segs.len() == 1 && self.imported_spawn_idents.contains(last);
                if is_qualified_spawn || is_imported_spawn {
                    self.spawns.push(format!("{}()", segs.join("::")));
                }
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        if SPAWN_METHOD_NAMES.contains(&method.as_str()) {
            self.spawns.push(format!(".{method}()"));
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn count_production_spawns_in_source(
    source: &str,
    file_label: &str,
) -> Result<Vec<String>, String> {
    let ast =
        syn::parse_file(source).map_err(|err| format!("{file_label}: syn AST 解析失败: {err}"))?;
    let mut visitor = SpawnInventoryVisitor::new();
    visitor.visit_file(&ast);
    Ok(visitor.spawns)
}

fn check_production_spawns(repo_root: &Path, allowlist: &BTreeMap<String, usize>) -> Vec<String> {
    let crates_dir = repo_root.join("crates");
    let Ok(crate_entries) = std::fs::read_dir(&crates_dir) else {
        return vec![format!("未找到 crates 目录: {}", crates_dir.display())];
    };
    let mut src_files = Vec::new();
    for entry in crate_entries.flatten() {
        let src_dir = entry.path().join("src");
        if src_dir.is_dir() {
            collect_rs_files(&src_dir, &mut src_files);
        }
    }
    src_files.sort();
    if src_files.is_empty() {
        return vec!["crates/*/src 下未找到任何 .rs 文件（fail closed）".to_string()];
    }

    let mut violations = Vec::new();
    let mut observed: BTreeMap<String, usize> = BTreeMap::new();

    for file in src_files {
        let label = rel_posix(&file, repo_root);
        let source = match std::fs::read_to_string(&file) {
            Ok(s) => s,
            Err(err) => {
                violations.push(format!("{label}: 读取失败: {err}"));
                continue;
            }
        };
        match count_production_spawns_in_source(&source, &label) {
            Ok(spawns) => {
                if !spawns.is_empty() {
                    observed.insert(label.clone(), spawns.len());
                    match allowlist.get(&label) {
                        None => violations.push(format!(
                            "{label}: 未登记的生产任务 spawn（共 {} 处: {}）— 请收敛到受管生命周期或显式登记白名单",
                            spawns.len(),
                            spawns.join(", ")
                        )),
                        Some(&expected) if spawns.len() != expected => violations.push(format!(
                            "{label}: 生产任务 spawn 数量与白名单不一致（期望 {expected}，实际 {}）— 请同步更新或收紧白名单",
                            spawns.len()
                        )),
                        Some(_) => {}
                    }
                }
            }
            Err(err) => violations.push(err),
        }
    }

    for (allowed_file, expected) in allowlist {
        if !observed.contains_key(allowed_file) {
            violations.push(format!(
                "白名单中的 spawn 条目已过期：{allowed_file}（期望 {expected} 处，实际 0 处）— 请立即删除该豁免"
            ));
        }
    }
    violations
}

// ============================================================================
// 4. Cargo.lock Hygiene Guard (`windows-sys < 0.61`)
// ============================================================================

pub fn check_lockfile(lock_path: &Path) -> Vec<String> {
    let text = match std::fs::read_to_string(lock_path) {
        Ok(t) => t,
        Err(err) => {
            return vec![format!(
                "缺少或无法读取 Cargo.lock（{}）: {err}",
                lock_path.display()
            )];
        }
    };
    check_lockfile_str(&text)
}

fn check_lockfile_str(text: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let mut in_package = false;
    let mut cur_name: Option<String> = None;
    let mut cur_version: Option<String> = None;
    let mut package_count = 0usize;

    let mut flush = |name: &mut Option<String>, version: &mut Option<String>| {
        if let (Some(n), Some(v)) = (name.take(), version.take()) {
            package_count += 1;
            if n == "windows-sys" && is_forbidden_windows_sys_version(&v) {
                violations.push(format!(
                    "Cargo.lock 禁止引入 `windows-sys {v}`（0.61+ 的 raw-dylib 会破坏 Windows GNU 自包含链接）；请保持 reqwest/tokio/mio 锁在 windows-sys <= 0.59"
                ));
            }
        } else {
            *name = None;
            *version = None;
        }
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            flush(&mut cur_name, &mut cur_version);
            in_package = true;
            continue;
        }
        if line.starts_with('[') {
            flush(&mut cur_name, &mut cur_version);
            in_package = false;
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            match key {
                "name" => cur_name = Some(val.to_string()),
                "version" => cur_version = Some(val.to_string()),
                _ => {}
            }
        }
    }
    flush(&mut cur_name, &mut cur_version);

    if package_count == 0 {
        violations.push("Cargo.lock 未解析到任何 [[package]] 条目（fail closed）".to_string());
    }
    violations
}

fn is_forbidden_windows_sys_version(version: &str) -> bool {
    let mut parts = version.split('.');
    let Some(major) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
        return false;
    };
    let Some(minor) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
        return false;
    };
    (major == 0 && minor >= 61) || major >= 1
}

// ============================================================================
// 5. GitHub Actions SHA Pin, Permissions & Toolchain / CI Egress Sync
// ============================================================================

fn workflow_files(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|path| {
            path.is_file()
                && matches!(
                    path.extension().and_then(|ext| ext.to_str()),
                    Some("yml" | "yaml")
                )
        })
        .collect();
    files.sort();
    files
}

fn parsed_uses(doc: &YamlValue) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![doc];
    while let Some(node) = stack.pop() {
        match node {
            YamlValue::Mapping(map) => {
                for (key, value) in map {
                    if key.as_str() == Some("uses") {
                        if let Some(s) = value.as_str() {
                            found.push(s.to_string());
                        }
                    }
                    stack.push(value);
                }
            }
            YamlValue::Sequence(seq) => {
                for item in seq {
                    stack.push(item);
                }
            }
            _ => {}
        }
    }
    found
}

fn scanned_uses(text: &str) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let after_dash = if let Some(rest) = trimmed.strip_prefix('-') {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                rest.trim_start()
            } else {
                continue;
            }
        } else {
            trimmed
        };
        let Some(rest) = after_dash.strip_prefix("uses") else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(rhs) = rest.strip_prefix(':') else {
            continue;
        };
        let rhs = rhs.trim();
        if rhs.is_empty() {
            continue;
        }
        let (raw_ref, comment) = match rhs.split_once('#') {
            Some((r, c)) => (r.trim(), c.trim()),
            None => (rhs, ""),
        };
        let cleaned_ref = raw_ref
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| {
                raw_ref
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
            })
            .unwrap_or(raw_ref);
        out.push((idx + 1, cleaned_ref.to_string(), comment.to_string()));
    }
    out
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_sha_pinned(action_ref: &str) -> bool {
    let Some((repo, sha)) = action_ref.split_once('@') else {
        return false;
    };
    !repo.is_empty()
        && !repo.contains(char::is_whitespace)
        && !repo.contains('@')
        && is_lower_hex(sha, 40)
}

fn is_digest_pinned(action_ref: &str) -> bool {
    let Some(rest) = action_ref.strip_prefix("docker://") else {
        return false;
    };
    let Some((image, digest)) = rest.split_once("@sha256:") else {
        return false;
    };
    !image.is_empty() && !image.contains(char::is_whitespace) && is_lower_hex(digest, 64)
}

fn is_version_comment(comment: &str) -> bool {
    let s = comment.strip_prefix('v').unwrap_or(comment);
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_digit() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

fn check_workflow_file_pins(path: &Path) -> Vec<String> {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(err) => return vec![format!("{name}: 读取失败: {err}")],
    };
    let doc: YamlValue = match serde_yaml::from_str(&text) {
        Ok(d) => d,
        Err(err) => return vec![format!("{name}: YAML 解析失败: {err}")],
    };
    let scanned = scanned_uses(&text);
    let mut parsed = parsed_uses(&doc);
    parsed.sort();
    let mut scanned_refs: Vec<String> = scanned.iter().map(|(_, r, _)| r.clone()).collect();
    scanned_refs.sort();

    let mut problems = Vec::new();
    if scanned_refs != parsed {
        problems.push(format!(
            "{name}: 行扫描无法覆盖解析器看到的全部 `uses:` 键（scanned={scanned_refs:?}, parsed={parsed:?}）— fail closed"
        ));
    }

    for (line_no, action_ref, comment) in scanned {
        if action_ref.starts_with("./") {
            continue;
        }
        let where_ref = format!("{name}:{line_no}");
        if action_ref.starts_with("docker://") {
            if !is_digest_pinned(&action_ref) {
                problems.push(format!(
                    "{where_ref}: {action_ref} 未钉死到镜像摘要（`@sha256:<64 hex>`）"
                ));
                continue;
            }
        } else if !is_sha_pinned(&action_ref) {
            problems.push(format!(
                "{where_ref}: {action_ref} 未钉死到完整 40 位 commit SHA"
            ));
            continue;
        }
        if !is_version_comment(&comment) {
            let shown = if comment.is_empty() {
                "(none)"
            } else {
                &comment
            };
            problems.push(format!(
                "{where_ref}: {action_ref} 缺少规范的尾注 `# <version>`（实际: {shown}）"
            ));
        }
    }
    problems
}

fn check_workflow_action_pins(directory: &Path) -> Vec<String> {
    let workflows = workflow_files(directory);
    if workflows.is_empty() {
        return vec![format!(
            "未在 {} 下发现任何 workflow 文件",
            directory.display()
        )];
    }
    let mut total_uses = 0usize;
    let mut problems = Vec::new();
    for path in &workflows {
        if let Ok(text) = std::fs::read_to_string(path) {
            total_uses += scanned_uses(&text).len();
        }
        problems.extend(check_workflow_file_pins(path));
    }
    if total_uses == 0 && problems.is_empty() {
        problems.push(format!(
            "{} 下的 workflow 未匹配到任何 `uses:` 步骤（扫描器可能失效）",
            directory.display()
        ));
    }
    problems
}

fn permission_write_scopes(
    value: &YamlValue,
    where_label: &str,
) -> (BTreeSet<String>, Vec<String>) {
    let mut writes = BTreeSet::new();
    let mut problems = Vec::new();
    let Some(map) = value.as_mapping() else {
        problems.push(format!(
            "{where_label}: permissions 必须是显式 scope 映射（禁止 read-all / write-all 简写）"
        ));
        return (writes, problems);
    };
    for (k, v) in map {
        let Some(scope) = k.as_str() else {
            problems.push(format!("{where_label}: permission scope 键必须是字符串"));
            continue;
        };
        let Some(level) = v.as_str() else {
            problems.push(format!(
                "{where_label}: permission `{scope}` 的值必须是 none/read/write"
            ));
            continue;
        };
        match level {
            "none" | "read" => {}
            "write" => {
                writes.insert(scope.to_string());
            }
            other => problems.push(format!(
                "{where_label}: permission `{scope}` 的值必须为 none/read/write，实际 `{other}`"
            )),
        }
    }
    (writes, problems)
}

fn check_workflow_permissions(
    directory: &Path,
    allowed_workflow_writes: &BTreeSet<(String, String)>,
    allowed_job_writes: &BTreeSet<(String, String, String)>,
) -> Vec<String> {
    let workflows = workflow_files(directory);
    if workflows.is_empty() {
        return vec![format!(
            "未在 {} 下发现任何 workflow 文件",
            directory.display()
        )];
    }
    let mut problems = Vec::new();
    let mut workflow_grants: BTreeSet<(String, String)> = BTreeSet::new();
    let mut job_grants: BTreeSet<(String, String, String)> = BTreeSet::new();

    for path in workflows {
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(err) => {
                problems.push(format!("{name}: 读取失败: {err}"));
                continue;
            }
        };
        let doc: YamlValue = match serde_yaml::from_str(&text) {
            Ok(d) => d,
            Err(err) => {
                problems.push(format!("{name}: YAML 解析失败: {err}"));
                continue;
            }
        };
        let Some(root) = doc.as_mapping() else {
            problems.push(format!("{name}: workflow 顶层必须是 YAML 映射"));
            continue;
        };
        match root.get(YamlValue::String("permissions".to_string())) {
            None => problems.push(format!("{name}: 必须在 workflow 顶层显式声明 permissions")),
            Some(perms) => {
                let (writes, p) = permission_write_scopes(perms, &name);
                problems.extend(p);
                for scope in writes {
                    workflow_grants.insert((name.clone(), scope));
                }
            }
        }
        let Some(jobs) = root
            .get(YamlValue::String("jobs".to_string()))
            .and_then(YamlValue::as_mapping)
        else {
            problems.push(format!("{name}: 缺少或非法 jobs 映射"));
            continue;
        };
        for (job_key, job_val) in jobs {
            let (Some(job_name), Some(job_map)) = (job_key.as_str(), job_val.as_mapping()) else {
                problems.push(format!("{name}: 非法 job 定义"));
                continue;
            };
            if let Some(job_perms) = job_map.get(YamlValue::String("permissions".to_string())) {
                let (writes, p) = permission_write_scopes(job_perms, &format!("{name}:{job_name}"));
                problems.extend(p);
                for scope in writes {
                    job_grants.insert((name.clone(), job_name.to_string(), scope));
                }
            }
        }
    }

    for (wf, scope) in workflow_grants.difference(allowed_workflow_writes) {
        problems.push(format!("未入白名单的 workflow 写权限: {wf}:{scope}"));
    }
    for (wf, scope) in allowed_workflow_writes.difference(&workflow_grants) {
        problems.push(format!(
            "白名单中的 workflow 写权限已过期（workflow 中已不存在）: {wf}:{scope}"
        ));
    }
    for (wf, job, scope) in job_grants.difference(allowed_job_writes) {
        problems.push(format!("未入白名单的 job 写权限: {wf}:{job}:{scope}"));
    }
    for (wf, job, scope) in allowed_job_writes.difference(&job_grants) {
        problems.push(format!(
            "白名单中的 job 写权限已过期（workflow 中已不存在）: {wf}:{job}:{scope}"
        ));
    }
    problems
}

fn is_exact_semver_patch(version: &str) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn parse_toml_string_field(text: &str, section: &str, key: &str) -> Result<Option<String>, String> {
    let mut in_section = false;
    let mut found: Option<String> = None;
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line[1..line.len() - 1].trim() == section;
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == key {
                let v = v.trim();
                let unquoted = v
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                    .ok_or_else(|| {
                        format!("第 {} 行 `{key}` 必须是引号字符串，实际 `{v}`", idx + 1)
                    })?;
                if found.replace(unquoted.to_string()).is_some() {
                    return Err(format!("`[{section}].{key}` 重复声明"));
                }
            }
        }
    }
    Ok(found)
}

fn check_toolchain_and_ci_egress(repo_root: &Path, workflows_dir: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let toolchain_path = repo_root.join("rust-toolchain.toml");
    let toolchain_text = match std::fs::read_to_string(&toolchain_path) {
        Ok(t) => t,
        Err(err) => {
            return vec![format!(
                "缺少或无法读取 rust-toolchain.toml（{}）: {err}",
                toolchain_path.display()
            )];
        }
    };
    let pinned_channel = match parse_toml_string_field(&toolchain_text, "toolchain", "channel") {
        Ok(Some(ch)) if is_exact_semver_patch(&ch) => ch,
        Ok(Some(ch)) => {
            return vec![format!(
                "rust-toolchain.toml 的 channel 必须精确到三段补丁号（如 1.98.1），实际 `{ch}`"
            )];
        }
        Ok(None) => return vec!["rust-toolchain.toml 缺少 [toolchain].channel 字段".to_string()],
        Err(err) => return vec![format!("rust-toolchain.toml 解析失败: {err}")],
    };

    let mut saw_ci_egress_guard = false;
    for path in workflow_files(workflows_dir) {
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for (line_no, action_ref, comment) in scanned_uses(&text) {
            if action_ref.starts_with("dtolnay/rust-toolchain@") && comment != pinned_channel {
                problems.push(format!(
                    "{name}:{line_no}: dtolnay/rust-toolchain 尾注 `{comment}` 必须与 rust-toolchain.toml (`{pinned_channel}`) 一致"
                ));
            }
        }
        if name == "ci.yml" {
            if let Ok(doc) = serde_yaml::from_str::<YamlValue>(&text) {
                let test_egress = doc
                    .as_mapping()
                    .and_then(|m| m.get(YamlValue::String("jobs".to_string())))
                    .and_then(YamlValue::as_mapping)
                    .and_then(|j| j.get(YamlValue::String("test".to_string())))
                    .and_then(YamlValue::as_mapping)
                    .and_then(|t| t.get(YamlValue::String("env".to_string())))
                    .and_then(YamlValue::as_mapping)
                    .and_then(|e| {
                        e.get(YamlValue::String(
                            "CORDIS_TEST_BLOCK_EXTERNAL_EGRESS".to_string(),
                        ))
                    })
                    .and_then(YamlValue::as_str);
                if test_egress == Some("1") {
                    saw_ci_egress_guard = true;
                }
            }
        }
    }
    if !saw_ci_egress_guard {
        problems.push(
            "ci.yml 的 `test` job 必须设置 `env.CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'` 以阻断测试期意外外网出站".to_string(),
        );
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "cordis-agent-arch-test-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn real_repo_passes_all_arch_guards() {
        let root = crate::workspace_root();
        let violations = check_repo(&root);
        assert!(
            violations.is_empty(),
            "真实仓库 arch 守卫失败:\n{}",
            violations.join("\n")
        );
    }

    #[test]
    fn crate_dag_guard_rejects_tier0_pollution_upward_edges_and_unregistered_crate() {
        let root = PathBuf::from("/repo");
        let bad_metadata = json!({
            "packages": [
                {
                    "name": "cordis-agent-ir",
                    "manifest_path": "/repo/crates/agent-ir/Cargo.toml",
                    "dependencies": [
                        { "name": "serde", "kind": null, "features": [] },
                        { "name": "tokio", "kind": null, "features": [] },
                        { "name": "reqwest", "kind": null, "features": [] },
                        { "name": "cordis-agent-provider", "kind": null, "features": [] }
                    ]
                },
                {
                    "name": "cordis-agent-provider",
                    "manifest_path": "/repo/crates/provider/Cargo.toml",
                    "dependencies": [
                        { "name": "cordis-agent-ir", "kind": null, "features": [] },
                        { "name": "rust-cordis-host", "kind": null, "features": [] },
                        { "name": "tokio", "kind": null, "features": ["full"] }
                    ]
                },
                {
                    "name": "cordis-agent-rogue",
                    "manifest_path": "/repo/crates/rogue/Cargo.toml",
                    "dependencies": []
                }
            ]
        });

        let violations = check_metadata_dag(&bad_metadata, &root, CRATE_RULES);
        assert!(
            violations
                .iter()
                .any(|v| v.contains("Tier-0 纯度违规") && v.contains("tokio")),
            "{violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|v| v.contains("Tier-0 纯度违规") && v.contains("reqwest")),
            "{violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|v| v.contains("逆向跨层依赖") && v.contains("cordis-agent-provider")),
            "{violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|v| v.contains("cordis-agent-provider") && v.contains("rust-cordis-host")),
            "{violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|v| v.contains("cordis-agent-provider") && v.contains("full")),
            "{violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|v| v.contains("未登记分层") && v.contains("cordis-agent-rogue")),
            "{violations:?}"
        );
    }

    #[test]
    fn adapter_boundary_ast_guard_catches_use_groups_super_paths_and_inline_paths() {
        let parts = || vec!["adapters".to_string(), "openai_completions".to_string()];

        for bad_src in [
            "use crate::service::ProviderService;",
            "use crate::{types::Model, plugin::ProviderPlugin};",
            "use super::super::service::PROVIDER_SERVICE_KEY;",
            "fn f() -> &'static str { crate::service::PROVIDER_SERVICE_KEY }",
            "fn g(_: crate::plugin::ProviderPlugin) {}",
        ] {
            let violations = check_adapter_source(bad_src, "adapter.rs", parts());
            assert!(
                !violations.is_empty(),
                "expected violation for `{bad_src}`, got none"
            );
        }

        let good_src = r#"
            use crate::adapters::ApiAdapter;
            use crate::error::ProviderError;
            use crate::types::Model;
            use super::BuiltRequest;
            fn ok(_: &Model) -> Option<BuiltRequest> { None }
        "#;
        assert!(
            check_adapter_source(good_src, "adapter.rs", parts()).is_empty(),
            "valid adapter imports must pass"
        );
    }

    #[test]
    fn spawn_inventory_ast_guard_catches_unregistered_spawns_skips_cfg_test_and_enforces_liveness()
    {
        let bad_cases = [
            "fn f() { tokio::spawn(async {}); }",
            "fn f() { tokio::task::spawn_blocking(|| {}); }",
            "fn f() { std::thread::spawn(|| {}); }",
            "use tokio::spawn as launch; fn f() { launch(async {}); }",
            "fn f(h: Handle) { h.spawn(async {}); }",
            "#[cfg(not(test))] fn f() { tokio::spawn(async {}); }",
        ];
        for src in bad_cases {
            let spawns = count_production_spawns_in_source(src, "probe.rs").unwrap();
            assert!(!spawns.is_empty(), "expected spawn detection for `{src}`");
        }

        let test_only = r#"
            #[cfg(test)]
            mod tests {
                fn t() {
                    tokio::spawn(async {});
                    std::thread::spawn(|| {});
                }
            }
            #[cfg(all(test, unix))]
            fn t2() { tokio::spawn(async {}); }
        "#;
        assert!(
            count_production_spawns_in_source(test_only, "probe.rs")
                .unwrap()
                .is_empty(),
            "#[cfg(test)] spawns must be skipped"
        );

        // Liveness check on a temp workspace with stale allowlist entry.
        let tmp = TempDir::new("spawn-liveness");
        let src_dir = tmp.path.join("crates").join("demo").join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::write(src_dir.join("lib.rs"), "pub fn pure() -> usize { 1 }\n").unwrap();
        let allow = BTreeMap::from([("crates/demo/src/lib.rs".to_string(), 1)]);
        let violations = check_production_spawns(&tmp.path, &allow);
        assert!(
            violations.iter().any(|v| v.contains("已过期")),
            "{violations:?}"
        );
    }

    #[test]
    fn lockfile_guard_rejects_windows_sys_0_61_and_empty_lockfile() {
        let bad_lock = r#"
[[package]]
name = "windows-sys"
version = "0.61.2"
"#;
        let v = check_lockfile_str(bad_lock);
        assert!(v.iter().any(|m| m.contains("windows-sys 0.61.2")), "{v:?}");

        let empty_v = check_lockfile_str("# empty");
        assert!(
            empty_v.iter().any(|m| m.contains("fail closed")),
            "{empty_v:?}"
        );

        let ok_lock = r#"
[[package]]
name = "windows-sys"
version = "0.59.0"
"#;
        assert!(check_lockfile_str(ok_lock).is_empty());
    }

    #[test]
    fn workflow_pin_permissions_and_toolchain_guards_catch_violations_and_stale_allowlist() {
        let tmp = TempDir::new("wf-guard");
        let wf_dir = tmp.path.join(".github").join("workflows");
        std::fs::create_dir_all(&wf_dir).unwrap();
        std::fs::write(
            tmp.path.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"stable\"\n",
        )
        .unwrap();
        std::fs::write(
            wf_dir.join("ci.yml"),
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - {uses: owner/flow@11d5960a326750d5838078e36cf38b85af677262}\n",
        )
        .unwrap();

        let pin_v = check_workflow_action_pins(&wf_dir);
        assert!(
            pin_v.iter().any(|p| p.contains("未钉死到完整 40 位")),
            "{pin_v:?}"
        );
        assert!(pin_v.iter().any(|p| p.contains("fail closed")), "{pin_v:?}");

        let perm_v = check_workflow_permissions(&wf_dir, &BTreeSet::new(), &BTreeSet::new());
        assert!(
            perm_v.iter().any(|p| p.contains("显式声明 permissions")),
            "{perm_v:?}"
        );

        let tc_v = check_toolchain_and_ci_egress(&tmp.path, &wf_dir);
        assert!(tc_v.iter().any(|p| p.contains("三段补丁号")), "{tc_v:?}");

        // Stale write-permission allowlist must fail.
        let tmp2 = TempDir::new("wf-stale");
        let wf_dir2 = tmp2.path.join(".github").join("workflows");
        std::fs::create_dir_all(&wf_dir2).unwrap();
        std::fs::write(
            wf_dir2.join("ci.yml"),
            "permissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0\n",
        )
        .unwrap();
        let stale_wf = BTreeSet::from([("ci.yml".to_string(), "contents".to_string())]);
        let stale_v = check_workflow_permissions(&wf_dir2, &stale_wf, &BTreeSet::new());
        assert!(stale_v.iter().any(|p| p.contains("已过期")), "{stale_v:?}");

        // Missing CORDIS_TEST_BLOCK_EXTERNAL_EGRESS in ci.yml must fail.
        std::fs::write(
            tmp2.path.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.98.1\"\n",
        )
        .unwrap();
        let egress_v = check_toolchain_and_ci_egress(&tmp2.path, &wf_dir2);
        assert!(
            egress_v
                .iter()
                .any(|p| p.contains("CORDIS_TEST_BLOCK_EXTERNAL_EGRESS")),
            "{egress_v:?}"
        );
    }
}
