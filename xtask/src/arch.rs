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

#[derive(Debug, Clone, Copy)]
struct SpawnAllowEntry {
    file: &'static str,
    enclosing_fn: &'static str,
    call_kind: &'static str,
    count: usize,
    boundary: &'static str,
}

/// Liveness-pinned call-site inventory of production task/thread spawns under `crates/*/src/`.
///
/// Keyed by `(file, enclosing_symbol, call_kind)` rather than file totals, so replacing an
/// allowlisted spawn with an unregistered one elsewhere in the same file always fails CI.
/// Empty since Stage 2: all production background tasks run via fiber-scoped `Ctx::spawn_scoped`.
const PRODUCTION_SPAWN_ALLOWLIST: &[SpawnAllowEntry] = &[];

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
        let mut tokio_dep_keys: BTreeSet<String> = BTreeSet::from(["tokio".to_string()]);
        if let Some(deps) = pkg.get("dependencies").and_then(JsonValue::as_array) {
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
                    if let Some(rename) = dep.get("rename").and_then(JsonValue::as_str) {
                        tokio_dep_keys.insert(rename.to_string());
                    }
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

        // 检查 Cargo `[features]` 转发（如 `feat = ["tokio/full"]`、`["tokio?/full"]` 或重命名别名转发）。
        if let Some(pkg_features) = pkg.get("features").and_then(JsonValue::as_object) {
            for (feat_name, entries) in pkg_features {
                let Some(list) = entries.as_array() else {
                    continue;
                };
                for entry in list.iter().filter_map(JsonValue::as_str) {
                    if let Some((raw_dep, forwarded_feat)) = entry.split_once('/') {
                        let dep_key = raw_dep.strip_suffix('?').unwrap_or(raw_dep);
                        if tokio_dep_keys.contains(dep_key)
                            && rule.forbidden_tokio_features.contains(&forwarded_feat)
                        {
                            violations.push(format!(
                                "{name} (tier {}) 的 Cargo feature `{feat_name}` 转发开启了禁止的 tokio feature `{forwarded_feat}`（`{entry}`）",
                                rule.tier
                            ));
                        }
                    }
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

/// Resolve a `crate::` / `<crate_alias>::` / `super::` / `self::` path segment list relative to
/// `module_parts` (e.g. `["adapters", "openai_completions"]` or `["adapters"]` for `adapters/mod.rs`).
fn normalize_crate_path(
    segments: &[String],
    module_parts: &[String],
    crate_root_aliases: &BTreeSet<String>,
) -> Option<Vec<String>> {
    let first = segments.first()?.as_str();
    if first == "crate" || crate_root_aliases.contains(first) {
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

/// Extract every symbol exported at crate root in `lib.rs` via `pub use` whose path starts
/// with one of `restricted_roots` (e.g. `pub use service::{ProviderService, PROVIDER_SERVICE_KEY}`
/// or `pub use service as svc;`). Fails closed if `lib.rs` glob-reexports a restricted root
/// (`pub use service::*;`) or crate root (`pub use crate::*;`).
fn collect_restricted_root_reexports(
    lib_source: &str,
    restricted_roots: &[&str],
) -> Result<BTreeSet<String>, String> {
    let ast =
        syn::parse_file(lib_source).map_err(|err| format!("lib.rs syn AST 解析失败: {err}"))?;
    let mut reexports = BTreeSet::new();

    fn prefix_trimmed(p: &[String]) -> &[String] {
        match p.first().map(String::as_str) {
            Some("crate") | Some("self") => &p[1..],
            _ => p,
        }
    }

    fn walk_reexport(
        prefix: &mut Vec<String>,
        tree: &syn::UseTree,
        restricted: &[&str],
        out: &mut BTreeSet<String>,
    ) -> Result<(), String> {
        let trimmed = prefix_trimmed(prefix);
        let root_is_restricted = trimmed
            .first()
            .is_some_and(|first| restricted.contains(&first.as_str()));
        let prefix_is_crate_root = trimmed.is_empty();
        match tree {
            syn::UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                walk_reexport(prefix, &p.tree, restricted, out)?;
                prefix.pop();
            }
            syn::UseTree::Name(n) => {
                let name = n.ident.to_string();
                if root_is_restricted
                    || (prefix_is_crate_root && restricted.contains(&name.as_str()))
                {
                    out.insert(name);
                }
            }
            syn::UseTree::Rename(r) => {
                let orig = r.ident.to_string();
                if root_is_restricted
                    || (prefix_is_crate_root && restricted.contains(&orig.as_str()))
                {
                    out.insert(r.rename.to_string());
                }
            }
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    walk_reexport(prefix, item, restricted, out)?;
                }
            }
            syn::UseTree::Glob(_) => {
                if root_is_restricted || prefix_is_crate_root {
                    return Err(format!(
                        "lib.rs 禁止对受限模块或 crate 根使用通配重导出 `pub use {}::*`（fail closed）",
                        prefix.join("::")
                    ));
                }
            }
        }
        Ok(())
    }

    for item in &ast.items {
        if let syn::Item::Use(item_use) = item {
            if !matches!(item_use.vis, syn::Visibility::Inherited) {
                let mut prefix = Vec::new();
                walk_reexport(
                    &mut prefix,
                    &item_use.tree,
                    restricted_roots,
                    &mut reexports,
                )?;
            }
        }
    }
    Ok(reexports)
}

struct ExternCrateAliasCollector<'a> {
    crate_ident: &'a str,
    aliases: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for ExternCrateAliasCollector<'_> {
    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        let orig = node.ident.to_string();
        if orig == "self" || orig == self.crate_ident {
            let alias = node
                .rename
                .as_ref()
                .map(|(_, id)| id.to_string())
                .unwrap_or(orig);
            self.aliases.insert(alias);
        }
        visit::visit_item_extern_crate(self, node);
    }
}

fn parse_path_segment_ident(input: syn::parse::ParseStream<'_>) -> Option<String> {
    if input.peek(syn::Token![crate]) {
        let _: syn::Token![crate] = input.parse().ok()?;
        Some("crate".to_string())
    } else if input.peek(syn::Token![self]) {
        let _: syn::Token![self] = input.parse().ok()?;
        Some("self".to_string())
    } else if input.peek(syn::Token![super]) {
        let _: syn::Token![super] = input.parse().ok()?;
        Some("super".to_string())
    } else if input.peek(syn::Ident) {
        let id: syn::Ident = input.parse().ok()?;
        Some(id.to_string())
    } else {
        None
    }
}

struct AdapterBoundaryVisitor<'a> {
    file_label: &'a str,
    module_parts: Vec<String>,
    crate_root_aliases: BTreeSet<String>,
    forbidden_roots: &'a [&'a str],
    forbidden_root_reexports: &'a BTreeSet<String>,
    violations: Vec<String>,
}

impl<'a> AdapterBoundaryVisitor<'a> {
    fn check_segments(&mut self, segments: &[String], is_glob: bool) {
        let Some(resolved) =
            normalize_crate_path(segments, &self.module_parts, &self.crate_root_aliases)
        else {
            return;
        };
        if resolved.is_empty() && is_glob {
            self.violations.push(format!(
                "{}: adapter 层禁止对 crate 根使用通配导入（`{}::*` 会引入受限重导出）",
                self.file_label,
                segments.join("::")
            ));
            return;
        }
        if let Some(root) = resolved.first() {
            if self.forbidden_roots.contains(&root.as_str()) {
                self.violations.push(format!(
                    "{}: adapter 层禁止引用 `crate::{}`（命中路径 `{}`）",
                    self.file_label,
                    resolved.join("::"),
                    segments.join("::")
                ));
            } else if self.forbidden_root_reexports.contains(root.as_str()) {
                self.violations.push(format!(
                    "{}: adapter 层禁止通过 crate 根重导出引用受限符号 `crate::{}`（命中路径 `{}`）",
                    self.file_label,
                    resolved.join("::"),
                    segments.join("::")
                ));
            }
        }
    }

    fn scan_macro_tokens(&mut self, mac: &syn::Macro) {
        fn scan_stream(
            input: syn::parse::ParseStream<'_>,
            visitor: &mut AdapterBoundaryVisitor<'_>,
        ) -> syn::Result<()> {
            while !input.is_empty() {
                if input.peek(syn::token::Brace) {
                    let content;
                    syn::braced!(content in input);
                    scan_stream(&content, visitor)?;
                } else if input.peek(syn::token::Paren) {
                    let content;
                    syn::parenthesized!(content in input);
                    scan_stream(&content, visitor)?;
                } else if input.peek(syn::token::Bracket) {
                    let content;
                    syn::bracketed!(content in input);
                    scan_stream(&content, visitor)?;
                } else if input.peek(syn::Token![::])
                    || input.peek(syn::Ident)
                    || input.peek(syn::Token![crate])
                    || input.peek(syn::Token![self])
                    || input.peek(syn::Token![super])
                {
                    if input.peek(syn::Token![::]) {
                        let _: syn::Token![::] = input.parse()?;
                    }
                    let mut segs = Vec::new();
                    let mut is_glob = false;
                    if let Some(first) = parse_path_segment_ident(input) {
                        segs.push(first);
                        while input.peek(syn::Token![::]) {
                            let _: syn::Token![::] = input.parse()?;
                            if input.peek(syn::Token![*]) {
                                let _: syn::Token![*] = input.parse()?;
                                is_glob = true;
                                break;
                            }
                            if let Some(next) = parse_path_segment_ident(input) {
                                segs.push(next);
                            } else {
                                break;
                            }
                        }
                    }
                    if !segs.is_empty() {
                        visitor.check_segments(&segs, is_glob);
                    }
                } else {
                    input.step(|cursor| match cursor.token_tree() {
                        Some((_, next)) => Ok(((), next)),
                        None => Err(cursor.error("unexpected eof")),
                    })?;
                }
            }
            Ok(())
        }

        let _ = syn::parse::Parser::parse2(
            |input: syn::parse::ParseStream<'_>| scan_stream(input, self),
            mac.tokens.clone(),
        );
    }
}

fn flatten_use_tree_with_glob(
    prefix: &mut Vec<String>,
    tree: &syn::UseTree,
    out: &mut Vec<(Vec<String>, bool)>,
) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(p.ident.to_string());
            flatten_use_tree_with_glob(prefix, &p.tree, out);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            let mut full = prefix.clone();
            full.push(n.ident.to_string());
            out.push((full, false));
        }
        syn::UseTree::Rename(r) => {
            let mut full = prefix.clone();
            full.push(r.ident.to_string());
            out.push((full, false));
        }
        syn::UseTree::Glob(_) => {
            out.push((prefix.clone(), true));
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                flatten_use_tree_with_glob(prefix, item, out);
            }
        }
    }
}

impl<'ast> Visit<'ast> for AdapterBoundaryVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if node.content.is_some() {
            self.module_parts.push(node.ident.to_string());
            visit::visit_item_mod(self, node);
            self.module_parts.pop();
        } else {
            visit::visit_item_mod(self, node);
        }
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut paths = Vec::new();
        let mut prefix = Vec::new();
        flatten_use_tree_with_glob(&mut prefix, &node.tree, &mut paths);
        for (segs, is_glob) in paths {
            self.check_segments(&segs, is_glob);
        }
        visit::visit_item_use(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let segs: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
        self.check_segments(&segs, false);
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.scan_macro_tokens(node);
        visit::visit_macro(self, node);
    }
}

fn check_adapter_source(
    source: &str,
    file_label: &str,
    module_parts: Vec<String>,
    forbidden_root_reexports: &BTreeSet<String>,
) -> Vec<String> {
    let ast = match syn::parse_file(source) {
        Ok(f) => f,
        Err(err) => return vec![format!("{file_label}: syn AST 解析失败: {err}")],
    };
    let mut alias_collector = ExternCrateAliasCollector {
        crate_ident: "cordis_agent_provider",
        aliases: BTreeSet::from(["cordis_agent_provider".to_string()]),
    };
    alias_collector.visit_file(&ast);

    let mut visitor = AdapterBoundaryVisitor {
        file_label,
        module_parts,
        crate_root_aliases: alias_collector.aliases,
        forbidden_roots: &["service", "plugin"],
        forbidden_root_reexports,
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
    let lib_rs_path = src_root.join("lib.rs");
    let lib_source = match std::fs::read_to_string(&lib_rs_path) {
        Ok(s) => s,
        Err(err) => {
            return vec![format!(
                "无法读取 {} 以扫描受限根重导出: {err}",
                lib_rs_path.display()
            )];
        }
    };
    let forbidden_root_reexports =
        match collect_restricted_root_reexports(&lib_source, &["service", "plugin"]) {
            Ok(set) => set,
            Err(err) => return vec![err],
        };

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
        violations.extend(check_adapter_source(
            &source,
            &label,
            parts,
            &forbidden_root_reexports,
        ));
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

const SPAWN_FN_NAMES: &[&str] = &[
    "spawn",
    "spawn_blocking",
    "spawn_local",
    "spawn_pinned",
    "spawn_on",
    "spawn_blocking_on",
    "spawn_local_on",
    "spawn_named",
    "spawn_unchecked",
];
const SPAWN_METHOD_NAMES: &[&str] = &[
    "spawn",
    "spawn_blocking",
    "spawn_local",
    "spawn_on",
    "spawn_blocking_on",
    "spawn_local_on",
    "spawn_named",
    "spawn_unchecked",
];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ObservedSpawn {
    enclosing_fn: String,
    call_kind: String,
}

fn impl_scope_label(item_impl: &syn::ItemImpl) -> String {
    let self_ty = match &*item_impl.self_ty {
        syn::Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_else(|| "<impl>".to_string()),
        _ => "<impl>".to_string(),
    };
    if let Some((_, trait_path, _)) = &item_impl.trait_ {
        let tr = trait_path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_else(|| "<trait>".to_string());
        format!("<{self_ty} as {tr}>")
    } else {
        self_ty
    }
}

struct SpawnInventoryVisitor {
    imported_spawn_idents: BTreeSet<String>,
    scope_stack: Vec<String>,
    spawns: Vec<ObservedSpawn>,
}

impl SpawnInventoryVisitor {
    fn new() -> Self {
        Self {
            imported_spawn_idents: BTreeSet::new(),
            scope_stack: Vec::new(),
            spawns: Vec::new(),
        }
    }

    fn current_scope(&self) -> String {
        if self.scope_stack.is_empty() {
            "<top-level>".to_string()
        } else {
            self.scope_stack.join("::")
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
                    .any(|s| s == "tokio" || s == "task" || s == "thread" || s == "runtime")
                {
                    for name in SPAWN_FN_NAMES {
                        self.imported_spawn_idents.insert((*name).to_string());
                    }
                }
            }
        }
    }
    fn record_path_spawn(&mut self, segs: &[String], has_qself_or_leading_sep: bool) {
        if let Some(last) = segs.last() {
            // Fail closed on ANY qualified `TypeOrMod::spawn*` path (both direct calls and
            // function-pointer values like `let f = tokio::spawn;`), UFCS `<Handle>::spawn`,
            // as well as bare imported `spawn` / renamed aliases.
            let is_qualified_spawn = (segs.len() > 1 || has_qself_or_leading_sep)
                && SPAWN_FN_NAMES.contains(&last.as_str());
            let is_imported_spawn = segs.len() == 1
                && !has_qself_or_leading_sep
                && self.imported_spawn_idents.contains(last);
            if is_qualified_spawn || is_imported_spawn {
                self.spawns.push(ObservedSpawn {
                    enclosing_fn: self.current_scope(),
                    call_kind: format!("{}()", segs.join("::")),
                });
            }
        }
    }

    fn scan_macro_tokens(&mut self, mac: &syn::Macro) {
        fn scan_stream(
            input: syn::parse::ParseStream<'_>,
            visitor: &mut SpawnInventoryVisitor,
        ) -> syn::Result<()> {
            while !input.is_empty() {
                if input.peek(syn::token::Brace) {
                    let content;
                    syn::braced!(content in input);
                    scan_stream(&content, visitor)?;
                } else if input.peek(syn::token::Paren) {
                    let content;
                    syn::parenthesized!(content in input);
                    scan_stream(&content, visitor)?;
                } else if input.peek(syn::token::Bracket) {
                    let content;
                    syn::bracketed!(content in input);
                    scan_stream(&content, visitor)?;
                } else if input.peek(syn::Token![.]) {
                    let _: syn::Token![.] = input.parse()?;
                    if input.peek(syn::Ident) {
                        let ident: syn::Ident = input.parse()?;
                        let name = ident.to_string();
                        if SPAWN_METHOD_NAMES.contains(&name.as_str())
                            && (input.peek(syn::token::Paren) || input.peek(syn::Token![::]))
                        {
                            visitor.spawns.push(ObservedSpawn {
                                enclosing_fn: visitor.current_scope(),
                                call_kind: format!(".{name}()"),
                            });
                        }
                    }
                } else if input.peek(syn::Token![::])
                    || input.peek(syn::Ident)
                    || input.peek(syn::Token![crate])
                    || input.peek(syn::Token![self])
                    || input.peek(syn::Token![super])
                {
                    let leading_sep = input.peek(syn::Token![::]);
                    if leading_sep {
                        let _: syn::Token![::] = input.parse()?;
                    }
                    let mut segs = Vec::new();
                    if let Some(first) = parse_path_segment_ident(input) {
                        segs.push(first);
                        while input.peek(syn::Token![::]) {
                            let _: syn::Token![::] = input.parse()?;
                            if input.peek(syn::Token![<]) {
                                break;
                            }
                            if let Some(next) = parse_path_segment_ident(input) {
                                segs.push(next);
                            } else {
                                break;
                            }
                        }
                    }
                    if !segs.is_empty() {
                        visitor.record_path_spawn(&segs, leading_sep);
                    }
                } else {
                    input.step(|cursor| match cursor.token_tree() {
                        Some((_, next)) => Ok(((), next)),
                        None => Err(cursor.error("unexpected eof")),
                    })?;
                }
            }
            Ok(())
        }

        let _ = syn::parse::Parser::parse2(
            |input: syn::parse::ParseStream<'_>| scan_stream(input, self),
            mac.tokens.clone(),
        );
    }
}

fn is_spawn_import(prefix: &[String], leaf: &str) -> bool {
    SPAWN_FN_NAMES.contains(&leaf)
        && prefix
            .iter()
            .any(|s| s == "tokio" || s == "task" || s == "thread" || s == "runtime")
}

impl<'ast> Visit<'ast> for SpawnInventoryVisitor {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        self.scope_stack.push(node.ident.to_string());
        visit::visit_item_mod(self, node);
        self.scope_stack.pop();
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        self.scope_stack.push(node.sig.ident.to_string());
        visit::visit_item_fn(self, node);
        self.scope_stack.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        self.scope_stack.push(node.sig.ident.to_string());
        visit::visit_impl_item_fn(self, node);
        self.scope_stack.pop();
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        self.scope_stack.push(impl_scope_label(node));
        visit::visit_item_impl(self, node);
        self.scope_stack.pop();
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        let mut prefix = Vec::new();
        self.record_use_tree(&mut prefix, &node.tree);
        visit::visit_item_use(self, node);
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

    fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_macro(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_stmt_macro(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_expr_macro(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.scan_macro_tokens(node);
        visit::visit_macro(self, node);
    }

    fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
        let segs: Vec<String> = node
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        self.record_path_spawn(&segs, node.qself.is_some());
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        if SPAWN_METHOD_NAMES.contains(&method.as_str()) {
            self.spawns.push(ObservedSpawn {
                enclosing_fn: self.current_scope(),
                call_kind: format!(".{method}()"),
            });
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn collect_production_spawns_in_source(
    source: &str,
    file_label: &str,
) -> Result<Vec<ObservedSpawn>, String> {
    let ast =
        syn::parse_file(source).map_err(|err| format!("{file_label}: syn AST 解析失败: {err}"))?;
    let mut visitor = SpawnInventoryVisitor::new();
    visitor.visit_file(&ast);
    Ok(visitor.spawns)
}

fn check_production_spawns(
    repo_root: &Path,
    allowlist: &BTreeMap<(String, String, String), (usize, String)>,
) -> Vec<String> {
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
    let mut observed: BTreeMap<(String, String, String), usize> = BTreeMap::new();

    for file in src_files {
        let label = rel_posix(&file, repo_root);
        let source = match std::fs::read_to_string(&file) {
            Ok(s) => s,
            Err(err) => {
                violations.push(format!("{label}: 读取失败: {err}"));
                continue;
            }
        };
        match collect_production_spawns_in_source(&source, &label) {
            Ok(spawns) => {
                for sp in spawns {
                    *observed
                        .entry((label.clone(), sp.enclosing_fn, sp.call_kind))
                        .or_insert(0) += 1;
                }
            }
            Err(err) => violations.push(err),
        }
    }

    for (key @ (file, enclosing, call_kind), actual) in &observed {
        match allowlist.get(key) {
            None => violations.push(format!(
                "{file}::{enclosing}: 未登记的生产任务 spawn `{call_kind}`（共 {actual} 处）— 请收敛到受管生命周期或在 PRODUCTION_SPAWN_ALLOWLIST 登记所有者与退出边界"
            )),
            Some((expected, _)) if actual != expected => violations.push(format!(
                "{file}::{enclosing}: 生产任务 spawn `{call_kind}` 数量与白名单不一致（期望 {expected}，实际 {actual}）"
            )),
            Some(_) => {}
        }
    }

    for (key @ (file, enclosing, call_kind), (expected, boundary)) in allowlist {
        if !observed.contains_key(key) {
            violations.push(format!(
                "白名单中的 spawn 条目已过期：{file}::{enclosing} `{call_kind}`（期望 {expected} 处，实际 0 处；原边界: {boundary}）— 请立即删除该豁免"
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

#[derive(Clone, Copy)]
enum YamlScalarLookup<'a> {
    Missing,
    Str(&'a str),
    NonString(&'a YamlValue),
}

fn yaml_str<'a>(map: &'a serde_yaml::Mapping, key: &str) -> Option<&'a str> {
    map.get(YamlValue::String(key.to_string()))
        .and_then(YamlValue::as_str)
}

fn yaml_lookup_str<'a>(map: &'a serde_yaml::Mapping, key: &str) -> YamlScalarLookup<'a> {
    match map.get(YamlValue::String(key.to_string())) {
        None => YamlScalarLookup::Missing,
        Some(YamlValue::String(s)) => YamlScalarLookup::Str(s.as_str()),
        Some(other) => YamlScalarLookup::NonString(other),
    }
}

fn yaml_lookup_env_var<'a>(map: &'a serde_yaml::Mapping, var: &str) -> YamlScalarLookup<'a> {
    let Some(env_val) = map.get(YamlValue::String("env".to_string())) else {
        return YamlScalarLookup::Missing;
    };
    let Some(env_map) = env_val.as_mapping() else {
        return YamlScalarLookup::NonString(env_val);
    };
    yaml_lookup_str(env_map, var)
}

fn merge_env_lookup<'a>(
    inner: YamlScalarLookup<'a>,
    outer: YamlScalarLookup<'a>,
) -> YamlScalarLookup<'a> {
    match inner {
        YamlScalarLookup::Missing => outer,
        other => other,
    }
}

fn contains_version_token(haystack: &str, expected_version: &str) -> bool {
    let escaped = expected_version.replace('.', "\\.");
    let needles = [
        format!("rustc {expected_version}"),
        format!("rustc {escaped}"),
    ];
    for needle in &needles {
        let mut rest = haystack;
        while let Some(idx) = rest.find(needle.as_str()) {
            let after = &rest[idx + needle.len()..];
            // 禁止前缀误匹配（例如 1.98.1 误匹配 1.98.10）。
            if !after.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                return true;
            }
            rest = after;
        }
    }
    false
}

fn fallback_explicitly_fails(rhs: &str) -> bool {
    let rhs = rhs.trim();
    if rhs.ends_with('&') && !rhs.ends_with("&&") {
        return false;
    }
    let body = rhs
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .or_else(|| rhs.strip_prefix('(').and_then(|s| s.strip_suffix(')')))
        .unwrap_or(rhs)
        .trim();
    if contains_unquoted_seq(body, b"&&") || contains_unquoted_seq(body, b"||") {
        return false;
    }
    let clauses: Vec<&str> = body
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if clauses.is_empty() {
        return false;
    }
    let parse_nonzero_exit = |stmt: &str| -> Option<bool> {
        let code = stmt.strip_prefix("exit")?;
        if !code.is_empty() && !code.starts_with(char::is_whitespace) {
            return None;
        }
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return Some(false);
        }
        let n = trimmed.parse::<i32>().ok()?;
        Some(n.rem_euclid(256) != 0)
    };
    let is_return_stmt = |stmt: &str| -> bool {
        stmt.strip_prefix("return")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
    };
    for &clause in &clauses[..clauses.len() - 1] {
        if is_return_stmt(clause) {
            return false;
        }
        if let Some(nonzero) = parse_nonzero_exit(clause) {
            if !nonzero {
                return false;
            }
        }
    }
    let last = *clauses.last().unwrap();
    if last == "false" {
        return true;
    }
    parse_nonzero_exit(last).unwrap_or(false)
}

fn find_unquoted_seq(s: &str, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        match b {
            b'\\' if !in_single => {
                escaped = true;
                i += 1;
            }
            b'\'' if !in_double => {
                in_single = !in_single;
                i += 1;
            }
            b'"' if !in_single => {
                in_double = !in_double;
                i += 1;
            }
            _ if !in_single
                && !in_double
                && i + needle.len() <= bytes.len()
                && &bytes[i..i + needle.len()] == needle =>
            {
                return Some(i);
            }
            _ => {
                i += 1;
            }
        }
    }
    None
}

fn contains_unquoted_seq(s: &str, needle: &[u8]) -> bool {
    find_unquoted_seq(s, needle).is_some()
}

fn suppresses_failure(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.ends_with('&') && !trimmed.ends_with("&&") {
        return true;
    }
    if let Some(idx) = find_unquoted_seq(trimmed, b"||") {
        let lhs = &trimmed[..idx];
        let rhs = &trimmed[idx + 2..];
        if contains_unquoted_seq(lhs, b";") || contains_unquoted_seq(lhs, b"&&") {
            return true;
        }
        return !fallback_explicitly_fails(rhs);
    }
    if contains_unquoted_seq(trimmed, b";") || contains_unquoted_seq(trimmed, b"&&") {
        return true;
    }
    false
}

fn shell_tokens(s: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_tok = false;
    let mut was_quoted = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            cur.push(ch);
            in_tok = true;
            escaped = false;
            continue;
        }
        match ch {
            '\\' if !in_single => {
                escaped = true;
                in_tok = true;
            }
            '\'' if !in_double => {
                in_single = !in_single;
                in_tok = true;
                was_quoted = true;
            }
            '"' if !in_single => {
                in_double = !in_double;
                in_tok = true;
                was_quoted = true;
            }
            c if c.is_ascii_whitespace() && !in_single && !in_double => {
                if in_tok {
                    out.push((std::mem::take(&mut cur), was_quoted));
                    in_tok = false;
                    was_quoted = false;
                }
            }
            c => {
                cur.push(c);
                in_tok = true;
            }
        }
    }
    if in_tok {
        out.push((cur, was_quoted));
    }
    out
}

fn parse_heredoc_start(line: &str) -> Option<(String, bool)> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        match b {
            b'\\' if !in_single => {
                escaped = true;
                i += 1;
            }
            b'\'' if !in_double => {
                in_single = !in_single;
                i += 1;
            }
            b'"' if !in_single => {
                in_double = !in_double;
                i += 1;
            }
            b'<' if !in_single && !in_double && bytes[i + 1] == b'<' => {
                if i + 2 < bytes.len() && bytes[i + 2] == b'<' {
                    i += 3;
                    continue;
                }
                let mut j = i + 2;
                let strip_tabs = if j < bytes.len() && bytes[j] == b'-' {
                    j += 1;
                    true
                } else {
                    false
                };
                let rest = line[j..].trim_start();
                let mut delim = String::new();
                for ch in rest.chars() {
                    if ch.is_ascii_whitespace() || ch == ';' || ch == '&' || ch == '|' {
                        break;
                    }
                    if ch != '\'' && ch != '"' && ch != '\\' {
                        delim.push(ch);
                    }
                }
                if !delim.is_empty() {
                    return Some((delim, strip_tabs));
                }
                i = j;
            }
            _ => i += 1,
        }
    }
    None
}

fn workflow_triggers_on_push_or_pr(root_map: &serde_yaml::Mapping) -> bool {
    let on_val = root_map
        .get(YamlValue::String("on".to_string()))
        .or_else(|| root_map.get(YamlValue::Bool(true)));
    let is_ci_event = |s: &str| {
        matches!(
            s,
            "push" | "pull_request" | "pull_request_target" | "merge_group" | "workflow_call"
        )
    };
    match on_val {
        Some(YamlValue::String(s)) => is_ci_event(s.trim()),
        Some(YamlValue::Sequence(seq)) => seq
            .iter()
            .filter_map(YamlValue::as_str)
            .any(|s| is_ci_event(s.trim())),
        Some(YamlValue::Mapping(map)) => map
            .keys()
            .filter_map(YamlValue::as_str)
            .any(|s| is_ci_event(s.trim())),
        _ => false,
    }
}

fn line_disables_errexit(line: &str) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.first().copied() != Some("set") {
        return false;
    }
    tokens
        .iter()
        .skip(1)
        .any(|&tok| tok.starts_with('+') && !tok.starts_with("++") && tok[1..].contains('e'))
        || tokens.windows(2).any(|w| w[0] == "+o" && w[1] == "errexit")
}

fn line_enables_errexit(line: &str) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.first().copied() != Some("set") {
        return false;
    }
    tokens
        .iter()
        .skip(1)
        .any(|&tok| tok.starts_with('-') && !tok.starts_with("--") && tok[1..].contains('e'))
        || tokens.windows(2).any(|w| w[0] == "-o" && w[1] == "errexit")
}

fn split_shell_command_segments(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        match b {
            b'\\' if !in_single => {
                escaped = true;
                i += 1;
            }
            b'\'' if !in_double => {
                in_single = !in_single;
                i += 1;
            }
            b'"' if !in_single => {
                in_double = !in_double;
                i += 1;
            }
            b';' | b'|' | b'&' if !in_single && !in_double => {
                let seg = line[start..i].trim();
                if !seg.is_empty() {
                    out.push(seg);
                }
                if i + 1 < bytes.len() && bytes[i + 1] == b && (b == b'|' || b == b'&') {
                    i += 2;
                } else {
                    i += 1;
                }
                start = i;
            }
            _ => i += 1,
        }
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn normalize_cmd_basename(token: &str) -> String {
    let base = token
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(token)
        .to_ascii_lowercase();
    for suffix in [".exe", ".cmd", ".bat", ".ps1"] {
        if let Some(stripped) = base.strip_suffix(suffix) {
            return stripped.to_string();
        }
    }
    base
}

fn is_env_assignment_token(tok: &str) -> bool {
    let Some((lhs, _)) = tok.split_once('=') else {
        return false;
    };
    !lhs.is_empty() && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Command-line tokenizer that preserves Windows backslashes inside unquoted paths
/// (e.g. `.\cargo.cmd` or `C:\tools\cargo.exe`) while still respecting quotes.
fn cmd_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_tok = false;
    let mut in_single = false;
    let mut in_double = false;
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        match ch {
            '\\' if !in_single
                && chars.get(i + 1).is_some_and(|next| {
                    next.is_ascii_whitespace() || matches!(next, '"' | '\'' | '\\')
                }) =>
            {
                cur.push(chars[i + 1]);
                in_tok = true;
                i += 2;
            }
            '\'' if !in_double => {
                in_single = !in_single;
                in_tok = true;
                i += 1;
            }
            '"' if !in_single => {
                in_double = !in_double;
                in_tok = true;
                i += 1;
            }
            c if c.is_ascii_whitespace() && !in_single && !in_double => {
                if in_tok {
                    out.push(std::mem::take(&mut cur));
                    in_tok = false;
                }
                i += 1;
            }
            c => {
                cur.push(c);
                in_tok = true;
                i += 1;
            }
        }
    }
    if in_tok {
        out.push(cur);
    }
    out
}

fn step_runs_cargo_tests(run_script: &str) -> bool {
    for raw_line in run_script.lines() {
        let line = strip_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        for segment in split_shell_command_segments(line) {
            let tokens = cmd_tokens(segment);
            let mut idx = 0usize;
            // Skip leading shell prefixes (`KEY=VAL`, `env [-i] [-u VAR] ...`, `command`, `exec`).
            while idx < tokens.len() {
                let tok = tokens[idx].as_str();
                if is_env_assignment_token(tok) || matches!(tok, "command" | "exec") {
                    idx += 1;
                } else if tok == "env" {
                    idx += 1;
                    while idx < tokens.len() {
                        let flag = tokens[idx].as_str();
                        if matches!(flag, "-u" | "--unset" | "-C" | "--chdir") {
                            idx += 2;
                        } else if flag.starts_with('-') || is_env_assignment_token(flag) {
                            idx += 1;
                        } else {
                            break;
                        }
                    }
                } else {
                    break;
                }
            }
            let Some(cmd_raw) = tokens.get(idx) else {
                continue;
            };
            let cmd = if matches!(cmd_raw.as_str(), "$CARGO" | "${CARGO}" | "$env:CARGO") {
                "cargo".to_string()
            } else {
                normalize_cmd_basename(cmd_raw)
            };
            let args = &tokens[idx + 1..];
            if cmd == "cargo" {
                let mut a = 0usize;
                let mut subcmd: Option<&str> = None;
                while a < args.len() {
                    let arg = args[a].as_str();
                    if arg == "--" {
                        break;
                    }
                    if arg.starts_with('+') {
                        a += 1;
                        continue;
                    }
                    if matches!(
                        arg,
                        "-C" | "--manifest-path"
                            | "--config"
                            | "--color"
                            | "--target-dir"
                            | "-Z"
                            | "--explain"
                    ) {
                        a += 2;
                        continue;
                    }
                    if arg.starts_with('-') {
                        a += 1;
                        continue;
                    }
                    subcmd = Some(arg);
                    a += 1;
                    break;
                }
                match subcmd {
                    Some("test" | "nextest") => return true,
                    Some("xtask") if args[a..].iter().any(|t| t == "test") => return true,
                    Some("run")
                        if args[a..].iter().any(|t| t == "xtask")
                            && args[a..].iter().any(|t| t == "test") =>
                    {
                        return true;
                    }
                    _ => {}
                }
            } else if cmd == "xtask" && args.iter().any(|t| t == "test") {
                return true;
            }
        }
    }
    false
}

/// Detects inline shell weakening of `CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` inside a step `run:`
/// script (including `unset`, `env -u`/`-i`, `CORDIS_TEST_BLOCK_EXTERNAL_EGRESS=<non-1>`,
/// `$GITHUB_ENV` mutations, and PowerShell `$env:CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` / `Remove-Item`).
fn script_weakens_egress_guard(run_script: &str) -> bool {
    const VAR: &str = "CORDIS_TEST_BLOCK_EXTERNAL_EGRESS";
    for raw_line in run_script.lines() {
        let line = strip_inline_comment(raw_line).trim();
        if line.is_empty() || !line.contains(VAR) {
            continue;
        }
        // Check PowerShell / shell assignments after `VAR` (including `$env:VAR = '0'`,
        // `VAR=0`, `export VAR=`, or `echo 'VAR=0' >> "$GITHUB_ENV"`).
        let mut rest = line;
        while let Some(pos) = rest.find(VAR) {
            let after = &rest[pos + VAR.len()..];
            let trimmed_after = after.trim_start();
            if let Some(rhs) = trimmed_after.strip_prefix('=') {
                let val_tok = rhs
                    .trim_start()
                    .split(|c: char| c.is_ascii_whitespace() || matches!(c, ';' | '|' | '&'))
                    .next()
                    .unwrap_or("")
                    .trim_matches(|c| matches!(c, '\'' | '"'));
                if val_tok != "1" {
                    return true;
                }
            }
            rest = after;
        }

        // Check `unset VAR`, `env -u VAR`, `env -i`, PowerShell `Remove-Item`/`Clear-Item`/`del`/`ri`.
        for segment in split_shell_command_segments(line) {
            if !segment.contains(VAR) {
                continue;
            }
            let tokens: Vec<String> = shell_tokens(segment).into_iter().map(|(t, _)| t).collect();
            let Some(first) = tokens.first() else {
                continue;
            };
            let cmd = first.to_ascii_lowercase();
            if cmd == "unset" && tokens[1..].iter().any(|t| t == VAR) {
                return true;
            }
            if cmd == "env" {
                let mut i = 1usize;
                while i < tokens.len() {
                    let t = tokens[i].as_str();
                    if t == "-i" || t == "--ignore-environment" {
                        return true;
                    }
                    if matches!(t, "-u" | "--unset") && tokens.get(i + 1).is_some_and(|v| v == VAR)
                    {
                        return true;
                    }
                    if t == format!("--unset={VAR}") || t == format!("-u{VAR}") {
                        return true;
                    }
                    i += 1;
                }
            }
            if matches!(cmd.as_str(), "remove-item" | "clear-item" | "del" | "ri")
                && tokens[1..]
                    .iter()
                    .any(|t| t.to_ascii_uppercase().contains(VAR))
            {
                return true;
            }
        }
    }
    false
}

fn strip_inline_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

fn is_grep_assertion(rhs: &str, expected_version: &str) -> bool {
    let rhs = rhs.trim();
    let Some(rest) = rhs
        .strip_prefix("grep")
        .filter(|r| r.is_empty() || r.starts_with(char::is_whitespace))
    else {
        return false;
    };
    let tokens = shell_tokens(rest);
    let mut expect_pattern = false;
    let mut after_double_dash = false;
    for (token, was_quoted) in &tokens {
        if expect_pattern {
            if token.is_empty() {
                return false;
            }
            expect_pattern = false;
            continue;
        }
        if !after_double_dash && !*was_quoted {
            if token == "--" {
                after_double_dash = true;
                continue;
            }
            if token == "--invert-match"
                || token == "-f"
                || token == "--file"
                || token.starts_with("--file=")
            {
                return false;
            }
            if token == "-e" || token == "--regexp" {
                expect_pattern = true;
                continue;
            }
            if let Some(pat) = token.strip_prefix("--regexp=") {
                if pat.is_empty() {
                    return false;
                }
                continue;
            }
            if token.starts_with('-') && !token.starts_with("--") {
                let flags = &token[1..];
                if flags.contains('v') || flags.contains('f') {
                    return false;
                }
                if let Some(idx) = flags.find('e') {
                    if flags[idx + 1..].is_empty() {
                        expect_pattern = true;
                    }
                }
            }
        }
    }
    if expect_pattern {
        return false;
    }
    contains_version_token(rest, expected_version)
}

fn update_block_depth(line: &str, block_depth: &mut usize) -> bool {
    let first = line
        .split(|c: char| c.is_ascii_whitespace() || c == ';')
        .next()
        .unwrap_or("");
    let closes_block = matches!(first, "fi" | "done" | "esac" | "}");
    let opens_block = matches!(first, "if" | "for" | "while" | "until" | "case")
        || line == "{"
        || line.ends_with(" {");
    if closes_block {
        *block_depth = block_depth.saturating_sub(1);
        return true;
    }
    if opens_block {
        let closed_same_line = line.ends_with("; fi")
            || line.ends_with(" fi")
            || line.ends_with("; done")
            || line.ends_with(" done")
            || line.ends_with("; esac")
            || line.ends_with(" esac")
            || line.ends_with('}');
        if !closed_same_line {
            *block_depth += 1;
        }
        return true;
    }
    false
}

fn step_verifies_rustc_version(run_script: &str, expected_version: &str) -> bool {
    let mut captured_vars: Vec<String> = Vec::new();
    let mut errexit_disabled = false;
    let mut heredoc_end: Option<(String, bool)> = None;
    let mut block_depth: usize = 0;
    for raw_line in run_script.lines() {
        if let Some((ref delim, strip_tabs)) = heredoc_end {
            let candidate = if strip_tabs {
                raw_line.trim_start_matches('\t')
            } else {
                raw_line
            };
            if candidate == delim {
                heredoc_end = None;
            }
            continue;
        }
        let line = strip_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(hd) = parse_heredoc_start(line) {
            heredoc_end = Some(hd);
            continue;
        }
        if update_block_depth(line, &mut block_depth) {
            continue;
        }
        if block_depth > 0 {
            continue;
        }
        if line_disables_errexit(line) {
            errexit_disabled = true;
            continue;
        }
        if line_enables_errexit(line) {
            errexit_disabled = false;
            continue;
        }
        if suppresses_failure(line) {
            continue;
        }
        if errexit_disabled && !contains_unquoted_seq(line, b"||") {
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once('=') {
            let var = lhs.trim();
            let rhs_trimmed = rhs.trim().trim_matches('"').trim_matches('\'');
            if !var.is_empty()
                && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && (rhs_trimmed == "$(rustc --version)" || rhs_trimmed == "`rustc --version`")
            {
                captured_vars.push(var.to_string());
                continue;
            }
        }
        if let Some((lhs, rhs)) = line.split_once('|') {
            if !rhs.starts_with('|') {
                let lhs = lhs.trim();
                let grep_stage = match find_unquoted_seq(rhs, b"||") {
                    Some(idx) => rhs[..idx].trim(),
                    None => rhs.trim(),
                };
                if lhs == "rustc --version"
                    && !contains_unquoted_seq(grep_stage, b"|")
                    && is_grep_assertion(grep_stage, expected_version)
                {
                    return true;
                }
            }
        }
        let expr = match find_unquoted_seq(line, b"||") {
            Some(idx) => line[..idx].trim(),
            None => line.trim(),
        };
        let inner = expr
            .strip_prefix("[[ ")
            .and_then(|s| s.strip_suffix(" ]]"))
            .or_else(|| expr.strip_prefix("[ ").and_then(|s| s.strip_suffix(" ]")))
            .or_else(|| expr.strip_prefix("test "));
        if let Some(inner) = inner {
            let tokens = shell_tokens(inner);
            let has_unsafe_op = tokens.iter().any(|(tok, quoted)| {
                !*quoted
                    && (tok == "!"
                        || tok == "!="
                        || tok == "-o"
                        || tok == "||"
                        || tok.starts_with('!'))
            });
            if has_unsafe_op {
                continue;
            }
            let references_rustc = expr.contains("$(rustc --version)")
                || expr.contains("`rustc --version`")
                || captured_vars.iter().any(|v| {
                    expr.contains(&format!("${v}")) || expr.contains(&format!("${{{v}}}"))
                });
            let is_positive_cmp =
                expr.contains("==") || expr.contains(" = ") || expr.contains("=~");
            if references_rustc && is_positive_cmp && contains_version_token(expr, expected_version)
            {
                return true;
            }
        }
    }
    false
}

fn yaml_is_explicit_false(val: &YamlValue) -> bool {
    matches!(val, YamlValue::Bool(false))
}

fn yaml_is_const_false_condition(val: &YamlValue) -> bool {
    match val {
        YamlValue::Bool(false) => true,
        YamlValue::String(s) => {
            let trimmed = s.trim();
            let inner = trimmed
                .strip_prefix("${{")
                .and_then(|rest| rest.strip_suffix("}}"))
                .map(str::trim)
                .unwrap_or(trimmed);
            inner.eq_ignore_ascii_case("false")
        }
        _ => false,
    }
}

fn job_is_blocking_ci(job_map: &serde_yaml::Mapping) -> bool {
    if let Some(cond) = job_map.get(YamlValue::String("if".to_string())) {
        if yaml_is_const_false_condition(cond) {
            return false;
        }
    }
    job_map
        .get(YamlValue::String("continue-on-error".to_string()))
        .map(yaml_is_explicit_false)
        .unwrap_or(true)
}

fn step_is_unconditional_and_blocking(step_map: &serde_yaml::Mapping) -> bool {
    // 任何 `if:` 条件（如 `if: false` / `if: ${{ false }}` / 仅限部分事件或平台）
    // 都可能跳过版本校验，因此一律不计入阻断 CI 的版本断言（fail closed）。
    if step_map.contains_key(YamlValue::String("if".to_string())) {
        return false;
    }
    // `continue-on-error` 缺失或显式为布尔 `false` 才可阻断 CI；
    // `true`、`${{ true }}` 或任何表达式都可能放行失败。
    if let Some(coe) = step_map.get(YamlValue::String("continue-on-error".to_string())) {
        if !yaml_is_explicit_false(coe) {
            return false;
        }
    }
    true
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
        let scanned = scanned_uses(&text);
        for (line_no, action_ref, comment) in &scanned {
            if action_ref.starts_with("dtolnay/rust-toolchain@") && comment != &pinned_channel {
                problems.push(format!(
                    "{name}:{line_no}: dtolnay/rust-toolchain 尾注 `{comment}` 必须与 rust-toolchain.toml (`{pinned_channel}`) 一致"
                ));
            }
        }
        let doc = match serde_yaml::from_str::<YamlValue>(&text) {
            Ok(doc) => doc,
            Err(err) => {
                problems.push(format!("{name}: YAML 解析失败（fail closed）: {err}"));
                continue;
            }
        };
        let Some(root_map) = doc.as_mapping() else {
            continue;
        };
        match yaml_lookup_env_var(root_map, "RUSTUP_TOOLCHAIN") {
            YamlScalarLookup::Missing => {}
            YamlScalarLookup::Str(top_tc) => {
                if top_tc != pinned_channel {
                    problems.push(format!(
                        "{name}: workflow 顶层 `env.RUSTUP_TOOLCHAIN` 为 `{top_tc}`，会覆盖精确锁版 `{pinned_channel}`"
                    ));
                }
            }
            YamlScalarLookup::NonString(val) => {
                problems.push(format!(
                    "{name}: workflow 顶层 `env.RUSTUP_TOOLCHAIN` 必须是字符串，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
                ));
            }
        }
        let is_ci_workflow = name == "ci.yml" || workflow_triggers_on_push_or_pr(root_map);
        let top_egress = yaml_lookup_env_var(root_map, "CORDIS_TEST_BLOCK_EXTERNAL_EGRESS");
        if let YamlScalarLookup::NonString(val) = top_egress {
            problems.push(format!(
                "{name}: workflow 顶层 `env.CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` 必须是字符串 `'1'`，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
            ));
        }
        let Some(jobs) = root_map
            .get(YamlValue::String("jobs".to_string()))
            .and_then(YamlValue::as_mapping)
        else {
            continue;
        };
        for (job_key, job_val) in jobs {
            let (Some(job_name), Some(job_map)) = (job_key.as_str(), job_val.as_mapping()) else {
                continue;
            };
            match yaml_lookup_env_var(job_map, "RUSTUP_TOOLCHAIN") {
                YamlScalarLookup::Missing => {}
                YamlScalarLookup::Str(job_tc) => {
                    if job_tc != pinned_channel {
                        problems.push(format!(
                            "{name}:{job_name}: job 级 `env.RUSTUP_TOOLCHAIN` 为 `{job_tc}`，会覆盖精确锁版 `{pinned_channel}`"
                        ));
                    }
                }
                YamlScalarLookup::NonString(val) => {
                    problems.push(format!(
                        "{name}:{job_name}: job 级 `env.RUSTUP_TOOLCHAIN` 必须是字符串，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
                    ));
                }
            }
            // GitHub Actions `env` 遵循最内层覆盖外层：step > job > workflow（非字符串标量同样覆盖外层且 fail closed）。
            let job_egress_raw = yaml_lookup_env_var(job_map, "CORDIS_TEST_BLOCK_EXTERNAL_EGRESS");
            if let YamlScalarLookup::NonString(val) = job_egress_raw {
                problems.push(format!(
                    "{name}:{job_name}: job 级 `env.CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` 必须是字符串 `'1'`，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
                ));
            }
            let job_egress = merge_env_lookup(job_egress_raw, top_egress);

            let Some(steps) = job_map
                .get(YamlValue::String("steps".to_string()))
                .and_then(YamlValue::as_sequence)
            else {
                continue;
            };
            let mut uses_rust_toolchain = false;
            let mut has_rustc_version_check = false;
            let mut runs_cargo_tests = false;
            let mut all_test_steps_block_egress = true;
            let mut job_weakens_egress = false;
            for step in steps {
                let Some(step_map) = step.as_mapping() else {
                    continue;
                };
                match yaml_lookup_env_var(step_map, "RUSTUP_TOOLCHAIN") {
                    YamlScalarLookup::Missing => {}
                    YamlScalarLookup::Str(step_tc) => {
                        if step_tc != pinned_channel {
                            problems.push(format!(
                                "{name}:{job_name}: step 级 `env.RUSTUP_TOOLCHAIN` 为 `{step_tc}`，会覆盖精确锁版 `{pinned_channel}`"
                            ));
                        }
                    }
                    YamlScalarLookup::NonString(val) => {
                        problems.push(format!(
                            "{name}:{job_name}: step 级 `env.RUSTUP_TOOLCHAIN` 必须是字符串，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
                        ));
                    }
                }
                if let Some(uses_val) = yaml_str(step_map, "uses") {
                    if uses_val.starts_with("dtolnay/rust-toolchain@") {
                        uses_rust_toolchain = true;
                        if let Some(with_val) = step_map.get(YamlValue::String("with".to_string()))
                        {
                            let Some(with_map) = with_val.as_mapping() else {
                                problems.push(format!(
                                    "{name}:{job_name}: dtolnay/rust-toolchain 的 `with` 必须是映射，实际为 `{with_val:?}`（fail closed）"
                                ));
                                continue;
                            };
                            match yaml_lookup_str(with_map, "toolchain") {
                                YamlScalarLookup::Missing => {}
                                YamlScalarLookup::Str(with_tc) => {
                                    if with_tc != pinned_channel {
                                        problems.push(format!(
                                            "{name}:{job_name}: dtolnay/rust-toolchain 的 `with.toolchain` 为 `{with_tc}`，与锁版 `{pinned_channel}` 不一致"
                                        ));
                                    }
                                }
                                YamlScalarLookup::NonString(val) => {
                                    problems.push(format!(
                                        "{name}:{job_name}: dtolnay/rust-toolchain 的 `with.toolchain` 必须是字符串，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
                                    ));
                                }
                            }
                        }
                    }
                }
                let step_egress_raw =
                    yaml_lookup_env_var(step_map, "CORDIS_TEST_BLOCK_EXTERNAL_EGRESS");
                if let YamlScalarLookup::NonString(val) = step_egress_raw {
                    problems.push(format!(
                        "{name}:{job_name}: step 级 `env.CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` 必须是字符串 `'1'`，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
                    ));
                }
                if let Some(run_script) = yaml_str(step_map, "run") {
                    if script_weakens_egress_guard(run_script) {
                        job_weakens_egress = true;
                    }
                    if job_is_blocking_ci(job_map)
                        && step_is_unconditional_and_blocking(step_map)
                        && step_verifies_rustc_version(run_script, &pinned_channel)
                    {
                        has_rustc_version_check = true;
                    }
                    if step_runs_cargo_tests(run_script) {
                        runs_cargo_tests = true;
                        let step_egress = merge_env_lookup(step_egress_raw, job_egress);
                        if !matches!(step_egress, YamlScalarLookup::Str("1")) {
                            all_test_steps_block_egress = false;
                        }
                    }
                }
            }
            if job_weakens_egress {
                all_test_steps_block_egress = false;
                if is_ci_workflow || (name == "ci.yml" && job_name == "test") {
                    problems.push(format!(
                        "{name}:{job_name}: step 脚本中检测到削弱或取消 `CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` 的语句（fail closed）"
                    ));
                }
            }
            if name == "ci.yml" && job_name == "test" {
                let ci_test_blocks_egress = if runs_cargo_tests {
                    all_test_steps_block_egress
                } else {
                    matches!(job_egress, YamlScalarLookup::Str("1")) && !job_weakens_egress
                };
                if ci_test_blocks_egress {
                    saw_ci_egress_guard = true;
                }
            }
            if is_ci_workflow && uses_rust_toolchain && !has_rustc_version_check {
                problems.push(format!(
                    "{name}:{job_name}: CI workflow 中安装 Rust 工具链的 job 必须显式校验实际生效的 `rustc --version` 为 `{pinned_channel}`"
                ));
            }
            if is_ci_workflow && runs_cargo_tests && !all_test_steps_block_egress {
                problems.push(format!(
                    "{name}:{job_name}: CI workflow 中运行测试的 job 必须设置 `env.CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'` 以阻断外网出站"
                ));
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
    fn crate_dag_guard_rejects_feature_forwarded_tokio_full() {
        let root = PathBuf::from("/repo");
        let forwarded_metadata = json!({
            "packages": [
                {
                    "name": "cordis-agent-ir",
                    "manifest_path": "/repo/crates/agent-ir/Cargo.toml",
                    "dependencies": [
                        { "name": "serde", "kind": null, "features": [] }
                    ]
                },
                {
                    "name": "cordis-agent-provider",
                    "manifest_path": "/repo/crates/provider/Cargo.toml",
                    "dependencies": [
                        { "name": "cordis-agent-ir", "kind": null, "features": [] },
                        { "name": "tokio", "rename": "tk", "kind": null, "features": ["rt"] }
                    ],
                    "features": {
                        "stealth": ["tokio/full"],
                        "stealth_opt": ["tk?/full"]
                    }
                }
            ]
        });
        let violations = check_metadata_dag(&forwarded_metadata, &root, CRATE_RULES);
        assert!(
            violations
                .iter()
                .any(|v| v.contains("stealth") && v.contains("tokio/full")),
            "{violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|v| v.contains("stealth_opt") && v.contains("tk?/full")),
            "{violations:?}"
        );
    }

    #[test]
    fn adapter_boundary_ast_guard_catches_use_groups_super_paths_inline_paths_and_root_reexports() {
        let parts = || vec!["adapters".to_string(), "openai_completions".to_string()];
        let lib_src = r#"
            pub use plugin::ProviderPlugin;
            pub use service::{ProviderService, PROVIDER_SERVICE_KEY};
            pub use types::Model;
        "#;
        let restricted_reexports =
            collect_restricted_root_reexports(lib_src, &["service", "plugin"]).unwrap();
        assert!(restricted_reexports.contains("ProviderService"));
        assert!(restricted_reexports.contains("ProviderPlugin"));
        assert!(restricted_reexports.contains("PROVIDER_SERVICE_KEY"));
        assert!(!restricted_reexports.contains("Model"));

        for bad_src in [
            "use crate::service::ProviderService;",
            "use crate::{types::Model, plugin::ProviderPlugin};",
            "use super::super::service::PROVIDER_SERVICE_KEY;",
            "fn f() -> &'static str { crate::service::PROVIDER_SERVICE_KEY }",
            "fn g(_: crate::plugin::ProviderPlugin) {}",
            // Crate-root re-exports of service/plugin must also be blocked!
            "use crate::ProviderService;",
            "use crate::ProviderPlugin;",
            "use crate::PROVIDER_SERVICE_KEY;",
            "use super::super::ProviderService;",
            "fn h() -> &'static str { crate::PROVIDER_SERVICE_KEY }",
            "use crate::*;",
        ] {
            let violations =
                check_adapter_source(bad_src, "adapter.rs", parts(), &restricted_reexports);
            assert!(
                !violations.is_empty(),
                "expected violation for `{bad_src}`, got none"
            );
        }

        let good_src = r#"
            use crate::adapters::ApiAdapter;
            use crate::error::ProviderError;
            use crate::Model;
            use super::BuiltRequest;
            fn ok(_: &Model) -> Option<BuiltRequest> { None }
        "#;
        assert!(
            check_adapter_source(good_src, "adapter.rs", parts(), &restricted_reexports).is_empty(),
            "valid adapter imports must pass"
        );
    }

    #[test]
    fn spawn_inventory_ast_guard_catches_handle_spawn_same_file_swap_and_stale_allowlist() {
        let bad_cases = [
            "fn f() { tokio::spawn(async {}); }",
            "fn f() { tokio::task::spawn_blocking(|| {}); }",
            "fn f() { std::thread::spawn(|| {}); }",
            "fn f(h: &Handle) { Handle::spawn(h, async {}); }",
            "fn f(js: &mut JoinSet<()>) { JoinSet::spawn(js, async {}); }",
            "use tokio::spawn as launch; fn f() { launch(async {}); }",
            "fn f(h: Handle) { h.spawn(async {}); }",
            "#[cfg(not(test))] fn f() { tokio::spawn(async {}); }",
        ];
        for src in bad_cases {
            let spawns = collect_production_spawns_in_source(src, "probe.rs").unwrap();
            assert!(!spawns.is_empty(), "expected spawn detection for `{src}`");
        }

        let test_only = r#"
            #[cfg(test)]
            mod tests {
                fn t() {
                    tokio::spawn(async {});
                    Handle::spawn(&h, async {});
                    std::thread::spawn(|| {});
                }
            }
            #[cfg(all(test, unix))]
            fn t2() { tokio::spawn(async {}); }
        "#;
        assert!(
            collect_production_spawns_in_source(test_only, "probe.rs")
                .unwrap()
                .is_empty(),
            "#[cfg(test)] spawns must be skipped"
        );

        // Same-file swap test: deleting 1 spawn in `Service::allowed` and adding 1 in
        // `Service::rogue` keeps file total == 2, but MUST fail both liveness and unregistered checks!
        let tmp = TempDir::new("spawn-callsite-swap");
        let src_dir = tmp.path.join("crates").join("demo").join("src");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::write(
            src_dir.join("lib.rs"),
            r#"
                struct Service;
                impl Service {
                    fn allowed(&self, h: Handle) { h.spawn(async {}); }
                    fn rogue(&self, h: Handle) { h.spawn(async {}); }
                }
            "#,
        )
        .unwrap();
        let allow = BTreeMap::from([(
            (
                "crates/demo/src/lib.rs".to_string(),
                "Service::allowed".to_string(),
                ".spawn()".to_string(),
            ),
            (2usize, "owner=Service".to_string()),
        )]);
        let violations = check_production_spawns(&tmp.path, &allow);
        assert!(
            violations
                .iter()
                .any(|v| v.contains("Service::allowed") && v.contains("期望 2，实际 1")),
            "{violations:?}"
        );
        assert!(
            violations
                .iter()
                .any(|v| v.contains("Service::rogue") && v.contains("未登记")),
            "{violations:?}"
        );

        // Stale entry liveness check.
        let tmp2 = TempDir::new("spawn-liveness");
        let src_dir2 = tmp2.path.join("crates").join("demo").join("src");
        std::fs::create_dir_all(&src_dir2).unwrap();
        std::fs::write(src_dir2.join("lib.rs"), "pub fn pure() -> usize { 1 }\n").unwrap();
        let stale_v = check_production_spawns(&tmp2.path, &allow);
        assert!(stale_v.iter().any(|v| v.contains("已过期")), "{stale_v:?}");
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

        // Missing CORDIS_TEST_BLOCK_EXTERNAL_EGRESS, top-level RUSTUP_TOOLCHAIN override,
        // and missing rustc --version check in ci.yml must all fail.
        std::fs::write(
            tmp2.path.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.98.1\"\n",
        )
        .unwrap();
        std::fs::write(
            wf_dir2.join("ci.yml"),
            "permissions:\n  contents: read\nenv:\n  RUSTUP_TOOLCHAIN: stable\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n",
        )
        .unwrap();
        let egress_v = check_toolchain_and_ci_egress(&tmp2.path, &wf_dir2);
        assert!(
            egress_v
                .iter()
                .any(|p| p.contains("CORDIS_TEST_BLOCK_EXTERNAL_EGRESS")),
            "{egress_v:?}"
        );
        assert!(
            egress_v
                .iter()
                .any(|p| p.contains("顶层 `env.RUSTUP_TOOLCHAIN`")),
            "{egress_v:?}"
        );
        assert!(
            egress_v.iter().any(|p| p.contains("rustc --version")),
            "{egress_v:?}"
        );
    }

    #[test]
    fn rustc_version_guard_rejects_echo_comments_and_non_failing_steps() {
        assert!(step_verifies_rustc_version(
            "rustc --version | grep -q '^rustc 1\\.98\\.1 '",
            "1.98.1"
        ));
        assert!(step_verifies_rustc_version(
            "[[ \"$(rustc --version)\" == \"rustc 1.98.1 \"* ]]",
            "1.98.1"
        ));
        assert!(step_verifies_rustc_version(
            "ver=\"$(rustc --version)\"\n[[ \"$ver\" == \"rustc 1.98.1 \"* ]] || exit 1",
            "1.98.1"
        ));

        for bad in [
            "echo \"hint: rustc --version should be rustc 1.98.1\"",
            "printf 'rustc --version | grep -q \"^rustc 1.98.1 \"\\n'",
            "# rustc --version | grep -q '^rustc 1\\.98\\.1 '",
            "rustc --version | grep -q '^rustc 1\\.98\\.1 ' || true",
            "rustc --version | grep -q '^rustc 1\\.98\\.1 ' | cat",
            "rustc --version | grep -qv '^rustc 1\\.98\\.1 '",
            "rustc --version | grep -q '^rustc 1\\.98\\.10 '",
            "rustc --version; echo \"expected rustc 1.98.1\"",
        ] {
            assert!(
                !step_verifies_rustc_version(bad, "1.98.1"),
                "非失败断言 `{bad}` 必须被工具链守卫拒绝"
            );
        }

        let tmp = TempDir::new("echo-rustc-guard");
        let wf_dir = tmp.path.join(".github").join("workflows");
        std::fs::create_dir_all(&wf_dir).unwrap();
        std::fs::write(
            tmp.path.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.98.1\"\n",
        )
        .unwrap();
        std::fs::write(
            wf_dir.join("ci.yml"),
            "permissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    env:\n      CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: 'echo \"hint: rustc --version should be rustc 1.98.1\"'\n",
        )
        .unwrap();
        let problems = check_toolchain_and_ci_egress(&tmp.path, &wf_dir);
        assert!(
            problems.iter().any(|p| p.contains("rustc --version")),
            "仅含 echo 提示的 workflow 必须触发版本校验缺失告警：{problems:?}"
        );

        // 带 `if: false`、`if: ${{ false }}`、条件 `if:`、`continue-on-error: true`、
        // `continue-on-error: ${{ true }}` 或 job 级 `continue-on-error: true` 的版本断言
        // 不能阻断 CI，必须全部拒绝。
        for (label, job_extra, step_extra) in [
            ("step-if-false", "", "        if: false\n"),
            ("step-if-expr-false", "", "        if: ${{ false }}\n"),
            (
                "step-if-cond",
                "",
                "        if: github.event_name == 'release'\n",
            ),
            ("step-coe-true", "", "        continue-on-error: true\n"),
            (
                "step-coe-expr",
                "",
                "        continue-on-error: ${{ true }}\n",
            ),
            ("job-coe-true", "    continue-on-error: true\n", ""),
            ("job-if-false", "    if: false\n", ""),
            ("job-if-expr-false", "    if: ${{ false }}\n", ""),
        ] {
            let tmp_nb = TempDir::new(label);
            let wf_nb = tmp_nb.path.join(".github").join("workflows");
            std::fs::create_dir_all(&wf_nb).unwrap();
            std::fs::write(
                tmp_nb.path.join("rust-toolchain.toml"),
                "[toolchain]\nchannel = \"1.98.1\"\n",
            )
            .unwrap();
            let yaml = format!(
                "permissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n{job_extra}    env:\n      CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: \"rustc --version | grep -q '^rustc 1\\\\.98\\\\.1 '\"\n{step_extra}"
            );
            std::fs::write(wf_nb.join("ci.yml"), yaml).unwrap();
            let nb_problems = check_toolchain_and_ci_egress(&tmp_nb.path, &wf_nb);
            assert!(
                nb_problems.iter().any(|p| p.contains("rustc --version")),
                "非阻断版本断言夹具 `{label}` 必须被拒绝：{nb_problems:?}"
            );
        }

        // 显式 `continue-on-error: false` 且无 `if:` 的版本断言可阻断 CI，应放行。
        let tmp_ok = TempDir::new("step-coe-false");
        let wf_ok = tmp_ok.path.join(".github").join("workflows");
        std::fs::create_dir_all(&wf_ok).unwrap();
        std::fs::write(
            tmp_ok.path.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.98.1\"\n",
        )
        .unwrap();
        std::fs::write(
            wf_ok.join("ci.yml"),
            "permissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    env:\n      CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - continue-on-error: false\n        run: \"rustc --version | grep -q '^rustc 1\\\\.98\\\\.1 '\"\n",
        )
        .unwrap();
        let ok_problems = check_toolchain_and_ci_egress(&tmp_ok.path, &wf_ok);
        assert!(
            ok_problems.is_empty(),
            "显式 continue-on-error: false 的阻断断言应放行：{ok_problems:?}"
        );
    }

    #[test]
    fn r2_p1_ci_guard_rejects_toolchain_and_egress_bypasses() {
        for bypass in [
            "rustc --version | grep -q '^rustc 1\\.98\\.1 ' || exit 0",
            "rustc --version | grep -q '^rustc 1\\.98\\.1 ' || { exit 0; exit 1; }",
            "rustc --version | grep -q '^rustc 1\\.98\\.1 ' || exit 256",
            "rustc --version | grep -q '^rustc 1\\.98\\.1 ' || exit -256",
            "rustc --version | grep -q '^rustc 1\\.98\\.1 '; true",
            "rustc --version | grep -q '^rustc 1\\.98\\.1 '; exit 0",
            "rustc --version | grep -q '^rustc 1\\.98\\.1 ' &",
            "set +e\nrustc --version | grep -q '^rustc 1\\.98\\.1 '",
            "set +o errexit\nrustc --version | grep -q '^rustc 1\\.98\\.1 '",
        ] {
            assert!(
                !step_verifies_rustc_version(bypass, "1.98.1"),
                "绕过写法 `{bypass}` 必须被 rustc --version 守卫拒绝"
            );
        }

        // Renamed push/pull_request/merge_group/workflow_call workflows running cargo test
        // MUST enforce BOTH `rustc --version` AND `CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'`.
        for (name, trigger) in [
            ("pr-tests.yml", "on: [push, pull_request]"),
            ("merge-q.yml", "on: merge_group"),
            ("reusable.yml", "on: workflow_call"),
        ] {
            let tmp = TempDir::new(name);
            let wf_dir = tmp.path.join(".github").join("workflows");
            std::fs::create_dir_all(&wf_dir).unwrap();
            std::fs::write(
                tmp.path.join("rust-toolchain.toml"),
                "[toolchain]\nchannel = \"1.98.1\"\n",
            )
            .unwrap();
            std::fs::write(
                wf_dir.join("ci.yml"),
                "on: [push, pull_request]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    env:\n      CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: \"rustc --version | grep -q '^rustc 1\\\\.98\\\\.1 '\"\n      - run: cargo test --workspace --locked\n",
            )
            .unwrap();
            std::fs::write(
                wf_dir.join(name),
                format!("{trigger}\npermissions:\n  contents: read\njobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: cargo test --workspace --locked\n"),
            )
            .unwrap();
            let problems = check_toolchain_and_ci_egress(&tmp.path, &wf_dir);
            assert!(
                problems
                    .iter()
                    .any(|p| p.contains(name) && p.contains("rustc --version")),
                "{name} ({trigger}) 必须要求 rustc --version 校验：{problems:?}"
            );
            assert!(
                problems
                    .iter()
                    .any(|p| p.contains(name) && p.contains("CORDIS_TEST_BLOCK_EXTERNAL_EGRESS")),
                "{name} ({trigger}) 运行 cargo test 的 job 必须要求 CORDIS_TEST_BLOCK_EXTERNAL_EGRESS：{problems:?}"
            );
        }
    }

    #[test]
    fn r3_p3_egress_env_innermost_precedence_and_hardened_rustc_guard() {
        for bypass in [
            "set +eu\nrustc --version | grep -q '^rustc 1\\.98\\.1 '",
            "rustc --version | grep -q '^rustc 1\\.98\\.1 ' && echo ok",
            "rustc --version | grep -q '^rustc 1\\.98\\.1 ' || { true && exit 0; exit 1; }",
            "[[ ! \"$(rustc --version)\" == \"rustc 1.98.1 \"* ]]",
            "[ \"$(rustc --version)\" = \"rustc 1.98.1 \" -o 1 = 1 ]",
            "rustc --version | grep -q '^rustc 1\\.98\\.1 ' -v",
            "rustc --version | grep -q -e '' -e '^rustc 1\\.98\\.1 '",
            "if false; then\n  rustc --version | grep -q '^rustc 1\\.98\\.1 '\nfi",
            "cat <<'EOF'\nrustc --version | grep -q '^rustc 1\\.98\\.1 '\nEOF",
        ] {
            assert!(
                !step_verifies_rustc_version(bypass, "1.98.1"),
                "绕过写法 `{bypass}` 必须被 rustc --version 守卫拒绝"
            );
        }

        // Innermost env override (`CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '0'` at job or step level)
        // MUST override workflow-level `'1'` and fail the egress guard!
        for (label, job_env, step_env) in [
            (
                "job-override-zero",
                "    env:\n      CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '0'\n",
                "",
            ),
            (
                "step-override-zero",
                "",
                "        env:\n          CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '0'\n",
            ),
        ] {
            let tmp = TempDir::new(label);
            let wf_dir = tmp.path.join(".github").join("workflows");
            std::fs::create_dir_all(&wf_dir).unwrap();
            std::fs::write(
                tmp.path.join("rust-toolchain.toml"),
                "[toolchain]\nchannel = \"1.98.1\"\n",
            )
            .unwrap();
            std::fs::write(
                wf_dir.join("ci.yml"),
                format!(
                    "on: [push, pull_request]\npermissions:\n  contents: read\nenv:\n  CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'\njobs:\n  test:\n    runs-on: ubuntu-latest\n{job_env}    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: \"rustc --version | grep -q '^rustc 1\\\\.98\\\\.1 '\"\n      - run: cargo test --workspace --locked\n{step_env}"
                ),
            )
            .unwrap();
            let problems = check_toolchain_and_ci_egress(&tmp.path, &wf_dir);
            assert!(
                problems
                    .iter()
                    .any(|p| p.contains("CORDIS_TEST_BLOCK_EXTERNAL_EGRESS")),
                "{label} 将外网阻断变量覆写为 0 必须被拒绝：{problems:?}"
            );
        }
    }

    #[test]
    fn r4_p1_ci_egress_and_toolchain_guards_fail_closed_on_yaml_types_flags_and_inline_unset() {
        // 1. Non-string YAML scalars (int `0`, bool `false`, `null`, float `1.90`) must fail closed
        //    and NEVER fall back to outer workflow `'1'` or be silently ignored.
        let yaml_cases = [
            (
                "step-egress-int-0",
                "env:\n  CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: \"rustc --version | grep -q '^rustc 1\\\\.98\\\\.1 '\"\n      - env:\n          CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: 0\n        run: cargo test --workspace --locked\n",
            ),
            (
                "job-egress-bool-false",
                "env:\n  CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'\njobs:\n  test:\n    runs-on: ubuntu-latest\n    env:\n      CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: false\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: \"rustc --version | grep -q '^rustc 1\\\\.98\\\\.1 '\"\n      - run: cargo test --workspace --locked\n",
            ),
            (
                "step-egress-null",
                "env:\n  CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: \"rustc --version | grep -q '^rustc 1\\\\.98\\\\.1 '\"\n      - env:\n          CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: null\n        run: cargo test --workspace --locked\n",
            ),
            (
                "top-toolchain-float",
                "env:\n  RUSTUP_TOOLCHAIN: 1.90\n  CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: \"rustc --version | grep -q '^rustc 1\\\\.98\\\\.1 '\"\n      - run: cargo test --workspace --locked\n",
            ),
            (
                "with-toolchain-float",
                "env:\n  CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n        with:\n          toolchain: 1.90\n      - run: \"rustc --version | grep -q '^rustc 1\\\\.98\\\\.1 '\"\n      - run: cargo test --workspace --locked\n",
            ),
        ];

        for (label, body) in yaml_cases {
            let tmp = TempDir::new(label);
            let wf_dir = tmp.path.join(".github").join("workflows");
            std::fs::create_dir_all(&wf_dir).unwrap();
            std::fs::write(
                tmp.path.join("rust-toolchain.toml"),
                "[toolchain]\nchannel = \"1.98.1\"\n",
            )
            .unwrap();
            std::fs::write(
                wf_dir.join("ci.yml"),
                format!("on: [push, pull_request]\npermissions:\n  contents: read\n{body}"),
            )
            .unwrap();
            let problems = check_toolchain_and_ci_egress(&tmp.path, &wf_dir);
            assert!(
                !problems.is_empty(),
                "非字符串 YAML 标量夹具 `{label}` 必须 fail-closed 报错，实际放行"
            );
        }

        // 2. Cargo flags before `test` subcommand must still be recognized as running cargo tests.
        for cmd in [
            "cargo --locked test --workspace",
            "cargo +1.98.1 -q test",
            "cargo --offline --locked nextest run",
            ".\\cargo.cmd test --locked",
        ] {
            assert!(
                step_runs_cargo_tests(cmd),
                "`{cmd}` 必须被识别为测试执行命令"
            );
        }

        // 3. Inline shell weakening of `CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` must fail even when
        //    job-level `env.CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'` is set.
        for (label, steps_yaml) in [
            (
                "inline-unset",
                "      - run: |\n          unset CORDIS_TEST_BLOCK_EXTERNAL_EGRESS\n          cargo test --workspace --locked\n",
            ),
            (
                "inline-override-zero",
                "      - run: CORDIS_TEST_BLOCK_EXTERNAL_EGRESS=0 cargo test --workspace --locked\n",
            ),
            (
                "inline-env-u",
                "      - run: env -u CORDIS_TEST_BLOCK_EXTERNAL_EGRESS cargo test --workspace --locked\n",
            ),
            (
                "prior-step-github-env",
                "      - run: echo 'CORDIS_TEST_BLOCK_EXTERNAL_EGRESS=0' >> \"$GITHUB_ENV\"\n      - run: cargo test --workspace --locked\n",
            ),
            (
                "pwsh-override",
                "      - run: |\n          $env:CORDIS_TEST_BLOCK_EXTERNAL_EGRESS = '0'\n          cargo test --workspace --locked\n",
            ),
        ] {
            let tmp = TempDir::new(label);
            let wf_dir = tmp.path.join(".github").join("workflows");
            std::fs::create_dir_all(&wf_dir).unwrap();
            std::fs::write(
                tmp.path.join("rust-toolchain.toml"),
                "[toolchain]\nchannel = \"1.98.1\"\n",
            )
            .unwrap();
            std::fs::write(
                wf_dir.join("ci.yml"),
                format!(
                    "on: [push, pull_request]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    env:\n      CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'\n    steps:\n      - uses: dtolnay/rust-toolchain@01e2821fc38dbca62c2557c927b33938a2e005fd # 1.98.1\n      - run: \"rustc --version | grep -q '^rustc 1\\\\.98\\\\.1 '\"\n{steps_yaml}"
                ),
            )
            .unwrap();
            let problems = check_toolchain_and_ci_egress(&tmp.path, &wf_dir);
            assert!(
                problems
                    .iter()
                    .any(|p| p.contains("CORDIS_TEST_BLOCK_EXTERNAL_EGRESS")),
                "内联削弱外网阻断变量 `{label}` 必须被拒绝：{problems:?}"
            );
        }
    }

    #[test]
    fn r4_p1_ast_guards_catch_inline_mod_extern_crate_glob_reexport_macros_and_fn_refs() {
        // 1. Glob re-export of restricted module in lib.rs must fail closed.
        assert!(
            collect_restricted_root_reexports("pub use service::*;", &["service", "plugin"])
                .is_err(),
            "lib.rs 中 `pub use service::*;` 必须 fail-closed 报错"
        );
        // Module-level rename re-export `pub use service as svc;` must also be captured.
        let renamed =
            collect_restricted_root_reexports("pub use service as svc;", &["service", "plugin"])
                .unwrap();
        assert!(
            renamed.contains("svc"),
            "lib.rs 中 `pub use service as svc;` 必须进入受限根重导出集合：{renamed:?}"
        );

        let parts = || vec!["adapters".to_string(), "openai_completions".to_string()];
        let reexports = collect_restricted_root_reexports(
            "pub use service::ProviderService;\npub use service as svc;",
            &["service", "plugin"],
        )
        .unwrap();

        for bad_adapter in [
            "mod inner { use super::super::super::service::ProviderService; }",
            "mod a { mod b { fn f() { let _ = super::super::super::super::plugin::ProviderPlugin; } } }",
            "extern crate self as me; use me::service::ProviderService;",
            "use me::ProviderService; extern crate self as me;",
            "use cordis_agent_provider::service::ProviderService;",
            "use crate::svc::ProviderService;",
            "fn f() { my_macro!(crate::service::ProviderService); }",
        ] {
            let v = check_adapter_source(bad_adapter, "adapter.rs", parts(), &reexports);
            assert!(
                !v.is_empty(),
                "adapter 边界绕过写法 `{bad_adapter}` 必须被检出，实际漏过"
            );
        }

        // 2. Spawn inventory must catch macro bodies, non-call fn pointer refs, and spawn_*_on/unchecked.
        for bad_spawn in [
            "fn f() { tokio::select! { _ = async { tokio::spawn(async {}) } => {} } }",
            "fn f(h: &Handle) { tokio::select! { _ = h.spawn(async {}) => {} } }",
            "fn f() { let launch = tokio::spawn; let _ = launch; }",
            "use tokio::spawn as go; fn f() { let p = go; let _ = p; }",
            "fn f(js: &mut JoinSet<()>, h: &Handle) { js.spawn_blocking_on(|| {}, h); }",
            "fn f(js: &mut JoinSet<()>, h: &Handle) { js.spawn_local_on(async {}, h); }",
            "fn f(b: std::thread::Builder) { unsafe { let _ = b.spawn_unchecked(|| {}); } }",
        ] {
            let spawns = collect_production_spawns_in_source(bad_spawn, "probe.rs").unwrap();
            assert!(
                !spawns.is_empty(),
                "生产 spawn 绕过写法 `{bad_spawn}` 必须被检出，实际漏过"
            );
        }
    }
}
