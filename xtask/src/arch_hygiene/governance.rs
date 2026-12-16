use super::ParsedCrateSources;
use crate::arch::has_cfg_test;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use syn::visit::{self, Visit};
use syn::Attribute;

#[derive(Debug, Clone, Copy)]
pub(crate) struct UnsafeAllowEntry {
    pub file: &'static str,
    pub count: usize,
    pub reason: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TooManyArgsExemption {
    pub file: &'static str,
    pub count: usize,
    pub reason: &'static str,
}

/// Crates allowed to use `#![deny(unsafe_code)]` instead of `#![forbid(unsafe_code)]` solely
/// because they contain explicitly audited OS FFI in `UNSAFE_ALLOW_SITES`.
pub(crate) const UNSAFE_DENY_CRATES: &[&str] = &["elfin-tools", "elfin-sandbox"];

/// Liveness-pinned allowlist for every `#[allow(unsafe_code)]` attribute in production code
/// (`crates/*/src/**`, excluding `#[cfg(test)]`). Adding a new site or leaving a stale entry
/// fails `xtask arch` immediately.
pub(crate) const UNSAFE_ALLOW_SITES: &[UnsafeAllowEntry] = &[
    UnsafeAllowEntry {
        file: "crates/tools/src/windows_path.rs",
        count: 1,
        reason: "Read-only Win32 final path and drive mapping queries for an open file handle",
    },
    UnsafeAllowEntry {
        file: "crates/tools/src/shell/platform.rs",
        count: 1,
        reason:
            "Audited Windows console codepage FFI (GetConsoleOutputCP/GetACP/MultiByteToWideChar)",
    },
    UnsafeAllowEntry {
        file: "crates/sandbox/src/inplace/windows_acl.rs",
        count: 1,
        reason: "Audited Win32 NTFS ACL and AppContainer profile SID management FFI",
    },
    UnsafeAllowEntry {
        file: "crates/sandbox/src/inplace/windows.rs",
        count: 1,
        reason: "Audited Win32 AppContainer CreateProcessW and token verification FFI",
    },
];

/// Liveness-pinned high-water-mark ratchet for `#[allow(clippy::too_many_arguments)]` in
/// production code (`crates/*/src/**`, excluding `#[cfg(test)]`). All legacy exemptions have been
/// eliminated; any new `#[allow(clippy::too_many_arguments)]` fails `xtask arch` immediately.
pub(crate) const TOO_MANY_ARGS_EXEMPTIONS: &[TooManyArgsExemption] = &[];

// ============================================================================
// 1. Unsafe Code Policy & Liveness-Pinned Allowlist Guard
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootUnsafeLint {
    Forbid,
    Deny,
    None,
}

fn attr_mentions_lint(attr: &Attribute, kind: &str, target: &str) -> bool {
    if !attr.path().is_ident(kind) {
        return false;
    }
    let mut found = false;
    let _ = attr.parse_nested_meta(|meta| {
        let path_str = meta
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect::<Vec<_>>()
            .join("::");
        if path_str == target {
            found = true;
        }
        Ok(())
    });
    found
}

fn root_unsafe_lint(attrs: &[Attribute]) -> RootUnsafeLint {
    for attr in attrs {
        if matches!(attr.style, syn::AttrStyle::Inner(_)) {
            if attr_mentions_lint(attr, "forbid", "unsafe_code") {
                return RootUnsafeLint::Forbid;
            }
            if attr_mentions_lint(attr, "deny", "unsafe_code") {
                return RootUnsafeLint::Deny;
            }
        }
    }
    RootUnsafeLint::None
}

struct AttrLintCounter {
    target_lint: &'static str,
    count: usize,
}

impl AttrLintCounter {
    fn check_attrs(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            if attr_mentions_lint(attr, "allow", self.target_lint) {
                self.count += 1;
            }
        }
    }
}

impl<'ast> Visit<'ast> for AttrLintCounter {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        let attrs = match node {
            syn::Item::Fn(i) => Some(&i.attrs),
            syn::Item::Mod(i) => Some(&i.attrs),
            syn::Item::Impl(i) => Some(&i.attrs),
            syn::Item::Struct(i) => Some(&i.attrs),
            syn::Item::Enum(i) => Some(&i.attrs),
            syn::Item::Trait(i) => Some(&i.attrs),
            syn::Item::ForeignMod(i) => Some(&i.attrs),
            syn::Item::Static(i) => Some(&i.attrs),
            syn::Item::Const(i) => Some(&i.attrs),
            syn::Item::Type(i) => Some(&i.attrs),
            syn::Item::Use(i) => Some(&i.attrs),
            _ => None,
        };
        if let Some(a) = attrs {
            if has_cfg_test(a) {
                return;
            }
            self.check_attrs(a);
        }
        visit::visit_item(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        self.check_attrs(&node.attrs);
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        self.check_attrs(&node.attrs);
        visit::visit_trait_item_fn(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.check_attrs(&node.attrs);
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        match node {
            syn::Stmt::Local(l) => self.check_attrs(&l.attrs),
            syn::Stmt::Expr(syn::Expr::Block(b), _) => self.check_attrs(&b.attrs),
            _ => {}
        }
        visit::visit_stmt(self, node);
    }
}

fn count_allow_lint_in_file(ast: &syn::File, target_lint: &'static str) -> usize {
    let mut visitor = AttrLintCounter {
        target_lint,
        count: 0,
    };
    for attr in &ast.attrs {
        if attr_mentions_lint(attr, "allow", target_lint) {
            visitor.count += 1;
        }
    }
    visitor.visit_file(ast);
    visitor.count
}

pub(crate) fn check_unsafe_code_policy_with(
    parsed_crates: &[ParsedCrateSources],
    deny_crates: &[&str],
    allow_sites: &[UnsafeAllowEntry],
) -> Vec<String> {
    let mut violations = Vec::new();
    let deny_set: BTreeSet<&str> = deny_crates.iter().copied().collect();
    let mut allow_map: BTreeMap<&str, UnsafeAllowEntry> = BTreeMap::new();
    for &entry in allow_sites {
        if allow_map.insert(entry.file, entry).is_some() {
            violations.push(format!(
                "UNSAFE_ALLOW_SITES 存在重复条目 `{}`。Fix: 合并重复条目",
                entry.file
            ));
        }
        if entry.reason.trim().is_empty() || entry.count == 0 {
            violations.push(format!(
                "UNSAFE_ALLOW_SITES 条目 `{}` 必须包含非空 reason 且 count > 0",
                entry.file
            ));
        }
    }

    let mut actual_sites: BTreeMap<String, usize> = BTreeMap::new();
    let mut crate_unsafe_totals: BTreeMap<String, usize> = BTreeMap::new();

    for krate in parsed_crates {
        let crate_name = krate.spec.crate_ident.replace('_', "-");
        let is_deny_allowed = deny_set.contains(crate_name.as_str());
        let mut crate_sites = 0usize;

        for file in &krate.files {
            if file.is_lib_rs || file.is_bin {
                let lint = root_unsafe_lint(&file.ast.attrs);
                if file.is_lib_rs && is_deny_allowed {
                    if lint != RootUnsafeLint::Deny && lint != RootUnsafeLint::Forbid {
                        violations.push(format!(
                            "{}: crate 根文件缺少 `#![deny(unsafe_code)]` 或 `#![forbid(unsafe_code)]`（fail closed）",
                            file.rel_posix
                        ));
                    }
                } else if lint != RootUnsafeLint::Forbid {
                    violations.push(format!(
                        "{}: crate 根文件必须声明 `#![forbid(unsafe_code)]`（当前为 {:?}）；如需审计后的 OS FFI，请显式登记 UNSAFE_DENY_CRATES 与 UNSAFE_ALLOW_SITES",
                        file.rel_posix, lint
                    ));
                }
            }

            let count = count_allow_lint_in_file(&file.ast, "unsafe_code");
            if count > 0 {
                actual_sites.insert(file.rel_posix.clone(), count);
                crate_sites += count;
            }
        }
        crate_unsafe_totals.insert(crate_name, crate_sites);
    }

    for (file, &count) in &actual_sites {
        match allow_map.get(file.as_str()) {
            None => violations.push(format!(
                "{file}: 发现 {count} 处未登记的 `#[allow(unsafe_code)]`。Fix: 移除 unsafe，或经审计后登记到 xtask/src/arch_hygiene/governance.rs::UNSAFE_ALLOW_SITES 与 CONTRIBUTING.md"
            )),
            Some(entry) if count != entry.count => violations.push(format!(
                "{file}: `#[allow(unsafe_code)]` 实际数量为 {count}，与 UNSAFE_ALLOW_SITES 登记值 {} 不一致。Fix: 同步更新审计白名单",
                entry.count
            )),
            Some(_) => {}
        }
    }

    for entry in allow_sites {
        if !actual_sites.contains_key(entry.file) {
            violations.push(format!(
                "{}: UNSAFE_ALLOW_SITES 条目已过期（未发现 `#[allow(unsafe_code)]`）。Fix: 删除过期豁免",
                entry.file
            ));
        }
    }

    for &deny_crate in deny_crates {
        let live = crate_unsafe_totals.get(deny_crate).copied().unwrap_or(0);
        if live == 0 {
            violations.push(format!(
                "UNSAFE_DENY_CRATES 中的 `{deny_crate}` 已无任何 `#[allow(unsafe_code)]`，请升级回 `#![forbid(unsafe_code)]` 并移除豁免"
            ));
        }
    }

    violations
}

pub(crate) fn check_unsafe_code_policy(parsed_crates: &[ParsedCrateSources]) -> Vec<String> {
    check_unsafe_code_policy_with(parsed_crates, UNSAFE_DENY_CRATES, UNSAFE_ALLOW_SITES)
}

// ============================================================================
// 2. `#[allow(clippy::too_many_arguments)]` High-Water-Mark Ratchet
// ============================================================================

pub(crate) fn check_too_many_arguments_ratchet_with(
    parsed_crates: &[ParsedCrateSources],
    exemptions: &[TooManyArgsExemption],
) -> Vec<String> {
    let mut violations = Vec::new();
    let mut allow_map: BTreeMap<&str, TooManyArgsExemption> = BTreeMap::new();
    for &ex in exemptions {
        if allow_map.insert(ex.file, ex).is_some() {
            violations.push(format!(
                "TOO_MANY_ARGS_EXEMPTIONS 存在重复条目 `{}`。Fix: 合并重复条目",
                ex.file
            ));
        }
        if ex.reason.trim().is_empty() || ex.count == 0 {
            violations.push(format!(
                "TOO_MANY_ARGS_EXEMPTIONS 条目 `{}` 必须包含非空 reason 且 count > 0",
                ex.file
            ));
        }
    }

    let mut actual: BTreeMap<String, usize> = BTreeMap::new();
    for krate in parsed_crates {
        for file in &krate.files {
            let count = count_allow_lint_in_file(&file.ast, "clippy::too_many_arguments");
            if count > 0 {
                actual.insert(file.rel_posix.clone(), count);
            }
        }
    }

    for (file, &count) in &actual {
        match allow_map.get(file.as_str()) {
            None => violations.push(format!(
                "{file}: 新增了 {count} 处 `#[allow(clippy::too_many_arguments)]`。Fix: 用参数结构体收口函数签名，禁止新增豁免"
            )),
            Some(ex) if count > ex.count => violations.push(format!(
                "{file}: `#[allow(clippy::too_many_arguments)]` 增至 {count} 处，突破棘轮上限 {}。Fix: 用参数结构体收口新增函数参数",
                ex.count
            )),
            Some(ex) if count < ex.count => violations.push(format!(
                "{file}: `#[allow(clippy::too_many_arguments)]` 已降至 {count} 处（< 棘轮上限 {}）。Fix: 下调 TOO_MANY_ARGS_EXEMPTIONS 以收紧棘轮",
                ex.count
            )),
            Some(_) => {}
        }
    }

    for ex in exemptions {
        if !actual.contains_key(ex.file) {
            violations.push(format!(
                "{}: `#[allow(clippy::too_many_arguments)]` 已清零，TOO_MANY_ARGS_EXEMPTIONS 条目已过期。Fix: 删除该条目以收紧棘轮",
                ex.file
            ));
        }
    }

    violations
}

pub(crate) fn check_too_many_arguments_ratchet(
    repo_root: &Path,
    parsed_crates: &[ParsedCrateSources],
) -> Vec<String> {
    let mut violations =
        check_too_many_arguments_ratchet_with(parsed_crates, TOO_MANY_ARGS_EXEMPTIONS);
    // Dogfood our own zero-exemption ratchet on `xtask/src/**` too so governance code never
    // silently exempts itself from production lint standards.
    let xtask_src = repo_root.join("xtask").join("src");
    if xtask_src.is_dir() {
        let mut paths = Vec::new();
        crate::arch::collect_rs_files(&xtask_src, &mut paths);
        for path in paths {
            let label = crate::arch::rel_posix(&path, repo_root);
            if let Ok(source) = std::fs::read_to_string(&path) {
                if let Ok(ast) = syn::parse_file(&source) {
                    let count = count_allow_lint_in_file(&ast, "clippy::too_many_arguments");
                    if count > 0 {
                        violations.push(format!(
                            "{label}: xtask 自身也不允许使用 `#[allow(clippy::too_many_arguments)]`（发现 {count} 处）。Fix: 用参数结构体收口函数签名"
                        ));
                    }
                }
            }
        }
    }
    violations
}

// ============================================================================
// 3. README <-> Cargo.toml `corin` Version Sync Guard (Fail-Closed on 0 Hits)
// ============================================================================

fn extract_semver_prefix(s: &str) -> Option<&str> {
    let end = s
        .bytes()
        .take_while(|b| b.is_ascii_digit() || *b == b'.')
        .count();
    let cand = &s[..end];
    let parts: Vec<&str> = cand.split('.').collect();
    if parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        Some(cand)
    } else {
        None
    }
}

fn extract_corin_version_from_cargo_toml(root_cargo_toml: &str) -> Option<String> {
    for line in root_cargo_toml.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("corin = ") else {
            continue;
        };
        let rest = rest.trim();
        if let Some(unquoted) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
            if extract_semver_prefix(unquoted) == Some(unquoted) {
                return Some(unquoted.to_string());
            }
        }
        // Also support inline-table form: `corin = { version = "1.4.0", ... }`.
        if rest.starts_with('{') {
            if let Some(after_ver) = rest.split("version").nth(1) {
                let after_eq = after_ver.trim_start().strip_prefix('=')?.trim_start();
                if let Some(after_q) = after_eq.strip_prefix('"') {
                    if let Some(end_q) = after_q.find('"') {
                        let ver = &after_q[..end_q];
                        if extract_semver_prefix(ver) == Some(ver) {
                            return Some(ver.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

pub(crate) fn check_readme_corin_version_sync_str(
    root_cargo_toml: &str,
    readme_md: &str,
) -> Vec<String> {
    let mut violations = Vec::new();
    let Some(expected) = extract_corin_version_from_cargo_toml(root_cargo_toml) else {
        violations.push(
            "Cargo.toml: 未能从根 Cargo.toml 解析 `corin` 版本号（fail closed）。Fix: 检查 `[workspace.dependencies]` 中的 `corin` 声明"
                .to_string(),
        );
        return violations;
    };

    let mut matched_citations = 0usize;

    // Detect stale `corin` version references in README.md across BOTH structured markdown forms
    // (``[`corin`](...) `X.Y.Z` ``, `` `corin-process` `X.Y.Z` ``) AND prose references
    // (`Corin X.Y.Z`, `corin X.Y.Z`, `corin-process X.Y.Z`). Fail closed if 0 citations match so
    // a README wording change can never silently turn this guard into a no-op green light.
    for (idx, line) in readme_md.lines().enumerate() {
        let line_no = idx + 1;
        let mut seen_on_line = BTreeSet::new();
        for marker in ["[`corin`](", "`corin-process` `"] {
            if let Some(pos) = line.find(marker) {
                let tail = &line[pos + marker.len()..];
                let search = if marker.ends_with('`') {
                    tail
                } else if let Some(after_link) = tail.find(") `") {
                    &tail[after_link + 3..]
                } else {
                    continue;
                };
                if let Some(end_bt) = search.find('`') {
                    let cited = &search[..end_bt];
                    if extract_semver_prefix(cited) == Some(cited) {
                        matched_citations += 1;
                        seen_on_line.insert((pos, cited.to_string()));
                        if cited != expected {
                            violations.push(format!(
                                "README.md:{line_no}: 文档引用 corin 版本 `{cited}`，与根 Cargo.toml 锁定的 `{expected}` 不一致。Fix: 同步更新 README.md 版本号"
                            ));
                        }
                    }
                }
            }
        }

        // Prose scan: case-insensitive `corin <X.Y.Z>` or `corin-process <X.Y.Z>` (optionally backticked).
        let lower = line.to_ascii_lowercase();
        for needle in ["corin-process ", "corin "] {
            let mut offset = 0usize;
            while let Some(rel) = lower[offset..].find(needle) {
                let abs = offset + rel;
                let prev_is_ident = abs > 0
                    && matches!(
                        lower.as_bytes()[abs - 1],
                        b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'
                    );
                offset = abs + needle.len();
                if prev_is_ident {
                    continue;
                }
                let after = line[offset..].trim_start_matches('`');
                if let Some(cited) = extract_semver_prefix(after) {
                    if !seen_on_line.iter().any(|(_, c)| c == cited) {
                        matched_citations += 1;
                        if cited != expected {
                            violations.push(format!(
                                "README.md:{line_no}: 文档引用 corin 版本 `{cited}`，与根 Cargo.toml 锁定的 `{expected}` 不一致。Fix: 同步更新 README.md 版本号"
                            ));
                        }
                    }
                }
            }
        }
    }

    if matched_citations == 0 {
        violations.push(format!(
            "README.md: 未检测到任何 Corin 版本号引用（期望与根 Cargo.toml 锁定的 `{expected}` 对齐，fail closed 以防门禁静默空转）。Fix: 在 README.md 中明示 `Corin {expected}`"
        ));
    }

    violations
}

pub(crate) fn check_readme_corin_version_sync(repo_root: &Path) -> Vec<String> {
    let cargo_toml = match std::fs::read_to_string(repo_root.join("Cargo.toml")) {
        Ok(s) => s,
        Err(err) => return vec![format!("读取根 Cargo.toml 失败: {err}")],
    };
    let readme_md = match std::fs::read_to_string(repo_root.join("README.md")) {
        Ok(s) => s,
        Err(err) => return vec![format!("读取 README.md 失败: {err}")],
    };
    check_readme_corin_version_sync_str(&cargo_toml, &readme_md)
}

pub(crate) fn check_contributing_governance_sync_str(
    contributing_md: &str,
    unsafe_allow_sites: &[UnsafeAllowEntry],
    max_src_file_lines: usize,
) -> Vec<String> {
    let mut violations = Vec::new();
    for entry in unsafe_allow_sites {
        let needle = format!("`{}`", entry.file);
        if !contributing_md.contains(&needle) {
            violations.push(format!(
                "CONTRIBUTING.md: 未同步登记审计后的 unsafe FFI 文件 {needle}（对应 UNSAFE_ALLOW_SITES）。Fix: 更新 CONTRIBUTING.md 中的 unsafe FFI 文件列表"
            ));
        }
    }
    let cap_needle = format!("`{max_src_file_lines}`");
    if !contributing_md.contains(&cap_needle) {
        violations.push(format!(
            "CONTRIBUTING.md: 未同步单文件行数红线 {cap_needle}（对应 MAX_SRC_FILE_LINES）。Fix: 更新 CONTRIBUTING.md 中的文件行数上限"
        ));
    }
    violations
}

pub(crate) fn check_contributing_governance_sync(repo_root: &Path) -> Vec<String> {
    let contributing_md = match std::fs::read_to_string(repo_root.join("CONTRIBUTING.md")) {
        Ok(s) => s,
        Err(err) => return vec![format!("读取 CONTRIBUTING.md 失败: {err}")],
    };
    check_contributing_governance_sync_str(
        &contributing_md,
        UNSAFE_ALLOW_SITES,
        super::MAX_SRC_FILE_LINES,
    )
}

// ============================================================================
// 4. Corin ADR 0016 Sync Primitive Discipline Guard (Two-Pass Alias-Aware)
// ============================================================================

const FORBIDDEN_STD_SYNC_ITEMS: &[&str] = &[
    "Mutex",
    "RwLock",
    "Condvar",
    "PoisonError",
    "MutexGuard",
    "RwLockReadGuard",
    "RwLockWriteGuard",
];

/// Unified test-context classifier shared by ADR 0015 / ADR 0016 guards so production-only and
/// test-only rules partition every AST node cleanly without blind spots.
pub(super) fn is_test_context_attrs(attrs: &[Attribute]) -> bool {
    if has_cfg_test(attrs) {
        return true;
    }
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "test")
    })
}

pub(super) fn item_attrs(node: &syn::Item) -> Option<&[Attribute]> {
    match node {
        syn::Item::Fn(i) => Some(&i.attrs),
        syn::Item::Mod(i) => Some(&i.attrs),
        syn::Item::Impl(i) => Some(&i.attrs),
        syn::Item::Struct(i) => Some(&i.attrs),
        syn::Item::Enum(i) => Some(&i.attrs),
        syn::Item::Trait(i) => Some(&i.attrs),
        syn::Item::Use(i) => Some(&i.attrs),
        syn::Item::Static(i) => Some(&i.attrs),
        syn::Item::Const(i) => Some(&i.attrs),
        syn::Item::Type(i) => Some(&i.attrs),
        syn::Item::ExternCrate(i) => Some(&i.attrs),
        _ => None,
    }
}

struct StdSyncUsePass {
    std_aliases: BTreeSet<String>,
    std_sync_aliases: BTreeSet<String>,
    hits: Vec<String>,
}

impl StdSyncUsePass {
    fn visit_use_tree(&mut self, prefix: &[String], tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Path(p) => {
                let mut next = prefix.to_vec();
                next.push(p.ident.to_string());
                self.visit_use_tree(&next, &p.tree);
            }
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    self.visit_use_tree(prefix, item);
                }
            }
            syn::UseTree::Name(n) => {
                let name = n.ident.to_string();
                let mut full = prefix.to_vec();
                if name != "self" {
                    full.push(name);
                }
                self.record_use_binding(&full, None);
            }
            syn::UseTree::Rename(r) => {
                let orig = r.ident.to_string();
                let alias = r.rename.to_string();
                let mut full = prefix.to_vec();
                if orig != "self" {
                    full.push(orig);
                }
                self.record_use_binding(&full, Some(alias));
            }
            syn::UseTree::Glob(_) => {
                if self.is_std_sync_path(prefix) {
                    self.hits.push("std::sync::*".to_string());
                }
            }
        }
    }

    fn is_std_sync_path(&self, segs: &[String]) -> bool {
        (segs.len() == 2 && self.std_aliases.contains(&segs[0]) && segs[1] == "sync")
            || (segs.len() == 1 && self.std_sync_aliases.contains(&segs[0]))
    }

    fn record_use_binding(&mut self, full: &[String], alias: Option<String>) {
        if full.is_empty() {
            return;
        }
        let bound_name = alias.unwrap_or_else(|| full[full.len() - 1].clone());
        if full.len() == 1 && self.std_aliases.contains(&full[0]) {
            self.std_aliases.insert(bound_name);
            return;
        }
        if self.is_std_sync_path(full) {
            self.std_sync_aliases.insert(bound_name);
            return;
        }
        if let Some(item) = self.match_forbidden_path(full) {
            self.hits.push(format!("std::sync::{item}"));
        }
    }

    fn match_forbidden_path<'a>(&self, segs: &'a [String]) -> Option<&'a str> {
        if segs.len() >= 3 && self.std_aliases.contains(&segs[0]) && segs[1] == "sync" {
            let item = segs[2].as_str();
            if FORBIDDEN_STD_SYNC_ITEMS.contains(&item) {
                return Some(item);
            }
        }
        if segs.len() >= 2 && self.std_sync_aliases.contains(&segs[0]) {
            let item = segs[1].as_str();
            if FORBIDDEN_STD_SYNC_ITEMS.contains(&item) {
                return Some(item);
            }
        }
        None
    }
}

impl<'ast> Visit<'ast> for StdSyncUsePass {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        if item_attrs(node).is_some_and(is_test_context_attrs) {
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if is_test_context_attrs(&node.attrs) {
            return;
        }
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if is_test_context_attrs(&node.attrs) {
            return;
        }
        visit::visit_trait_item_fn(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        if node.ident == "std" {
            if let Some((_, alias)) = &node.rename {
                self.std_aliases.insert(alias.to_string());
            }
        }
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        self.visit_use_tree(&[], &node.tree);
    }
}

struct StdSyncPathScanner<'a> {
    use_pass: &'a StdSyncUsePass,
    hits: Vec<String>,
}

impl<'ast> Visit<'ast> for StdSyncPathScanner<'_> {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        if item_attrs(node).is_some_and(is_test_context_attrs) {
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if is_test_context_attrs(&node.attrs) {
            return;
        }
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if is_test_context_attrs(&node.attrs) {
            return;
        }
        visit::visit_trait_item_fn(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let segs: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
        if let Some(item) = self.use_pass.match_forbidden_path(&segs) {
            self.hits.push(format!("std::sync::{item}"));
        }
        visit::visit_path(self, node);
    }
}

pub(crate) fn check_sync_primitive_discipline_in_ast(
    rel_path: &str,
    ast: &syn::File,
) -> Vec<String> {
    let mut use_pass = StdSyncUsePass {
        std_aliases: BTreeSet::from(["std".to_string()]),
        std_sync_aliases: BTreeSet::new(),
        hits: Vec::new(),
    };
    // Fixed-point alias collection handles chained aliases and bottom-of-file `use` items.
    loop {
        let before = (use_pass.std_aliases.len(), use_pass.std_sync_aliases.len());
        use_pass.visit_file(ast);
        let after = (use_pass.std_aliases.len(), use_pass.std_sync_aliases.len());
        if after == before {
            break;
        }
    }

    let mut scanner = StdSyncPathScanner {
        use_pass: &use_pass,
        hits: Vec::new(),
    };
    scanner.visit_file(ast);

    let path_hits = scanner.hits;
    let unique: BTreeSet<String> = use_pass.hits.into_iter().chain(path_hits).collect();
    if unique.is_empty() {
        return Vec::new();
    }
    let list = unique.into_iter().collect::<Vec<_>>().join(", ");
    vec![format!(
        "{rel_path}: 生产代码禁止直接使用 `{list}`（Corin ADR 0016）。Fix: 改用 `corin::core::sync::{{Mutex, RwLock, Condvar}}`"
    )]
}

pub(crate) fn check_sync_primitive_discipline(parsed_crates: &[ParsedCrateSources]) -> Vec<String> {
    let mut violations = Vec::new();
    for krate in parsed_crates {
        // Tier-0 `agent-ir` has zero `corin` dependency by design.
        if krate.spec.dir_name == "agent-ir" {
            continue;
        }
        for file in &krate.files {
            violations.extend(check_sync_primitive_discipline_in_ast(
                &file.rel_posix,
                &file.ast,
            ));
        }
    }
    violations
}

// ============================================================================
// 5. Corin ADR 0016 Level-Triggered Test Handshake Guard
// ============================================================================

struct NotifyWaitersVisitor {
    in_test_context: bool,
    count: usize,
}

impl<'ast> Visit<'ast> for NotifyWaitersVisitor {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        let prev = self.in_test_context;
        if item_attrs(node).is_some_and(is_test_context_attrs) {
            self.in_test_context = true;
        }
        visit::visit_item(self, node);
        self.in_test_context = prev;
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        let prev = self.in_test_context;
        if is_test_context_attrs(&node.attrs) {
            self.in_test_context = true;
        }
        visit::visit_impl_item_fn(self, node);
        self.in_test_context = prev;
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if self.in_test_context && node.method == "notify_waiters" {
            self.count += 1;
        }
        visit::visit_expr_method_call(self, node);
    }
}

pub(crate) fn check_test_notify_waiters_in_ast(
    rel_path: &str,
    ast: &syn::File,
    whole_file_is_test: bool,
) -> Vec<String> {
    let mut visitor = NotifyWaitersVisitor {
        in_test_context: whole_file_is_test,
        count: 0,
    };
    visitor.visit_file(ast);
    if visitor.count == 0 {
        return Vec::new();
    }
    vec![format!(
        "{rel_path}: 测试代码发现 {} 处边沿触发 `notify_waiters()`（Corin ADR 0016 §2.3）。Fix: 改用电平触发 `Latch`（`tokio::sync::watch`）或单等待者 `notify_one()`",
        visitor.count
    )]
}

pub(crate) fn check_test_level_triggered_handshakes(
    repo_root: &Path,
    parsed_crates: &[ParsedCrateSources],
) -> Vec<String> {
    let mut violations = Vec::new();
    for krate in parsed_crates {
        for file in &krate.files {
            violations.extend(check_test_notify_waiters_in_ast(
                &file.rel_posix,
                &file.ast,
                false,
            ));
        }
        let tests_dir = repo_root
            .join("crates")
            .join(krate.spec.dir_name)
            .join("tests");
        if tests_dir.is_dir() {
            let mut test_files = Vec::new();
            crate::arch::collect_rs_files(&tests_dir, &mut test_files);
            for path in test_files {
                let label = crate::arch::rel_posix(&path, repo_root);
                match std::fs::read_to_string(&path)
                    .map_err(|e| format!("{label}: 读取失败: {e}"))
                    .and_then(|src| {
                        syn::parse_file(&src).map_err(|e| format!("{label}: syn 解析失败: {e}"))
                    }) {
                    Ok(ast) => {
                        violations.extend(check_test_notify_waiters_in_ast(&label, &ast, true));
                    }
                    Err(err) => violations.push(err),
                }
            }
        }
    }
    violations
}
