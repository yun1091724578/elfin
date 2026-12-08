use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use syn::visit::{self, Visit};

use super::boundaries::{collect_rs_files, parse_path_segment_ident, rel_posix};
use super::ident_name;

// ============================================================================
// 3. Production Task / Thread Spawn Inventory (`syn` AST + Liveness Pinning)
// ============================================================================

/// Returns `true` iff `attrs` contains a `#[cfg(...)]` predicate that is ONLY active under
/// `cfg(test)` (e.g. `#[cfg(test)]` or `#[cfg(all(test, unix))]`). Notably returns `false`
/// for `#[cfg(not(test))]` and `#[cfg(any(test, feature = "x"))]` so production code is never skipped.
pub(crate) fn has_cfg_test(attrs: &[syn::Attribute]) -> bool {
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
pub(crate) struct ObservedSpawn {
    enclosing_fn: String,
    pub(crate) call_kind: String,
}

fn impl_scope_label(item_impl: &syn::ItemImpl) -> String {
    let self_ty = match &*item_impl.self_ty {
        syn::Type::Path(tp) => tp
            .path
            .segments
            .last()
            .map(|s| ident_name(&s.ident))
            .unwrap_or_else(|| "<impl>".to_string()),
        _ => "<impl>".to_string(),
    };
    if let Some((_, trait_path, _)) = &item_impl.trait_ {
        let tr = trait_path
            .segments
            .last()
            .map(|s| ident_name(&s.ident))
            .unwrap_or_else(|| "<trait>".to_string());
        format!("<{self_ty} as {tr}>")
    } else {
        self_ty
    }
}

/// Pass 1 of production spawn inventory: pre-collect ALL non-`#[cfg(test)]` `use` imports of
/// spawn functions/aliases anywhere in the file so declaration order (`fn f() { go(); } use ... as go;`)
/// can never evade Pass 2.
struct SpawnImportCollector {
    imported_spawn_idents: BTreeSet<String>,
    reexported_spawns: Vec<ObservedSpawn>,
}

impl SpawnImportCollector {
    fn new() -> Self {
        Self {
            imported_spawn_idents: BTreeSet::new(),
            reexported_spawns: Vec::new(),
        }
    }

    fn record_use_tree(
        &mut self,
        prefix: &mut Vec<String>,
        tree: &syn::UseTree,
        is_reexport: bool,
    ) {
        match tree {
            syn::UseTree::Path(p) => {
                prefix.push(ident_name(&p.ident));
                self.record_use_tree(prefix, &p.tree, is_reexport);
                prefix.pop();
            }
            syn::UseTree::Name(n) => {
                let name = ident_name(&n.ident);
                if is_spawn_import(prefix, &name) {
                    self.imported_spawn_idents.insert(name.clone());
                    if is_reexport {
                        self.reexported_spawns.push(ObservedSpawn {
                            enclosing_fn: "<reexport>".to_string(),
                            call_kind: format!("pub use {}()", name),
                        });
                    }
                }
            }
            syn::UseTree::Rename(r) => {
                let orig = ident_name(&r.ident);
                if is_spawn_import(prefix, &orig) {
                    self.imported_spawn_idents.insert(ident_name(&r.rename));
                    if is_reexport {
                        self.reexported_spawns.push(ObservedSpawn {
                            enclosing_fn: "<reexport>".to_string(),
                            call_kind: format!("pub use {}()", orig),
                        });
                    }
                }
            }
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    self.record_use_tree(prefix, item, is_reexport);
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
}

impl<'ast> Visit<'ast> for SpawnImportCollector {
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
        let is_reexport = !matches!(node.vis, syn::Visibility::Inherited);
        let mut prefix = Vec::new();
        self.record_use_tree(&mut prefix, &node.tree, is_reexport);
        visit::visit_item_use(self, node);
    }
}

struct SpawnInventoryVisitor {
    imported_spawn_idents: BTreeSet<String>,
    scope_stack: Vec<String>,
    spawns: Vec<ObservedSpawn>,
    ignored_scoped_cancels: Vec<String>,
}

impl SpawnInventoryVisitor {
    fn new(imported_spawn_idents: BTreeSet<String>) -> Self {
        Self {
            imported_spawn_idents,
            scope_stack: Vec::new(),
            spawns: Vec::new(),
            ignored_scoped_cancels: Vec::new(),
        }
    }

    fn current_scope(&self) -> String {
        if self.scope_stack.is_empty() {
            "<top-level>".to_string()
        } else {
            self.scope_stack.join("::")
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
                        let name = ident_name(&ident);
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

fn is_spawn_import(_prefix: &[String], leaf: &str) -> bool {
    SPAWN_FN_NAMES.contains(&leaf)
}

impl<'ast> Visit<'ast> for SpawnInventoryVisitor {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        self.scope_stack.push(ident_name(&node.ident));
        visit::visit_item_mod(self, node);
        self.scope_stack.pop();
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        self.scope_stack.push(ident_name(&node.sig.ident));
        visit::visit_item_fn(self, node);
        self.scope_stack.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        self.scope_stack.push(ident_name(&node.sig.ident));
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
            .map(|s| ident_name(&s.ident))
            .collect();
        self.record_path_spawn(&segs, node.qself.is_some());
        visit::visit_expr_path(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = ident_name(&node.method);
        if SPAWN_METHOD_NAMES.contains(&method.as_str()) {
            self.spawns.push(ObservedSpawn {
                enclosing_fn: self.current_scope(),
                call_kind: format!(".{method}()"),
            });
        }
        if method == "spawn_scoped" {
            if let Some(syn::Expr::Closure(closure)) = node.args.first() {
                if let Some(first_param) = closure.inputs.first() {
                    if pat_discards_binding(first_param) {
                        self.ignored_scoped_cancels.push(self.current_scope());
                    }
                }
            }
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn pat_discards_binding(pat: &syn::Pat) -> bool {
    match pat {
        syn::Pat::Wild(_) => true,
        syn::Pat::Ident(ident) => ident_name(&ident.ident).starts_with('_'),
        syn::Pat::Type(ty) => pat_discards_binding(&ty.pat),
        syn::Pat::Paren(paren) => pat_discards_binding(&paren.pat),
        _ => false,
    }
}

pub(crate) fn collect_production_spawns_and_ignored_cancels_in_source(
    source: &str,
    file_label: &str,
) -> Result<(Vec<ObservedSpawn>, Vec<String>), String> {
    let ast =
        syn::parse_file(source).map_err(|err| format!("{file_label}: syn AST 解析失败: {err}"))?;
    let mut import_collector = SpawnImportCollector::new();
    import_collector.visit_file(&ast);
    let mut visitor = SpawnInventoryVisitor::new(import_collector.imported_spawn_idents);
    visitor.visit_file(&ast);
    let mut spawns = import_collector.reexported_spawns;
    spawns.extend(visitor.spawns);
    Ok((spawns, visitor.ignored_scoped_cancels))
}

#[cfg(test)]
pub(crate) fn collect_production_spawns_in_source(
    source: &str,
    file_label: &str,
) -> Result<Vec<ObservedSpawn>, String> {
    collect_production_spawns_and_ignored_cancels_in_source(source, file_label)
        .map(|(spawns, _)| spawns)
}

pub(crate) fn check_production_spawns(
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
        match collect_production_spawns_and_ignored_cancels_in_source(&source, &label) {
            Ok((spawns, ignored_cancels)) => {
                for sp in spawns {
                    *observed
                        .entry((label.clone(), sp.enclosing_fn, sp.call_kind))
                        .or_insert(0) += 1;
                }
                for enclosing in ignored_cancels {
                    violations.push(format!(
                        "{label}::{enclosing}: `spawn_scoped` 丢弃了 scoped_cancel 令牌（使用 `_` 或 `_` 前缀参数）— Fiber 卸载与 `App::close()` 只取消该令牌而不会强制 abort Future，忽略它会导致关闭永久挂起"
                    ));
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
