use super::governance::is_test_context_attrs;
use super::model::{ParsedCrateSources, ParsedSrcFile};
use super::path_resolve::{
    collect_extern_crate_aliases, collect_lib_reexport_owners, flatten_use_tree,
    resolve_segments_to_module,
};
use crate::ast_util::{eval_cfg_test_only, has_cfg_test, ident_name};
use crate::rules::{ModuleTierSpec, INTRA_CRATE_ROLE_OVERRIDES};
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::{self, Visit};
// ============================================================================
// 1. Universal Intra-Crate Module DAG & Fail-Closed Per-Crate TIER_ORDER
// ============================================================================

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
        if let Some(target_mod) = resolve_segments_to_module(
            segments,
            &self.module_parts,
            &self.crate_aliases,
            self.known_modules,
            self.root_reexport_owners,
        ) {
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

    // Visibility paths (pub(super), pub(in crate::...)) constrain access.
    // They do not read a symbol from the enclosing module.
    fn visit_visibility(&mut self, _: &'ast syn::Visibility) {}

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

pub(crate) fn is_test_module_id(module_id: &str) -> bool {
    module_id == "tests" || module_id.ends_with("::tests") || module_id.contains("::tests::")
}

/// Default coarse Corin architectural role for any intra-crate module without a manual override:
/// - `0`: domain / core implementation (every normal module — zero manual registration, strictly
///   acyclic via 3-color DFS);
/// - `1`: service state core (`service::core`);
/// - `2`: Corin service façade & handlers (`service` / `service::*`);
/// - `3`: Corin plugin, interceptor, or test harness wiring
///   (`plugin` / `plugin::*` / `interceptor` / `interceptor::*` / `tests` / `*::tests` / `*::tests::*`).
pub(crate) fn default_corin_module_role(module_id: &str) -> u8 {
    if matches!(module_id, "plugin" | "interceptor")
        || module_id.starts_with("plugin::")
        || module_id.starts_with("interceptor::")
        || is_test_module_id(module_id)
    {
        3
    } else if module_id == "service::core" {
        1
    } else if module_id == "service" || module_id.starts_with("service::") {
        2
    } else {
        0
    }
}

fn detect_module_cycles(crate_dir: &str, adj: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        Unvisited,
        Visiting,
        Visited,
    }

    struct CycleDfs<'a> {
        crate_dir: &'a str,
        adj: &'a BTreeMap<String, BTreeSet<String>>,
        color: BTreeMap<String, Color>,
        stack: Vec<String>,
        reported: BTreeSet<String>,
        violations: Vec<String>,
    }

    impl CycleDfs<'_> {
        fn visit(&mut self, node: &str) {
            self.color.insert(node.to_string(), Color::Visiting);
            self.stack.push(node.to_string());
            if let Some(neighbors) = self.adj.get(node) {
                for next in neighbors {
                    match self.color.get(next).copied().unwrap_or(Color::Unvisited) {
                        Color::Visiting => {
                            if let Some(pos) = self.stack.iter().position(|n| n == next) {
                                let mut chain = self.stack[pos..].to_vec();
                                chain.push(next.clone());
                                let rendered = chain.join(" -> ");
                                if self.reported.insert(rendered.clone()) {
                                    self.violations.push(format!(
                                        "crates/{}/src: 检测到 crate 内部模块依赖环 `{rendered}`。\
                                         Fix: 将双向共享的类型/常量下沉到更低层的独立模块（如 error/config/state），恢复单向无环 DAG",
                                        self.crate_dir
                                    ));
                                }
                            }
                        }
                        Color::Unvisited => self.visit(next),
                        Color::Visited => {}
                    }
                }
            }
            self.stack.pop();
            self.color.insert(node.to_string(), Color::Visited);
        }
    }

    let mut dfs = CycleDfs {
        crate_dir,
        adj,
        color: adj.keys().map(|k| (k.clone(), Color::Unvisited)).collect(),
        stack: Vec::new(),
        reported: BTreeSet::new(),
        violations: Vec::new(),
    };

    let nodes: Vec<String> = adj.keys().cloned().collect();
    for node in nodes {
        if dfs.color.get(&node).copied().unwrap_or(Color::Unvisited) == Color::Unvisited {
            dfs.visit(&node);
        }
    }
    dfs.violations
}

/// Returns `true` if `attr` remaps a module file path outside `cfg(test)` via either
/// `#[path = "..."]` or `#[cfg_attr(<non-test-cond>, ..., path = "...")]`.
fn is_production_path_attr(attr: &syn::Attribute) -> bool {
    if attr.path().is_ident("path") {
        return true;
    }
    if !attr.path().is_ident("cfg_attr") {
        return false;
    }
    let mut is_first = true;
    let mut cond_is_test_only = false;
    let mut has_path_item = false;
    let _ = attr.parse_nested_meta(|meta| {
        if is_first {
            is_first = false;
            cond_is_test_only = eval_cfg_test_only(&meta);
            // Consume any nested value or parenthesized args on the cfg predicate so syn advances.
            if meta.input.peek(syn::Token![=]) {
                let _: syn::Expr = meta.value()?.parse()?;
            } else if meta.input.peek(syn::token::Paren) {
                let _ignored;
                syn::parenthesized!(_ignored in meta.input);
            }
            return Ok(());
        }
        if meta.path.is_ident("path") {
            has_path_item = true;
        }
        if meta.input.peek(syn::Token![=]) {
            let _: syn::Expr = meta.value()?.parse()?;
        } else if meta.input.peek(syn::token::Paren) {
            let _ignored;
            syn::parenthesized!(_ignored in meta.input);
        }
        Ok(())
    });
    !cond_is_test_only && has_path_item
}

/// Collect every non-test `#[path = "..."]` / `#[cfg_attr(..., path = "...")]` module declaration
/// inside a production file so arbitrary file remapping cannot bypass file-level DAG checks or
/// smuggle hidden cycles.
fn collect_production_path_attr_mods(ast: &syn::File) -> Vec<String> {
    struct PathAttrModCollector {
        found: Vec<String>,
    }

    impl<'ast> Visit<'ast> for PathAttrModCollector {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            if node.attrs.iter().any(is_production_path_attr) {
                self.found.push(ident_name(&node.ident));
            }
            visit::visit_item_mod(self, node);
        }

        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            visit::visit_item_fn(self, node);
        }

        fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            visit::visit_item_impl(self, node);
        }
    }

    let mut collector = PathAttrModCollector { found: Vec::new() };
    collector.visit_file(ast);
    collector.found
}

/// Immediate child subtree of `module_id` under `parent_prefix` (`""` for top-level subtrees,
/// `"shell"` for `shell::*` subtrees, etc.), or `None` if `module_id` is not strictly beneath it.
fn immediate_child_subtree(parent_prefix: &str, module_id: &str) -> Option<String> {
    if parent_prefix.is_empty() {
        Some(
            module_id
                .split("::")
                .next()
                .unwrap_or(module_id)
                .to_string(),
        )
    } else {
        let rest = module_id.strip_prefix(parent_prefix)?.strip_prefix("::")?;
        let child = rest.split("::").next()?;
        Some(format!("{parent_prefix}::{child}"))
    }
}

/// Detect hierarchical directory-level subtree dependency cycles at EVERY nesting depth (root
/// depth-1 `foo <-> bar`, depth-2 `shell::bg <-> shell::cleanup`, etc.) across non-test production
/// modules so sibling directories can never form bidirectional cycles across sub-files.
fn detect_subtree_cycles(crate_dir: &str, adj: &BTreeMap<String, BTreeSet<String>>) -> Vec<String> {
    let mut prefixes: BTreeSet<String> = BTreeSet::from([String::new()]);
    for mod_id in adj.keys() {
        if is_test_module_id(mod_id) {
            continue;
        }
        let parts: Vec<&str> = mod_id.split("::").collect();
        for depth in 1..parts.len() {
            prefixes.insert(parts[..depth].join("::"));
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        Unvisited,
        Visiting,
        Visited,
    }
    struct SubtreeDfs<'a> {
        crate_dir: &'a str,
        adj: &'a BTreeMap<String, BTreeSet<String>>,
        witnesses: &'a BTreeMap<(String, String), BTreeSet<String>>,
        color: BTreeMap<String, Color>,
        stack: Vec<String>,
        reported: BTreeSet<String>,
        violations: Vec<String>,
    }
    impl SubtreeDfs<'_> {
        fn visit(&mut self, node: &str) {
            self.color.insert(node.to_string(), Color::Visiting);
            self.stack.push(node.to_string());
            if let Some(neighbors) = self.adj.get(node) {
                for next in neighbors {
                    match self.color.get(next).copied().unwrap_or(Color::Unvisited) {
                        Color::Visiting => {
                            if let Some(pos) = self.stack.iter().position(|n| n == next) {
                                let mut chain = self.stack[pos..].to_vec();
                                chain.push(next.clone());
                                let rendered = chain.join(" -> ");
                                if self.reported.insert(rendered.clone()) {
                                    let sample: Vec<String> = chain
                                        .windows(2)
                                        .filter_map(|pair| {
                                            self.witnesses
                                                .get(&(pair[0].clone(), pair[1].clone()))
                                                .and_then(|set| set.iter().next().cloned())
                                        })
                                        .collect();
                                    self.violations.push(format!(
                                        "{}/src: 检测到子模块目录级依赖环 `{rendered}`（示例边：{}）。\
                                         Fix: 将双向耦合的共享定义下沉到更低层的叶模块，恢复单向无环 DAG",
                                        crate_label(self.crate_dir),
                                        sample.join(", ")
                                    ));
                                }
                            }
                        }
                        Color::Unvisited => self.visit(next),
                        Color::Visited => {}
                    }
                }
            }
            self.stack.pop();
            self.color.insert(node.to_string(), Color::Visited);
        }
    }

    let mut all_violations = Vec::new();
    for prefix in prefixes {
        let mut sub_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut witnesses: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
        for (src, targets) in adj {
            if is_test_module_id(src) {
                continue;
            }
            let Some(cs) = immediate_child_subtree(&prefix, src) else {
                continue;
            };
            sub_adj.entry(cs.clone()).or_default();
            for tgt in targets {
                if is_test_module_id(tgt) {
                    continue;
                }
                let Some(ct) = immediate_child_subtree(&prefix, tgt) else {
                    continue;
                };
                if cs != ct {
                    sub_adj.entry(cs.clone()).or_default().insert(ct.clone());
                    witnesses
                        .entry((cs.clone(), ct))
                        .or_default()
                        .insert(format!("{src} -> {tgt}"));
                }
            }
        }
        let mut dfs = SubtreeDfs {
            crate_dir,
            adj: &sub_adj,
            witnesses: &witnesses,
            color: sub_adj
                .keys()
                .map(|k| (k.clone(), Color::Unvisited))
                .collect(),
            stack: Vec::new(),
            reported: BTreeSet::new(),
            violations: Vec::new(),
        };
        let nodes: Vec<String> = sub_adj.keys().cloned().collect();
        for node in nodes {
            if dfs.color.get(&node).copied().unwrap_or(Color::Unvisited) == Color::Unvisited {
                dfs.visit(&node);
            }
        }
        all_violations.extend(dfs.violations);
    }
    all_violations
}

fn crate_label(crate_dir: &str) -> String {
    if crate_dir == "xtask" {
        "xtask".to_string()
    } else {
        format!("crates/{crate_dir}")
    }
}

/// Collect every non-test inline `pub mod foo { ... }` declaration inside a production file so
/// invisible modules cannot dodge `INTRA_CRATE_MODULE_TIERS` registration.
fn collect_inline_pub_mods(ast: &syn::File) -> Vec<String> {
    struct InlinePubModCollector {
        found: Vec<String>,
    }

    impl<'ast> Visit<'ast> for InlinePubModCollector {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            if node.content.is_some() && matches!(node.vis, syn::Visibility::Public(_)) {
                self.found.push(ident_name(&node.ident));
            }
            visit::visit_item_mod(self, node);
        }

        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            visit::visit_item_fn(self, node);
        }

        fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            visit::visit_item_impl(self, node);
        }
    }

    let mut collector = InlinePubModCollector { found: Vec::new() };
    collector.visit_file(ast);
    collector.found
}

/// Collect all non-test nominal type names (`struct`, `enum`, `union`) defined in a module file.
fn collect_defined_types(ast: &syn::File) -> BTreeSet<String> {
    struct DefinedTypeCollector {
        types: BTreeSet<String>,
    }

    impl<'ast> Visit<'ast> for DefinedTypeCollector {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            visit::visit_item_mod(self, node);
        }

        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            visit::visit_item_fn(self, node);
        }

        fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            visit::visit_item_impl(self, node);
        }

        fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            self.types.insert(ident_name(&node.ident));
        }

        fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            self.types.insert(ident_name(&node.ident));
        }

        fn visit_item_union(&mut self, node: &'ast syn::ItemUnion) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            self.types.insert(ident_name(&node.ident));
        }
    }

    let mut collector = DefinedTypeCollector {
        types: BTreeSet::new(),
    };
    collector.visit_file(ast);
    collector.types
}

fn type_path_segments(ty: &syn::Type) -> Option<Vec<String>> {
    match ty {
        syn::Type::Path(tp) if tp.qself.is_none() => Some(
            tp.path
                .segments
                .iter()
                .map(|s| ident_name(&s.ident))
                .collect(),
        ),
        syn::Type::Group(g) => type_path_segments(&g.elem),
        syn::Type::Paren(p) => type_path_segments(&p.elem),
        _ => None,
    }
}

/// Collect cross-module inherent `impl Type` blocks in a single module file, returning
/// `(owner_module_id, type_name)` pairs for every inherent `impl` whose target type is defined in
/// a different module of the same crate.
fn collect_cross_module_inherent_impls(
    file: &ParsedSrcFile,
    crate_aliases: &BTreeSet<String>,
    known_modules: &BTreeSet<String>,
    root_reexport_owners: &BTreeMap<String, String>,
    defined_types_by_mod: &BTreeMap<String, BTreeSet<String>>,
    type_owners: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<(String, String)> {
    struct ImportAndAliasPass<'a> {
        module_parts: Vec<String>,
        crate_aliases: &'a BTreeSet<String>,
        known_modules: &'a BTreeSet<String>,
        root_reexport_owners: &'a BTreeMap<String, String>,
        explicit_imports: BTreeMap<String, String>,
        glob_modules: BTreeSet<String>,
        raw_type_aliases: Vec<(String, Vec<String>, Vec<String>)>,
    }

    impl ImportAndAliasPass<'_> {
        fn record_use_tree(&mut self, prefix: &mut Vec<String>, tree: &syn::UseTree) {
            match tree {
                syn::UseTree::Path(p) => {
                    prefix.push(ident_name(&p.ident));
                    self.record_use_tree(prefix, &p.tree);
                    prefix.pop();
                }
                syn::UseTree::Name(n) => {
                    let sym = ident_name(&n.ident);
                    let mut full = prefix.clone();
                    if sym != "self" {
                        full.push(sym.clone());
                    }
                    if let Some(owner) = resolve_segments_to_module(
                        &full,
                        &self.module_parts,
                        self.crate_aliases,
                        self.known_modules,
                        self.root_reexport_owners,
                    ) {
                        let bound = if sym == "self" {
                            prefix.last().cloned().unwrap_or(sym)
                        } else {
                            sym
                        };
                        self.explicit_imports.entry(bound).or_insert(owner);
                    }
                }
                syn::UseTree::Rename(r) => {
                    let orig = ident_name(&r.ident);
                    let alias = ident_name(&r.rename);
                    let mut full = prefix.clone();
                    if orig != "self" {
                        full.push(orig);
                    }
                    if let Some(owner) = resolve_segments_to_module(
                        &full,
                        &self.module_parts,
                        self.crate_aliases,
                        self.known_modules,
                        self.root_reexport_owners,
                    ) {
                        self.explicit_imports.entry(alias).or_insert(owner);
                    }
                }
                syn::UseTree::Glob(_) => {
                    if let Some(owner) = resolve_segments_to_module(
                        prefix,
                        &self.module_parts,
                        self.crate_aliases,
                        self.known_modules,
                        self.root_reexport_owners,
                    ) {
                        self.glob_modules.insert(owner);
                    }
                }
                syn::UseTree::Group(g) => {
                    for item in &g.items {
                        self.record_use_tree(prefix, item);
                    }
                }
            }
        }
    }

    impl<'ast> Visit<'ast> for ImportAndAliasPass<'_> {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            if node.content.is_some() {
                self.module_parts.push(ident_name(&node.ident));
                visit::visit_item_mod(self, node);
                self.module_parts.pop();
            }
        }

        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            visit::visit_item_fn(self, node);
        }

        fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            visit::visit_item_impl(self, node);
        }

        fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            let mut prefix = Vec::new();
            self.record_use_tree(&mut prefix, &node.tree);
        }

        fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            if let Some(segs) = type_path_segments(&node.ty) {
                self.raw_type_aliases.push((
                    ident_name(&node.ident),
                    segs,
                    self.module_parts.clone(),
                ));
            }
        }
    }

    let mut pass = ImportAndAliasPass {
        module_parts: file.module_parts.clone(),
        crate_aliases,
        known_modules,
        root_reexport_owners,
        explicit_imports: BTreeMap::new(),
        glob_modules: BTreeSet::new(),
        raw_type_aliases: Vec::new(),
    };
    pass.visit_file(&file.ast);

    let local_types = defined_types_by_mod.get(&file.module_id);
    let resolve_unqualified = |name: &str,
                               explicit: &BTreeMap<String, String>,
                               globs: &BTreeSet<String>|
     -> Option<String> {
        if local_types.is_some_and(|set| set.contains(name)) {
            return Some(file.module_id.clone());
        }
        if let Some(owner) = explicit.get(name) {
            return Some(owner.clone());
        }
        for glob_mod in globs {
            if defined_types_by_mod
                .get(glob_mod)
                .is_some_and(|set| set.contains(name))
            {
                return Some(glob_mod.clone());
            }
        }
        if let Some(owners) = type_owners.get(name) {
            let mut foreign = owners.iter().filter(|m| m.as_str() != file.module_id);
            if let Some(first) = foreign.next() {
                if foreign.next().is_none() {
                    return Some(first.clone());
                }
            }
        }
        None
    };

    let mut alias_owners: BTreeMap<String, String> = BTreeMap::new();
    for (alias, segs, mod_parts) in &pass.raw_type_aliases {
        let owner = if segs.len() > 1 {
            resolve_segments_to_module(
                segs,
                mod_parts,
                crate_aliases,
                known_modules,
                root_reexport_owners,
            )
        } else if let Some(single) = segs.first() {
            resolve_unqualified(single, &pass.explicit_imports, &pass.glob_modules)
        } else {
            None
        };
        if let Some(owner_mod) = owner {
            alias_owners.insert(alias.clone(), owner_mod);
        }
    }

    struct InherentImplScanner<'a> {
        module_id: &'a str,
        module_parts: Vec<String>,
        crate_aliases: &'a BTreeSet<String>,
        known_modules: &'a BTreeSet<String>,
        root_reexport_owners: &'a BTreeMap<String, String>,
        explicit_imports: &'a BTreeMap<String, String>,
        glob_modules: &'a BTreeSet<String>,
        alias_owners: &'a BTreeMap<String, String>,
        defined_types_by_mod: &'a BTreeMap<String, BTreeSet<String>>,
        type_owners: &'a BTreeMap<String, BTreeSet<String>>,
        cross_mod: BTreeSet<(String, String)>,
    }

    impl InherentImplScanner<'_> {
        fn resolve_self_ty(&self, segs: &[String]) -> Option<(String, String)> {
            let ty_name = segs.last()?.clone();
            let owner = if segs.len() > 1 {
                resolve_segments_to_module(
                    segs,
                    &self.module_parts,
                    self.crate_aliases,
                    self.known_modules,
                    self.root_reexport_owners,
                )?
            } else {
                let local_types = self.defined_types_by_mod.get(self.module_id);
                if local_types.is_some_and(|set| set.contains(&ty_name)) {
                    return None;
                }
                if let Some(owner) = self.explicit_imports.get(&ty_name) {
                    owner.clone()
                } else if let Some(owner) = self.alias_owners.get(&ty_name) {
                    owner.clone()
                } else if let Some(glob_owner) = self.glob_modules.iter().find(|m| {
                    self.defined_types_by_mod
                        .get(*m)
                        .is_some_and(|set| set.contains(&ty_name))
                }) {
                    glob_owner.clone()
                } else {
                    let owners = self.type_owners.get(&ty_name)?;
                    let mut foreign = owners.iter().filter(|m| m.as_str() != self.module_id);
                    let first = foreign.next()?;
                    if foreign.next().is_some() {
                        return None;
                    }
                    first.clone()
                }
            };
            if owner == self.module_id {
                return None;
            }
            Some((owner, ty_name))
        }
    }

    impl<'ast> Visit<'ast> for InherentImplScanner<'_> {
        fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            if node.content.is_some() {
                self.module_parts.push(ident_name(&node.ident));
                visit::visit_item_mod(self, node);
                self.module_parts.pop();
            }
        }

        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            visit::visit_item_fn(self, node);
        }

        fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
            if is_test_context_attrs(&node.attrs) {
                return;
            }
            if node.trait_.is_none() {
                if let Some(segs) = type_path_segments(&node.self_ty) {
                    if let Some(entry) = self.resolve_self_ty(&segs) {
                        self.cross_mod.insert(entry);
                    }
                }
            }
            visit::visit_item_impl(self, node);
        }
    }

    let mut scanner = InherentImplScanner {
        module_id: &file.module_id,
        module_parts: file.module_parts.clone(),
        crate_aliases,
        known_modules,
        root_reexport_owners,
        explicit_imports: &pass.explicit_imports,
        glob_modules: &pass.glob_modules,
        alias_owners: &alias_owners,
        defined_types_by_mod,
        type_owners,
        cross_mod: BTreeSet::new(),
    };
    scanner.visit_file(&file.ast);
    scanner.cross_mod
}

pub(crate) fn check_crate_module_dag_and_tiers(
    parsed_crate: &ParsedCrateSources,
    tiers: &[ModuleTierSpec],
    enforce_tier_registration: bool,
) -> Vec<String> {
    let mut known_modules = BTreeSet::new();
    let mut defined_types_by_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut type_owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut violations = Vec::new();

    for file in &parsed_crate.files {
        if !is_test_module_id(&file.module_id) {
            for remapped_mod in collect_production_path_attr_mods(&file.ast) {
                violations.push(format!(
                    "{}: 禁止在生产代码中使用 `#[path = ...]` 重映射模块 `{remapped_mod}`（会绕过文件级模块 DAG 检查并隐蔽引入依赖环）。\
                     Fix: 使用标准文件名/目录布局替代 `#[path = ...]`",
                    file.rel_posix
                ));
            }
        }
        if !file.is_bin {
            for inline_mod in collect_inline_pub_mods(&file.ast) {
                violations.push(format!(
                    "{}: 禁止在生产代码中声明内联 `pub mod {inline_mod} {{ ... }}`（会绕过文件级模块 DAG 与 Corin 角色分层检查）。\
                     Fix: 将 `{inline_mod}` 拆分为独立文件模块（默认自动按 Corin 角色归类，无需手工登记）",
                    file.rel_posix
                ));
            }
        }
        if !file.is_bin && !file.is_lib_rs && !file.module_id.is_empty() {
            known_modules.insert(file.module_id.clone());
            let types = collect_defined_types(&file.ast);
            for ty in &types {
                type_owners
                    .entry(ty.clone())
                    .or_default()
                    .insert(file.module_id.clone());
            }
            defined_types_by_mod.insert(file.module_id.clone(), types);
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
    let mut cross_mod_inherent_impls: BTreeMap<String, BTreeSet<(String, String)>> =
        BTreeMap::new();
    for file in &parsed_crate.files {
        if file.is_bin || file.is_lib_rs || file.module_id.is_empty() {
            continue;
        }
        file_for_module.insert(file.module_id.clone(), file.rel_posix.clone());
        let crate_aliases = collect_extern_crate_aliases(&file.ast, parsed_crate.spec.crate_ident);
        let inherent_impls = collect_cross_module_inherent_impls(
            file,
            &crate_aliases,
            &known_modules,
            &root_reexport_owners,
            &defined_types_by_mod,
            &type_owners,
        );
        if !inherent_impls.is_empty() {
            cross_mod_inherent_impls.insert(file.module_id.clone(), inherent_impls);
        }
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

    violations.extend(detect_module_cycles(parsed_crate.spec.dir_name, &adj));
    violations.extend(detect_subtree_cycles(parsed_crate.spec.dir_name, &adj));

    for (src_mod, targets) in &adj {
        if is_test_module_id(src_mod) {
            continue;
        }
        let file_label = file_for_module
            .get(src_mod)
            .map(String::as_str)
            .unwrap_or(src_mod.as_str());
        for target_mod in targets {
            if src_mod
                .strip_prefix(target_mod.as_str())
                .is_some_and(|rest| rest.starts_with("::"))
            {
                violations.push(format!(
                    "{file_label}: 禁止子模块反向依赖父级门面 `{src_mod}` -> `{target_mod}`（违背自顶向下的单向无环 DAG）。\
                     Fix: 将共享类型/契约/辅助函数下沉到叶级子模块（如 `common`/`types`/`staging`），由父模块做薄门面重导出"
                ));
            }
        }
    }

    if enforce_tier_registration {
        let mut tier_by_mod: BTreeMap<String, u8> = BTreeMap::new();
        for src_mod in adj.keys() {
            let role = resolve_module_tier(parsed_crate.spec.dir_name, src_mod, tiers)
                .unwrap_or_else(|| default_corin_module_role(src_mod));
            tier_by_mod.insert(src_mod.clone(), role);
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
                        "{file_label}: 内部模块逆向跨层依赖 `{src_mod}` (role {src_tier}) -> `{target_mod}` (role {target_tier})。\
                         Fix: 将共享定义下沉到更低层（domain=0 / service::core=1 / service=2 / plugin=3），或通过参数/trait 反转依赖方向"
                    ));
                }
            }
        }

        for (src_mod, impl_targets) in &cross_mod_inherent_impls {
            let Some(&src_tier) = tier_by_mod.get(src_mod) else {
                continue;
            };
            let file_label = file_for_module
                .get(src_mod)
                .map(String::as_str)
                .unwrap_or(src_mod.as_str());
            for (owner_mod, ty_name) in impl_targets {
                let Some(&owner_tier) = tier_by_mod.get(owner_mod) else {
                    continue;
                };
                if owner_tier >= src_tier {
                    violations.push(format!(
                        "{file_label}: 禁止跨模块同层/逆向固有实现 `impl {ty_name}`（`{src_mod}` role {src_tier} 为 `{owner_mod}` role {owner_tier} 定义的类型添加固有方法，会形成隐蔽耦合）。\
                         Fix: 将逻辑提取为自由函数，或保持固有方法定义在类型所属模块内"
                    ));
                }
            }
        }

        // Liveness check: reject stale explicit role override specs that match no live module.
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
                    "INTRA_CRATE_ROLE_OVERRIDES 存在过期条目 (`{}`, `{}`)，磁盘上无对应模块。\
                     Fix: 删除该过期角色覆盖条目",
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
            INTRA_CRATE_ROLE_OVERRIDES,
            true,
        ));
    }
    violations
}
