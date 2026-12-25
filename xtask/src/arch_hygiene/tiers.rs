use super::governance::is_test_context_attrs;
use super::inherent_impls::{collect_cross_module_inherent_impls, collect_defined_types};
use super::model::ParsedCrateSources;
use super::path_resolve::{
    collect_defined_item_names, collect_extern_crate_aliases, collect_lib_non_facade_items,
    collect_production_include_macros, collect_reexport_owners, flatten_use_tree,
    resolve_root_defined_item_ref, resolve_segments_to_module, scan_macro_path_segments,
    ReexportTable,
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
    reexports: &'a ReexportTable,
    root_defined_items: &'a BTreeSet<String>,
    targets: BTreeSet<String>,
    root_item_refs: BTreeSet<String>,
}

impl ModuleDepCollector<'_> {
    fn record_segments(&mut self, segments: &[String]) {
        if let Some(target_mod) = resolve_segments_to_module(
            segments,
            self.module_id,
            &self.module_parts,
            &self.crate_aliases,
            self.known_modules,
            self.reexports,
        ) {
            if target_mod != self.module_id {
                self.targets.insert(target_mod);
            }
        } else if let Some(root_sym) = resolve_root_defined_item_ref(
            segments,
            &self.module_parts,
            &self.crate_aliases,
            self.known_modules,
            self.reexports,
            self.root_defined_items,
        ) {
            self.root_item_refs.insert(root_sym);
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

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        scan_macro_path_segments(node, &mut |segs| self.record_segments(segs));
        visit::visit_macro(self, node);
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

pub(crate) fn check_crate_module_dag_and_tiers(
    parsed_crate: &ParsedCrateSources,
    tiers: &[ModuleTierSpec],
    enforce_tier_registration: bool,
) -> Vec<String> {
    let mut known_modules = BTreeSet::new();
    let mut defined_types_by_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut defined_items_by_mod: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut type_owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut root_defined_items: BTreeSet<String> = BTreeSet::new();
    let mut violations = Vec::new();

    for file in &parsed_crate.files {
        let is_root_file = file.is_lib_rs || file.rel_posix.ends_with("/main.rs");
        if !is_test_module_id(&file.module_id) {
            for remapped_mod in collect_production_path_attr_mods(&file.ast) {
                violations.push(format!(
                    "{}: 禁止在生产代码中使用 `#[path = ...]` 重映射模块 `{remapped_mod}`（会绕过文件级模块 DAG 检查并隐蔽引入依赖环）。\
                     Fix: 使用标准文件名/目录布局替代 `#[path = ...]`",
                    file.rel_posix
                ));
            }
            for inc in collect_production_include_macros(&file.ast) {
                violations.push(format!(
                    "{}: 禁止在生产代码中使用 `include!({inc})` 拼接源码（会绕过文件级模块 DAG 守卫）。\
                     Fix: 使用标准 Rust 模块声明替代 `include!`",
                    file.rel_posix
                ));
            }
        }
        if file.is_lib_rs {
            let non_facade = collect_lib_non_facade_items(&file.ast);
            if !non_facade.is_empty() {
                violations.push(format!(
                    "{}: `lib.rs` 应保持纯薄门面，禁止直接定义业务实体（发现 {}；会诱导子模块回引形成 `lib.rs <-> 子模块` 环）。\
                     Fix: 将实现下沉到独立子模块并在 `lib.rs` 仅保留 `mod` 与 `pub use` 重导出",
                    file.rel_posix,
                    non_facade.join(", ")
                ));
            }
        }
        if is_root_file {
            root_defined_items.extend(collect_defined_item_names(&file.ast));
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
        if !file.is_bin && !is_root_file && !file.module_id.is_empty() {
            known_modules.insert(file.module_id.clone());
            let types = collect_defined_types(&file.ast);
            for ty in &types {
                type_owners
                    .entry(ty.clone())
                    .or_default()
                    .insert(file.module_id.clone());
            }
            defined_types_by_mod.insert(file.module_id.clone(), types);
            defined_items_by_mod.insert(
                file.module_id.clone(),
                collect_defined_item_names(&file.ast),
            );
        }
    }

    let facade_entries: Vec<(&str, &[String], bool, &syn::File)> = parsed_crate
        .files
        .iter()
        .filter(|f| !f.is_bin || f.rel_posix.ends_with("/main.rs"))
        .map(|f| {
            let is_root = f.is_lib_rs || f.rel_posix.ends_with("/main.rs");
            let is_facade = is_root || f.rel_posix.ends_with("/mod.rs");
            let id = if is_root { "" } else { f.module_id.as_str() };
            (id, f.module_parts.as_slice(), is_facade, &f.ast)
        })
        .collect();
    let reexports = collect_reexport_owners(
        &facade_entries,
        parsed_crate.spec.crate_ident,
        &known_modules,
        &defined_items_by_mod,
    );

    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut file_for_module: BTreeMap<String, String> = BTreeMap::new();
    let mut cross_mod_inherent_impls: BTreeMap<String, BTreeSet<(String, String)>> =
        BTreeMap::new();
    for file in &parsed_crate.files {
        let is_root_file = file.is_lib_rs || file.rel_posix.ends_with("/main.rs");
        if file.is_bin || is_root_file || file.module_id.is_empty() {
            continue;
        }
        file_for_module.insert(file.module_id.clone(), file.rel_posix.clone());
        let crate_aliases = collect_extern_crate_aliases(&file.ast, parsed_crate.spec.crate_ident);
        let inherent_impls = collect_cross_module_inherent_impls(
            file,
            &crate_aliases,
            &known_modules,
            &reexports,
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
            reexports: &reexports,
            root_defined_items: &root_defined_items,
            targets: BTreeSet::new(),
            root_item_refs: BTreeSet::new(),
        };
        collector.visit_file(&file.ast);
        if !is_test_module_id(&file.module_id) {
            for sym in &collector.root_item_refs {
                violations.push(format!(
                    "{}: 禁止子模块反向回引根文件（lib.rs/main.rs）定义的符号 `crate::{sym}`（形成根模块双向依赖环）。\
                     Fix: 将 `{sym}` 下沉到独立叶模块",
                    file.rel_posix
                ));
            }
        }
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
