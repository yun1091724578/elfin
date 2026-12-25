//! Cross-module inherent `impl Type` analyzer preventing same-tier or upward implicit coupling
//! via inherent methods attached to types defined in sibling or higher-role modules.

use super::governance::is_test_context_attrs;
use super::model::ParsedSrcFile;
use super::path_resolve::{resolve_segments_to_module, ReexportTable};
use crate::ast_util::ident_name;
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::{self, Visit};

/// Collect all non-test nominal type names (`struct`, `enum`, `union`) defined in a module file.
pub(super) fn collect_defined_types(ast: &syn::File) -> BTreeSet<String> {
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
pub(super) fn collect_cross_module_inherent_impls(
    file: &ParsedSrcFile,
    crate_aliases: &BTreeSet<String>,
    known_modules: &BTreeSet<String>,
    reexports: &ReexportTable,
    defined_types_by_mod: &BTreeMap<String, BTreeSet<String>>,
    type_owners: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<(String, String)> {
    struct ImportAndAliasPass<'a> {
        module_id: &'a str,
        module_parts: Vec<String>,
        crate_aliases: &'a BTreeSet<String>,
        known_modules: &'a BTreeSet<String>,
        reexports: &'a ReexportTable,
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
                        self.module_id,
                        &self.module_parts,
                        self.crate_aliases,
                        self.known_modules,
                        self.reexports,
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
                        self.module_id,
                        &self.module_parts,
                        self.crate_aliases,
                        self.known_modules,
                        self.reexports,
                    ) {
                        self.explicit_imports.entry(alias).or_insert(owner);
                    }
                }
                syn::UseTree::Glob(_) => {
                    if let Some(owner) = resolve_segments_to_module(
                        prefix,
                        self.module_id,
                        &self.module_parts,
                        self.crate_aliases,
                        self.known_modules,
                        self.reexports,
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
        module_id: &file.module_id,
        module_parts: file.module_parts.clone(),
        crate_aliases,
        known_modules,
        reexports,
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
                &file.module_id,
                mod_parts,
                crate_aliases,
                known_modules,
                reexports,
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
        reexports: &'a ReexportTable,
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
                    self.module_id,
                    &self.module_parts,
                    self.crate_aliases,
                    self.known_modules,
                    self.reexports,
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
        reexports,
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
