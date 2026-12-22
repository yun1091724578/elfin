//! Pure internal Rust path normalization, crate-root re-export resolution, and `extern crate`
//! alias pre-collection shared by intra-crate DAG & inherent-impl analyzers.
//!
//! Leaf submodule under `arch_hygiene` depending solely on `crate::ast_util`.

use crate::ast_util::{has_cfg_test, ident_name};
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::{self, Visit};

pub(super) fn flatten_use_tree(
    prefix: &mut Vec<String>,
    tree: &syn::UseTree,
    out: &mut Vec<Vec<String>>,
) {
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

pub(super) fn normalize_internal_path(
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
pub(super) fn collect_lib_reexport_owners(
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

pub(super) fn longest_matching_module(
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
pub(super) fn collect_extern_crate_aliases(ast: &syn::File, crate_ident: &str) -> BTreeSet<String> {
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

pub(super) fn resolve_segments_to_module(
    segments: &[String],
    module_parts: &[String],
    crate_aliases: &BTreeSet<String>,
    known_modules: &BTreeSet<String>,
    root_reexport_owners: &BTreeMap<String, String>,
) -> Option<String> {
    let resolved =
        if let Some(norm) = normalize_internal_path(segments, module_parts, crate_aliases) {
            norm
        } else {
            let first = segments.first()?;
            // Bare relative submodule import inside a `mod.rs` (e.g. `pub use tool::ToolPolicy;`
            // inside `policy/mod.rs`) resolves to `<current_module>::<first>` if that child module
            // exists in `known_modules`.
            let mut candidate = module_parts.to_vec();
            candidate.push(first.clone());
            if known_modules.contains(&candidate.join("::")) {
                let mut full = module_parts.to_vec();
                full.extend_from_slice(segments);
                full
            } else {
                return None;
            }
        };
    if resolved.is_empty() {
        return None;
    }
    longest_matching_module(&resolved, known_modules).or_else(|| {
        resolved
            .first()
            .and_then(|sym| root_reexport_owners.get(sym).cloned())
    })
}
