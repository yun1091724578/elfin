//! Pure internal Rust path normalization, multi-hop/glob re-export resolution, macro path
//! scanning, root-file façade inspection, `include!` detection, and `extern crate` alias
//! pre-collection shared by intra-crate DAG & inherent-impl analyzers.
//!
//! Leaf submodule under `arch_hygiene` depending solely on `crate::ast_util`.

use crate::ast_util::{has_cfg_test, ident_name, parse_path_segment_ident};
use std::collections::btree_map::Entry;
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

/// Recursively scan a macro invocation's token stream (`tokio::select!`, `tokio::join!`,
/// `format!`, `json!`, `matches!`, etc.) and emit every `::`-separated path segment sequence
/// so macro-hidden dependencies cannot evade module DAG or role layering guards.
pub(super) fn scan_macro_path_segments<F: FnMut(&[String])>(mac: &syn::Macro, on_path: &mut F) {
    fn scan_stream<F: FnMut(&[String])>(
        input: syn::parse::ParseStream<'_>,
        on_path: &mut F,
    ) -> syn::Result<()> {
        while !input.is_empty() {
            if input.peek(syn::token::Brace) {
                let content;
                syn::braced!(content in input);
                scan_stream(&content, on_path)?;
            } else if input.peek(syn::token::Paren) {
                let content;
                syn::parenthesized!(content in input);
                scan_stream(&content, on_path)?;
            } else if input.peek(syn::token::Bracket) {
                let content;
                syn::bracketed!(content in input);
                scan_stream(&content, on_path)?;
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
                if let Some(first) = parse_path_segment_ident(input) {
                    segs.push(first);
                    while input.peek(syn::Token![::]) {
                        let _: syn::Token![::] = input.parse()?;
                        if let Some(next) = parse_path_segment_ident(input) {
                            segs.push(next);
                        } else {
                            break;
                        }
                    }
                }
                if segs.len() >= 2 {
                    on_path(&segs);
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
        |input: syn::parse::ParseStream<'_>| scan_stream(input, on_path),
        mac.tokens.clone(),
    );
}

/// Collect top-level non-test named item definitions (`struct`, `enum`, `union`, `trait`, `fn`,
/// `type`, `const`, `static`) in a source file for glob re-export expansion and root-file
/// back-edge detection.
pub(super) fn collect_defined_item_names(ast: &syn::File) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for item in &ast.items {
        match item {
            syn::Item::Struct(n) if !has_cfg_test(&n.attrs) => {
                names.insert(ident_name(&n.ident));
            }
            syn::Item::Enum(n) if !has_cfg_test(&n.attrs) => {
                names.insert(ident_name(&n.ident));
            }
            syn::Item::Union(n) if !has_cfg_test(&n.attrs) => {
                names.insert(ident_name(&n.ident));
            }
            syn::Item::Trait(n) if !has_cfg_test(&n.attrs) => {
                names.insert(ident_name(&n.ident));
            }
            syn::Item::Fn(n) if !has_cfg_test(&n.attrs) => {
                names.insert(ident_name(&n.sig.ident));
            }
            syn::Item::Type(n) if !has_cfg_test(&n.attrs) => {
                names.insert(ident_name(&n.ident));
            }
            syn::Item::Const(n) if !has_cfg_test(&n.attrs) => {
                names.insert(ident_name(&n.ident));
            }
            syn::Item::Static(n) if !has_cfg_test(&n.attrs) => {
                names.insert(ident_name(&n.ident));
            }
            _ => {}
        }
    }
    names
}

/// Collect non-test business definitions placed directly in `lib.rs` (`struct`, `enum`, `union`,
/// `trait`, `fn`, `type`, `const`, `static`, `impl`) so `lib.rs` stays a pure thin façade and
/// cannot form `lib.rs <-> submodule` cycles.
pub(super) fn collect_lib_non_facade_items(ast: &syn::File) -> Vec<String> {
    let mut found = Vec::new();
    for item in &ast.items {
        match item {
            syn::Item::Struct(n) if !has_cfg_test(&n.attrs) => {
                found.push(format!("struct {}", ident_name(&n.ident)));
            }
            syn::Item::Enum(n) if !has_cfg_test(&n.attrs) => {
                found.push(format!("enum {}", ident_name(&n.ident)));
            }
            syn::Item::Union(n) if !has_cfg_test(&n.attrs) => {
                found.push(format!("union {}", ident_name(&n.ident)));
            }
            syn::Item::Trait(n) if !has_cfg_test(&n.attrs) => {
                found.push(format!("trait {}", ident_name(&n.ident)));
            }
            syn::Item::Fn(n) if !has_cfg_test(&n.attrs) => {
                found.push(format!("fn {}", ident_name(&n.sig.ident)));
            }
            syn::Item::Type(n) if !has_cfg_test(&n.attrs) => {
                found.push(format!("type {}", ident_name(&n.ident)));
            }
            syn::Item::Const(n) if !has_cfg_test(&n.attrs) => {
                found.push(format!("const {}", ident_name(&n.ident)));
            }
            syn::Item::Static(n) if !has_cfg_test(&n.attrs) => {
                found.push(format!("static {}", ident_name(&n.ident)));
            }
            syn::Item::Impl(n) if !has_cfg_test(&n.attrs) => {
                found.push("impl block".to_string());
            }
            _ => {}
        }
    }
    found
}

/// Collect every non-test `include!(...)` macro invocation in a production file so arbitrary source
/// splicing cannot smuggle hidden cycles around file-level DAG analysis.
pub(super) fn collect_production_include_macros(ast: &syn::File) -> Vec<String> {
    struct IncludeCollector {
        found: Vec<String>,
    }

    impl<'ast> Visit<'ast> for IncludeCollector {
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

        fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
            if has_cfg_test(&node.attrs) {
                return;
            }
            visit::visit_item_impl(self, node);
        }

        fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
            if has_cfg_test(&node.attrs) {
                return;
            }
            if node
                .mac
                .path
                .segments
                .last()
                .is_some_and(|s| ident_name(&s.ident) == "include")
            {
                self.found.push(node.mac.tokens.to_string());
            }
            visit::visit_item_macro(self, node);
        }

        fn visit_expr_macro(&mut self, node: &'ast syn::ExprMacro) {
            if has_cfg_test(&node.attrs) {
                return;
            }
            if node
                .mac
                .path
                .segments
                .last()
                .is_some_and(|s| ident_name(&s.ident) == "include")
            {
                self.found.push(node.mac.tokens.to_string());
            }
            visit::visit_expr_macro(self, node);
        }
    }

    let mut collector = IncludeCollector { found: Vec::new() };
    collector.visit_file(ast);
    collector.found
}

pub(super) struct ReexportTable {
    /// `(container_module_id, exported_symbol) -> true_owning_module_id`.
    /// Crate root (`lib.rs` / `main.rs`) uses `""` as `container_module_id`.
    pub by_container: BTreeMap<(String, String), String>,
}

impl ReexportTable {
    pub(super) fn root_owner(&self, symbol: &str) -> Option<&String> {
        self.by_container.get(&(String::new(), symbol.to_string()))
    }

    pub(super) fn module_owner(&self, container: &str, symbol: &str) -> Option<&String> {
        self.by_container
            .get(&(container.to_string(), symbol.to_string()))
    }
}

enum UseEntryKind {
    Named { orig: String, exported: String },
    Glob,
}

fn collect_file_use_entries(ast: &syn::File) -> Vec<(Vec<String>, UseEntryKind)> {
    fn walk(
        prefix: &mut Vec<String>,
        tree: &syn::UseTree,
        out: &mut Vec<(Vec<String>, UseEntryKind)>,
    ) {
        match tree {
            syn::UseTree::Path(p) => {
                prefix.push(ident_name(&p.ident));
                walk(prefix, &p.tree, out);
                prefix.pop();
            }
            syn::UseTree::Name(n) => {
                let sym = ident_name(&n.ident);
                out.push((
                    prefix.clone(),
                    UseEntryKind::Named {
                        orig: sym.clone(),
                        exported: sym,
                    },
                ));
            }
            syn::UseTree::Rename(r) => {
                out.push((
                    prefix.clone(),
                    UseEntryKind::Named {
                        orig: ident_name(&r.ident),
                        exported: ident_name(&r.rename),
                    },
                ));
            }
            syn::UseTree::Glob(_) => {
                out.push((prefix.clone(), UseEntryKind::Glob));
            }
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    walk(prefix, item, out);
                }
            }
        }
    }

    let mut out = Vec::new();
    for item in &ast.items {
        let syn::Item::Use(item_use) = item else {
            continue;
        };
        if has_cfg_test(&item_use.attrs) {
            continue;
        }
        let mut prefix = Vec::new();
        walk(&mut prefix, &item_use.tree, &mut out);
    }
    out
}

/// Build a fixed-point multi-hop re-export ownership table across crate root (`lib.rs`/`main.rs`)
/// and every `mod.rs` façade, expanding both explicit `pub use child::Type;` and glob
/// `pub use child::*;` chains so importing `crate::Type` or `crate::facade::Type` resolves to the
/// true defining submodule in the DAG.
pub(super) fn collect_reexport_owners<'a>(
    entries: &[(&'a str, &'a [String], bool, &'a syn::File)],
    crate_ident: &str,
    known_modules: &BTreeSet<String>,
    defined_items_by_mod: &BTreeMap<String, BTreeSet<String>>,
) -> ReexportTable {
    let mut by_container: BTreeMap<(String, String), String> = BTreeMap::new();
    let crate_aliases = BTreeSet::from([crate_ident.to_string()]);

    let parsed_uses: Vec<_> = entries
        .iter()
        .filter(|(_, _, is_facade, _)| *is_facade)
        .map(|(mod_id, parts, _, ast)| (*mod_id, *parts, collect_file_use_entries(ast)))
        .collect();

    for _ in 0..8 {
        let mut changed = false;
        for (container_id, mod_parts, uses) in &parsed_uses {
            for (prefix, kind) in uses {
                let norm_prefix = if prefix.is_empty() {
                    Some(Vec::new())
                } else if let Some(n) = normalize_internal_path(prefix, mod_parts, &crate_aliases) {
                    Some(n)
                } else {
                    let mut cand = mod_parts.to_vec();
                    cand.push(prefix[0].clone());
                    if known_modules.contains(&cand.join("::")) {
                        let mut full = mod_parts.to_vec();
                        full.extend_from_slice(prefix);
                        Some(full)
                    } else {
                        None
                    }
                };
                let Some(norm_prefix) = norm_prefix else {
                    continue;
                };
                match kind {
                    UseEntryKind::Named { orig, exported } => {
                        let mut full = norm_prefix.clone();
                        if orig != "self" {
                            full.push(orig.clone());
                        }
                        let owner = if let Some(m) = longest_matching_module(&full, known_modules) {
                            let m_depth = m.split("::").count();
                            if m_depth < full.len() {
                                by_container
                                    .get(&(m.clone(), full[m_depth].clone()))
                                    .cloned()
                                    .unwrap_or(m)
                            } else {
                                m
                            }
                        } else if let Some(first) = full.first() {
                            by_container
                                .get(&(String::new(), first.clone()))
                                .cloned()
                                .unwrap_or_default()
                        } else {
                            String::new()
                        };
                        if !owner.is_empty() && owner != *container_id {
                            let key = ((*container_id).to_string(), exported.clone());
                            if by_container.get(&key) != Some(&owner) {
                                by_container.insert(key, owner);
                                changed = true;
                            }
                        }
                    }
                    UseEntryKind::Glob => {
                        let Some(target_mod) = longest_matching_module(&norm_prefix, known_modules)
                        else {
                            continue;
                        };
                        if target_mod == *container_id {
                            continue;
                        }
                        if let Some(defined) = defined_items_by_mod.get(&target_mod) {
                            for sym in defined {
                                let key = ((*container_id).to_string(), sym.clone());
                                if let Entry::Vacant(slot) = by_container.entry(key) {
                                    slot.insert(target_mod.clone());
                                    changed = true;
                                }
                            }
                        }
                        let forwarded: Vec<(String, String)> = by_container
                            .iter()
                            .filter(|((c, _), _)| c == &target_mod)
                            .map(|((_, sym), owner)| (sym.clone(), owner.clone()))
                            .collect();
                        for (sym, owner) in forwarded {
                            if owner != *container_id {
                                let key = ((*container_id).to_string(), sym);
                                if let Entry::Vacant(slot) = by_container.entry(key) {
                                    slot.insert(owner);
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    ReexportTable { by_container }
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
    current_module_id: &str,
    module_parts: &[String],
    crate_aliases: &BTreeSet<String>,
    known_modules: &BTreeSet<String>,
    reexports: &ReexportTable,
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
    if let Some(matched) = longest_matching_module(&resolved, known_modules) {
        let is_ancestor = current_module_id
            .strip_prefix(matched.as_str())
            .is_some_and(|rest| rest.starts_with("::"));
        if !is_ancestor {
            let depth = matched.split("::").count();
            if let Some(next_sym) = resolved.get(depth) {
                if let Some(true_owner) = reexports.module_owner(&matched, next_sym) {
                    return Some(true_owner.clone());
                }
            }
        }
        return Some(matched);
    }
    resolved
        .first()
        .and_then(|sym| reexports.root_owner(sym).cloned())
}

/// Detect whether `segments` directly references a root-defined item (`lib.rs` / `main.rs`) that
/// is neither a submodule nor a crate-root re-export, indicating a `submodule -> root` back-edge.
pub(super) fn resolve_root_defined_item_ref(
    segments: &[String],
    module_parts: &[String],
    crate_aliases: &BTreeSet<String>,
    known_modules: &BTreeSet<String>,
    reexports: &ReexportTable,
    root_defined_items: &BTreeSet<String>,
) -> Option<String> {
    let resolved = normalize_internal_path(segments, module_parts, crate_aliases)?;
    let first = resolved.first()?;
    if known_modules.contains(first) || reexports.root_owner(first).is_some() {
        return None;
    }
    root_defined_items.contains(first).then(|| first.clone())
}
