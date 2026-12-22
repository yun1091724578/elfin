//! Leaf AST and filesystem helpers shared across `xtask::arch` and `xtask::arch_hygiene`.
//!
//! Strictly a leaf module (zero internal `crate::` dependencies) so every governance guard
//! layers cleanly above it in a strict unidirectional acyclic DAG.

use std::path::{Path, PathBuf};
use syn::ext::IdentExt;

/// Normalize a `syn::Ident` by stripping any `r#` raw-identifier prefix so `r#service` and
/// `r#spawn` cannot bypass AST boundary or spawn inventory guards.
pub(crate) fn ident_name(ident: &syn::Ident) -> String {
    ident.unraw().to_string()
}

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

pub(crate) fn eval_cfg_test_only(meta: &syn::meta::ParseNestedMeta<'_>) -> bool {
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

pub(crate) fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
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

pub(crate) fn rel_posix(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

pub(crate) fn module_parts_for_src_file(src_root: &Path, file: &Path) -> Vec<String> {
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

pub(crate) fn parse_path_segment_ident(input: syn::parse::ParseStream<'_>) -> Option<String> {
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
        Some(ident_name(&id))
    } else {
        None
    }
}
