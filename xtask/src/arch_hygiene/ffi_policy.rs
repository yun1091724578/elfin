//! Hardened AST lint-suppression detection, liveness-pinned `unsafe` construct ratchets, and
//! audited Win32 FFI soundness boundary checks (`R2-P0-5`).
//!
//! Extracted as a leaf helper module under `arch_hygiene` so `governance.rs` and `docs_lints.rs`
//! share one authoritative suppression detector covering `#[allow(...)]`, `#[expect(...)]`, and
//! nested `#[cfg_attr(..., allow|expect(...))]` without cyclic imports.

use super::model::ParsedCrateSources;
use crate::ast_util::has_cfg_test;
use std::collections::{BTreeMap, BTreeSet};
use syn::visit::{self, Visit};
use syn::Attribute;

#[derive(Debug, Clone, Copy)]
pub(crate) struct UnsafeItemRatchet {
    pub file: &'static str,
    pub count: usize,
}

/// Liveness-pinned exact count of production `unsafe` constructs (`unsafe {}`, `unsafe fn`,
/// `unsafe impl`, `extern "..."`) in each audited FFI file. Prevents silent `unsafe` growth
/// inside files using file-level `#![allow(unsafe_code)]`.
pub(crate) const UNSAFE_ITEM_RATCHETS: &[UnsafeItemRatchet] = &[
    UnsafeItemRatchet {
        file: "crates/tools/src/windows_path.rs",
        count: 3,
    },
    UnsafeItemRatchet {
        file: "crates/tools/src/shell/platform.rs",
        count: 5,
    },
    UnsafeItemRatchet {
        file: "crates/sandbox/src/inplace/windows_acl.rs",
        count: 33,
    },
    UnsafeItemRatchet {
        file: "crates/sandbox/src/inplace/windows.rs",
        count: 19,
    },
];

/// Win32 raw pointer / opaque handle typedefs forbidden on safe visible FFI boundaries.
const FORBIDDEN_FFI_TYPEDEFS: &[&str] = &[
    "PSID",
    "HANDLE",
    "PACL",
    "PSECURITY_DESCRIPTOR",
    "LPVOID",
    "PWSTR",
    "PCWSTR",
    "LPPROC_THREAD_ATTRIBUTE_LIST",
    "RawHandle",
];

// ============================================================================
// 1. Unified Lint Suppression Detector (`allow`, `expect`, nested `cfg_attr`)
// ============================================================================

fn path_to_string(path: &syn::Path) -> String {
    path.segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn meta_mentions_suppression(meta: &syn::meta::ParseNestedMeta<'_>, target: &str) -> bool {
    let mut found = false;
    if meta.path.is_ident("allow") || meta.path.is_ident("expect") {
        let _ = meta.parse_nested_meta(|inner| {
            if path_to_string(&inner.path) == target {
                found = true;
            }
            Ok(())
        });
    } else if meta.path.is_ident("cfg_attr") {
        let _ = meta.parse_nested_meta(|inner| {
            if meta_mentions_suppression(&inner, target) {
                found = true;
            }
            Ok(())
        });
    }
    found
}

/// Return `true` if `attr` suppresses `target` via `#[allow(target)]`, `#[expect(target)]`, or
/// any nested `#[cfg_attr(..., allow|expect(target))]` (ignoring `cfg_attr(test, ...)`).
pub(crate) fn attr_mentions_suppression(attr: &Attribute, target: &str) -> bool {
    if attr.path().is_ident("allow") || attr.path().is_ident("expect") {
        let mut found = false;
        let _ = attr.parse_nested_meta(|meta| {
            if path_to_string(&meta.path) == target {
                found = true;
            }
            Ok(())
        });
        return found;
    }
    if attr.path().is_ident("cfg_attr") {
        let mut is_test_only = false;
        let mut found = false;
        let mut first = true;
        let _ = attr.parse_nested_meta(|meta| {
            if first {
                first = false;
                if meta.path.is_ident("test") {
                    is_test_only = true;
                } else if meta.path.is_ident("all") {
                    let _ = meta.parse_nested_meta(|inner| {
                        if inner.path.is_ident("test") {
                            is_test_only = true;
                        }
                        Ok(())
                    });
                }
                return Ok(());
            }
            if !is_test_only && meta_mentions_suppression(&meta, target) {
                found = true;
            }
            Ok(())
        });
        return found && !is_test_only;
    }
    false
}

struct LintSuppressionCounter {
    target_lint: &'static str,
    count: usize,
}

impl LintSuppressionCounter {
    fn check_attrs(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            if attr_mentions_suppression(attr, self.target_lint) {
                self.count += 1;
            }
        }
    }
}

impl<'ast> Visit<'ast> for LintSuppressionCounter {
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
            syn::Item::Macro(i) => Some(&i.attrs),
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

    fn visit_impl_item(&mut self, node: &'ast syn::ImplItem) {
        let attrs = match node {
            syn::ImplItem::Fn(i) => Some(&i.attrs),
            syn::ImplItem::Const(i) => Some(&i.attrs),
            syn::ImplItem::Type(i) => Some(&i.attrs),
            syn::ImplItem::Macro(i) => Some(&i.attrs),
            _ => None,
        };
        if let Some(a) = attrs {
            if has_cfg_test(a) {
                return;
            }
            self.check_attrs(a);
        }
        visit::visit_impl_item(self, node);
    }

    fn visit_trait_item(&mut self, node: &'ast syn::TraitItem) {
        let attrs = match node {
            syn::TraitItem::Fn(i) => Some(&i.attrs),
            syn::TraitItem::Const(i) => Some(&i.attrs),
            syn::TraitItem::Type(i) => Some(&i.attrs),
            syn::TraitItem::Macro(i) => Some(&i.attrs),
            _ => None,
        };
        if let Some(a) = attrs {
            if has_cfg_test(a) {
                return;
            }
            self.check_attrs(a);
        }
        visit::visit_trait_item(self, node);
    }

    fn visit_expr(&mut self, node: &'ast syn::Expr) {
        let attrs = match node {
            syn::Expr::Unsafe(e) => Some(&e.attrs),
            syn::Expr::Block(e) => Some(&e.attrs),
            syn::Expr::Call(e) => Some(&e.attrs),
            syn::Expr::MethodCall(e) => Some(&e.attrs),
            syn::Expr::Closure(e) => Some(&e.attrs),
            syn::Expr::Match(e) => Some(&e.attrs),
            syn::Expr::If(e) => Some(&e.attrs),
            syn::Expr::Loop(e) => Some(&e.attrs),
            syn::Expr::While(e) => Some(&e.attrs),
            syn::Expr::ForLoop(e) => Some(&e.attrs),
            _ => None,
        };
        if let Some(a) = attrs {
            self.check_attrs(a);
        }
        visit::visit_expr(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast syn::Stmt) {
        if let syn::Stmt::Local(l) = node {
            self.check_attrs(&l.attrs);
        }
        visit::visit_stmt(self, node);
    }
}

pub(crate) fn count_lint_suppressions_in_file(ast: &syn::File, target_lint: &'static str) -> usize {
    let mut visitor = LintSuppressionCounter {
        target_lint,
        count: 0,
    };
    for attr in &ast.attrs {
        if attr_mentions_suppression(attr, target_lint) {
            visitor.count += 1;
        }
    }
    visitor.visit_file(ast);
    visitor.count
}

// ============================================================================
// 2. Production `unsafe` Construct Count Ratchet (Closes File-Level `#![allow(unsafe_code)]`)
// ============================================================================

struct UnsafeConstructCounter {
    count: usize,
}

impl<'ast> Visit<'ast> for UnsafeConstructCounter {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        let attrs = match node {
            syn::Item::Fn(i) => Some(&i.attrs),
            syn::Item::Mod(i) => Some(&i.attrs),
            syn::Item::Impl(i) => Some(&i.attrs),
            syn::Item::ForeignMod(i) => Some(&i.attrs),
            _ => None,
        };
        if let Some(a) = attrs {
            if has_cfg_test(a) {
                return;
            }
        }
        match node {
            syn::Item::Fn(f) if f.sig.unsafety.is_some() => self.count += 1,
            syn::Item::Impl(imp) if imp.unsafety.is_some() => self.count += 1,
            syn::Item::ForeignMod(_) => self.count += 1,
            _ => {}
        }
        visit::visit_item(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        if node.sig.unsafety.is_some() {
            self.count += 1;
        }
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.count += 1;
        visit::visit_expr_unsafe(self, node);
    }
}

pub(crate) fn count_unsafe_constructs_in_file(ast: &syn::File) -> usize {
    let mut counter = UnsafeConstructCounter { count: 0 };
    counter.visit_file(ast);
    counter.count
}

pub(crate) fn check_unsafe_item_ratchet_with(
    parsed_crates: &[ParsedCrateSources],
    ratchets: &[UnsafeItemRatchet],
) -> Vec<String> {
    let mut violations = Vec::new();
    let mut map: BTreeMap<&str, usize> = BTreeMap::new();
    for &entry in ratchets {
        if map.insert(entry.file, entry.count).is_some() {
            violations.push(format!(
                "UNSAFE_ITEM_RATCHETS 存在重复条目 `{}`",
                entry.file
            ));
        }
    }
    let mut actual: BTreeMap<String, usize> = BTreeMap::new();
    for krate in parsed_crates {
        for file in &krate.files {
            let n = count_unsafe_constructs_in_file(&file.ast);
            if n > 0 {
                actual.insert(file.rel_posix.clone(), n);
            }
        }
    }
    for (file, &count) in &actual {
        match map.get(file.as_str()) {
            None => violations.push(format!(
                "{file}: 发现 {count} 处未登记棘轮的生产 `unsafe` 构造。Fix: 移除 unsafe，或经审计后登记到 UNSAFE_ITEM_RATCHETS"
            )),
            Some(&expected) if count > expected => violations.push(format!(
                "{file}: 生产 `unsafe` 构造增至 {count} 处（突破棘轮上限 {expected}）。Fix: 禁止在文件级 `#![allow(unsafe_code)]` 下静默新增 unsafe 块"
            )),
            Some(&expected) if count < expected => violations.push(format!(
                "{file}: 生产 `unsafe` 构造已降至 {count} 处（< 棘轮上限 {expected}）。Fix: 下调 UNSAFE_ITEM_RATCHETS 收紧棘轮"
            )),
            Some(_) => {}
        }
    }
    for entry in ratchets {
        if !actual.contains_key(entry.file) {
            violations.push(format!(
                "{}: UNSAFE_ITEM_RATCHETS 条目已过期（0 处生产 unsafe 构造）",
                entry.file
            ));
        }
    }
    violations
}

// ============================================================================
// 3. Recursive Audited FFI Soundness Boundary Guard (`pub` + `pub(crate)` + aliases)
// ============================================================================

fn is_exposed_vis(vis: &syn::Visibility) -> bool {
    matches!(
        vis,
        syn::Visibility::Public(_) | syn::Visibility::Restricted(_)
    )
}

fn ty_contains_raw_ptr_or_ffi_handle(ty: &syn::Type, tainted_aliases: &BTreeSet<String>) -> bool {
    match ty {
        syn::Type::Ptr(_) => true,
        syn::Type::Path(tp) => {
            if tp.path.segments.last().is_some_and(|seg| {
                let name = seg.ident.to_string();
                FORBIDDEN_FFI_TYPEDEFS.contains(&name.as_str()) || tainted_aliases.contains(&name)
            }) {
                return true;
            }
            tp.path.segments.iter().any(|seg| match &seg.arguments {
                syn::PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                    syn::GenericArgument::Type(inner) => {
                        ty_contains_raw_ptr_or_ffi_handle(inner, tainted_aliases)
                    }
                    _ => false,
                }),
                _ => false,
            })
        }
        syn::Type::Reference(r) => ty_contains_raw_ptr_or_ffi_handle(&r.elem, tainted_aliases),
        syn::Type::Slice(s) => ty_contains_raw_ptr_or_ffi_handle(&s.elem, tainted_aliases),
        syn::Type::Array(a) => ty_contains_raw_ptr_or_ffi_handle(&a.elem, tainted_aliases),
        syn::Type::Tuple(t) => t
            .elems
            .iter()
            .any(|e| ty_contains_raw_ptr_or_ffi_handle(e, tainted_aliases)),
        syn::Type::Paren(p) => ty_contains_raw_ptr_or_ffi_handle(&p.elem, tainted_aliases),
        syn::Type::Group(g) => ty_contains_raw_ptr_or_ffi_handle(&g.elem, tainted_aliases),
        _ => false,
    }
}

struct AliasCollector<'ast> {
    raw_aliases: Vec<(String, &'ast syn::Type)>,
}

impl<'ast> Visit<'ast> for AliasCollector<'ast> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        if !has_cfg_test(&node.attrs) {
            self.raw_aliases.push((node.ident.to_string(), &node.ty));
        }
    }
}

fn collect_tainted_type_aliases(ast: &syn::File) -> BTreeSet<String> {
    let mut collector = AliasCollector {
        raw_aliases: Vec::new(),
    };
    collector.visit_file(ast);
    let mut tainted = BTreeSet::new();
    // Fixed-point propagation handles chained `type B = A; type A = PSID;`.
    loop {
        let mut changed = false;
        for &(ref name, ty) in &collector.raw_aliases {
            if !tainted.contains(name) && ty_contains_raw_ptr_or_ffi_handle(ty, &tainted) {
                tainted.insert(name.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    tainted
}

struct FfiBoundaryVisitor<'a> {
    rel_posix: &'a str,
    tainted_aliases: &'a BTreeSet<String>,
    violations: Vec<String>,
}

impl<'a> FfiBoundaryVisitor<'a> {
    fn check_sig(&mut self, sig: &syn::Signature) {
        if sig.unsafety.is_some() {
            return;
        }
        for arg in &sig.inputs {
            if let syn::FnArg::Typed(pat_ty) = arg {
                if ty_contains_raw_ptr_or_ffi_handle(&pat_ty.ty, self.tainted_aliases) {
                    self.violations.push(format!(
                        "{}: safe 跨模块可见函数 `{}` 接受裸指针 / Win32 句柄参数（违背安全 FFI 封装边界）。Fix: 改用 `&OwnedSid` / `&WellKnownSid` 等 RAII 强类型封装，或显式标为 `unsafe fn`",
                        self.rel_posix, sig.ident
                    ));
                }
            }
        }
    }
}

impl<'ast, 'a> Visit<'ast> for FfiBoundaryVisitor<'a> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        if has_cfg_test(&node.attrs) || !is_exposed_vis(&node.vis) {
            return;
        }
        for field in &node.fields {
            if is_exposed_vis(&field.vis)
                && ty_contains_raw_ptr_or_ffi_handle(&field.ty, self.tainted_aliases)
            {
                self.violations.push(format!(
                    "{}: `{}` 跨模块暴露了裸指针 / Win32 句柄字段（可能导致安全代码触发 UAF/double-free）。Fix: 将字段设为私有并提供受控构造器",
                    self.rel_posix, node.ident
                ));
            }
        }
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        if has_cfg_test(&node.attrs) || !is_exposed_vis(&node.vis) {
            return;
        }
        for variant in &node.variants {
            for field in &variant.fields {
                if ty_contains_raw_ptr_or_ffi_handle(&field.ty, self.tainted_aliases) {
                    self.violations.push(format!(
                        "{}: 可见枚举 `{}::{}` 暴露了裸指针 / Win32 句柄变体字段。Fix: 改用不透明私有结构体封装",
                        self.rel_posix, node.ident, variant.ident
                    ));
                }
            }
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        if is_exposed_vis(&node.vis) {
            self.check_sig(&node.sig);
        }
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        let is_trait_impl = node.trait_.is_some();
        for item in &node.items {
            if let syn::ImplItem::Fn(m) = item {
                if !has_cfg_test(&m.attrs) && (is_trait_impl || is_exposed_vis(&m.vis)) {
                    self.check_sig(&m.sig);
                }
            }
        }
    }
}

pub(crate) fn check_windows_ffi_soundness_boundaries_with(
    parsed_crates: &[ParsedCrateSources],
    audited_files: &[&str],
) -> Vec<String> {
    let target_set: BTreeSet<&str> = audited_files.iter().copied().collect();
    let mut violations = Vec::new();
    for krate in parsed_crates {
        for file in &krate.files {
            if !target_set.contains(file.rel_posix.as_str()) {
                continue;
            }
            let aliases = collect_tainted_type_aliases(&file.ast);
            let mut visitor = FfiBoundaryVisitor {
                rel_posix: &file.rel_posix,
                tainted_aliases: &aliases,
                violations: Vec::new(),
            };
            visitor.visit_file(&file.ast);
            violations.extend(visitor.violations);
        }
    }
    violations
}

pub(crate) fn check_windows_ffi_soundness_boundaries(
    parsed_crates: &[ParsedCrateSources],
    audited_files: &[&str],
) -> Vec<String> {
    check_windows_ffi_soundness_boundaries_with(parsed_crates, audited_files)
}
