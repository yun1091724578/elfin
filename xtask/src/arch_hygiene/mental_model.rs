//! Corin ADR 0015 mental-model AST guards for `elfin`:
//! 1. `#[corin::service]` contract hygiene: every declared service trait must use
//!    `envelope = "object"` and return structured `ErrorPayload` errors (never positional array
//!    envelopes or raw `String` errors);
//! 2. Cross-service main path: production code must invoke cross-service contracts via strongly
//!    typed `<Trait>Client`, rejecting unregistered `call_iface*`, `require_as`, and
//!    `::local_direct(...)` bypasses via a liveness-pinned allowlist;
//! 3. Advanced/bypass APIs: weak-typed event bus (`ctx.emit`, `parallel`, `serial`, `bail`,
//!    `waterfall`) and host extension hooks (`hook_get`, `hook_set`, `hook_listener`) are
//!    rejected unless liveness-pinned in `ADVANCED_CORIN_API_ALLOWLIST`.

use super::governance::{is_test_context_attrs, item_attrs};
use super::model::ParsedCrateSources;
use std::collections::BTreeMap;
use syn::visit::{self, Visit};

#[derive(Debug, Clone, Copy)]
pub(crate) struct MentalModelAllowEntry {
    pub file: &'static str,
    pub count: usize,
    pub reason: &'static str,
}

/// Liveness-pinned allowlist for raw `call_iface*`, `require_as`, or `local_direct` calls in
/// production code (`crates/*/src/**`, excluding test contexts). Business plugins must use
/// strongly typed `<Trait>Client` (Corin ADR 0015 Rule 2).
pub(crate) const RAW_CORIN_CALL_ALLOWLIST: &[MentalModelAllowEntry] = &[
    MentalModelAllowEntry {
        file: "crates/cli/src/service/core.rs",
        count: 1,
        reason: "Host-internal CliService::of lookup for the T1 CLI entry binary itself",
    },
    MentalModelAllowEntry {
        file: "crates/eval/src/rsi/harness.rs",
        count: 3,
        reason:
            "Raw T3 corin-process RSI canary harness invoking synthetic text_transform@1 worker",
    },
    MentalModelAllowEntry {
        file: "crates/eval/src/soak.rs",
        count: 12,
        reason: "Raw T3 corin-process soak harness invoking synthetic echo@1 worker (including tokio::join! dual-canary calls)",
    },
];

/// Liveness-pinned allowlist for Corin ADR 0015 advanced/bypass APIs (`ctx.emit`, `parallel`,
/// `serial`, `bail`, `waterfall`, `hook_get`, `hook_set`, `hook_listener`) in production code.
pub(crate) const ADVANCED_CORIN_API_ALLOWLIST: &[MentalModelAllowEntry] =
    &[MentalModelAllowEntry {
        file: "crates/engine/src/policy/observer.rs",
        count: 2,
        reason: "Read-only Corin event bus broadcast observer (ADR 0015 multi-session broadcast)",
    }];

const RAW_CORIN_METHOD_NAMES: &[&str] = &[
    "call_iface",
    "call_iface_with",
    "call_iface_stream",
    "call_iface_stream_with",
    "require_as",
];

const ADVANCED_CORIN_METHOD_NAMES: &[&str] = &[
    "hook_get",
    "hook_set",
    "hook_listener",
    "parallel",
    "serial",
    "bail",
    "waterfall",
];

// ============================================================================
// 1. `#[corin::service]` Contract Hygiene Guard
// ============================================================================

fn is_corin_service_attr(attr: &syn::Attribute) -> bool {
    let segs: Vec<String> = attr
        .path()
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    matches!(
        segs.as_slice(),
        [a, b] if a == "corin" && b == "service"
    )
}

fn has_object_envelope(attr: &syn::Attribute) -> bool {
    let mut found = false;
    let _ = attr.parse_nested_meta(|meta| {
        if let Ok(val) = meta.value() {
            if meta.path.is_ident("envelope") {
                if let Ok(lit) = val.parse::<syn::LitStr>() {
                    if lit.value() == "object" {
                        found = true;
                    }
                }
            } else {
                let _: syn::Expr = val.parse()?;
            }
        }
        Ok(())
    });
    found
}

fn return_type_has_error_payload(output: &syn::ReturnType) -> bool {
    let syn::ReturnType::Type(_, ty) = output else {
        return false;
    };
    let syn::Type::Path(tp) = ty.as_ref() else {
        return false;
    };
    let Some(last) = tp.path.segments.last() else {
        return false;
    };
    if last.ident != "Result" {
        return false;
    }
    let syn::PathArguments::AngleBracketed(args) = &last.arguments else {
        return false;
    };
    let Some(syn::GenericArgument::Type(syn::Type::Path(err_tp))) = args.args.iter().nth(1) else {
        return false;
    };
    err_tp
        .path
        .segments
        .last()
        .is_some_and(|seg| seg.ident == "ErrorPayload")
}

struct ServiceContractVisitor<'a> {
    rel_path: &'a str,
    violations: Vec<String>,
}

impl<'ast> Visit<'ast> for ServiceContractVisitor<'_> {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        if item_attrs(node).is_some_and(is_test_context_attrs) {
            return;
        }
        if let syn::Item::Trait(tr) = node {
            if let Some(svc_attr) = tr.attrs.iter().find(|a| is_corin_service_attr(a)) {
                if !has_object_envelope(svc_attr) {
                    self.violations.push(format!(
                        "{}: `#[corin::service]` trait `{}` 缺少 `envelope = \"object\"`（Corin ADR 0015）。Fix: 显式添加 `envelope = \"object\"`",
                        self.rel_path, tr.ident
                    ));
                }
                for item in &tr.items {
                    if let syn::TraitItem::Fn(method) = item {
                        if !return_type_has_error_payload(&method.sig.output) {
                            self.violations.push(format!(
                                "{}: `#[corin::service]` 方法 `{}::{}` 必须返回 `Result<_, ErrorPayload>`（Corin ADR 0013 / ADR 0015）。Fix: 改用结构化 `corin::ErrorPayload`",
                                self.rel_path, tr.ident, method.sig.ident
                            ));
                        }
                    }
                }
            }
        }
        visit::visit_item(self, node);
    }
}

pub(crate) fn check_corin_service_contracts_in_ast(rel_path: &str, ast: &syn::File) -> Vec<String> {
    let mut visitor = ServiceContractVisitor {
        rel_path,
        violations: Vec::new(),
    };
    visitor.visit_file(ast);
    visitor.violations
}

pub(crate) fn check_corin_service_contracts(parsed_crates: &[ParsedCrateSources]) -> Vec<String> {
    let mut violations = Vec::new();
    for krate in parsed_crates {
        for file in &krate.files {
            violations.extend(check_corin_service_contracts_in_ast(
                &file.rel_posix,
                &file.ast,
            ));
        }
    }
    violations
}

// ============================================================================
// 2. Cross-Service `<Trait>Client` Main-Path & Advanced/Bypass API Guards
// ============================================================================

fn receiver_ends_with_corin_ctx(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Path(p) => p
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "ctx" || s.ident == "root"),
        syn::Expr::Field(f) => match &f.member {
            syn::Member::Named(id) => id == "ctx" || id == "root",
            syn::Member::Unnamed(_) => false,
        },
        syn::Expr::Reference(r) => receiver_ends_with_corin_ctx(&r.expr),
        syn::Expr::Paren(p) => receiver_ends_with_corin_ctx(&p.expr),
        _ => false,
    }
}

struct BypassApiVisitor {
    raw_call_count: usize,
    advanced_api_count: usize,
}

impl<'ast> Visit<'ast> for BypassApiVisitor {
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

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let name = node.method.to_string();
        if RAW_CORIN_METHOD_NAMES.contains(&name.as_str()) {
            self.raw_call_count += 1;
        } else if ADVANCED_CORIN_METHOD_NAMES.contains(&name.as_str())
            || (name == "emit" && receiver_ends_with_corin_ctx(&node.receiver))
        {
            self.advanced_api_count += 1;
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(p) = node.func.as_ref() {
            if p.path
                .segments
                .last()
                .is_some_and(|seg| seg.ident == "local_direct")
            {
                self.raw_call_count += 1;
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.scan_macro_tokens(node);
        visit::visit_macro(self, node);
    }
}

impl BypassApiVisitor {
    fn scan_macro_tokens(&mut self, mac: &syn::Macro) {
        fn scan_stream(
            input: syn::parse::ParseStream<'_>,
            visitor: &mut BypassApiVisitor,
        ) -> syn::Result<()> {
            let mut prev_ident: Option<String> = None;
            while !input.is_empty() {
                if input.peek(syn::token::Brace) {
                    let content;
                    syn::braced!(content in input);
                    scan_stream(&content, visitor)?;
                    prev_ident = None;
                } else if input.peek(syn::token::Paren) {
                    let content;
                    syn::parenthesized!(content in input);
                    scan_stream(&content, visitor)?;
                    prev_ident = None;
                } else if input.peek(syn::token::Bracket) {
                    let content;
                    syn::bracketed!(content in input);
                    scan_stream(&content, visitor)?;
                    prev_ident = None;
                } else if input.peek(syn::Token![.]) {
                    let _: syn::Token![.] = input.parse()?;
                    if input.peek(syn::Ident) {
                        let id: syn::Ident = input.parse()?;
                        let name = crate::ast_util::ident_name(&id);
                        if RAW_CORIN_METHOD_NAMES.contains(&name.as_str()) {
                            visitor.raw_call_count += 1;
                        } else if ADVANCED_CORIN_METHOD_NAMES.contains(&name.as_str())
                            || (name == "emit"
                                && prev_ident
                                    .as_deref()
                                    .is_some_and(|p| p == "ctx" || p == "root"))
                        {
                            visitor.advanced_api_count += 1;
                        }
                        prev_ident = Some(name);
                    } else {
                        prev_ident = None;
                    }
                } else if input.peek(syn::Token![::]) {
                    let _: syn::Token![::] = input.parse()?;
                    if input.peek(syn::Ident) {
                        let id: syn::Ident = input.parse()?;
                        let name = crate::ast_util::ident_name(&id);
                        if name == "local_direct" && input.peek(syn::token::Paren) {
                            visitor.raw_call_count += 1;
                        }
                        prev_ident = Some(name);
                    } else {
                        prev_ident = None;
                    }
                } else if input.peek(syn::Ident) {
                    let id: syn::Ident = input.parse()?;
                    prev_ident = Some(crate::ast_util::ident_name(&id));
                } else {
                    input.step(|cursor| match cursor.token_tree() {
                        Some((_, next)) => Ok(((), next)),
                        None => Err(cursor.error("unexpected eof")),
                    })?;
                    prev_ident = None;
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

pub(crate) fn count_mental_model_bypasses_in_ast(ast: &syn::File) -> (usize, usize) {
    let mut visitor = BypassApiVisitor {
        raw_call_count: 0,
        advanced_api_count: 0,
    };
    visitor.visit_file(ast);
    (visitor.raw_call_count, visitor.advanced_api_count)
}

fn check_liveness_pinned_counts(
    actual: &BTreeMap<String, usize>,
    allowlist: &[MentalModelAllowEntry],
    table_name: &str,
    rule_hint: &str,
) -> Vec<String> {
    let mut violations = Vec::new();
    let mut allow_map: BTreeMap<&str, MentalModelAllowEntry> = BTreeMap::new();
    for &entry in allowlist {
        if allow_map.insert(entry.file, entry).is_some() {
            violations.push(format!(
                "{table_name} 存在重复条目 `{}`。Fix: 合并重复条目",
                entry.file
            ));
        }
        if entry.reason.trim().is_empty() || entry.count == 0 {
            violations.push(format!(
                "{table_name} 条目 `{}` 必须包含非空 reason 且 count > 0",
                entry.file
            ));
        }
    }

    for (file, &count) in actual {
        match allow_map.get(file.as_str()) {
            None => violations.push(format!(
                "{file}: 发现 {count} 处未登记的 {rule_hint}。Fix: 改用强类型 `<Trait>Client` 一线路径，或经审慎评估后登记到 {table_name}"
            )),
            Some(entry) if count != entry.count => violations.push(format!(
                "{file}: {rule_hint} 实际数量为 {count}，与 {table_name} 登记值 {} 不一致。Fix: 同步收紧或更新白名单",
                entry.count
            )),
            Some(_) => {}
        }
    }

    for entry in allowlist {
        if !actual.contains_key(entry.file) {
            violations.push(format!(
                "{}: {table_name} 条目已过期（实际数量已清零）。Fix: 删除过期白名单条目",
                entry.file
            ));
        }
    }

    violations
}

pub(crate) fn check_corin_mental_model_bypasses_with(
    parsed_crates: &[ParsedCrateSources],
    raw_call_allowlist: &[MentalModelAllowEntry],
    advanced_api_allowlist: &[MentalModelAllowEntry],
) -> Vec<String> {
    let mut raw_actual: BTreeMap<String, usize> = BTreeMap::new();
    let mut adv_actual: BTreeMap<String, usize> = BTreeMap::new();

    for krate in parsed_crates {
        for file in &krate.files {
            let (raw_count, adv_count) = count_mental_model_bypasses_in_ast(&file.ast);
            if raw_count > 0 {
                raw_actual.insert(file.rel_posix.clone(), raw_count);
            }
            if adv_count > 0 {
                adv_actual.insert(file.rel_posix.clone(), adv_count);
            }
        }
    }

    let mut violations = check_liveness_pinned_counts(
        &raw_actual,
        raw_call_allowlist,
        "RAW_CORIN_CALL_ALLOWLIST",
        "裸 Corin 调用/直调旁路（`call_iface*`/`require_as`/`local_direct`，ADR 0015）",
    );
    violations.extend(check_liveness_pinned_counts(
        &adv_actual,
        advanced_api_allowlist,
        "ADVANCED_CORIN_API_ALLOWLIST",
        "Corin 高级旁路 API（弱事件总线/`hook_*`，ADR 0015）",
    ));
    violations
}

pub(crate) fn check_corin_mental_model_bypasses(
    parsed_crates: &[ParsedCrateSources],
) -> Vec<String> {
    check_corin_mental_model_bypasses_with(
        parsed_crates,
        RAW_CORIN_CALL_ALLOWLIST,
        ADVANCED_CORIN_API_ALLOWLIST,
    )
}
