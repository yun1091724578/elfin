use crate::ast_util::{
    collect_rs_files, has_cfg_test, ident_name, module_parts_for_src_file,
    parse_path_segment_ident, rel_posix,
};
use std::collections::BTreeSet;
use std::path::Path;
use syn::visit::{self, Visit};

// ============================================================================
// 2. Module Boundary AST Guard (`syn`)
// ============================================================================

/// Resolve a `crate::` / `<crate_alias>::` / `super::` / `self::` path segment list relative to
/// `module_parts` (e.g. `["adapters", "openai_completions"]` or `["adapters"]` for `adapters/mod.rs`).
fn normalize_crate_path(
    segments: &[String],
    module_parts: &[String],
    crate_root_aliases: &BTreeSet<String>,
) -> Option<Vec<String>> {
    let first = segments.first()?.as_str();
    if first == "crate" || crate_root_aliases.contains(first) {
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

/// Extract every symbol brought into crate root in `lib.rs` via `use` (both `pub use` AND
/// private `use`, since private crate-root items are still visible to child modules like
/// `crate::adapters::*`) whose path starts with one of `restricted_roots`. Fails closed if
/// `lib.rs` glob-imports a restricted root (`use service::*;`) or crate root (`use crate::*;`).
pub(crate) fn collect_restricted_root_reexports(
    lib_source: &str,
    restricted_roots: &[&str],
) -> Result<BTreeSet<String>, String> {
    let ast =
        syn::parse_file(lib_source).map_err(|err| format!("lib.rs syn AST 解析失败: {err}"))?;
    let mut reexports = BTreeSet::new();

    fn prefix_trimmed(p: &[String]) -> &[String] {
        match p.first().map(String::as_str) {
            Some("crate") | Some("self") => &p[1..],
            _ => p,
        }
    }

    fn walk_reexport(
        prefix: &mut Vec<String>,
        tree: &syn::UseTree,
        restricted: &[&str],
        out: &mut BTreeSet<String>,
    ) -> Result<(), String> {
        let trimmed = prefix_trimmed(prefix);
        let root_is_restricted = trimmed
            .first()
            .is_some_and(|first| restricted.contains(&first.as_str()));
        let prefix_is_crate_root = trimmed.is_empty();
        match tree {
            syn::UseTree::Path(p) => {
                prefix.push(ident_name(&p.ident));
                walk_reexport(prefix, &p.tree, restricted, out)?;
                prefix.pop();
            }
            syn::UseTree::Name(n) => {
                let name = ident_name(&n.ident);
                if root_is_restricted
                    || (prefix_is_crate_root && restricted.contains(&name.as_str()))
                {
                    out.insert(name);
                }
            }
            syn::UseTree::Rename(r) => {
                let orig = ident_name(&r.ident);
                if root_is_restricted
                    || (prefix_is_crate_root && restricted.contains(&orig.as_str()))
                {
                    out.insert(ident_name(&r.rename));
                }
            }
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    walk_reexport(prefix, item, restricted, out)?;
                }
            }
            syn::UseTree::Glob(_) => {
                if root_is_restricted || prefix_is_crate_root {
                    return Err(format!(
                        "lib.rs 禁止对受限模块或 crate 根使用通配重导出 `use {}::*`（fail closed）",
                        prefix.join("::")
                    ));
                }
            }
        }
        Ok(())
    }

    for item in &ast.items {
        if let syn::Item::Use(item_use) = item {
            if has_cfg_test(&item_use.attrs) {
                continue;
            }
            let mut prefix = Vec::new();
            walk_reexport(
                &mut prefix,
                &item_use.tree,
                restricted_roots,
                &mut reexports,
            )?;
        }
    }
    Ok(reexports)
}

struct ExternCrateAliasCollector<'a> {
    crate_ident: &'a str,
    aliases: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for ExternCrateAliasCollector<'_> {
    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        let orig = ident_name(&node.ident);
        if orig == "self" || orig == self.crate_ident {
            let alias = node
                .rename
                .as_ref()
                .map(|(_, id)| ident_name(id))
                .unwrap_or(orig);
            self.aliases.insert(alias);
        }
        visit::visit_item_extern_crate(self, node);
    }
}

struct AdapterBoundaryVisitor<'a> {
    layer_label: &'a str,
    file_label: &'a str,
    module_parts: Vec<String>,
    crate_root_aliases: BTreeSet<String>,
    forbidden_roots: &'a [&'a str],
    forbidden_root_reexports: &'a BTreeSet<String>,
    violations: Vec<String>,
}

impl<'a> AdapterBoundaryVisitor<'a> {
    fn check_segments(&mut self, segments: &[String], is_glob: bool) {
        let Some(resolved) =
            normalize_crate_path(segments, &self.module_parts, &self.crate_root_aliases)
        else {
            return;
        };
        if resolved.is_empty() && is_glob {
            self.violations.push(format!(
                "{}: {} 禁止对 crate 根使用通配导入（`{}::*` 会引入受限重导出）",
                self.file_label,
                self.layer_label,
                segments.join("::")
            ));
            return;
        }
        if let Some(root) = resolved.first() {
            if self.forbidden_roots.contains(&root.as_str()) {
                self.violations.push(format!(
                    "{}: {} 禁止引用 `crate::{}`（命中路径 `{}`）",
                    self.file_label,
                    self.layer_label,
                    resolved.join("::"),
                    segments.join("::")
                ));
            } else if self.forbidden_root_reexports.contains(root.as_str()) {
                self.violations.push(format!(
                    "{}: {} 禁止通过 crate 根重导出引用受限符号 `crate::{}`（命中路径 `{}`）",
                    self.file_label,
                    self.layer_label,
                    resolved.join("::"),
                    segments.join("::")
                ));
            }
        }
    }

    fn scan_macro_tokens(&mut self, mac: &syn::Macro) {
        fn scan_stream(
            input: syn::parse::ParseStream<'_>,
            visitor: &mut AdapterBoundaryVisitor<'_>,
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
                    let mut is_glob = false;
                    if let Some(first) = parse_path_segment_ident(input) {
                        segs.push(first);
                        while input.peek(syn::Token![::]) {
                            let _: syn::Token![::] = input.parse()?;
                            if input.peek(syn::Token![*]) {
                                let _: syn::Token![*] = input.parse()?;
                                is_glob = true;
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
                        visitor.check_segments(&segs, is_glob);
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

fn flatten_use_tree_with_glob(
    prefix: &mut Vec<String>,
    tree: &syn::UseTree,
    out: &mut Vec<(Vec<String>, bool)>,
) {
    match tree {
        syn::UseTree::Path(p) => {
            prefix.push(ident_name(&p.ident));
            flatten_use_tree_with_glob(prefix, &p.tree, out);
            prefix.pop();
        }
        syn::UseTree::Name(n) => {
            let mut full = prefix.clone();
            full.push(ident_name(&n.ident));
            out.push((full, false));
        }
        syn::UseTree::Rename(r) => {
            let mut full = prefix.clone();
            full.push(ident_name(&r.ident));
            out.push((full, false));
        }
        syn::UseTree::Glob(_) => {
            out.push((prefix.clone(), true));
        }
        syn::UseTree::Group(g) => {
            for item in &g.items {
                flatten_use_tree_with_glob(prefix, item, out);
            }
        }
    }
}

impl<'ast> Visit<'ast> for AdapterBoundaryVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if node.content.is_some() {
            self.module_parts.push(ident_name(&node.ident));
            visit::visit_item_mod(self, node);
            self.module_parts.pop();
        } else {
            visit::visit_item_mod(self, node);
        }
    }

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        let mut paths = Vec::new();
        let mut prefix = Vec::new();
        flatten_use_tree_with_glob(&mut prefix, &node.tree, &mut paths);
        for (segs, is_glob) in paths {
            self.check_segments(&segs, is_glob);
        }
        visit::visit_item_use(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let segs: Vec<String> = node.segments.iter().map(|s| ident_name(&s.ident)).collect();
        self.check_segments(&segs, false);
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.scan_macro_tokens(node);
        visit::visit_macro(self, node);
    }
}

pub(crate) fn check_module_boundary_source(
    source: &str,
    layer_label: &str,
    file_label: &str,
    module_parts: Vec<String>,
    crate_ident: &'static str,
    forbidden_roots: &[&str],
    forbidden_root_reexports: &BTreeSet<String>,
) -> Vec<String> {
    let ast = match syn::parse_file(source) {
        Ok(f) => f,
        Err(err) => return vec![format!("{file_label}: syn AST 解析失败: {err}")],
    };
    let mut alias_collector = ExternCrateAliasCollector {
        crate_ident,
        aliases: BTreeSet::from([crate_ident.to_string()]),
    };
    alias_collector.visit_file(&ast);

    let mut visitor = AdapterBoundaryVisitor {
        layer_label,
        file_label,
        module_parts,
        crate_root_aliases: alias_collector.aliases,
        forbidden_roots,
        forbidden_root_reexports,
        violations: Vec::new(),
    };
    visitor.visit_file(&ast);
    visitor.violations
}

pub(crate) fn check_adapter_source(
    source: &str,
    file_label: &str,
    module_parts: Vec<String>,
    forbidden_root_reexports: &BTreeSet<String>,
) -> Vec<String> {
    check_module_boundary_source(
        source,
        "adapter 层",
        file_label,
        module_parts,
        "elfin_provider",
        &["service", "plugin"],
        forbidden_root_reexports,
    )
}

pub(crate) fn check_adapter_boundaries(repo_root: &Path) -> Vec<String> {
    let src_root = repo_root.join("crates").join("provider").join("src");
    let lib_rs_path = src_root.join("lib.rs");
    let lib_source = match std::fs::read_to_string(&lib_rs_path) {
        Ok(s) => s,
        Err(err) => {
            return vec![format!(
                "无法读取 {} 以扫描受限根重导出: {err}",
                lib_rs_path.display()
            )];
        }
    };
    let forbidden_root_reexports =
        match collect_restricted_root_reexports(&lib_source, &["service", "plugin"]) {
            Ok(set) => set,
            Err(err) => return vec![err],
        };

    let adapters_dir = src_root.join("adapters");
    let mut files = Vec::new();
    collect_rs_files(&adapters_dir, &mut files);
    if files.is_empty() {
        return vec![format!(
            "未在 {} 下发现 adapter 源文件（fail closed）",
            adapters_dir.display()
        )];
    }
    let mut violations = Vec::new();
    for file in files {
        let label = rel_posix(&file, repo_root);
        let source = match std::fs::read_to_string(&file) {
            Ok(s) => s,
            Err(err) => {
                violations.push(format!("{label}: 读取失败: {err}"));
                continue;
            }
        };
        let parts = module_parts_for_src_file(&src_root, &file);
        violations.extend(check_adapter_source(
            &source,
            &label,
            parts,
            &forbidden_root_reexports,
        ));
    }
    violations
}

/// Enforces the internal 3-layer DAG inside `crates/engine`:
/// `plugin -> service -> core ({config, error, session, tools, loop_runner, ...})`.
///
/// - Core modules (every `.rs` under `crates/engine/src` except `lib.rs`, `service.rs`,
///   `plugin.rs`) MUST NOT reference `service`, `plugin`, or any crate-root re-exports from them.
/// - `service.rs` MUST NOT reference `plugin` or any crate-root re-exports from `plugin`.
pub(crate) fn check_engine_boundaries(repo_root: &Path) -> Vec<String> {
    let src_root = repo_root.join("crates").join("engine").join("src");
    let lib_rs_path = src_root.join("lib.rs");
    let lib_source = match std::fs::read_to_string(&lib_rs_path) {
        Ok(s) => s,
        Err(err) => {
            return vec![format!(
                "无法读取 {} 以扫描 engine 受限根重导出: {err}",
                lib_rs_path.display()
            )];
        }
    };
    let forbidden_for_core =
        match collect_restricted_root_reexports(&lib_source, &["service", "plugin"]) {
            Ok(set) => set,
            Err(err) => return vec![err],
        };
    let forbidden_for_service = match collect_restricted_root_reexports(&lib_source, &["plugin"]) {
        Ok(set) => set,
        Err(err) => return vec![err],
    };

    let mut files = Vec::new();
    collect_rs_files(&src_root, &mut files);
    if files.is_empty() {
        return vec![format!(
            "未在 {} 下发现 engine 源文件（fail closed）",
            src_root.display()
        )];
    }

    let mut violations = Vec::new();
    let mut seen_rel: BTreeSet<String> = BTreeSet::new();
    let mut core_file_count = 0usize;
    for file in files {
        let rel_from_src = rel_posix(&file, &src_root);
        seen_rel.insert(rel_from_src.clone());
        if rel_from_src == "lib.rs" || rel_from_src == "plugin.rs" {
            continue;
        }
        let label = rel_posix(&file, repo_root);
        let source = match std::fs::read_to_string(&file) {
            Ok(s) => s,
            Err(err) => {
                violations.push(format!("{label}: 读取失败: {err}"));
                continue;
            }
        };
        let parts = module_parts_for_src_file(&src_root, &file);
        if rel_from_src == "service.rs" {
            violations.extend(check_module_boundary_source(
                &source,
                "engine service 层",
                &label,
                parts,
                "elfin_engine",
                &["plugin"],
                &forbidden_for_service,
            ));
        } else {
            core_file_count += 1;
            violations.extend(check_module_boundary_source(
                &source,
                "engine core 层",
                &label,
                parts,
                "elfin_engine",
                &["service", "plugin"],
                &forbidden_for_core,
            ));
        }
    }

    // Fail closed on the three structural entry layers (`lib.rs`, `service.rs`, `plugin.rs`)
    // plus every top-level `mod` declared in `lib.rs`, instead of hardcoding internal filenames
    // so core modules (e.g. `run/*`, `event.rs`) can be refactored cleanly without churn.
    for required in ["lib.rs", "service.rs", "plugin.rs"] {
        if !seen_rel.contains(required) {
            violations.push(format!(
                "crates/engine/src/{required} 缺失，engine 内部 DAG 守卫 fail closed"
            ));
        }
    }
    if core_file_count == 0 {
        violations.push(
            "crates/engine/src 下未发现任何 core 模块文件，engine 内部 DAG 守卫 fail closed"
                .to_string(),
        );
    }
    match collect_declared_submodules(&lib_source) {
        Ok(mods) => {
            for mod_name in mods {
                let file_mod = format!("{mod_name}.rs");
                let dir_mod = format!("{mod_name}/mod.rs");
                if !seen_rel.contains(&file_mod) && !seen_rel.contains(&dir_mod) {
                    violations.push(format!(
                        "crates/engine/src/lib.rs 声明了模块 `{mod_name}`，但既无 `{file_mod}` 也无 `{dir_mod}`"
                    ));
                }
            }
        }
        Err(err) => violations.push(format!("解析 crates/engine/src/lib.rs 模块声明失败: {err}")),
    }
    violations
}

/// Enforces ADR 0003 D11: generic T3 carrier modules (`os_job.rs`, `blocking.rs`, and
/// `remote/{wire,transport,supervisor}.rs`) have been extracted upstream to `corin-process`
/// and MUST NOT be re-duplicated locally inside `crates/tools/src/`.
pub(crate) fn check_remote_carrier_boundaries(repo_root: &Path) -> Vec<String> {
    let src_root = repo_root.join("crates").join("tools").join("src");
    let extracted_files = [
        "os_job.rs",
        "blocking.rs",
        "remote/wire.rs",
        "remote/transport.rs",
        "remote/supervisor.rs",
    ];
    let mut violations = Vec::new();
    for rel in extracted_files {
        let file = src_root.join(rel);
        if file.exists() {
            violations.push(format!(
                "{}: 通用 T3 载体层已上提至 `corin-process`，禁止在 `crates/tools/src/` 重复拷贝",
                rel_posix(&file, repo_root)
            ));
        }
    }
    violations
}

/// Default-deny narrow-seam AST guard for `crates/sandbox/src/** -> elfin_tools`.
///
/// Tier-2 `elfin-sandbox` may ONLY reference the inverted shell execution port symbols from
/// `elfin-tools` (`ShellExecutionBoundary`, `ShellSandboxLauncher`, `ShellStdio`, and
/// `sandbox::bind_workspace_drives`). Concrete MCP, remote-worker, and tool-config wiring
/// MUST stay in Tier-3 `elfin-host`.
const ALLOWED_SANDBOX_TOOLS_TYPES: &[&[&str]] = &[
    &["ShellExecutionBoundary"],
    &["ShellSandboxLauncher"],
    &["ShellStdio"],
    &["sandbox", "ShellExecutionBoundary"],
    &["sandbox", "ShellSandboxLauncher"],
    &["sandbox", "ShellStdio"],
];
const ALLOWED_SANDBOX_TOOLS_EXACT: &[&[&str]] = &[&["sandbox", "bind_workspace_drives"]];

fn is_allowed_sandbox_tools_path(rest: &[&str]) -> bool {
    ALLOWED_SANDBOX_TOOLS_EXACT.contains(&rest)
        || ALLOWED_SANDBOX_TOOLS_TYPES
            .iter()
            .any(|allowed| rest.starts_with(allowed))
}

struct ExternalCrateAliasCollector<'a> {
    crate_ident: &'a str,
    aliases: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for ExternalCrateAliasCollector<'_> {
    fn visit_item_extern_crate(&mut self, node: &'ast syn::ItemExternCrate) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        let orig = ident_name(&node.ident);
        if orig == self.crate_ident {
            let alias = node
                .rename
                .as_ref()
                .map(|(_, id)| ident_name(id))
                .unwrap_or(orig);
            self.aliases.insert(alias);
        }
        visit::visit_item_extern_crate(self, node);
    }
}

struct SandboxToolsSeamVisitor<'a> {
    file_label: &'a str,
    aliases: BTreeSet<String>,
    violations: Vec<String>,
}

impl SandboxToolsSeamVisitor<'_> {
    fn check_segments(&mut self, segments: &[String], is_glob: bool) {
        let Some(first) = segments.first() else {
            return;
        };
        if !self.aliases.contains(first) {
            return;
        }
        let rest: Vec<&str> = segments[1..].iter().map(String::as_str).collect();
        if is_glob {
            self.violations.push(format!(
                "{}: `elfin-sandbox` 禁止对 `elfin_tools` 使用通配导入 `{}::*`（仅允许显式导入 Shell 端口 trait/辅助）",
                self.file_label,
                segments.join("::")
            ));
            return;
        }
        if !is_allowed_sandbox_tools_path(&rest) {
            self.violations.push(format!(
                "{}: `elfin-sandbox` 禁止引用具体 `elfin_tools` 符号 `{}`（仅允许 Shell 端口窄缝；MCP/Remote/Tools 配置编排请放在 Tier-3 `elfin-host`）",
                self.file_label,
                segments.join("::")
            ));
        }
    }

    fn scan_macro_tokens(&mut self, mac: &syn::Macro) {
        fn scan_stream(
            input: syn::parse::ParseStream<'_>,
            visitor: &mut SandboxToolsSeamVisitor<'_>,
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
                } else if input.peek(syn::Token![::]) || input.peek(syn::Ident) {
                    if input.peek(syn::Token![::]) {
                        let _: syn::Token![::] = input.parse()?;
                    }
                    let mut segs = Vec::new();
                    let mut is_glob = false;
                    if let Some(first) = parse_path_segment_ident(input) {
                        segs.push(first);
                        while input.peek(syn::Token![::]) {
                            let _: syn::Token![::] = input.parse()?;
                            if input.peek(syn::Token![*]) {
                                let _: syn::Token![*] = input.parse()?;
                                is_glob = true;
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
                        visitor.check_segments(&segs, is_glob);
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

impl<'ast> Visit<'ast> for SandboxToolsSeamVisitor<'_> {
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

    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        let mut paths = Vec::new();
        let mut prefix = Vec::new();
        flatten_use_tree_with_glob(&mut prefix, &node.tree, &mut paths);
        for (segs, is_glob) in paths {
            self.check_segments(&segs, is_glob);
        }
        visit::visit_item_use(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        let segs: Vec<String> = node.segments.iter().map(|s| ident_name(&s.ident)).collect();
        self.check_segments(&segs, false);
        visit::visit_path(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        self.scan_macro_tokens(node);
        visit::visit_macro(self, node);
    }
}

pub(crate) fn check_sandbox_tools_seam_source(source: &str, file_label: &str) -> Vec<String> {
    let ast = match syn::parse_file(source) {
        Ok(f) => f,
        Err(err) => return vec![format!("{file_label}: syn AST 解析失败: {err}")],
    };
    let mut alias_collector = ExternalCrateAliasCollector {
        crate_ident: "elfin_tools",
        aliases: BTreeSet::from(["elfin_tools".to_string()]),
    };
    alias_collector.visit_file(&ast);

    let mut visitor = SandboxToolsSeamVisitor {
        file_label,
        aliases: alias_collector.aliases,
        violations: Vec::new(),
    };
    visitor.visit_file(&ast);
    visitor.violations
}

pub(crate) fn check_sandbox_tools_seam_boundary(repo_root: &Path) -> Vec<String> {
    let src_root = repo_root.join("crates").join("sandbox").join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_root, &mut files);
    if files.is_empty() {
        return vec![format!(
            "未在 {} 下发现 sandbox 源文件（fail closed）",
            src_root.display()
        )];
    }
    let mut violations = Vec::new();
    for file in files {
        let label = rel_posix(&file, repo_root);
        let source = match std::fs::read_to_string(&file) {
            Ok(s) => s,
            Err(err) => {
                violations.push(format!("{label}: 读取失败: {err}"));
                continue;
            }
        };
        violations.extend(check_sandbox_tools_seam_source(&source, &label));
    }
    violations
}

pub(crate) fn collect_declared_submodules(lib_source: &str) -> Result<Vec<String>, String> {
    let ast = syn::parse_file(lib_source).map_err(|e| e.to_string())?;
    let mut mods = Vec::new();
    for item in ast.items {
        if let syn::Item::Mod(m) = item {
            if m.content.is_none() && !has_cfg_test(&m.attrs) {
                mods.push(ident_name(&m.ident));
            }
        }
    }
    Ok(mods)
}
