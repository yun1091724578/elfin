use super::model::ParsedCrateSources;
use crate::ast_util::{collect_rs_files, has_cfg_test, ident_name, rel_posix};
use crate::rules::{
    AsyncBlockingAllowEntry, OversizedTestExemption, BLOCKING_OFFLOAD_CALLEES, MAX_SRC_FILE_LINES,
    MAX_TEST_FILE_LINES, OVERSIZED_SRC_EXEMPTIONS, OVERSIZED_TEST_EXEMPTIONS,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use syn::visit::{self, Visit};
// ============================================================================
// 2. Async Blocking-I/O AST Guard (Two-Pass Alias Pre-Collection + Liveness)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct AsyncBlockingHit {
    file: String,
    enclosing_fn: String,
    kind: String,
}

#[derive(Default)]
struct BlockingImportAliases {
    fs_module_aliases: BTreeSet<String>,
    fs_fn_aliases: BTreeMap<String, String>,
    file_type_aliases: BTreeSet<String>,
    open_options_aliases: BTreeSet<String>,
    thread_module_aliases: BTreeSet<String>,
    thread_sleep_aliases: BTreeSet<String>,
}

impl BlockingImportAliases {
    fn collect_use_tree(&mut self, tree: &syn::UseTree) {
        fn walk(prefix: &mut Vec<String>, tree: &syn::UseTree, out: &mut BlockingImportAliases) {
            match tree {
                syn::UseTree::Path(p) => {
                    prefix.push(ident_name(&p.ident));
                    walk(prefix, &p.tree, out);
                    prefix.pop();
                }
                syn::UseTree::Name(n) => {
                    let name = ident_name(&n.ident);
                    out.register_import(prefix, &name, &name);
                }
                syn::UseTree::Rename(r) => {
                    let orig = ident_name(&r.ident);
                    let alias = ident_name(&r.rename);
                    out.register_import(prefix, &orig, &alias);
                }
                syn::UseTree::Group(g) => {
                    for item in &g.items {
                        walk(prefix, item, out);
                    }
                }
                syn::UseTree::Glob(_) => {}
            }
        }
        let mut prefix = Vec::new();
        walk(&mut prefix, tree, self);
    }

    fn register_import(&mut self, prefix: &[String], orig: &str, alias: &str) {
        let p: Vec<&str> = prefix.iter().map(String::as_str).collect();
        match (p.as_slice(), orig) {
            (["std"], "fs") => {
                self.fs_module_aliases.insert(alias.to_string());
            }
            (["std", "fs"], "self") => {
                let effective = if alias == "self" { "fs" } else { alias };
                self.fs_module_aliases.insert(effective.to_string());
            }
            (["std", "fs"], "File") => {
                self.file_type_aliases.insert(alias.to_string());
            }
            (["std", "fs"], "OpenOptions") => {
                self.open_options_aliases.insert(alias.to_string());
            }
            (
                ["std", "fs"],
                "read" | "read_to_string" | "write" | "create_dir" | "create_dir_all" | "read_dir"
                | "remove_file" | "remove_dir" | "remove_dir_all" | "rename" | "copy"
                | "canonicalize" | "metadata" | "symlink_metadata" | "hard_link",
            ) => {
                self.fs_fn_aliases
                    .insert(alias.to_string(), orig.to_string());
            }
            (["std"], "thread") => {
                self.thread_module_aliases.insert(alias.to_string());
            }
            (["std", "thread"], "self") => {
                let effective = if alias == "self" { "thread" } else { alias };
                self.thread_module_aliases.insert(effective.to_string());
            }
            (["std", "thread"], "sleep") => {
                self.thread_sleep_aliases.insert(alias.to_string());
            }
            _ => {}
        }
    }

    fn classify_path(&self, segs: &[String]) -> Option<String> {
        let parts: Vec<&str> = segs.iter().map(String::as_str).collect();
        match parts.as_slice() {
            ["std", "fs", op, ..] => Some(format!("std::fs::{op}")),
            ["std", "thread", "sleep"] => Some("std::thread::sleep".to_string()),
            [m, op] if self.fs_module_aliases.contains(*m) => Some(format!("std::fs::{op}")),
            [m, "File", op] if self.fs_module_aliases.contains(*m) => {
                Some(format!("std::fs::File::{op}"))
            }
            [m, "OpenOptions", "new"] if self.fs_module_aliases.contains(*m) => {
                Some("std::fs::OpenOptions::new".to_string())
            }
            [ty, op @ ("open" | "create" | "create_new")]
                if self.file_type_aliases.contains(*ty) =>
            {
                Some(format!("std::fs::File::{op}"))
            }
            [ty, "new"] if self.open_options_aliases.contains(*ty) => {
                Some("std::fs::OpenOptions::new".to_string())
            }
            [func] if self.fs_fn_aliases.contains_key(*func) => self
                .fs_fn_aliases
                .get(*func)
                .map(|orig| format!("std::fs::{orig}")),
            [m, "sleep"] if self.thread_module_aliases.contains(*m) => {
                Some("std::thread::sleep".to_string())
            }
            [func] if self.thread_sleep_aliases.contains(*func) => {
                Some("std::thread::sleep".to_string())
            }
            _ => None,
        }
    }
}

/// Pre-collect all non-`#[cfg(test)]` top-level `use` items so a `use std::fs::...` placed at the
/// bottom of a file still binds for `async fn` definitions above it.
fn precollect_top_level_blocking_aliases(ast: &syn::File) -> BlockingImportAliases {
    let mut aliases = BlockingImportAliases::default();
    for item in &ast.items {
        if let syn::Item::Use(u) = item {
            if !has_cfg_test(&u.attrs) {
                aliases.collect_use_tree(&u.tree);
            }
        }
    }
    aliases
}

struct AsyncBlockingVisitor<'a> {
    file_label: &'a str,
    fn_stack: Vec<String>,
    async_depth: usize,
    offload_depth: usize,
    aliases: BlockingImportAliases,
    hits: Vec<AsyncBlockingHit>,
}

impl<'a> AsyncBlockingVisitor<'a> {
    fn new(file_label: &'a str, aliases: BlockingImportAliases) -> Self {
        Self {
            file_label,
            fn_stack: Vec::new(),
            async_depth: 0,
            offload_depth: 0,
            aliases,
            hits: Vec::new(),
        }
    }

    fn current_fn(&self) -> String {
        self.fn_stack
            .last()
            .cloned()
            .unwrap_or_else(|| "<module>".to_string())
    }

    fn record_hit(&mut self, kind: impl Into<String>) {
        if self.async_depth > 0 && self.offload_depth == 0 {
            self.hits.push(AsyncBlockingHit {
                file: self.file_label.to_string(),
                enclosing_fn: self.current_fn(),
                kind: kind.into(),
            });
        }
    }
}

fn expr_contains_command_new(expr: &syn::Expr) -> bool {
    match expr {
        syn::Expr::Call(call) => {
            if let syn::Expr::Path(ep) = call.func.as_ref() {
                let segs: Vec<String> = ep
                    .path
                    .segments
                    .iter()
                    .map(|s| ident_name(&s.ident))
                    .collect();
                if matches!(
                    segs.iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .as_slice(),
                    ["Command", "new"] | ["std", "process", "Command", "new"]
                ) {
                    return true;
                }
            }
            false
        }
        syn::Expr::MethodCall(mc) => expr_contains_command_new(&mc.receiver),
        syn::Expr::Paren(p) => expr_contains_command_new(&p.expr),
        _ => false,
    }
}

impl<'ast> Visit<'ast> for AsyncBlockingVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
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
        self.aliases.collect_use_tree(&node.tree);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        let name = ident_name(&node.sig.ident);
        self.fn_stack.push(name);
        let prev_async = self.async_depth;
        if node.sig.asyncness.is_some() {
            self.async_depth += 1;
        } else {
            self.async_depth = 0;
        }
        visit::visit_block(self, &node.block);
        self.async_depth = prev_async;
        self.fn_stack.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        let name = ident_name(&node.sig.ident);
        self.fn_stack.push(name);
        let prev_async = self.async_depth;
        if node.sig.asyncness.is_some() {
            self.async_depth += 1;
        } else {
            self.async_depth = 0;
        }
        visit::visit_block(self, &node.block);
        self.async_depth = prev_async;
        self.fn_stack.pop();
    }

    fn visit_expr_async(&mut self, node: &'ast syn::ExprAsync) {
        self.async_depth += 1;
        visit::visit_expr_async(self, node);
        self.async_depth -= 1;
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        let mut is_offload = false;
        if let syn::Expr::Path(ep) = node.func.as_ref() {
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| ident_name(&s.ident))
                .collect();
            if let Some(last) = segs.last() {
                if BLOCKING_OFFLOAD_CALLEES.contains(&last.as_str()) {
                    is_offload = true;
                }
            }
            if let Some(kind) = self.aliases.classify_path(&segs) {
                self.record_hit(kind);
            }
        }
        if is_offload {
            for arg in &node.args {
                if matches!(arg, syn::Expr::Closure(_)) {
                    self.offload_depth += 1;
                    self.visit_expr(arg);
                    self.offload_depth -= 1;
                } else {
                    self.visit_expr(arg);
                }
            }
        } else {
            visit::visit_expr_call(self, node);
        }
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = ident_name(&node.method);
        if matches!(method.as_str(), "status" | "output")
            && expr_contains_command_new(&node.receiver)
        {
            self.record_hit(format!("Command::{method}()"));
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn scan_async_blocking_in_ast(ast: &syn::File, file_label: &str) -> Vec<AsyncBlockingHit> {
    let aliases = precollect_top_level_blocking_aliases(ast);
    let mut visitor = AsyncBlockingVisitor::new(file_label, aliases);
    visitor.visit_file(ast);
    visitor.hits
}

pub(crate) fn check_async_blocking_io(
    parsed: &[ParsedCrateSources],
    allowlist: &[AsyncBlockingAllowEntry],
) -> Vec<String> {
    let mut actual_counts: BTreeMap<(String, String), (usize, Vec<String>)> = BTreeMap::new();
    for crate_src in parsed {
        for file in &crate_src.files {
            for hit in scan_async_blocking_in_ast(&file.ast, &file.rel_posix) {
                let entry = actual_counts
                    .entry((hit.file, hit.enclosing_fn))
                    .or_insert_with(|| (0, Vec::new()));
                entry.0 += 1;
                entry.1.push(hit.kind);
            }
        }
    }

    let mut allow_map: BTreeMap<(String, String), AsyncBlockingAllowEntry> = BTreeMap::new();
    for &entry in allowlist {
        allow_map.insert(
            (entry.file.to_string(), entry.enclosing_fn.to_string()),
            entry,
        );
    }

    let mut violations = Vec::new();
    for ((file, fn_name), (count, kinds)) in &actual_counts {
        match allow_map.get(&(file.clone(), fn_name.clone())) {
            None => {
                violations.push(format!(
                    "{file}::{fn_name}: 在 async 上下文中直接调用同步阻塞 I/O ({count} 处: {})。\
                     Fix: 改用 audited `run_blocking_io` / 独立 OS 线程卸载阻塞调用，避免饿死 Tokio worker 线程",
                    kinds.join(", ")
                ));
            }
            Some(entry) if entry.count != *count => {
                violations.push(format!(
                    "{file}::{fn_name}: ASYNC_BLOCKING_IO_ALLOWLIST 计数漂移（期望 {}，实际 {count}；调用: {}）。\
                     Fix: 若已迁移出阻塞 I/O 请收缩或删除白名单条目，若新增调用请改为 offload",
                    entry.count,
                    kinds.join(", ")
                ));
            }
            Some(_) => {}
        }
    }

    for ((file, fn_name), entry) in &allow_map {
        if !actual_counts.contains_key(&(file.clone(), fn_name.clone())) {
            violations.push(format!(
                "{file}::{fn_name}: ASYNC_BLOCKING_IO_ALLOWLIST 存在过期条目（原因: {}），实际已无阻塞调用。\
                 Fix: 删除该过期豁免条目，保持守卫活体棘轮",
                entry.reason
            ));
        }
    }

    violations
}

// ============================================================================
// 3. Test File Size Ratchet Guard (iCode MAX_TEST_FILE_LINES = 2000)
// ============================================================================

pub(crate) fn check_test_file_size_cap_with(
    repo_root: &Path,
    max_lines: usize,
    exemptions: &[OversizedTestExemption],
) -> Vec<String> {
    let mut test_files = Vec::new();
    let crates_dir = repo_root.join("crates");
    if let Ok(entries) = std::fs::read_dir(&crates_dir) {
        let mut dirs: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        dirs.sort();
        for crate_dir in dirs {
            let tests_dir = crate_dir.join("tests");
            if tests_dir.is_dir() {
                collect_rs_files(&tests_dir, &mut test_files);
            }
        }
    }

    let mut line_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut violations = Vec::new();
    for path in test_files {
        let label = rel_posix(&path, repo_root);
        let source = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                violations.push(format!("{label}: 读取测试文件失败: {err}"));
                continue;
            }
        };
        line_counts.insert(label, source.lines().count());
    }

    let mut exemption_map: BTreeMap<String, OversizedTestExemption> = BTreeMap::new();
    for &ex in exemptions {
        exemption_map.insert(ex.file.to_string(), ex);
    }

    for (file, &lines) in &line_counts {
        if lines > max_lines {
            match exemption_map.get(file) {
                None => {
                    violations.push(format!(
                        "{file}: 测试文件共 {lines} 行，超过单文件红线 {max_lines} 行。\
                         Fix: 按单一主题拆分为独立的集成测试文件（共享 helper 抽到 tests/common/），避免测试巨无霸文件腐化"
                    ));
                }
                Some(ex) if lines > ex.max_lines => {
                    violations.push(format!(
                        "{file}: 已豁免的超大测试文件增长至 {lines} 行，突破高水位棘轮上限 {} 行。\
                         Fix: 将新增测试拆分到新的单主题测试文件，不得继续向历史超大文件追加用例",
                        ex.max_lines
                    ));
                }
                Some(_) => {}
            }
        }
    }

    for (file, ex) in &exemption_map {
        match line_counts.get(file) {
            None => {
                violations.push(format!(
                    "{file}: OVERSIZED_TEST_EXEMPTIONS 引用了不存在的测试文件。\
                     Fix: 清理过期豁免条目"
                ));
            }
            Some(&lines) if lines <= max_lines => {
                violations.push(format!(
                    "{file}: 测试文件已降至 {lines} 行（<= {max_lines}），OVERSIZED_TEST_EXEMPTIONS 条目已过期。\
                     Fix: 删除该豁免条目以收紧棘轮"
                ));
            }
            Some(_) => {
                if ex.reason.trim().is_empty() {
                    violations.push(format!(
                        "{file}: OVERSIZED_TEST_EXEMPTIONS 缺少非空 reason 说明。\
                         Fix: 写明暂留原因与拆分方向"
                    ));
                }
            }
        }
    }

    violations
}

pub(crate) fn check_test_file_size_cap(repo_root: &Path) -> Vec<String> {
    check_test_file_size_cap_with(repo_root, MAX_TEST_FILE_LINES, OVERSIZED_TEST_EXEMPTIONS)
}

pub(crate) fn check_src_file_size_cap_with(
    repo_root: &Path,
    max_lines: usize,
    exemptions: &[OversizedTestExemption],
) -> Vec<String> {
    let mut src_files = Vec::new();
    let crates_dir = repo_root.join("crates");
    if let Ok(entries) = std::fs::read_dir(&crates_dir) {
        let mut dirs: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        dirs.sort();
        for crate_dir in dirs {
            let src_dir = crate_dir.join("src");
            if src_dir.is_dir() {
                collect_rs_files(&src_dir, &mut src_files);
            }
            let examples_dir = crate_dir.join("examples");
            if examples_dir.is_dir() {
                collect_rs_files(&examples_dir, &mut src_files);
            }
        }
    }
    let xtask_src = repo_root.join("xtask").join("src");
    if xtask_src.is_dir() {
        collect_rs_files(&xtask_src, &mut src_files);
    }

    let mut line_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut violations = Vec::new();
    for path in src_files {
        let label = rel_posix(&path, repo_root);
        let source = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                violations.push(format!("{label}: 读取生产源码文件失败: {err}"));
                continue;
            }
        };
        line_counts.insert(label, source.lines().count());
    }

    let mut exemption_map: BTreeMap<String, OversizedTestExemption> = BTreeMap::new();
    for &ex in exemptions {
        exemption_map.insert(ex.file.to_string(), ex);
    }

    for (file, &lines) in &line_counts {
        if lines > max_lines {
            match exemption_map.get(file) {
                None => {
                    violations.push(format!(
                        "{file}: 生产源码文件共 {lines} 行，超过单文件红线 {max_lines} 行。\
                         Fix: 拆分为职责单一的子模块，不得继续膨胀单文件"
                    ));
                }
                Some(ex) if lines > ex.max_lines => {
                    violations.push(format!(
                        "{file}: 已豁免的超大生产源码文件增长至 {lines} 行，突破高水位棘轮上限 {} 行。\
                         Fix: 将新增逻辑拆分到独立子模块，不得继续向历史超大文件追加代码",
                        ex.max_lines
                    ));
                }
                Some(_) => {}
            }
        }
    }

    for (file, ex) in &exemption_map {
        match line_counts.get(file) {
            None => {
                violations.push(format!(
                    "{file}: OVERSIZED_SRC_EXEMPTIONS 引用了不存在的源码文件。\
                     Fix: 清理过期豁免条目"
                ));
            }
            Some(&lines) if lines <= max_lines => {
                violations.push(format!(
                    "{file}: 生产源码文件已降至 {lines} 行（<= {max_lines}），OVERSIZED_SRC_EXEMPTIONS 条目已过期。\
                     Fix: 删除该豁免条目以收紧棘轮"
                ));
            }
            Some(_) => {
                if ex.reason.trim().is_empty() {
                    violations.push(format!(
                        "{file}: OVERSIZED_SRC_EXEMPTIONS 缺少非空 reason 说明。\
                         Fix: 写明暂留原因与拆分方向"
                    ));
                }
            }
        }
    }

    violations
}

pub(crate) fn check_src_file_size_cap(repo_root: &Path) -> Vec<String> {
    check_src_file_size_cap_with(repo_root, MAX_SRC_FILE_LINES, OVERSIZED_SRC_EXEMPTIONS)
}

// ============================================================================
// 3b. Streaming Persistent-Log I/O AST Guard (No Whole-File Materialization)
// ============================================================================

fn is_streaming_log_guarded_path(rel_posix: &str) -> bool {
    rel_posix.starts_with("crates/session/src/jsonl/")
        || rel_posix == "crates/cli/src/editor/state.rs"
}

fn is_whole_file_read_kind(kind: &str) -> bool {
    matches!(kind, "std::fs::read" | "std::fs::read_to_string")
}

struct StreamingLogIoVisitor<'a> {
    file_label: &'a str,
    aliases: BlockingImportAliases,
    violations: Vec<String>,
}

impl<'ast> Visit<'ast> for StreamingLogIoVisitor<'_> {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        let is_test = match node {
            syn::Item::Fn(i) => has_cfg_test(&i.attrs),
            syn::Item::Mod(i) => has_cfg_test(&i.attrs),
            syn::Item::Impl(i) => has_cfg_test(&i.attrs),
            syn::Item::Struct(i) => has_cfg_test(&i.attrs),
            syn::Item::Enum(i) => has_cfg_test(&i.attrs),
            syn::Item::Use(i) => {
                if !has_cfg_test(&i.attrs) {
                    self.aliases.collect_use_tree(&i.tree);
                }
                return;
            }
            _ => false,
        };
        if is_test {
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if has_cfg_test(&node.attrs) {
            return;
        }
        visit::visit_impl_item_fn(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(ep) = node.func.as_ref() {
            let segs: Vec<String> = ep
                .path
                .segments
                .iter()
                .map(|s| ident_name(&s.ident))
                .collect();
            if let Some(kind) = self.aliases.classify_path(&segs) {
                if is_whole_file_read_kind(&kind) {
                    self.violations.push(format!(
                        "{}: 持久化日志/历史读取禁止整文件 `{kind}`（防止大文件双份内存峰值）。Fix: 改用 `BufReader` 逐行/分块流式读取",
                        self.file_label
                    ));
                }
            }
        }
        visit::visit_expr_call(self, node);
    }
}

/// Forbid whole-file `std::fs::read` / `std::fs::read_to_string` in append-only session JSONL
/// storage and user-growing CLI history loaders so peak memory scales with active working set
/// rather than duplicating entire multi-megabyte log files in RAM.
pub(crate) fn check_streaming_log_io_hygiene(parsed: &[ParsedCrateSources]) -> Vec<String> {
    let mut violations = Vec::new();
    for bundle in parsed {
        for file in &bundle.files {
            if !is_streaming_log_guarded_path(&file.rel_posix) {
                continue;
            }
            let aliases = precollect_top_level_blocking_aliases(&file.ast);
            let mut visitor = StreamingLogIoVisitor {
                file_label: &file.rel_posix,
                aliases,
                violations: Vec::new(),
            };
            visitor.visit_file(&file.ast);
            violations.extend(visitor.violations);
        }
    }
    violations
}

// ============================================================================
// 4. Meta-Guards (Guards Watching the Guards)
// ============================================================================

pub(crate) fn check_allowlist_hygiene(
    spawn_keys_and_reasons: &[(&str, &str, &str, &str)],
    async_allow: &[AsyncBlockingAllowEntry],
    test_size_allow: &[OversizedTestExemption],
) -> Vec<String> {
    let mut violations = Vec::new();

    let mut seen_spawn = BTreeSet::new();
    for &(file, func, kind, boundary) in spawn_keys_and_reasons {
        let key = (file, func, kind);
        if !seen_spawn.insert(key) {
            violations.push(format!(
                "PRODUCTION_SPAWN_ALLOWLIST 存在重复条目 ({file}, {func}, {kind})。Fix: 合并重复条目"
            ));
        }
        if boundary.trim().is_empty() {
            violations.push(format!(
                "PRODUCTION_SPAWN_ALLOWLIST 条目 ({file}, {func}, {kind}) 缺少非空 boundary 说明。Fix: 补全生命周期归属说明"
            ));
        }
    }

    let mut seen_async = BTreeSet::new();
    for entry in async_allow {
        let key = (entry.file, entry.enclosing_fn);
        if !seen_async.insert(key) {
            violations.push(format!(
                "ASYNC_BLOCKING_IO_ALLOWLIST 存在重复条目 ({}, {})。Fix: 合并重复条目",
                entry.file, entry.enclosing_fn
            ));
        }
        if entry.reason.trim().is_empty() || entry.count == 0 {
            violations.push(format!(
                "ASYNC_BLOCKING_IO_ALLOWLIST 条目 ({}, {}) 必须有非空 reason 且 count >= 1。Fix: 修正或删除该条目",
                entry.file, entry.enclosing_fn
            ));
        }
    }

    let mut seen_test = BTreeSet::new();
    for entry in test_size_allow {
        if !seen_test.insert(entry.file) {
            violations.push(format!(
                "OVERSIZED_TEST_EXEMPTIONS 存在重复条目 ({})。Fix: 合并重复条目",
                entry.file
            ));
        }
        if entry.reason.trim().is_empty() || entry.max_lines <= MAX_TEST_FILE_LINES {
            violations.push(format!(
                "OVERSIZED_TEST_EXEMPTIONS 条目 ({}) 必须有非空 reason 且 max_lines > {MAX_TEST_FILE_LINES}。Fix: 修正或删除该条目",
                entry.file
            ));
        }
    }

    let mut seen_src = BTreeSet::new();
    for entry in OVERSIZED_SRC_EXEMPTIONS {
        if !seen_src.insert(entry.file) {
            violations.push(format!(
                "OVERSIZED_SRC_EXEMPTIONS 存在重复条目 ({})。Fix: 合并重复条目",
                entry.file
            ));
        }
        if entry.reason.trim().is_empty() || entry.max_lines <= MAX_SRC_FILE_LINES {
            violations.push(format!(
                "OVERSIZED_SRC_EXEMPTIONS 条目 ({}) 必须有非空 reason 且 max_lines > {MAX_SRC_FILE_LINES}。Fix: 修正或删除该条目",
                entry.file
            ));
        }
    }

    violations
}
