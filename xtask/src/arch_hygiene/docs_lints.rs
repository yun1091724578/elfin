//! Workspace lint SSOT & root panic-lint inheritance guards.
//!
//! Ensures:
//! 1. Root `Cargo.toml` defines `[workspace.lints]` with `unsafe_op_in_unsafe_fn = "deny"`,
//!    `undocumented_unsafe_blocks = "deny"`, and `too_many_arguments = "deny"`;
//! 2. Every workspace member `Cargo.toml` (`crates/*/Cargo.toml` + `xtask/Cargo.toml`) inherits
//!    `[lints] workspace = true` so new crates cannot silently opt out of workspace safety lints;
//! 3. Every crate root (`lib.rs` / `main.rs` / `bin/*.rs`) declares
//!    `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]` so production
//!    code stays panic-free without breaking helper assertions in integration `tests/`.

use super::model::ParsedCrateSources;
use std::collections::BTreeMap;
use std::path::Path;
use syn::Attribute;

fn has_workspace_lints_inheritance(manifest_toml: &str) -> bool {
    let mut in_lints = false;
    for raw in manifest_toml.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_lints = line == "[lints]";
            continue;
        }
        if in_lints {
            let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            if compact == "workspace=true" {
                return true;
            }
        }
    }
    false
}

pub(crate) fn check_root_workspace_lints_str(root_cargo_toml: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let mut section = String::new();
    let mut has_unsafe_op = false;
    let mut has_undoc_unsafe = false;
    let mut has_too_many_args = false;

    for raw in root_cargo_toml.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.to_string();
            continue;
        }
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        match section.as_str() {
            "[workspace.lints.rust]" if compact == "unsafe_op_in_unsafe_fn=\"deny\"" => {
                has_unsafe_op = true;
            }
            "[workspace.lints.clippy]" if compact == "undocumented_unsafe_blocks=\"deny\"" => {
                has_undoc_unsafe = true;
            }
            "[workspace.lints.clippy]" if compact == "too_many_arguments=\"deny\"" => {
                has_too_many_args = true;
            }
            _ => {}
        }
    }

    if !has_unsafe_op {
        violations.push(
            "Cargo.toml: `[workspace.lints.rust]` 缺少 `unsafe_op_in_unsafe_fn = \"deny\"`（fail closed）"
                .to_string(),
        );
    }
    if !has_undoc_unsafe {
        violations.push(
            "Cargo.toml: `[workspace.lints.clippy]` 缺少 `undocumented_unsafe_blocks = \"deny\"`（fail closed）"
                .to_string(),
        );
    }
    if !has_too_many_args {
        violations.push(
            "Cargo.toml: `[workspace.lints.clippy]` 缺少 `too_many_arguments = \"deny\"`（fail closed）"
                .to_string(),
        );
    }
    violations
}

pub(crate) fn check_workspace_lints_inheritance(repo_root: &Path) -> Vec<String> {
    let mut violations = Vec::new();
    let root_manifest = repo_root.join("Cargo.toml");
    match std::fs::read_to_string(&root_manifest) {
        Ok(raw) => violations.extend(check_root_workspace_lints_str(&raw)),
        Err(err) => {
            violations.push(format!("读取根 Cargo.toml 失败: {err}"));
            return violations;
        }
    }

    let mut member_manifests = Vec::new();
    let crates_dir = repo_root.join("crates");
    if let Ok(entries) = std::fs::read_dir(&crates_dir) {
        for entry in entries.flatten() {
            let manifest = entry.path().join("Cargo.toml");
            if manifest.is_file() {
                member_manifests.push(manifest);
            }
        }
    }
    let xtask_manifest = repo_root.join("xtask").join("Cargo.toml");
    if xtask_manifest.is_file() {
        member_manifests.push(xtask_manifest);
    }
    member_manifests.sort();

    for manifest in member_manifests {
        let label = crate::ast_util::rel_posix(&manifest, repo_root);
        match std::fs::read_to_string(&manifest) {
            Ok(raw) => {
                if !has_workspace_lints_inheritance(&raw) {
                    violations.push(format!(
                        "{label}: 缺少 `[lints] workspace = true` 继承声明。Fix: 添加 `[lints]\\nworkspace = true`"
                    ));
                }
            }
            Err(err) => violations.push(format!("{label}: 读取失败: {err}")),
        }
    }

    violations
}

fn attr_has_non_test_unwrap_expect_deny(attr: &Attribute) -> bool {
    if !matches!(attr.style, syn::AttrStyle::Inner(_)) || !attr.path().is_ident("cfg_attr") {
        return false;
    }
    let mut is_not_test = false;
    let mut denies_unwrap = false;
    let mut denies_expect = false;
    let _ = attr.parse_nested_meta(|meta| {
        if meta.path.is_ident("not") {
            let _ = meta.parse_nested_meta(|inner| {
                if inner.path.is_ident("test") {
                    is_not_test = true;
                }
                Ok(())
            });
        } else if meta.path.is_ident("deny") || meta.path.is_ident("forbid") {
            let _ = meta.parse_nested_meta(|lint| {
                let path_str = lint
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::");
                if path_str == "clippy::unwrap_used" {
                    denies_unwrap = true;
                } else if path_str == "clippy::expect_used" {
                    denies_expect = true;
                }
                Ok(())
            });
        }
        Ok(())
    });
    is_not_test && denies_unwrap && denies_expect
}

pub(crate) fn check_root_unwrap_deny_lint(
    repo_root: &Path,
    parsed_crates: &[ParsedCrateSources],
) -> Vec<String> {
    let mut violations = Vec::new();
    for krate in parsed_crates {
        for file in &krate.files {
            if (file.is_lib_rs || file.is_bin)
                && !file
                    .ast
                    .attrs
                    .iter()
                    .any(attr_has_non_test_unwrap_expect_deny)
            {
                violations.push(format!(
                    "{}: crate/bin 根文件缺少 `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`（fail closed）",
                    file.rel_posix
                ));
            }
            for lint in ["clippy::unwrap_used", "clippy::expect_used"] {
                let suppressed =
                    super::ffi_policy::count_lint_suppressions_in_file(&file.ast, lint);
                if suppressed > 0 {
                    violations.push(format!(
                        "{}: 生产代码禁止局部豁免 `{lint}`（发现 {suppressed} 处 allow/expect/cfg_attr）。Fix: 改用显式错误处理",
                        file.rel_posix
                    ));
                }
            }
        }
    }
    let xtask_main = repo_root.join("xtask").join("src").join("main.rs");
    match std::fs::read_to_string(&xtask_main)
        .map_err(|e| format!("xtask/src/main.rs: 读取失败: {e}"))
        .and_then(|src| {
            syn::parse_file(&src).map_err(|e| format!("xtask/src/main.rs: syn 解析失败: {e}"))
        }) {
        Ok(ast) => {
            if !ast.attrs.iter().any(attr_has_non_test_unwrap_expect_deny) {
                violations.push(
                    "xtask/src/main.rs: 根文件缺少 `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`"
                        .to_string(),
                );
            }
        }
        Err(err) => violations.push(err),
    }
    let xtask_src = repo_root.join("xtask").join("src");
    if xtask_src.is_dir() {
        let mut paths = Vec::new();
        crate::ast_util::collect_rs_files(&xtask_src, &mut paths);
        for path in paths {
            let label = crate::ast_util::rel_posix(&path, repo_root);
            match std::fs::read_to_string(&path)
                .map_err(|e| format!("{label}: 读取失败: {e}"))
                .and_then(|src| {
                    syn::parse_file(&src).map_err(|e| format!("{label}: syn 解析失败: {e}"))
                }) {
                Ok(ast) => {
                    for lint in ["clippy::unwrap_used", "clippy::expect_used"] {
                        let suppressed =
                            super::ffi_policy::count_lint_suppressions_in_file(&ast, lint);
                        if suppressed > 0 {
                            violations.push(format!(
                                "{label}: xtask 生产代码禁止局部豁免 `{lint}`（发现 {suppressed} 处）"
                            ));
                        }
                    }
                }
                Err(err) => violations.push(err),
            }
        }
    }
    violations
}

// ============================================================================
// ADR Numbering Uniqueness & README Local Doc-Link Integrity Guards
// ============================================================================

pub(crate) fn check_adr_numbering_unique_entries(file_names: &[String]) -> Vec<String> {
    let mut violations = Vec::new();
    let mut by_num: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for name in file_names {
        if !name.ends_with(".md") {
            continue;
        }
        let Some((prefix, _)) = name.split_once('-') else {
            continue;
        };
        if !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit()) {
            by_num.entry(prefix.to_string()).or_default().push(name);
        }
    }
    for (num, files) in by_num {
        if files.len() > 1 {
            violations.push(format!(
                "docs/adr/: ADR 编号 `{num}` 存在重复文件（{}）。Fix: 将已废弃草案迁入 `docs/adr/archive/` 或重新编号，保持活跃 ADR 编号唯一",
                files.join(", ")
            ));
        }
    }
    violations
}

pub(crate) fn check_adr_numbering_unique(repo_root: &Path) -> Vec<String> {
    let adr_dir = repo_root.join("docs").join("adr");
    let entries = match std::fs::read_dir(&adr_dir) {
        Ok(entries) => entries,
        Err(err) => return vec![format!("无法读取 docs/adr/ 以校验 ADR 编号唯一性: {err}")],
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        if entry.path().is_file() {
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_string());
            }
        }
    }
    names.sort();
    check_adr_numbering_unique_entries(&names)
}

const IGNORED_DOC_LINK_PREFIXES: &[&str] = &["eval-out/", "tmp-sessions/", "target/"];

fn extract_markdown_link_targets(line: &str) -> Vec<&str> {
    let mut targets = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b']' && bytes.get(i + 1) == Some(&b'(') {
            let start = i + 2;
            if let Some(rel_end) = line[start..].find(')') {
                let raw = line[start..start + rel_end].trim();
                let target = raw
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_matches(|c| c == '<' || c == '>');
                if !target.is_empty() {
                    targets.push(target);
                }
                i = start + rel_end + 1;
                continue;
            }
        }
        i += 1;
    }
    targets
}

pub(crate) fn check_readme_doc_links_str(
    readme_md: &str,
    mut path_exists: impl FnMut(&str) -> bool,
) -> Vec<String> {
    let mut violations = Vec::new();
    let mut in_fence = false;
    for (idx, line) in readme_md.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }

        // 1. Validate local markdown link targets resolve to real, tracked files.
        for target in extract_markdown_link_targets(line) {
            if target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:")
                || target.starts_with('#')
            {
                continue;
            }
            let rel_path = target
                .split('#')
                .next()
                .unwrap_or("")
                .trim_start_matches("./");
            if rel_path.is_empty() {
                continue;
            }
            if IGNORED_DOC_LINK_PREFIXES
                .iter()
                .any(|pfx| rel_path.starts_with(pfx))
            {
                violations.push(format!(
                    "README.md:{line_no}: 本地链接 `{rel_path}` 指向 gitignore 临时产物目录。Fix: 将脱敏基准/文档提交到 `docs/` 后再引用"
                ));
                continue;
            }
            if !path_exists(rel_path) {
                violations.push(format!(
                    "README.md:{line_no}: 本地文档链接 `{rel_path}` 不存在。Fix: 修正路径或补齐目标文档"
                ));
            }
        }

        // 2. Reject Markdown table cells citing gitignored `eval-out/` paths as verifiable reports.
        if trimmed.starts_with('|') && line.contains("`eval-out/") {
            violations.push(format!(
                "README.md:{line_no}: 评测表格直接引用了 gitignore 目录 `eval-out/`，外部读者无法核验。Fix: 用 `eval-harness/export_benchmark_snapshot.py` 导出脱敏快照并提交到 `docs/` 后再引用"
            ));
        }
    }
    violations
}

pub(crate) fn check_readme_doc_links(repo_root: &Path) -> Vec<String> {
    let readme_md = match std::fs::read_to_string(repo_root.join("README.md")) {
        Ok(s) => s,
        Err(err) => return vec![format!("读取 README.md 失败: {err}")],
    };
    check_readme_doc_links_str(&readme_md, |rel| repo_root.join(rel).exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_lints_guards_catch_missing_root_and_member_inheritance() {
        let missing_root = check_root_workspace_lints_str("[workspace]\nmembers = []\n");
        assert_eq!(
            missing_root.len(),
            3,
            "expected 3 missing workspace lints: {missing_root:?}"
        );

        let ok_root = check_root_workspace_lints_str(
            "[workspace.lints.rust]\nunsafe_op_in_unsafe_fn = \"deny\"\n\
             [workspace.lints.clippy]\nundocumented_unsafe_blocks = \"deny\"\ntoo_many_arguments = \"deny\"\n",
        );
        assert!(
            ok_root.is_empty(),
            "valid root lints must pass: {ok_root:?}"
        );

        assert!(!has_workspace_lints_inheritance(
            "[package]\nname = \"demo\"\n"
        ));
        assert!(has_workspace_lints_inheritance(
            "[package]\nname = \"demo\"\n\n[lints]\nworkspace = true\n"
        ));
    }

    #[test]
    fn root_unwrap_deny_detector_distinguishes_valid_and_missing_attrs() {
        let good = syn::parse_file(
            "#![forbid(unsafe_code)]\n#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]\n",
        )
        .expect("parse good");
        assert!(good.attrs.iter().any(attr_has_non_test_unwrap_expect_deny));

        let missing_expect =
            syn::parse_file("#![cfg_attr(not(test), deny(clippy::unwrap_used))]\n")
                .expect("parse partial");
        assert!(!missing_expect
            .attrs
            .iter()
            .any(attr_has_non_test_unwrap_expect_deny));
    }

    #[test]
    fn adr_numbering_guard_catches_duplicates_and_accepts_unique_series() {
        let dup = check_adr_numbering_unique_entries(&[
            "0004-context.md".to_string(),
            "0005-permission-plugin.md".to_string(),
            "0005-permission-draft.md".to_string(),
        ]);
        assert!(
            dup.iter().any(|m| m.contains("0005")),
            "duplicate ADR 0005 must fail: {dup:?}"
        );

        let clean = check_adr_numbering_unique_entries(&[
            "0004-context.md".to_string(),
            "0005-permission-plugin.md".to_string(),
            "0006-sandbox.md".to_string(),
        ]);
        assert!(clean.is_empty(), "unique ADRs must pass: {clean:?}");
    }

    #[test]
    fn readme_doc_links_guard_rejects_broken_and_gitignored_report_refs() {
        let bad = "\
See [guide](docs/missing.md) and [raw](eval-out/run/elfin.json).\n\
| Run | `eval-out/run/elfin.json` |\n\
```\n\
[ignored-in-code](does/not/exist.md)\n\
```\n";
        let v = check_readme_doc_links_str(bad, |p| p == "docs/architecture.md");
        assert_eq!(v.len(), 3, "expected 3 violations: {v:?}");

        let ok = "See [arch](docs/architecture.md#layers) and [ext](https://example.com).\n";
        let v_ok = check_readme_doc_links_str(ok, |p| p == "docs/architecture.md");
        assert!(v_ok.is_empty(), "valid links must pass: {v_ok:?}");
    }
}
