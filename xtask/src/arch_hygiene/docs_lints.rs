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

use super::ParsedCrateSources;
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
        let label = crate::arch::rel_posix(&manifest, repo_root);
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
        }
    }
    let xtask_main = repo_root.join("xtask").join("src").join("main.rs");
    if let Ok(src) = std::fs::read_to_string(&xtask_main) {
        if let Ok(ast) = syn::parse_file(&src) {
            if !ast.attrs.iter().any(attr_has_non_test_unwrap_expect_deny) {
                violations.push(
                    "xtask/src/main.rs: 根文件缺少 `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`"
                        .to_string(),
                );
            }
        }
    }
    violations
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
}
