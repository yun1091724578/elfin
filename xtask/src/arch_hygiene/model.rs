//! Single-parse workspace AST source bundle shared across all `arch_hygiene` guards.
//!
//! Leaf submodule under `arch_hygiene` depending solely on `crate::ast_util` and `crate::rules`.

use crate::ast_util::{collect_rs_files, module_parts_for_src_file, rel_posix};
use crate::rules::{WorkspaceCrateSpec, CRATE_RULES};
use std::path::{Path, PathBuf};

/// Single-parse source bundle shared across AST hygiene guards within one `xtask arch` run.
pub(crate) struct ParsedSrcFile {
    pub rel_posix: String,
    pub module_id: String,
    pub module_parts: Vec<String>,
    pub is_bin: bool,
    pub is_lib_rs: bool,
    pub ast: syn::File,
}

pub(crate) struct ParsedCrateSources {
    pub spec: WorkspaceCrateSpec,
    pub files: Vec<ParsedSrcFile>,
}

/// Parse every `.rs` source file under `src_root` into a [`ParsedCrateSources`] bundle.
pub(crate) fn parse_crate_dir_sources(
    repo_root: &Path,
    src_root: &Path,
    spec: WorkspaceCrateSpec,
) -> (Option<ParsedCrateSources>, Vec<String>) {
    let mut errors = Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();
    collect_rs_files(src_root, &mut paths);
    if paths.is_empty() {
        errors.push(format!(
            "{} 下未发现任何 .rs 文件（fail closed）",
            rel_posix(src_root, repo_root)
        ));
        return (None, errors);
    }
    let mut parsed_files = Vec::with_capacity(paths.len());
    for path in paths {
        let label = rel_posix(&path, repo_root);
        let rel_from_src = rel_posix(&path, src_root);
        let source = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(err) => {
                errors.push(format!("{label}: 读取失败: {err}"));
                continue;
            }
        };
        let ast = match syn::parse_file(&source) {
            Ok(f) => f,
            Err(err) => {
                errors.push(format!("{label}: syn AST 解析失败: {err}"));
                continue;
            }
        };
        let is_bin = rel_from_src.starts_with("bin/") || rel_from_src == "main.rs";
        let is_lib_rs = rel_from_src == "lib.rs";
        let module_parts = module_parts_for_src_file(src_root, &path);
        let module_id = module_parts.join("::");
        parsed_files.push(ParsedSrcFile {
            rel_posix: label,
            module_id,
            module_parts,
            is_bin,
            is_lib_rs,
            ast,
        });
    }
    (
        Some(ParsedCrateSources {
            spec,
            files: parsed_files,
        }),
        errors,
    )
}

/// Read and `syn::parse_file` every production `.rs` file under `crates/*/src/` exactly once so
/// multiple AST guards share the parsed syntax trees without repeated disk I/O or parsing.
pub(crate) fn parse_workspace_src_once(repo_root: &Path) -> (Vec<ParsedCrateSources>, Vec<String>) {
    let mut crates = Vec::new();
    let mut errors = Vec::new();
    for rule in CRATE_RULES {
        let spec = WorkspaceCrateSpec {
            dir_name: rule.dir_name,
            crate_ident: rule.crate_ident,
        };
        let src_root = repo_root.join("crates").join(spec.dir_name).join("src");
        let (parsed, errs) = parse_crate_dir_sources(repo_root, &src_root, spec);
        errors.extend(errs);
        if let Some(bundle) = parsed {
            crates.push(bundle);
        }
    }
    (crates, errors)
}

/// Parse `xtask/src` itself so the architecture governance tool enforces the same strict
/// unidirectional acyclic DAG on its own source tree.
pub(crate) fn parse_xtask_src(repo_root: &Path) -> (Option<ParsedCrateSources>, Vec<String>) {
    let spec = WorkspaceCrateSpec {
        dir_name: "xtask",
        crate_ident: "xtask",
    };
    let src_root = repo_root.join("xtask").join("src");
    parse_crate_dir_sources(repo_root, &src_root, spec)
}
