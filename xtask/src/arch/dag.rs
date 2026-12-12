use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

/// Normalize a `syn::Ident` by stripping any `r#` raw-identifier prefix so `r#service` and
/// `r#spawn` cannot bypass AST boundary or spawn inventory guards.
use super::{CrateRule, CRATE_RULES};

// ============================================================================
// 1. Crate DAG & Tier-0 Purity
// ============================================================================

pub(crate) fn check_all_workspace_crates_registered(
    repo_root: &Path,
    rules: &[CrateRule],
) -> Vec<String> {
    let mut violations = Vec::new();
    let crates_dir = repo_root.join("crates");
    let entries = match std::fs::read_dir(&crates_dir) {
        Ok(entries) => entries,
        Err(err) => {
            violations.push(format!(
                "无法读取 {} 以校验 crate 注册表: {err}",
                crates_dir.display()
            ));
            return violations;
        }
    };
    let registered_dirs: BTreeSet<&str> = rules.iter().map(|r| r.dir_name).collect();
    let mut seen_dirs = BTreeSet::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() || !path.join("Cargo.toml").is_file() {
            continue;
        }
        let Some(dir_name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        seen_dirs.insert(dir_name.to_string());
        if !registered_dirs.contains(dir_name) {
            violations.push(format!(
                "crates/{dir_name} 未在 xtask/src/arch/mod.rs::CRATE_RULES 中登记（fail closed）"
            ));
        }
    }
    for dir_name in registered_dirs {
        if !seen_dirs.contains(dir_name) {
            violations.push(format!(
                "CRATE_RULES 登记的 crates/{dir_name} 不存在或缺少 Cargo.toml"
            ));
        }
    }
    violations
}

pub(crate) fn check_workspace_crate_dag(repo_root: &Path) -> Vec<String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let output = match Command::new(&cargo)
        .args(["metadata", "--no-deps", "--format-version", "1", "--locked"])
        .current_dir(repo_root)
        .output()
    {
        Ok(o) => o,
        Err(err) => return vec![format!("执行 cargo metadata 失败: {err}")],
    };
    if !output.status.success() {
        return vec![format!(
            "cargo metadata 退出失败 ({:?}): {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).trim()
        )];
    }
    let metadata: JsonValue = match serde_json::from_slice(&output.stdout) {
        Ok(v) => v,
        Err(err) => return vec![format!("解析 cargo metadata JSON 失败: {err}")],
    };
    check_metadata_dag(&metadata, repo_root, CRATE_RULES)
}

fn is_under_crates_dir(manifest_path: &str, repo_root: &Path) -> bool {
    let norm_manifest = manifest_path.replace('\\', "/").to_ascii_lowercase();
    let norm_crates = repo_root
        .join("crates")
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let prefix = if norm_crates.ends_with('/') {
        norm_crates
    } else {
        format!("{norm_crates}/")
    };
    norm_manifest.starts_with(&prefix)
}

pub(crate) fn check_metadata_dag(
    metadata: &JsonValue,
    repo_root: &Path,
    rules: &[CrateRule],
) -> Vec<String> {
    let mut violations = Vec::new();
    let rule_map: BTreeMap<&str, &CrateRule> = rules.iter().map(|r| (r.name, r)).collect();
    let Some(packages) = metadata.get("packages").and_then(JsonValue::as_array) else {
        return vec!["cargo metadata 缺少 packages 数组".to_string()];
    };

    let mut seen_crates: BTreeSet<String> = BTreeSet::new();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for pkg in packages {
        let (Some(name), Some(manifest_path)) = (
            pkg.get("name").and_then(JsonValue::as_str),
            pkg.get("manifest_path").and_then(JsonValue::as_str),
        ) else {
            continue;
        };
        if !is_under_crates_dir(manifest_path, repo_root) {
            continue;
        }
        seen_crates.insert(name.to_string());
        let Some(rule) = rule_map.get(name) else {
            violations.push(format!(
                "crates/* 下存在未登记分层的 workspace crate `{name}`（{manifest_path}）— 请在 xtask/src/arch/mod.rs 的 CRATE_RULES 中登记"
            ));
            continue;
        };
        let mut tokio_dep_keys: BTreeSet<String> = BTreeSet::from(["tokio".to_string()]);
        if let Some(deps) = pkg.get("dependencies").and_then(JsonValue::as_array) {
            for dep in deps {
                let Some(dep_name) = dep.get("name").and_then(JsonValue::as_str) else {
                    continue;
                };
                // Test fixtures can compose concrete plugins, but must never
                // introduce a reverse path into their own dependency graph.
                if dep.get("kind").and_then(JsonValue::as_str) == Some("dev") {
                    if rule_map.contains_key(dep_name) {
                        adj.entry(name.to_string())
                            .or_default()
                            .push(dep_name.to_string());
                    }
                    continue;
                }
                if dep_name == "corin-sandbox" && name != "elfin-sandbox" {
                    violations.push(format!("{name} cannot depend on corin-sandbox: inject ProcessLauncher at the host boundary"));
                }
                if let Some(allowed) = rule.allowed_deps_only {
                    if !allowed.contains(&dep_name) {
                        violations.push(format!(
                            "Tier-0 纯度违规：{name} 仅允许依赖 {allowed:?}，发现未授权依赖 `{dep_name}`"
                        ));
                    }
                }
                if rule.forbidden_deps.contains(&dep_name) {
                    violations.push(format!("{name} (tier {}) 禁止依赖 `{dep_name}`", rule.tier));
                }
                if dep_name == "tokio" {
                    if let Some(rename) = dep.get("rename").and_then(JsonValue::as_str) {
                        tokio_dep_keys.insert(rename.to_string());
                    }
                    if let Some(features) = dep.get("features").and_then(JsonValue::as_array) {
                        for feat in features.iter().filter_map(JsonValue::as_str) {
                            if rule.forbidden_tokio_features.contains(&feat) {
                                violations.push(format!(
                                    "{name} (tier {}) 禁止开启 tokio 的 `{feat}` feature",
                                    rule.tier
                                ));
                            }
                        }
                    }
                }
                if let Some(target_rule) = rule_map.get(dep_name) {
                    adj.entry(name.to_string())
                        .or_default()
                        .push(dep_name.to_string());
                    if target_rule.tier > rule.tier {
                        violations.push(format!(
                            "逆向跨层依赖：{name} (tier {}) 不得依赖 {dep_name} (tier {})",
                            rule.tier, target_rule.tier
                        ));
                    }
                }
            }
        }

        // 检查 Cargo `[features]` 转发（如 `feat = ["tokio/full"]`、`["tokio?/full"]` 或重命名别名转发）。
        if let Some(pkg_features) = pkg.get("features").and_then(JsonValue::as_object) {
            for (feat_name, entries) in pkg_features {
                let Some(list) = entries.as_array() else {
                    continue;
                };
                for entry in list.iter().filter_map(JsonValue::as_str) {
                    if let Some((raw_dep, forwarded_feat)) = entry.split_once('/') {
                        let dep_key = raw_dep.strip_suffix('?').unwrap_or(raw_dep);
                        if tokio_dep_keys.contains(dep_key)
                            && rule.forbidden_tokio_features.contains(&forwarded_feat)
                        {
                            violations.push(format!(
                                "{name} (tier {}) 的 Cargo feature `{feat_name}` 转发开启了禁止的 tokio feature `{forwarded_feat}`（`{entry}`）",
                                rule.tier
                            ));
                        }
                    }
                }
            }
        }
    }

    for registered in rule_map.keys() {
        if !seen_crates.contains(*registered) {
            violations.push(format!(
                "CRATE_RULES 中的 `{registered}` 在 crates/ 下不存在（请清理过期条目）"
            ));
        }
    }

    // Liveness-pin `forbidden_deps` so deleted workspace crates (`elfin-*`) and duplicates cannot
    // silently rot inside `CRATE_RULES`.
    for rule in rules {
        let mut seen_forbidden = BTreeSet::new();
        for &dep in rule.forbidden_deps {
            if !seen_forbidden.insert(dep) {
                violations.push(format!(
                    "CRATE_RULES[{}].forbidden_deps 存在重复条目 `{dep}`",
                    rule.name
                ));
            }
            if dep.starts_with("elfin-") && !rule_map.contains_key(dep) {
                violations.push(format!(
                    "CRATE_RULES[{}].forbidden_deps 引用了不存在的 workspace crate `{dep}`（请清理僵尸条目）",
                    rule.name
                ));
            }
        }
    }

    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    for node in adj.keys() {
        if !visited.contains(node) {
            detect_cycle(node, &adj, &mut visiting, &mut visited, &mut violations);
        }
    }
    violations
}

fn detect_cycle(
    node: &str,
    adj: &BTreeMap<String, Vec<String>>,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
    violations: &mut Vec<String>,
) {
    visiting.insert(node.to_string());
    if let Some(neighbors) = adj.get(node) {
        for next in neighbors {
            if visiting.contains(next) {
                violations.push(format!("检测到 workspace crate 依赖环: {node} -> {next}"));
            } else if !visited.contains(next) {
                detect_cycle(next, adj, visiting, visited, violations);
            }
        }
    }
    visiting.remove(node);
    visited.insert(node.to_string());
}

// ============================================================================
// 4. Cargo.lock Hygiene Guard (`windows-sys < 0.61`)
//
// Sunset criteria & review trigger:
// - Why: `windows-sys >= 0.61` relies on `raw-dylib` import stubs incompatible with
//   self-contained Windows GNU linking (no external MinGW required).
// - Sunset: remove this guard once Rust's `x86_64-pc-windows-gnu` self-contained import
//   libraries support `windows-sys >= 0.61`, or the project drops Windows GNU support.
// - Review trigger: re-evaluate on every `rust-toolchain.toml` channel upgrade.
// ============================================================================

pub fn check_lockfile(lock_path: &Path) -> Vec<String> {
    let text = match std::fs::read_to_string(lock_path) {
        Ok(t) => t,
        Err(err) => {
            return vec![format!(
                "缺少或无法读取 Cargo.lock（{}）: {err}",
                lock_path.display()
            )];
        }
    };
    check_lockfile_str(&text)
}

pub(crate) fn check_lockfile_str(text: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let mut in_package = false;
    let mut cur_name: Option<String> = None;
    let mut cur_version: Option<String> = None;
    let mut package_count = 0usize;
    let mut registry = false;

    let mut flush = |name: &mut Option<String>, version: &mut Option<String>, registry: bool| {
        if let (Some(n), Some(v)) = (name.take(), version.take()) {
            package_count += 1;
            if (n == "corin" || n.starts_with("corin-")) && !registry {
                violations.push(format!(
                    "Cargo.lock: {n} must resolve from a registry for an independent build"
                ));
            }
            if n == "windows-sys" && is_forbidden_windows_sys_version(&v) {
                violations.push(format!(
                    "Cargo.lock 禁止引入 `windows-sys {v}`（0.61+ 的 raw-dylib 会破坏 Windows GNU 自包含链接）；请保持 reqwest/tokio/mio 锁在 windows-sys <= 0.59"
                ));
            }
        } else {
            *name = None;
            *version = None;
        }
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            flush(&mut cur_name, &mut cur_version, registry);
            registry = false;
            in_package = true;
            continue;
        }
        if line.starts_with('[') {
            flush(&mut cur_name, &mut cur_version, registry);
            in_package = false;
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            match key {
                "name" => cur_name = Some(val.to_string()),
                "version" => cur_version = Some(val.to_string()),
                "source" => registry = val.starts_with("registry+") || val.starts_with("sparse+"),
                _ => {}
            }
        }
    }
    flush(&mut cur_name, &mut cur_version, registry);

    if package_count == 0 {
        violations.push("Cargo.lock 未解析到任何 [[package]] 条目（fail closed）".to_string());
    }
    violations
}

fn is_forbidden_windows_sys_version(version: &str) -> bool {
    let mut parts = version.split('.');
    let Some(major) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
        return false;
    };
    let Some(minor) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
        return false;
    };
    (major == 0 && minor >= 61) || major >= 1
}
