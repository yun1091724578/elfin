use serde_json::Value as JsonValue;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use crate::rules::{CrateRule, CRATE_RULES, DEV_DEP_CROSS_TIER_ALLOWLIST};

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
    check_metadata_dag_with(
        &metadata,
        repo_root,
        CRATE_RULES,
        DEV_DEP_CROSS_TIER_ALLOWLIST,
        true,
    )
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

#[cfg(test)]
pub(crate) fn check_metadata_dag(
    metadata: &JsonValue,
    repo_root: &Path,
    rules: &[CrateRule],
) -> Vec<String> {
    check_metadata_dag_with(
        metadata,
        repo_root,
        rules,
        DEV_DEP_CROSS_TIER_ALLOWLIST,
        false,
    )
}

pub(crate) fn check_metadata_dag_with(
    metadata: &JsonValue,
    repo_root: &Path,
    rules: &[CrateRule],
    dev_dep_allowlist: &[(&str, &str)],
    check_liveness: bool,
) -> Vec<String> {
    let mut violations = Vec::new();
    let rule_map: BTreeMap<&str, &CrateRule> = rules.iter().map(|r| (r.name, r)).collect();
    let Some(packages) = metadata.get("packages").and_then(JsonValue::as_array) else {
        return vec!["cargo metadata 缺少 packages 数组".to_string()];
    };

    let dev_allow_set: BTreeSet<(&str, &str)> = dev_dep_allowlist.iter().copied().collect();
    if dev_allow_set.len() != dev_dep_allowlist.len() {
        violations.push("DEV_DEP_CROSS_TIER_ALLOWLIST 存在重复条目".to_string());
    }

    let mut seen_crates: BTreeSet<String> = BTreeSet::new();
    let mut seen_same_tier_edges: BTreeSet<(String, String)> = BTreeSet::new();
    let mut seen_cross_tier_dev_edges: BTreeSet<(String, String)> = BTreeSet::new();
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
                // Test fixtures can compose lower-tier plugins, must never form cycles, and
                // upward/same-tier dev-dependencies are ratcheted via DEV_DEP_CROSS_TIER_ALLOWLIST.
                if dep.get("kind").and_then(JsonValue::as_str) == Some("dev") {
                    if let Some(target_rule) = rule_map.get(dep_name) {
                        adj.entry(name.to_string())
                            .or_default()
                            .push(dep_name.to_string());
                        if target_rule.tier >= rule.tier {
                            seen_cross_tier_dev_edges
                                .insert((name.to_string(), dep_name.to_string()));
                            if !dev_allow_set.contains(&(name, dep_name)) {
                                violations.push(format!(
                                    "dev-dependencies 跨层/同层违规：{name} (tier {}) 不得在 dev-dependencies 中依赖 {dep_name} (tier {})（跨插件集成测试请放到 Tier-5 elfin-integration-tests）",
                                    rule.tier, target_rule.tier
                                ));
                            }
                        }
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
                    } else if target_rule.tier == rule.tier {
                        seen_same_tier_edges.insert((name.to_string(), dep_name.to_string()));
                        if !rule.allowed_same_tier_deps.contains(&dep_name) {
                            violations.push(format!(
                                "未授权同层依赖：{name} (tier {}) 不得依赖同层 {dep_name} (tier {})（默认拒绝同层互依；如确需放行请在 CRATE_RULES.allowed_same_tier_deps 中显式登记）",
                                rule.tier, target_rule.tier
                            ));
                        }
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

    // Liveness-pin `forbidden_deps`, `allowed_same_tier_deps`, and `DEV_DEP_CROSS_TIER_ALLOWLIST`
    // so deleted workspace crates (`elfin-*`), duplicates, and stale exemptions cannot silently rot.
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
        let mut seen_same_allow = BTreeSet::new();
        for &dep in rule.allowed_same_tier_deps {
            if !seen_same_allow.insert(dep) {
                violations.push(format!(
                    "CRATE_RULES[{}].allowed_same_tier_deps 存在重复条目 `{dep}`",
                    rule.name
                ));
            }
            match rule_map.get(dep) {
                None => violations.push(format!(
                    "CRATE_RULES[{}].allowed_same_tier_deps 引用了不存在的 workspace crate `{dep}`",
                    rule.name
                )),
                Some(target) if target.tier != rule.tier => violations.push(format!(
                    "CRATE_RULES[{}].allowed_same_tier_deps 中的 `{dep}` (tier {}) 与 `{}` (tier {}) 非同层",
                    rule.name, target.tier, rule.name, rule.tier
                )),
                Some(_) if check_liveness
                    && !seen_same_tier_edges.contains(&(rule.name.to_string(), dep.to_string())) =>
                {
                    violations.push(format!(
                        "CRATE_RULES[{}].allowed_same_tier_deps 条目 `{dep}` 已过期（实际已无该同层依赖）。Fix: 删除过期白名单",
                        rule.name
                    ));
                }
                Some(_) => {}
            }
        }
    }
    if check_liveness {
        for &(src, dst) in dev_dep_allowlist {
            if !seen_cross_tier_dev_edges.contains(&(src.to_string(), dst.to_string())) {
                violations.push(format!(
                    "DEV_DEP_CROSS_TIER_ALLOWLIST 条目 (`{src}`, `{dst}`) 已过期（实际已无该跨层/同层 dev-dependency）。Fix: 删除过期白名单"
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
// 4. Windows GNU lockfile compatibility
//
// windows-sys 0.61+ needs raw-dylib import libraries. Qualify individual
// versions with the Windows GNU CI job, which links both binaries using
// cargo.cmd and the pinned Rust toolchain's llvm-tools component.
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
                    "Cargo.lock 中的 `windows-sys {v}` 尚未验证 Windows GNU 链接，请先用 cargo.cmd 构建 CLI 和 Worker 并核对导入库兼容性"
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
    ((major == 0 && minor >= 61) || major >= 1) && version != "0.61.2"
}

// ============================================================================
// 5. `deny.toml` <-> Workspace Crates License Clarification Sync Guard
// ============================================================================

const EXPECTED_MITNC_EXPRESSION: &str = "LicenseRef-MITNC-1.0";
const EXPECTED_MITNC_LICENSE_HASH: &str = "0xe0e15232";

fn strip_toml_comment(raw: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
        } else if ch == '#' && !in_quotes {
            return &raw[..idx];
        }
    }
    raw
}

fn extract_toml_key_string<'a>(block: &'a str, key: &str) -> Option<&'a str> {
    let bytes = block.as_bytes();
    let kbytes = key.as_bytes();
    let mut i = 0;
    let mut in_quotes = false;
    let mut escaped = false;
    while i + kbytes.len() < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' && in_quotes {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if !in_quotes && bytes[i..].starts_with(kbytes) {
            let prev_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            let after_key = &block[i + kbytes.len()..];
            let next_ok = after_key
                .bytes()
                .next()
                .is_some_and(|c| !(c.is_ascii_alphanumeric() || c == b'_' || c == b'-'));
            if prev_ok && next_ok {
                let rest = after_key.trim_start();
                if let Some(after_eq) = rest.strip_prefix('=') {
                    let after_eq = after_eq.trim_start();
                    if let Some(after_q) = after_eq.strip_prefix('"') {
                        if let Some(end_q) = after_q.find('"') {
                            return Some(&after_q[..end_q]);
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn split_top_level_inline_tables(array_body: &str) -> Vec<String> {
    let mut tables = Vec::new();
    let mut depth = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start: Option<usize> = None;
    for (idx, ch) in array_body.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if in_quotes {
            continue;
        }
        if ch == '{' {
            if depth == 0 {
                start = Some(idx);
            }
            depth += 1;
        } else if ch == '}' && depth > 0 {
            depth -= 1;
            if depth == 0 {
                if let Some(s) = start.take() {
                    tables.push(array_body[s..=idx].to_string());
                }
            }
        }
    }
    tables
}

fn extract_licenses_array_body(deny_toml: &str, field: &str) -> Vec<String> {
    let mut in_licenses = false;
    let mut collecting = false;
    let mut bracket_depth = 0usize;
    let mut buf = String::new();
    let mut table_blocks: Vec<String> = Vec::new();
    let mut current_table: Option<String> = None;
    let table_header = format!("[[licenses.{field}]]");

    for raw in deny_toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if !collecting && line == table_header {
            if let Some(prev) = current_table.take() {
                table_blocks.push(prev);
            }
            in_licenses = false;
            current_table = Some(String::new());
            continue;
        }
        if !collecting && line.starts_with('[') && line.ends_with(']') {
            if let Some(prev) = current_table.take() {
                table_blocks.push(prev);
            }
            in_licenses = line == "[licenses]";
            continue;
        }
        if let Some(ref mut tb) = current_table {
            tb.push_str(line);
            tb.push('\n');
            continue;
        }
        if !in_licenses {
            continue;
        }
        let chunk = if !collecting {
            let Some(rest) = line.strip_prefix(field) else {
                continue;
            };
            let rest = rest.trim_start();
            let Some(after_eq) = rest.strip_prefix('=') else {
                continue;
            };
            let after_eq = after_eq.trim_start();
            let Some(open_idx) = after_eq.find('[') else {
                continue;
            };
            collecting = true;
            &after_eq[open_idx..]
        } else {
            line
        };

        let mut in_quotes = false;
        let mut escaped = false;
        for ch in chunk.chars() {
            buf.push(ch);
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' && in_quotes {
                escaped = true;
                continue;
            }
            if ch == '"' {
                in_quotes = !in_quotes;
                continue;
            }
            if !in_quotes {
                if ch == '[' {
                    bracket_depth += 1;
                } else if ch == ']' {
                    bracket_depth = bracket_depth.saturating_sub(1);
                    if bracket_depth == 0 {
                        collecting = false;
                        break;
                    }
                }
            }
        }
        buf.push('\n');
    }
    if let Some(prev) = current_table.take() {
        table_blocks.push(prev);
    }

    let mut entries = split_top_level_inline_tables(&buf);
    entries.extend(table_blocks);
    entries
}

pub(crate) fn check_deny_toml_workspace_sync_str(
    deny_toml: &str,
    expected_crates: &BTreeSet<String>,
) -> Vec<String> {
    let mut violations = Vec::new();
    let exception_blocks = extract_licenses_array_body(deny_toml, "exceptions");
    let clarify_blocks = extract_licenses_array_body(deny_toml, "clarify");

    if exception_blocks.is_empty() || clarify_blocks.is_empty() {
        violations.push(
            "deny.toml: 未解析到 [licenses].exceptions 或 [licenses].clarify 列表（fail closed）"
                .to_string(),
        );
        return violations;
    }

    let mut exceptions: BTreeSet<String> = BTreeSet::new();
    for block in &exception_blocks {
        let Some(crate_name) = extract_toml_key_string(block, "crate") else {
            continue;
        };
        if !exceptions.insert(crate_name.to_string()) {
            violations.push(format!(
                "deny.toml: [licenses].exceptions 存在重复的 workspace crate 条目 `{crate_name}`"
            ));
        }
        if expected_crates.contains(crate_name)
            && !block.contains(&format!("\"{EXPECTED_MITNC_EXPRESSION}\""))
        {
            violations.push(format!(
                "deny.toml: [licenses].exceptions 中 `{crate_name}` 必须授权 `{EXPECTED_MITNC_EXPRESSION}`"
            ));
        }
    }

    let mut clarify: BTreeSet<String> = BTreeSet::new();
    for block in &clarify_blocks {
        let Some(crate_name) = extract_toml_key_string(block, "crate") else {
            continue;
        };
        if !clarify.insert(crate_name.to_string()) {
            violations.push(format!(
                "deny.toml: [licenses].clarify 存在重复的 workspace crate 条目 `{crate_name}`"
            ));
        }
        if expected_crates.contains(crate_name) {
            let expr = extract_toml_key_string(block, "expression");
            if expr != Some(EXPECTED_MITNC_EXPRESSION) {
                violations.push(format!(
                    "deny.toml: [licenses].clarify 中 `{crate_name}` 的 expression 必须为 `{EXPECTED_MITNC_EXPRESSION}`（当前为 {expr:?}）"
                ));
            }
            let expected_path = if crate_name == "xtask" {
                "../LICENSE"
            } else {
                "../../LICENSE"
            };
            let actual_path = extract_toml_key_string(block, "path");
            if actual_path != Some(expected_path) {
                violations.push(format!(
                    "deny.toml: [licenses].clarify 中 `{crate_name}` 的 license-files path 必须为 `{expected_path}`（当前为 {actual_path:?}）"
                ));
            }
            if !block
                .to_ascii_lowercase()
                .contains(EXPECTED_MITNC_LICENSE_HASH)
            {
                violations.push(format!(
                    "deny.toml: [licenses].clarify 中 `{crate_name}` 的 LICENSE hash 与预期 `{EXPECTED_MITNC_LICENSE_HASH}` 不一致"
                ));
            }
        }
    }

    for krate in expected_crates {
        if !exceptions.contains(krate) {
            violations.push(format!(
                "deny.toml: [licenses].exceptions 缺少 workspace crate `{krate}`（会导致 CI `cargo deny` 失败）。Fix: 同步登记 {EXPECTED_MITNC_EXPRESSION}"
            ));
        }
        if !clarify.contains(krate) {
            violations.push(format!(
                "deny.toml: [licenses].clarify 缺少 workspace crate `{krate}`（会导致 CI `cargo deny` 失败）。Fix: 同步登记 LICENSE 哈希澄清"
            ));
        }
    }
    for extra in exceptions.difference(expected_crates) {
        if extra.starts_with("elfin-") || extra == "xtask" {
            violations.push(format!(
                "deny.toml: [licenses].exceptions 包含已不存在的过期 workspace crate `{extra}`。Fix: 清理过期条目"
            ));
        }
    }
    for extra in clarify.difference(expected_crates) {
        if extra.starts_with("elfin-") || extra == "xtask" {
            violations.push(format!(
                "deny.toml: [licenses].clarify 包含已不存在的过期 workspace crate `{extra}`。Fix: 清理过期条目"
            ));
        }
    }
    violations
}

pub(crate) fn check_deny_toml_workspace_sync(repo_root: &Path, rules: &[CrateRule]) -> Vec<String> {
    let deny_path = repo_root.join("deny.toml");
    let text = match std::fs::read_to_string(&deny_path) {
        Ok(t) => t,
        Err(err) => {
            return vec![format!(
                "缺少或无法读取 deny.toml（{}）: {err}",
                deny_path.display()
            )];
        }
    };
    let mut expected: BTreeSet<String> = rules.iter().map(|r| r.name.to_string()).collect();
    expected.insert("xtask".to_string());
    check_deny_toml_workspace_sync_str(&text, &expected)
}
