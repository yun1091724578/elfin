use serde_yaml::Value as YamlValue;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

// ============================================================================
// 5. GitHub Actions SHA Pin, Permissions & Toolchain / CI Egress Sync
// ============================================================================

fn workflow_files(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|path| {
            path.is_file()
                && matches!(
                    path.extension().and_then(|ext| ext.to_str()),
                    Some("yml" | "yaml")
                )
        })
        .collect();
    files.sort();
    files
}

fn parsed_uses(doc: &YamlValue) -> Vec<String> {
    let mut found = Vec::new();
    let mut stack = vec![doc];
    while let Some(node) = stack.pop() {
        match node {
            YamlValue::Mapping(map) => {
                for (key, value) in map {
                    if key.as_str() == Some("uses") {
                        if let Some(s) = value.as_str() {
                            found.push(s.to_string());
                        }
                    }
                    stack.push(value);
                }
            }
            YamlValue::Sequence(seq) => {
                for item in seq {
                    stack.push(item);
                }
            }
            _ => {}
        }
    }
    found
}

fn scanned_uses(text: &str) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            continue;
        }
        let after_dash = if let Some(rest) = trimmed.strip_prefix('-') {
            if rest.is_empty() || rest.starts_with(char::is_whitespace) {
                rest.trim_start()
            } else {
                continue;
            }
        } else {
            trimmed
        };
        let Some(rest) = after_dash.strip_prefix("uses") else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(rhs) = rest.strip_prefix(':') else {
            continue;
        };
        let rhs = rhs.trim();
        if rhs.is_empty() {
            continue;
        }
        let (raw_ref, comment) = match rhs.split_once('#') {
            Some((r, c)) => (r.trim(), c.trim()),
            None => (rhs, ""),
        };
        let cleaned_ref = raw_ref
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| {
                raw_ref
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
            })
            .unwrap_or(raw_ref);
        out.push((idx + 1, cleaned_ref.to_string(), comment.to_string()));
    }
    out
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_sha_pinned(action_ref: &str) -> bool {
    let Some((repo, sha)) = action_ref.split_once('@') else {
        return false;
    };
    !repo.is_empty()
        && !repo.contains(char::is_whitespace)
        && !repo.contains('@')
        && is_lower_hex(sha, 40)
}

fn is_digest_pinned(action_ref: &str) -> bool {
    let Some(rest) = action_ref.strip_prefix("docker://") else {
        return false;
    };
    let Some((image, digest)) = rest.split_once("@sha256:") else {
        return false;
    };
    !image.is_empty() && !image.contains(char::is_whitespace) && is_lower_hex(digest, 64)
}

fn is_version_comment(comment: &str) -> bool {
    let s = comment.strip_prefix('v').unwrap_or(comment);
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_digit() {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

pub(crate) fn check_workflow_file_pins(path: &Path) -> Vec<String> {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(err) => return vec![format!("{name}: 读取失败: {err}")],
    };
    let doc: YamlValue = match serde_yaml::from_str(&text) {
        Ok(d) => d,
        Err(err) => return vec![format!("{name}: YAML 解析失败: {err}")],
    };
    let scanned = scanned_uses(&text);
    let mut parsed = parsed_uses(&doc);
    parsed.sort();
    let mut scanned_refs: Vec<String> = scanned.iter().map(|(_, r, _)| r.clone()).collect();
    scanned_refs.sort();

    let mut problems = Vec::new();
    if scanned_refs != parsed {
        problems.push(format!(
            "{name}: 行扫描无法覆盖解析器看到的全部 `uses:` 键（scanned={scanned_refs:?}, parsed={parsed:?}）— fail closed"
        ));
    }

    for (line_no, action_ref, comment) in scanned {
        if action_ref.starts_with("./") {
            continue;
        }
        let where_ref = format!("{name}:{line_no}");
        if action_ref.starts_with("docker://") {
            if !is_digest_pinned(&action_ref) {
                problems.push(format!(
                    "{where_ref}: {action_ref} 未钉死到镜像摘要（`@sha256:<64 hex>`）"
                ));
                continue;
            }
        } else if !is_sha_pinned(&action_ref) {
            problems.push(format!(
                "{where_ref}: {action_ref} 未钉死到完整 40 位 commit SHA"
            ));
            continue;
        }
        if !is_version_comment(&comment) {
            let shown = if comment.is_empty() {
                "(none)"
            } else {
                &comment
            };
            problems.push(format!(
                "{where_ref}: {action_ref} 缺少规范的尾注 `# <version>`（实际: {shown}）"
            ));
        }
    }
    problems
}

pub(crate) fn check_workflow_action_pins(directory: &Path) -> Vec<String> {
    let workflows = workflow_files(directory);
    if workflows.is_empty() {
        return vec![format!(
            "未在 {} 下发现任何 workflow 文件",
            directory.display()
        )];
    }
    let mut total_uses = 0usize;
    let mut problems = Vec::new();
    for path in &workflows {
        if let Ok(text) = std::fs::read_to_string(path) {
            total_uses += scanned_uses(&text).len();
        }
        problems.extend(check_workflow_file_pins(path));
    }
    if total_uses == 0 && problems.is_empty() {
        problems.push(format!(
            "{} 下的 workflow 未匹配到任何 `uses:` 步骤（扫描器可能失效）",
            directory.display()
        ));
    }
    problems
}

fn permission_write_scopes(
    value: &YamlValue,
    where_label: &str,
) -> (BTreeSet<String>, Vec<String>) {
    let mut writes = BTreeSet::new();
    let mut problems = Vec::new();
    let Some(map) = value.as_mapping() else {
        problems.push(format!(
            "{where_label}: permissions 必须是显式 scope 映射（禁止 read-all / write-all 简写）"
        ));
        return (writes, problems);
    };
    for (k, v) in map {
        let Some(scope) = k.as_str() else {
            problems.push(format!("{where_label}: permission scope 键必须是字符串"));
            continue;
        };
        let Some(level) = v.as_str() else {
            problems.push(format!(
                "{where_label}: permission `{scope}` 的值必须是 none/read/write"
            ));
            continue;
        };
        match level {
            "none" | "read" => {}
            "write" => {
                writes.insert(scope.to_string());
            }
            other => problems.push(format!(
                "{where_label}: permission `{scope}` 的值必须为 none/read/write，实际 `{other}`"
            )),
        }
    }
    (writes, problems)
}

pub(crate) fn check_workflow_permissions(
    directory: &Path,
    allowed_workflow_writes: &BTreeSet<(String, String)>,
    allowed_job_writes: &BTreeSet<(String, String, String)>,
) -> Vec<String> {
    let workflows = workflow_files(directory);
    if workflows.is_empty() {
        return vec![format!(
            "未在 {} 下发现任何 workflow 文件",
            directory.display()
        )];
    }
    let mut problems = Vec::new();
    let mut workflow_grants: BTreeSet<(String, String)> = BTreeSet::new();
    let mut job_grants: BTreeSet<(String, String, String)> = BTreeSet::new();

    for path in workflows {
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(err) => {
                problems.push(format!("{name}: 读取失败: {err}"));
                continue;
            }
        };
        let doc: YamlValue = match serde_yaml::from_str(&text) {
            Ok(d) => d,
            Err(err) => {
                problems.push(format!("{name}: YAML 解析失败: {err}"));
                continue;
            }
        };
        let Some(root) = doc.as_mapping() else {
            problems.push(format!("{name}: workflow 顶层必须是 YAML 映射"));
            continue;
        };
        match root.get(YamlValue::String("permissions".to_string())) {
            None => problems.push(format!("{name}: 必须在 workflow 顶层显式声明 permissions")),
            Some(perms) => {
                let (writes, p) = permission_write_scopes(perms, &name);
                problems.extend(p);
                for scope in writes {
                    workflow_grants.insert((name.clone(), scope));
                }
            }
        }
        let Some(jobs) = root
            .get(YamlValue::String("jobs".to_string()))
            .and_then(YamlValue::as_mapping)
        else {
            problems.push(format!("{name}: 缺少或非法 jobs 映射"));
            continue;
        };
        for (job_key, job_val) in jobs {
            let (Some(job_name), Some(job_map)) = (job_key.as_str(), job_val.as_mapping()) else {
                problems.push(format!("{name}: 非法 job 定义"));
                continue;
            };
            if let Some(job_perms) = job_map.get(YamlValue::String("permissions".to_string())) {
                let (writes, p) = permission_write_scopes(job_perms, &format!("{name}:{job_name}"));
                problems.extend(p);
                for scope in writes {
                    job_grants.insert((name.clone(), job_name.to_string(), scope));
                }
            }
        }
    }

    for (wf, scope) in workflow_grants.difference(allowed_workflow_writes) {
        problems.push(format!("未入白名单的 workflow 写权限: {wf}:{scope}"));
    }
    for (wf, scope) in allowed_workflow_writes.difference(&workflow_grants) {
        problems.push(format!(
            "白名单中的 workflow 写权限已过期（workflow 中已不存在）: {wf}:{scope}"
        ));
    }
    for (wf, job, scope) in job_grants.difference(allowed_job_writes) {
        problems.push(format!("未入白名单的 job 写权限: {wf}:{job}:{scope}"));
    }
    for (wf, job, scope) in allowed_job_writes.difference(&job_grants) {
        problems.push(format!(
            "白名单中的 job 写权限已过期（workflow 中已不存在）: {wf}:{job}:{scope}"
        ));
    }
    problems
}

fn is_exact_semver_patch(version: &str) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

fn parse_toml_string_field(text: &str, section: &str, key: &str) -> Result<Option<String>, String> {
    let mut in_section = false;
    let mut found: Option<String> = None;
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line[1..line.len() - 1].trim() == section;
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == key {
                let v = v.trim();
                let unquoted = v
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                    .ok_or_else(|| {
                        format!("第 {} 行 `{key}` 必须是引号字符串，实际 `{v}`", idx + 1)
                    })?;
                if found.replace(unquoted.to_string()).is_some() {
                    return Err(format!("`[{section}].{key}` 重复声明"));
                }
            }
        }
    }
    Ok(found)
}

#[derive(Clone, Copy)]
enum YamlScalarLookup<'a> {
    Missing,
    Str(&'a str),
    NonString(&'a YamlValue),
    DuplicateCaseKeys,
}

fn yaml_str<'a>(map: &'a serde_yaml::Mapping, key: &str) -> Option<&'a str> {
    map.get(YamlValue::String(key.to_string()))
        .and_then(YamlValue::as_str)
}

fn yaml_lookup_str_ci<'a>(map: &'a serde_yaml::Mapping, key: &str) -> YamlScalarLookup<'a> {
    let mut matched: Option<&'a YamlValue> = None;
    for (k, v) in map {
        if k.as_str().is_some_and(|s| s.eq_ignore_ascii_case(key)) && matched.replace(v).is_some() {
            return YamlScalarLookup::DuplicateCaseKeys;
        }
    }
    match matched {
        None => YamlScalarLookup::Missing,
        Some(YamlValue::String(s)) => YamlScalarLookup::Str(s.as_str()),
        Some(other) => YamlScalarLookup::NonString(other),
    }
}

/// Case-insensitive YAML `env:` lookup (prevents Windows runner lowercase overrides such as
/// `cordis_test_block_external_egress: '0'` or `rustup_toolchain: stable`). Fails closed if two
/// case-variant keys coexist in the same `env:` mapping.
fn yaml_lookup_env_var<'a>(map: &'a serde_yaml::Mapping, var: &str) -> YamlScalarLookup<'a> {
    let Some(env_val) = map.get(YamlValue::String("env".to_string())) else {
        return YamlScalarLookup::Missing;
    };
    let Some(env_map) = env_val.as_mapping() else {
        return YamlScalarLookup::NonString(env_val);
    };
    let mut matched: Option<&'a YamlValue> = None;
    for (k, v) in env_map {
        if k.as_str().is_some_and(|s| s.eq_ignore_ascii_case(var)) && matched.replace(v).is_some() {
            return YamlScalarLookup::DuplicateCaseKeys;
        }
    }
    match matched {
        None => YamlScalarLookup::Missing,
        Some(YamlValue::String(s)) => YamlScalarLookup::Str(s.as_str()),
        Some(other) => YamlScalarLookup::NonString(other),
    }
}

fn merge_env_lookup<'a>(
    inner: YamlScalarLookup<'a>,
    outer: YamlScalarLookup<'a>,
) -> YamlScalarLookup<'a> {
    match inner {
        YamlScalarLookup::Missing => outer,
        other => other,
    }
}

fn workflow_is_only_schedule_or_dispatch(root_map: &serde_yaml::Mapping) -> bool {
    let on_val = root_map
        .get(YamlValue::String("on".to_string()))
        .or_else(|| root_map.get(YamlValue::Bool(true)));
    let is_allowed = |s: &str| matches!(s, "schedule" | "workflow_dispatch");
    match on_val {
        Some(YamlValue::String(s)) => is_allowed(s.trim()),
        Some(YamlValue::Sequence(seq)) => {
            !seq.is_empty()
                && seq
                    .iter()
                    .all(|v| v.as_str().is_some_and(|s| is_allowed(s.trim())))
        }
        Some(YamlValue::Mapping(map)) => {
            !map.is_empty()
                && map
                    .keys()
                    .all(|k| k.as_str().is_some_and(|s| is_allowed(s.trim())))
        }
        _ => false,
    }
}

fn workflow_triggers_on_push_or_pr(root_map: &serde_yaml::Mapping) -> bool {
    let on_val = root_map
        .get(YamlValue::String("on".to_string()))
        .or_else(|| root_map.get(YamlValue::Bool(true)));
    let is_ci_event = |s: &str| {
        matches!(
            s,
            "push" | "pull_request" | "pull_request_target" | "merge_group" | "workflow_call"
        )
    };
    match on_val {
        Some(YamlValue::String(s)) => is_ci_event(s.trim()),
        Some(YamlValue::Sequence(seq)) => seq
            .iter()
            .filter_map(YamlValue::as_str)
            .any(|s| is_ci_event(s.trim())),
        Some(YamlValue::Mapping(map)) => map
            .keys()
            .filter_map(YamlValue::as_str)
            .any(|s| is_ci_event(s.trim())),
        _ => false,
    }
}

fn is_standard_ci_shell(shell: &str) -> bool {
    matches!(shell.trim(), "bash" | "sh" | "pwsh" | "cmd")
}

/// Prevent custom `defaults.run.shell: "true {0}"` from swallowing canonical steps.
fn defaults_shell_is_safe(map: &serde_yaml::Mapping) -> bool {
    let Some(defaults) = map.get(YamlValue::String("defaults".to_string())) else {
        return true;
    };
    let Some(defaults_map) = defaults.as_mapping() else {
        return false;
    };
    let Some(run_val) = defaults_map.get(YamlValue::String("run".to_string())) else {
        return true;
    };
    let Some(run_map) = run_val.as_mapping() else {
        return false;
    };
    match run_map.get(YamlValue::String("shell".to_string())) {
        None => true,
        Some(YamlValue::String(s)) => is_standard_ci_shell(s),
        Some(_) => false,
    }
}

fn step_shell_is_safe(step_map: &serde_yaml::Mapping) -> bool {
    match step_map.get(YamlValue::String("shell".to_string())) {
        None => true,
        Some(YamlValue::String(s)) => is_standard_ci_shell(s),
        Some(_) => false,
    }
}

/// Canonical single-line toolchain verification contract (replaces hand-rolled bash analysis).
pub(crate) fn step_is_canonical_toolchain_verify(
    step_map: &serde_yaml::Mapping,
    expected_version: &str,
) -> bool {
    if !step_is_unconditional_and_blocking(step_map) || !step_shell_is_safe(step_map) {
        return false;
    }
    let Some(run_script) = yaml_str(step_map, "run") else {
        return false;
    };
    let trimmed = run_script.trim();
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return false;
    }
    trimmed == format!("cargo run --locked -p xtask -- verify-toolchain {expected_version}")
        || trimmed == format!("cargo xtask verify-toolchain {expected_version}")
}

/// Canonical single-line CI test entrypoint contract: forces all CI test runs through `xtask test`,
/// which unconditionally injects `CORDIS_TEST_BLOCK_EXTERNAL_EGRESS=1` at runtime.
pub(crate) fn step_is_canonical_test_run(step_map: &serde_yaml::Mapping) -> bool {
    if !step_is_unconditional_and_blocking(step_map) || !step_shell_is_safe(step_map) {
        return false;
    }
    let Some(run_script) = yaml_str(step_map, "run") else {
        return false;
    };
    let trimmed = run_script.trim();
    if trimmed.contains('\n') || trimmed.contains('\r') {
        return false;
    }
    trimmed == "cargo run --locked -p xtask -- test" || trimmed == "cargo xtask test"
}

/// Any mention of `CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` inside a CI `run:` script is forbidden:
/// the guard is owned exclusively by YAML `env:` and `xtask test`.
fn script_touches_egress_var(run_script: &str) -> bool {
    run_script
        .to_ascii_uppercase()
        .contains("CORDIS_TEST_BLOCK_EXTERNAL_EGRESS")
}

/// Reject non-canonical direct `cargo test` / `nextest` calls in CI workflows so tests cannot
/// bypass `cargo run --locked -p xtask -- test` and its runtime egress guard.
pub(crate) fn script_invokes_direct_cargo_test(run_script: &str) -> bool {
    let words: BTreeSet<String> = run_script
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    words.contains("nextest")
        || (words.contains("cargo") && (words.contains("test") || words.contains("t")))
}

fn yaml_is_explicit_false(val: &YamlValue) -> bool {
    matches!(val, YamlValue::Bool(false))
}

fn yaml_is_const_false_condition(val: &YamlValue) -> bool {
    match val {
        YamlValue::Bool(false) => true,
        YamlValue::String(s) => {
            let trimmed = s.trim();
            let inner = trimmed
                .strip_prefix("${{")
                .and_then(|rest| rest.strip_suffix("}}"))
                .map(str::trim)
                .unwrap_or(trimmed);
            inner.eq_ignore_ascii_case("false")
        }
        _ => false,
    }
}

fn job_is_blocking_ci(job_map: &serde_yaml::Mapping) -> bool {
    if let Some(cond) = job_map.get(YamlValue::String("if".to_string())) {
        if yaml_is_const_false_condition(cond) {
            return false;
        }
    }
    job_map
        .get(YamlValue::String("continue-on-error".to_string()))
        .map(yaml_is_explicit_false)
        .unwrap_or(true)
}

fn step_is_unconditional_and_blocking(step_map: &serde_yaml::Mapping) -> bool {
    // 任何 `if:` 条件（如 `if: false` / `if: ${{ false }}` / 仅限部分事件或平台）
    // 都可能跳过版本校验，因此一律不计入阻断 CI 的版本断言（fail closed）。
    if step_map.contains_key(YamlValue::String("if".to_string())) {
        return false;
    }
    // `continue-on-error` 缺失或显式为布尔 `false` 才可阻断 CI；
    // `true`、`${{ true }}` 或任何表达式都可能放行失败。
    if let Some(coe) = step_map.get(YamlValue::String("continue-on-error".to_string())) {
        if !yaml_is_explicit_false(coe) {
            return false;
        }
    }
    true
}

pub(crate) fn check_workspace_rust_version_matches_toolchain(repo_root: &Path) -> Vec<String> {
    let toolchain_path = repo_root.join("rust-toolchain.toml");
    let cargo_path = repo_root.join("Cargo.toml");
    let Ok(toolchain_text) = std::fs::read_to_string(&toolchain_path) else {
        return vec![format!(
            "缺少或无法读取 {} 以校验 rust-version",
            toolchain_path.display()
        )];
    };
    let Ok(cargo_text) = std::fs::read_to_string(&cargo_path) else {
        return vec![format!(
            "缺少或无法读取 {} 以校验 rust-version",
            cargo_path.display()
        )];
    };
    let pinned = match parse_toml_string_field(&toolchain_text, "toolchain", "channel") {
        Ok(Some(v)) => v,
        Ok(None) => return vec!["rust-toolchain.toml 缺少 [toolchain].channel".to_string()],
        Err(err) => return vec![format!("解析 rust-toolchain.toml 失败: {err}")],
    };
    let declared = match parse_toml_string_field(&cargo_text, "workspace.package", "rust-version") {
        Ok(Some(v)) => v,
        Ok(None) => {
            return vec!["Cargo.toml 缺少 [workspace.package].rust-version".to_string()];
        }
        Err(err) => return vec![format!("解析 Cargo.toml 失败: {err}")],
    };
    if declared != pinned {
        vec![format!(
            "Cargo.toml [workspace.package].rust-version (`{declared}`) 与 rust-toolchain.toml (`{pinned}`) 不一致（fail closed）"
        )]
    } else {
        Vec::new()
    }
}

pub(crate) fn check_toolchain_and_ci_egress(repo_root: &Path, workflows_dir: &Path) -> Vec<String> {
    let mut problems = Vec::new();
    let toolchain_path = repo_root.join("rust-toolchain.toml");
    let toolchain_text = match std::fs::read_to_string(&toolchain_path) {
        Ok(t) => t,
        Err(err) => {
            return vec![format!(
                "缺少或无法读取 rust-toolchain.toml（{}）: {err}",
                toolchain_path.display()
            )];
        }
    };
    let pinned_channel = match parse_toml_string_field(&toolchain_text, "toolchain", "channel") {
        Ok(Some(ch)) if is_exact_semver_patch(&ch) => ch,
        Ok(Some(ch)) => {
            return vec![format!(
                "rust-toolchain.toml 的 channel 必须精确到三段补丁号（如 1.98.1），实际 `{ch}`"
            )];
        }
        Ok(None) => return vec!["rust-toolchain.toml 缺少 [toolchain].channel 字段".to_string()],
        Err(err) => return vec![format!("rust-toolchain.toml 解析失败: {err}")],
    };

    let mut saw_ci_egress_guard = false;
    for path in workflow_files(workflows_dir) {
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let scanned = scanned_uses(&text);
        for (line_no, action_ref, comment) in &scanned {
            if action_ref.starts_with("dtolnay/rust-toolchain@") && comment != &pinned_channel {
                problems.push(format!(
                    "{name}:{line_no}: dtolnay/rust-toolchain 尾注 `{comment}` 必须与 rust-toolchain.toml (`{pinned_channel}`) 一致"
                ));
            }
        }
        let doc = match serde_yaml::from_str::<YamlValue>(&text) {
            Ok(doc) => doc,
            Err(err) => {
                problems.push(format!("{name}: YAML 解析失败（fail closed）: {err}"));
                continue;
            }
        };
        let Some(root_map) = doc.as_mapping() else {
            continue;
        };
        let root_shell_safe = defaults_shell_is_safe(root_map);
        match yaml_lookup_env_var(root_map, "RUSTUP_TOOLCHAIN") {
            YamlScalarLookup::Missing => {}
            YamlScalarLookup::Str(top_tc) => {
                if top_tc != pinned_channel {
                    problems.push(format!(
                        "{name}: workflow 顶层 `env.RUSTUP_TOOLCHAIN` 为 `{top_tc}`，会覆盖精确锁版 `{pinned_channel}`"
                    ));
                }
            }
            YamlScalarLookup::NonString(val) => {
                problems.push(format!(
                    "{name}: workflow 顶层 `env.RUSTUP_TOOLCHAIN` 必须是字符串，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
                ));
            }
            YamlScalarLookup::DuplicateCaseKeys => {
                problems.push(format!(
                    "{name}: workflow 顶层 `env` 中存在多个大小写不同的 `RUSTUP_TOOLCHAIN` 键（fail closed）"
                ));
            }
        }
        let is_ci_workflow = name == "ci.yml" || workflow_triggers_on_push_or_pr(root_map);
        let top_egress = yaml_lookup_env_var(root_map, "CORDIS_TEST_BLOCK_EXTERNAL_EGRESS");
        match top_egress {
            YamlScalarLookup::NonString(val) => {
                problems.push(format!(
                    "{name}: workflow 顶层 `env.CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` 必须是字符串 `'1'`，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
                ));
            }
            YamlScalarLookup::DuplicateCaseKeys => {
                problems.push(format!(
                    "{name}: workflow 顶层 `env` 中存在多个大小写不同的 `CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` 键（fail closed）"
                ));
            }
            _ => {}
        }
        let Some(jobs) = root_map
            .get(YamlValue::String("jobs".to_string()))
            .and_then(YamlValue::as_mapping)
        else {
            continue;
        };
        for (job_key, job_val) in jobs {
            let (Some(job_name), Some(job_map)) = (job_key.as_str(), job_val.as_mapping()) else {
                continue;
            };
            let job_shell_safe = root_shell_safe && defaults_shell_is_safe(job_map);
            match yaml_lookup_env_var(job_map, "RUSTUP_TOOLCHAIN") {
                YamlScalarLookup::Missing => {}
                YamlScalarLookup::Str(job_tc) => {
                    if job_tc != pinned_channel {
                        problems.push(format!(
                            "{name}:{job_name}: job 级 `env.RUSTUP_TOOLCHAIN` 为 `{job_tc}`，会覆盖精确锁版 `{pinned_channel}`"
                        ));
                    }
                }
                YamlScalarLookup::NonString(val) => {
                    problems.push(format!(
                        "{name}:{job_name}: job 级 `env.RUSTUP_TOOLCHAIN` 必须是字符串，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
                    ));
                }
                YamlScalarLookup::DuplicateCaseKeys => {
                    problems.push(format!(
                        "{name}:{job_name}: job 级 `env` 中存在多个大小写不同的 `RUSTUP_TOOLCHAIN` 键（fail closed）"
                    ));
                }
            }
            // GitHub Actions `env` 遵循最内层覆盖外层：step > job > workflow（大小写不敏感，非字符串或重复键均 fail closed）。
            let job_egress_raw = yaml_lookup_env_var(job_map, "CORDIS_TEST_BLOCK_EXTERNAL_EGRESS");
            match job_egress_raw {
                YamlScalarLookup::NonString(val) => {
                    problems.push(format!(
                        "{name}:{job_name}: job 级 `env.CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` 必须是字符串 `'1'`，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
                    ));
                }
                YamlScalarLookup::DuplicateCaseKeys => {
                    problems.push(format!(
                        "{name}:{job_name}: job 级 `env` 中存在多个大小写不同的 `CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` 键（fail closed）"
                    ));
                }
                _ => {}
            }
            let job_egress = merge_env_lookup(job_egress_raw, top_egress);

            let Some(steps) = job_map
                .get(YamlValue::String("steps".to_string()))
                .and_then(YamlValue::as_sequence)
            else {
                continue;
            };
            let mut uses_rust_toolchain = false;
            let mut has_rustc_version_check = false;
            let mut has_canonical_test = false;
            let mut all_test_steps_block_egress = true;
            let mut job_touches_egress_in_script = false;
            let mut job_uses_non_canonical_test = false;
            for step in steps {
                let Some(step_map) = step.as_mapping() else {
                    continue;
                };
                match yaml_lookup_env_var(step_map, "RUSTUP_TOOLCHAIN") {
                    YamlScalarLookup::Missing => {}
                    YamlScalarLookup::Str(step_tc) => {
                        if step_tc != pinned_channel {
                            problems.push(format!(
                                "{name}:{job_name}: step 级 `env.RUSTUP_TOOLCHAIN` 为 `{step_tc}`，会覆盖精确锁版 `{pinned_channel}`"
                            ));
                        }
                    }
                    YamlScalarLookup::NonString(val) => {
                        problems.push(format!(
                            "{name}:{job_name}: step 级 `env.RUSTUP_TOOLCHAIN` 必须是字符串，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
                        ));
                    }
                    YamlScalarLookup::DuplicateCaseKeys => {
                        problems.push(format!(
                            "{name}:{job_name}: step 级 `env` 中存在多个大小写不同的 `RUSTUP_TOOLCHAIN` 键（fail closed）"
                        ));
                    }
                }
                if let Some(uses_val) = yaml_str(step_map, "uses") {
                    if uses_val.starts_with("dtolnay/rust-toolchain@") {
                        uses_rust_toolchain = true;
                        if let Some(with_val) = step_map.get(YamlValue::String("with".to_string()))
                        {
                            let Some(with_map) = with_val.as_mapping() else {
                                problems.push(format!(
                                    "{name}:{job_name}: dtolnay/rust-toolchain 的 `with` 必须是映射，实际为 `{with_val:?}`（fail closed）"
                                ));
                                continue;
                            };
                            match yaml_lookup_str_ci(with_map, "toolchain") {
                                YamlScalarLookup::Missing => {}
                                YamlScalarLookup::Str(with_tc) => {
                                    let allow_fuzz_nightly = name == "fuzz.yml"
                                        && workflow_is_only_schedule_or_dispatch(root_map)
                                        && job_name == "fuzz"
                                        && with_tc == "nightly";
                                    if with_tc != pinned_channel && !allow_fuzz_nightly {
                                        problems.push(format!(
                                            "{name}:{job_name}: dtolnay/rust-toolchain 的 `with.toolchain` 为 `{with_tc}`，与锁版 `{pinned_channel}` 不一致"
                                        ));
                                    }
                                }
                                YamlScalarLookup::NonString(val) => {
                                    problems.push(format!(
                                        "{name}:{job_name}: dtolnay/rust-toolchain 的 `with.toolchain` 必须是字符串，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
                                    ));
                                }
                                YamlScalarLookup::DuplicateCaseKeys => {
                                    problems.push(format!(
                                        "{name}:{job_name}: dtolnay/rust-toolchain 的 `with` 中存在多个大小写不同的 `toolchain` 键（fail closed）"
                                    ));
                                }
                            }
                        }
                    }
                }
                let step_egress_raw =
                    yaml_lookup_env_var(step_map, "CORDIS_TEST_BLOCK_EXTERNAL_EGRESS");
                match step_egress_raw {
                    YamlScalarLookup::NonString(val) => {
                        problems.push(format!(
                            "{name}:{job_name}: step 级 `env.CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` 必须是字符串 `'1'`，实际为非字符串 YAML 值 `{val:?}`（fail closed）"
                        ));
                    }
                    YamlScalarLookup::DuplicateCaseKeys => {
                        problems.push(format!(
                            "{name}:{job_name}: step 级 `env` 中存在多个大小写不同的 `CORDIS_TEST_BLOCK_EXTERNAL_EGRESS` 键（fail closed）"
                        ));
                    }
                    _ => {}
                }
                if let Some(run_script) = yaml_str(step_map, "run") {
                    if script_touches_egress_var(run_script) {
                        job_touches_egress_in_script = true;
                    }
                    if job_shell_safe
                        && job_is_blocking_ci(job_map)
                        && step_is_canonical_toolchain_verify(step_map, &pinned_channel)
                    {
                        has_rustc_version_check = true;
                    }
                    if job_shell_safe
                        && job_is_blocking_ci(job_map)
                        && step_is_canonical_test_run(step_map)
                    {
                        has_canonical_test = true;
                        let step_egress = merge_env_lookup(step_egress_raw, job_egress);
                        if !matches!(step_egress, YamlScalarLookup::Str("1")) {
                            all_test_steps_block_egress = false;
                        }
                    } else if script_invokes_direct_cargo_test(run_script) {
                        job_uses_non_canonical_test = true;
                    }
                }
            }
            if job_touches_egress_in_script {
                all_test_steps_block_egress = false;
                if is_ci_workflow || (name == "ci.yml" && job_name == "test") {
                    problems.push(format!(
                        "{name}:{job_name}: CI step 脚本禁止直接操作 `CORDIS_TEST_BLOCK_EXTERNAL_EGRESS`（必须仅由 YAML `env` 与 `xtask test` 管控，fail closed）"
                    ));
                }
            }
            if job_uses_non_canonical_test
                && (is_ci_workflow || (name == "ci.yml" && job_name == "test"))
            {
                all_test_steps_block_egress = false;
                problems.push(format!(
                    "{name}:{job_name}: CI 测试必须统一走规范单行入口 `cargo run --locked -p xtask -- test`，禁止直接调用 `cargo test` / `nextest`（fail closed）"
                ));
            }
            if name == "ci.yml" && job_name == "test" {
                let ci_test_blocks_egress = has_canonical_test
                    && all_test_steps_block_egress
                    && !job_touches_egress_in_script
                    && !job_uses_non_canonical_test;
                if ci_test_blocks_egress {
                    saw_ci_egress_guard = true;
                }
            }
            if is_ci_workflow && uses_rust_toolchain && !has_rustc_version_check {
                problems.push(format!(
                    "{name}:{job_name}: CI workflow 中安装 Rust 工具链的 job 必须包含无条件阻断的规范校验步骤 `cargo run --locked -p xtask -- verify-toolchain {pinned_channel}`"
                ));
            }
            if is_ci_workflow && has_canonical_test && !all_test_steps_block_egress {
                problems.push(format!(
                    "{name}:{job_name}: CI workflow 中运行测试的 job 必须设置 `env.CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'` 以阻断外网出站"
                ));
            }
        }
    }
    if !saw_ci_egress_guard {
        problems.push(
            "ci.yml 的 `test` job 必须包含规范测试步骤 `cargo run --locked -p xtask -- test` 并设置 `env.CORDIS_TEST_BLOCK_EXTERNAL_EGRESS: '1'`".to_string(),
        );
    }
    problems
}
