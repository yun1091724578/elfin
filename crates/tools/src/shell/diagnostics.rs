//! Conservative signals about captured output. Never issue a verdict or retry.
use elfin_ir::TestOutputSignal::{self, FailureSummary, NoTests, TestsReported};
use elfin_ir::{
    SandboxBlockInfo, SandboxBlockedKind, SandboxEnforcementLevel, SandboxStatusReport,
    ToolExecutionOutput,
};

pub(super) fn observe(stdout: &str, stderr: &str) -> Option<TestOutputSignal> {
    strongest(stdout.lines().chain(stderr.lines())).map(|(signal, _)| signal)
}

pub(crate) fn summary_excerpt(output: &str) -> Option<String> {
    strongest(output.lines()).map(|(_, line)| line.chars().take(200).collect())
}

/// Preserve an observed failure over any later successful sub-suite.
fn strongest<'a>(lines: impl Iterator<Item = &'a str>) -> Option<(TestOutputSignal, &'a str)> {
    let mut observed = None;
    let mut unittest_count = None;
    for line in lines.map(|s| s.trim().trim_matches('=').trim()) {
        if line.is_empty() {
            continue;
        }
        // "Ran N" counts skipped cases too. Only the following status
        // distinguishes a tested suite from an entirely skipped suite.
        if let Some(n) = unittest_count.take() {
            if line
                .strip_prefix("OK (skipped=")
                .and_then(|v| v.strip_suffix(')'))
                .and_then(|v| v.parse::<u64>().ok())
                == Some(n)
            {
                if observed.is_none() {
                    observed = Some((NoTests, line));
                }
                continue;
            }
            if line == "OK" || line.starts_with("OK (") {
                observed = Some((TestsReported, line));
                continue;
            }
        }
        if line.starts_with("Ran ") && summary(line) == Some(TestsReported) {
            unittest_count = line
                .split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok());
            continue;
        }
        match summary(line) {
            Some(FailureSummary) => return Some((FailureSummary, line)),
            Some(TestsReported) => observed = Some((TestsReported, line)),
            Some(NoTests) if observed.is_none() => observed = Some((NoTests, line)),
            _ => {}
        }
    }
    observed
}

fn summary(line: &str) -> Option<TestOutputSignal> {
    if line.starts_with("test result: FAILED.")
        || (line.starts_with("FAILED (")
            && (line.contains("failures=") || line.contains("errors=")))
    {
        return Some(FailureSummary);
    }
    if line.starts_with("no tests ran in ")
        || line.starts_with("Ran 0 tests in ")
        || line.starts_with("no tests collected in ")
        || line.starts_with("test result: ok. 0 passed;")
    {
        return Some(NoTests);
    }
    // pytest summaries start with a sequence of counts. Don't flag unrelated
    // prose such as "3 failed login attempts" or expected failures (xfail).
    if let Some(stats) = line.strip_prefix("Ran ") {
        let mut words = stats.split_whitespace();
        let n = words.next()?.parse::<u64>().ok()?;
        if !matches!(words.next(), Some("test" | "tests"))
            || words.next() != Some("in")
            || !words
                .next()?
                .strip_suffix('s')?
                .parse::<f64>()
                .ok()?
                .is_finite()
        {
            return None;
        }
        return Some(if n == 0 { NoTests } else { TestsReported });
    }
    if line.starts_with("test result: ok. ") {
        return Some(TestsReported);
    }
    let mut observed = None;
    for part in line.split(',') {
        let mut fields = part.split_whitespace();
        let n = fields.next()?.parse::<u64>().ok()?;
        let kind = fields.next()?;
        if !matches!(
            kind,
            "failed"
                | "error"
                | "errors"
                | "passed"
                | "skipped"
                | "deselected"
                | "xfailed"
                | "xpassed"
                | "warning"
                | "warnings"
        ) {
            return None;
        }
        if fields.next().is_some_and(|s| s != "in") {
            return None;
        }
        if n > 0
            && matches!(kind, "skipped" | "deselected" | "xfailed")
            && line.contains(" in ")
            && observed.is_none()
        {
            observed = Some(NoTests);
        }
        if n > 0 && kind == "passed" && line.contains(" in ") {
            observed = Some(TestsReported);
        }
        if n > 0 && matches!(kind, "failed" | "error" | "errors") {
            return Some(FailureSummary);
        }
    }
    observed
}

/// Emit a concise, backend-aware hint when a non-zero command exit under an active OS sandbox
/// looks like a kernel-enforced filesystem or network denial (`PermissionError`, `Access is
/// denied`, `EACCES`, `EROFS`, or network-blocked failure).
#[cfg(test)]
pub(crate) fn sandbox_denial_hint(
    exit_code: i32,
    stdout: &str,
    stderr: &str,
    report: &SandboxStatusReport,
) -> Option<String> {
    let info = classify_sandbox_denial(exit_code, stdout, stderr, report)?;
    denial_hint(&info, report)
}

fn denial_hint(info: &SandboxBlockInfo, report: &SandboxStatusReport) -> Option<String> {
    let backend = report.backend.trim();
    let backend_label = if backend.is_empty() {
        "os-sandbox"
    } else {
        backend
    };
    match info.kind {
        SandboxBlockedKind::Network => Some(format!(
            "\n[hint: blocked by OS sandbox ({backend_label}): outbound network is disabled; pass --sandbox-allow-domain <domain> or --sandbox-allow-preset <rust|node|python|github> to allow specific domains]"
        )),
        SandboxBlockedKind::Filesystem | SandboxBlockedKind::WorkspaceBoundary => Some(format!(
            "\n[hint: blocked by OS sandbox ({backend_label}) — writes are confined to the workspace and sensitive paths (.env*, .git/config, .git/hooks, home secrets) are protected]"
        )),
    }
}

/// Emit a targeted hint when PowerShell rejects a command with a native `ParserError`
/// (e.g. bash heredoc `<<'PY'` or an unprefixed quoted executable path `"C:\...\python.exe"`).
pub(crate) fn powershell_parser_hint(stderr: &str) -> Option<&'static str> {
    if stderr.contains("The '<' operator is reserved for future use") {
        return Some(
            "\n[hint: PowerShell does not support bash heredocs (<<); pass multi-line scripts via `command` + `argv: [\"-\"]` + `stdin`, or use a PowerShell `@' ... '@` here-string]",
        );
    }
    if stderr.contains("ParserError")
        && (stderr.contains("Unexpected token")
            || stderr.contains("You must provide a value expression"))
    {
        return Some(
            "\n[hint: PowerShell parser error — invoke quoted executable paths with `& \"...\"`, avoid bash `<<` heredocs, or pass `command` + `argv` + `stdin` directly to avoid shell quoting]",
        );
    }
    None
}

/// Emit a targeted hint when a POSIX `sh` (`dash`/`ash`) fails on common bash-only syntax.
pub(crate) fn posix_sh_bashism_hint(stderr: &str) -> Option<&'static str> {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("illegal option -o pipefail")
        || lower.contains("[[: not found")
        || lower.contains("source: not found")
        || (lower.contains("sh:") && lower.contains("bad substitution"))
    {
        return Some(
            "\n[hint: POSIX sh does not support bashisms (`[[`, `set -o pipefail`, `source`, bash parameter expansion); use POSIX syntax (`[`, `.`), invoke `bash -c ...`, or pass `command` + `argv` + `stdin`]",
        );
    }
    None
}

fn is_missing_optional_linter(combined_lower: &str) -> bool {
    const LINTERS: &[&str] = &["ruff", "mypy", "flake8", "pylint", "black", "isort"];
    if combined_lower.contains("no module named") {
        return LINTERS.iter().any(|name| {
            combined_lower.contains(&format!("no module named '{name}'"))
                || combined_lower.contains(&format!("no module named \"{name}\""))
                || combined_lower.contains(&format!("no module named {name}"))
        });
    }
    if combined_lower.contains("command not found")
        || combined_lower.contains("is not recognized as an internal or external command")
        || combined_lower.contains("不是内部或外部命令")
    {
        return LINTERS.iter().any(|name| {
            combined_lower.contains(&format!("'{name}'"))
                || combined_lower.contains(&format!("\"{name}\""))
                || combined_lower.contains(&format!("{name}:"))
        });
    }
    false
}

/// Append a short, actionable hint for common non-zero exits so the model can self-correct instead
/// of burning further turns on blind retries.
pub(crate) fn shell_exit_hint(exit_code: i32, stdout: &str, stderr: &str) -> String {
    if exit_code == 0 {
        return String::new();
    }
    let combined_lower = format!("{stdout}\n{stderr}").to_lowercase();
    if is_missing_optional_linter(&combined_lower) {
        return "\n[hint: optional linter/formatter is not installed in this environment; check the selected environment before drawing conclusions]"
            .to_string();
    }
    if combined_lower.contains("no module named") {
        return "\n[hint: missing Python module — check that the interpreter path is correct and the \
                package name refers to the installed distribution name, not the import name]"
            .to_string();
    }
    if exit_code == 9009
        || combined_lower.contains("command not found")
        || combined_lower.contains("is not recognized as an internal or external command")
        || stderr.contains("不是内部或外部命令")
        || stdout.contains("不是内部或外部命令")
    {
        return "\n[hint: command not found — on Windows cmd.exe, use search_files/read_file/edit_file/write_file instead of Unix ls/grep/cat/sed/head, and quote full executable paths]"
            .to_string();
    }
    if combined_lower.contains("syntaxerror") && combined_lower.contains("file \"<string>\"") {
        return "\n[hint: inline `python -c` syntax error — avoid stuffing multi-line Python or `\\n` into a single-line cmd.exe command; pass the script via stdin to python - or write a temporary `.py` file with `write_file` and run it instead]"
            .to_string();
    }
    if let Some(ps_hint) = powershell_parser_hint(stderr) {
        return ps_hint.to_string();
    }
    if let Some(sh_hint) = posix_sh_bashism_hint(stderr) {
        return sh_hint.to_string();
    }
    if combined_lower.contains("the syntax of the command is incorrect")
        || combined_lower.contains("was unexpected at this time")
        || stderr.contains("命令语法不正确")
        || stderr.contains("此时不应有")
    {
        return "\n[hint: Windows cmd.exe syntax error — use double quotes (not single quotes), chain commands with &&, and avoid bash/heredoc syntax]"
            .to_string();
    }
    if exit_code == 2 && combined_lower.contains("usage") {
        return "\n[hint: exit code 2 usually indicates a usage/argument error]".to_string();
    }
    if combined_lower.contains("error: ") && exit_code != 0 {
        return "\n[hint: inspect the preceding stderr lines for the first `error:` cause]"
            .to_string();
    }
    String::new()
}

/// Classify a non-zero command exit under an active OS sandbox into a typed [`SandboxBlockInfo`].
pub(crate) fn classify_sandbox_denial(
    exit_code: i32,
    stdout: &str,
    stderr: &str,
    report: &SandboxStatusReport,
) -> Option<SandboxBlockInfo> {
    if exit_code == 0 || report.enforcement == SandboxEnforcementLevel::Unconfined {
        return None;
    }
    let backend = report.backend.trim();
    let backend_label = if backend.is_empty() {
        "os-sandbox"
    } else {
        backend
    };
    let mut fs_denial = false;
    let mut network = false;
    for raw in stdout.lines().chain(stderr.lines()) {
        let line = raw.to_ascii_lowercase();
        if remote_denial(&line) {
            continue;
        }
        network |= report.network_isolated && looks_like_sandbox_network_denial(&line);
        fs_denial |= looks_like_sandbox_fs_denial(&line);
    }
    if network {
        return Some(SandboxBlockInfo {
            kind: SandboxBlockedKind::Network,
            summary: format!("OS sandbox ({backend_label}) blocked outbound network access"),
            target_path: None,
            needs_write: false,
        });
    }
    if fs_denial {
        return Some(SandboxBlockInfo {
            kind: SandboxBlockedKind::Filesystem,
            summary: format!(
                "OS sandbox ({backend_label}) denied filesystem/toolchain access (exit_code={exit_code})"
            ),
            target_path: None,
            needs_write: true,
        });
    }
    None
}

fn candidate_grant_dir(raw: &str, sandbox: &crate::sandbox::WorkspaceSandbox) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let p = std::path::Path::new(trimmed);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        sandbox.root().join(p)
    };
    let mut cur = abs.as_path();
    let existing = loop {
        if let Ok(meta) = std::fs::metadata(cur) {
            if meta.is_dir() {
                break Some(cur.to_path_buf());
            }
            break cur.parent().map(std::path::Path::to_path_buf);
        }
        cur = cur.parent()?;
    }?;
    let canon = crate::sandbox::canonicalize(&existing).ok()?;
    let stripped = elfin_fs::strip_verbatim_prefix(&canon);
    // Never suggest granting a filesystem/drive root or sensitive directory.
    if !stripped
        .components()
        .any(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return None;
    }
    let text = stripped.to_string_lossy();
    if sandbox.sensitive_policy().is_sensitive(&text) {
        return None;
    }
    Some(text.into_owned())
}

/// Attach structured `sandbox_blocked` metadata on failed tool outputs caused by OS sandbox or
/// non-sensitive workspace-boundary confinement so interactive hosts can offer one-click retry.
pub(crate) fn attach_sandbox_block_metadata(
    tool_name: &str,
    arguments: &serde_json::Value,
    sandbox: &crate::sandbox::WorkspaceSandbox,
    shell_report: &SandboxStatusReport,
    output: &mut ToolExecutionOutput,
) {
    if !output.is_error || output.sandbox_blocked().is_some() {
        return;
    }
    let combined: String = output.all_text_blocks().collect::<Vec<_>>().join("\n");
    if combined.contains("sensitive-file policy") {
        return;
    }
    let exit = output.metadata.as_ref().and_then(|m| m.get("exit_code"));
    if exit.is_none()
        && combined.contains("escapes workspace sandbox")
        && !sandbox.host_full_access()
    {
        let needs_write = matches!(
            tool_name,
            "edit_file" | "write_file" | "delete_file" | "apply_patch" | "shell" | "proc_start"
        );
        let raw_path = if matches!(tool_name, "shell" | "proc_start") {
            arguments.get("cwd").and_then(serde_json::Value::as_str)
        } else if tool_name == "apply_patch" {
            None
        } else {
            arguments.get("path").and_then(serde_json::Value::as_str)
        };
        let target_path = raw_path.and_then(|p| candidate_grant_dir(p, sandbox));
        let label = raw_path.unwrap_or("path outside workspace");
        output.set_sandbox_blocked(SandboxBlockInfo {
            kind: SandboxBlockedKind::WorkspaceBoundary,
            summary: format!("path `{label}` is outside the workspace boundary"),
            target_path,
            needs_write,
        });
        return;
    }
    if tool_name == "shell" && shell_report.enforcement != SandboxEnforcementLevel::Unconfined {
        let Some(exit_code) = exit
            .and_then(serde_json::Value::as_i64)
            .and_then(|n| i32::try_from(n).ok())
        else {
            return;
        };
        if let Some(info) = classify_sandbox_denial(exit_code, &combined, "", shell_report) {
            #[cfg(unix)]
            if matches!(info.kind, SandboxBlockedKind::Filesystem)
                && missing_execute_bit(arguments, sandbox, &combined)
            {
                output.content.push(elfin_ir::UserContent::Text {text:"\n[hint: the workspace script has no execute bit. Check its permissions or invoke the intended interpreter explicitly.]".into()});
                return;
            }
            if let Some(hint) = denial_hint(&info, shell_report) {
                if let Some(elfin_ir::UserContent::Text { text }) = output.content.last_mut() {
                    text.push_str(&hint);
                }
            }
            output.set_sandbox_blocked(info);
        }
    }
}

#[cfg(unix)]
fn missing_execute_bit(
    args: &serde_json::Value,
    sandbox: &crate::sandbox::WorkspaceSandbox,
    output: &str,
) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let exe = args["command"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| args["argv"].get(0)?.as_str())
        .unwrap_or("")
        .trim();
    let executable = if args["argv"].is_array() {
        exe
    } else {
        exe.split_whitespace().next().unwrap_or("")
    };
    if !executable.contains('/') || executable.contains([';', '|', '&', '$', '>', '<']) {
        return false;
    }
    let mut found = false;
    for line in output.lines() {
        let lower = line.to_ascii_lowercase();
        if looks_like_sandbox_network_denial(&lower) {
            return false;
        }
        if !looks_like_sandbox_fs_denial(&lower) {
            continue;
        }
        if !lower.contains("permission denied")
            || lower.contains("os error")
            || lower.contains("erofs")
            || !line
                .split([' ', ':', '\'', '"'])
                .any(|part| part == executable)
        {
            return false;
        }
        found = true;
    }
    let path = sandbox
        .root()
        .join(args["cwd"].as_str().unwrap_or("."))
        .join(executable);
    let Ok(path) = std::fs::canonicalize(path) else {
        return false;
    };
    found
        && path.starts_with(sandbox.root())
        && path
            .metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 == 0)
}

fn remote_denial(line: &str) -> bool {
    (line.contains("permission denied (")
        && ["publickey", "password", "keyboard-interactive"]
            .iter()
            .any(|method| line.contains(method)))
        || (line.contains("remote: permission to ") && line.contains("denied"))
        || [
            "fatal: could not read from remote",
            "accessdenied",
            "403 forbidden",
            "401 unauthorized",
            "insufficient_scope",
            "authentication failed",
            "permission_denied",
        ]
        .iter()
        .any(|needle| line.contains(needle))
}

fn contains_denial(line: &str, needles: &[&str]) -> bool {
    needles.iter().any(|&needle| {
        line.match_indices(needle).any(|(i, _)| {
            !needle.ends_with(|c: char| c.is_ascii_digit())
                || !line
                    .as_bytes()
                    .get(i + needle.len())
                    .is_some_and(u8::is_ascii_digit)
        })
    })
}

fn looks_like_sandbox_network_denial(combined_lower: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "network is unreachable",
        "enetunreach",
        "host is unreachable",
        "ehostunreach",
        "winerror 10013",
        "os error 10013",
        "error 10013",
        "error: 10013",
        "code 10013",
        "(10013)",
        "[10013]",
        "wsaeacces",
        "network access is blocked",
    ];
    contains_denial(combined_lower, NEEDLES)
}

fn looks_like_sandbox_fs_denial(combined_lower: &str) -> bool {
    if combined_lower.contains("permissionerror:")
        && !combined_lower.contains("access is denied")
        && !contains_denial(
            combined_lower,
            &[
                "errno 13",
                "errno 30",
                "winerror 5",
                "os error 5",
                "os error 13",
                "os error 30",
                "erofs",
                "eacces",
                "eperm",
            ],
        )
    {
        return false;
    }
    const NEEDLES: &[&str] = &[
        "errno 13",
        "errno 30",
        "permission denied",
        "access is denied",
        "拒绝访问",
        "eacces",
        "eperm",
        "operation not permitted",
        "erofs",
        "read-only file system",
        "read only file system",
        "readonly file system",
        "winerror 5",
        "os error 5",
        "os error 13",
        "os error 30",
    ];
    contains_denial(combined_lower, NEEDLES)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn workspace_script_without_execute_bits_needs_local_fix() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let script = root.path().join("run.sh");
        std::fs::write(&script, "#!/bin/sh").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o644)).unwrap();
        let sandbox = crate::sandbox::WorkspaceSandbox::new(root.path()).unwrap();
        let mut report = SandboxStatusReport::unconfined();
        report.enforcement = SandboxEnforcementLevel::Full;
        let mut out = ToolExecutionOutput::err_text("sh: 1: ./run.sh: Permission denied");
        out.metadata = Some(serde_json::json!({"exit_code":126}));
        attach_sandbox_block_metadata(
            "shell",
            &serde_json::json!({"command":"./run.sh"}),
            &sandbox,
            &report,
            &mut out,
        );
        assert!(out.sandbox_blocked().is_none());
        assert!(out
            .all_text_blocks()
            .any(|text| text.contains("execute bit")));
    }

    #[test]
    fn a_vacuous_doc_test_does_not_mask_executed_tests() {
        assert_eq!(
            observe(
                "test result: ok. 3 passed; 0 failed;\ntest result: ok. 0 passed; 0 failed;",
                ""
            ),
            Some(TestsReported)
        );
    }
    #[test]
    fn failure_even_with_a_later_success() {
        for s in [
            "=== 2 failed, 4 passed in 0.1s ===",
            "1 passed, 1 error in 0.2s",
            "test result: FAILED. 1 passed; 2 failed;",
            "FAILED (errors=1)",
        ] {
            assert_eq!(
                observe("no tests ran in 1s", &format!("{s}\n10 passed in 1s")),
                Some(FailureSummary)
            );
        }
        assert_eq!(observe("", "no tests collected in 0.01s"), Some(NoTests));
        assert_eq!(observe("", "Ran 1 test in 0.005s\nOK"), Some(TestsReported));
        assert_eq!(observe("", "Ran many tests in the past"), None);
        assert_eq!(
            observe("", "Ran 1 test in 0.1s\n\nOK (skipped=1)"),
            Some(NoTests)
        );
        assert_eq!(
            observe("", "Ran 2 tests in 0.1s\nOK (skipped=1)"),
            Some(TestsReported)
        );
        assert_eq!(observe("", "Ran 3 tests in 0.1s"), None);
        assert_eq!(observe("", "2 skipped in 1.2s"), Some(NoTests));
        assert_eq!(
            observe("", "Ran 1 test in 0.001s\nFAILED (errors=1)"),
            Some(FailureSummary)
        );
        assert_eq!(
            observe("test result: ok. 12 passed; 0 failed;", ""),
            Some(TestsReported)
        );
        assert_eq!(
            observe("18 passed, 3 warnings in 5.10s", ""),
            Some(TestsReported)
        );
        for s in [
            "10 passed, 0 failed",
            "2 failed login attempts",
            "message: 1 failed",
            "1 xfailed, 1 passed",
            "",
        ] {
            assert_eq!(observe(s, ""), None);
        }
    }

    #[test]
    fn sandbox_denial_hint_recognizes_fs_and_network_denials_only_when_sandbox_active() {
        let active = SandboxStatusReport {
            mode: elfin_ir::SandboxModeKind::InPlaceWorkspace,
            backend: "windows-appcontainer".to_string(),
            enforcement: SandboxEnforcementLevel::Full,
            network_isolated: true,
            sensitive_paths_masked: true,
            memory_limit_bytes: None,
            max_processes: None,
            gaps: Vec::new(),
        };
        let unconfined = SandboxStatusReport::unconfined();
        for sample in [
            "os error 53",
            "os error 130",
            "os error 301",
            "WinError 50",
            "error 100130",
            "Permission denied (publickey,password).",
            "remote: Permission to a/b denied",
            "fatal: could not read from remote: permission denied",
            "AccessDeniedException: permission denied",
            "403 Forbidden: Permission denied",
            "401 Unauthorized: permission denied",
            "insufficient_scope: permission denied",
            "authentication failed: permission denied",
            "permission_denied",
            "E PermissionError: permission denied",
        ] {
            assert!(
                sandbox_denial_hint(1, "", sample, &active).is_none(),
                "{sample}"
            );
        }
        for sample in ["os error 5", "EROFS", "network access is blocked"] {
            assert!(
                sandbox_denial_hint(1, "test result: FAILED\nAccessDenied", sample, &active)
                    .is_some()
            );
        }

        assert_eq!(
            sandbox_denial_hint(0, "", "PermissionError: [Errno 13]", &active),
            None
        );
        assert_eq!(
            sandbox_denial_hint(1, "", "PermissionError: [Errno 13]", &unconfined),
            None
        );

        for sample in [
            "PermissionError: [WinError 5] Access is denied: '.env'",
            "open: EACCES permission denied",
            "touch: cannot touch '/etc/foo': Read-only file system (EROFS)",
            "拒绝访问。",
        ] {
            let hint = sandbox_denial_hint(1, "", sample, &active)
                .unwrap_or_else(|| panic!("expected fs denial hint for `{sample}`"));
            assert!(hint.contains("windows-appcontainer"), "{hint}");
            assert!(hint.contains("OS sandbox"), "{hint}");
        }

        let net_hint = sandbox_denial_hint(1, "", "connect: network is unreachable", &active)
            .expect("network denial hint");
        assert_eq!(
            net_hint,
            "\n[hint: blocked by OS sandbox (windows-appcontainer): outbound network is disabled; pass --sandbox-allow-domain <domain> or --sandbox-allow-preset <rust|node|python|github> to allow specific domains]"
        );

        let mut partial_net_on = active.clone();
        partial_net_on.network_isolated = false;
        partial_net_on.enforcement = SandboxEnforcementLevel::Partial;
        for (code, err) in [
            (6, "curl: (6) Could not resolve host: example.com"),
            (28, "curl: (28) Operation timed out after 5000 milliseconds"),
            (28, ""),
            (1, "connect: Network is unreachable"),
        ] {
            assert_eq!(
                sandbox_denial_hint(code, "", err, &partial_net_on),
                None,
                "network hint must not fire when network_isolated is false (code={code}, err={err})"
            );
        }
    }

    #[test]
    fn sandbox_escalation_requires_evidence_beyond_exit_code_or_connection_failure() {
        let win_sandbox = SandboxStatusReport {
            mode: elfin_ir::SandboxModeKind::InPlaceWorkspace,
            backend: "windows-appcontainer".to_string(),
            enforcement: SandboxEnforcementLevel::Full,
            network_isolated: true,
            sensitive_paths_masked: true,
            memory_limit_bytes: None,
            max_processes: None,
            gaps: Vec::new(),
        };
        let linux_sandbox = SandboxStatusReport {
            backend: "linux-bwrap".to_string(),
            ..win_sandbox.clone()
        };

        for (code, stderr) in [
            (6, ""),
            (7, ""),
            (28, ""),
            (7, "build failed"),
            (6, "curl: (6) Could not resolve host: example.com"),
            (1, "Temporary failure in name resolution"),
            (28, "curl: (28) Operation timed out after 5001 milliseconds"),
            (7, "curl: (7) Failed to connect to example.com port 443"),
            (
                1,
                "TimeoutError: [WinError 10060] A connection attempt failed",
            ),
            (1, "tcp connect error: Connection refused"),
        ] {
            assert_eq!(
                sandbox_denial_hint(code, "", stderr, &win_sandbox),
                None,
                "{stderr}"
            );
        }
        assert!(
            sandbox_denial_hint(1, "", "OSError: [WinError 10013] WSAEACCES", &win_sandbox)
                .is_some_and(|hint| hint.contains("--sandbox-allow-domain"))
        );

        // Linux bwrap `--unshare-net` failures.
        for stderr in [
            "curl: (7) Couldn't connect to server: Network is unreachable",
            "connect: Network is unreachable",
        ] {
            let hint = sandbox_denial_hint(1, "", stderr, &linux_sandbox)
                .unwrap_or_else(|| panic!("expected linux network hint for `{stderr}`"));
            assert_eq!(
                hint,
                "\n[hint: blocked by OS sandbox (linux-bwrap): outbound network is disabled; pass --sandbox-allow-domain <domain> or --sandbox-allow-preset <rust|node|python|github> to allow specific domains]"
            );
        }

        // No false hint when network_isolated is false (even for Linux/Windows network errors).
        let mut net_allowed = linux_sandbox;
        net_allowed.network_isolated = false;
        assert_eq!(
            sandbox_denial_hint(1, "", "connect: Network is unreachable", &net_allowed),
            None
        );
        assert_eq!(sandbox_denial_hint(28, "", "", &net_allowed), None);
    }

    #[test]
    fn powershell_parser_hint_distinguishes_heredoc_and_quoted_exe_errors() {
        let heredoc_err = "At line:1 char:91\nThe '<' operator is reserved for future use.\nCategoryInfo : ParserError";
        let hint1 = powershell_parser_hint(heredoc_err).expect("heredoc hint");
        assert!(hint1.contains("bash heredocs") && hint1.contains("stdin"));

        let quoted_err = "At line:1 char:89\nUnexpected token '-c' in expression or statement.\nCategoryInfo : ParserError: (:) []";
        let hint2 = powershell_parser_hint(quoted_err).expect("quoted exe hint");
        assert!(hint2.contains("& \"...\"") && hint2.contains("argv"));

        assert_eq!(
            powershell_parser_hint("Traceback (most recent call last):\nValueError: bad"),
            None
        );
    }

    #[test]
    fn posix_sh_bashism_hint_detects_dash_failures_and_respects_unix_shell_resolution() {
        for sample in [
            "sh: 1: set: Illegal option -o pipefail",
            "sh: 1: [[: not found",
            "sh: 1: source: not found",
            "sh: 1: Bad substitution",
        ] {
            let hint = posix_sh_bashism_hint(sample)
                .unwrap_or_else(|| panic!("expected bashism hint for `{sample}`"));
            assert!(hint.contains("POSIX sh"), "{hint}");
        }
        assert_eq!(posix_sh_bashism_hint("grep: file: No such file"), None);

        let default_cfg = crate::ToolsPluginConfig::default();
        assert_eq!(
            super::super::command::resolve_shell_program_with(&default_cfg, false, "bash"),
            "bash"
        );
        assert_eq!(
            super::super::command::resolve_shell_program_with(&default_cfg, false, "sh"),
            "sh"
        );
        assert_eq!(
            super::super::command::resolve_shell_program_with(&default_cfg, true, "bash"),
            "cmd"
        );
        let explicit_sh = crate::ToolsPluginConfig {
            shell_program: Some("sh".into()),
            ..crate::ToolsPluginConfig::default()
        };
        assert_eq!(
            super::super::command::resolve_shell_program_with(&explicit_sh, false, "bash"),
            "sh"
        );
    }
}
