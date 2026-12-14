//! Conservative signals about captured output. Never issue a verdict or retry.
use elfin_ir::TestOutputSignal::{self, FailureSummary, NoTests, TestsReported};
use elfin_ir::{SandboxEnforcementLevel, SandboxStatusReport};

pub(super) fn observe(stdout: &str, stderr: &str) -> Option<TestOutputSignal> {
    strongest(stdout.lines().chain(stderr.lines())).map(|(signal, _)| signal)
}

pub(crate) fn summary_excerpt(output: &str) -> Option<String> {
    strongest(output.lines()).map(|(_, line)| line.chars().take(200).collect())
}

/// Preserve an observed failure over any later successful sub-suite.
fn strongest<'a>(lines: impl Iterator<Item = &'a str>) -> Option<(TestOutputSignal, &'a str)> {
    let mut observed = None;
    for line in lines.map(|s| s.trim().trim_matches('=').trim()) {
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
    if line.starts_with("test result: ok. ")
        || (line.starts_with("Ran ") && line.contains(" tests in "))
    {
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
pub(crate) fn sandbox_denial_hint(
    exit_code: i32,
    stdout: &str,
    stderr: &str,
    report: &SandboxStatusReport,
) -> Option<String> {
    if exit_code == 0 || report.enforcement == SandboxEnforcementLevel::Unconfined {
        return None;
    }
    let backend = report.backend.trim();
    let backend_label = if backend.is_empty() {
        "os-sandbox"
    } else {
        backend
    };
    let combined = format!("{stdout}\n{stderr}").to_lowercase();
    if report.network_isolated && looks_like_sandbox_network_denial(&combined) {
        return Some(format!(
            "\n[hint: blocked by OS sandbox ({backend_label}, net=off) — outbound network access is disabled; retry without network or run with `--sandbox-allow-network` if network access is explicitly required]"
        ));
    }
    if looks_like_sandbox_fs_denial(&combined) {
        return Some(format!(
            "\n[hint: blocked by OS sandbox ({backend_label}) — writes are confined to the workspace and sensitive paths (.env*, .git/config, .git/hooks, home secrets) are protected]"
        ));
    }
    None
}

fn looks_like_sandbox_network_denial(combined_lower: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "network is unreachable",
        "enetunreach",
        "host is unreachable",
        "ehostunreach",
        "temporary failure in name resolution",
        "could not resolve host",
        "name or service not known",
        "getaddrinfo failed",
        "winerror 10013",
        "wsaeacces",
        "no such host is known",
        "failed to establish a new connection",
        "network access is blocked",
        "socket.gaierror",
    ];
    NEEDLES.iter().any(|needle| combined_lower.contains(needle))
}

fn looks_like_sandbox_fs_denial(combined_lower: &str) -> bool {
    const NEEDLES: &[&str] = &[
        "permissionerror",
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
    NEEDLES.iter().any(|needle| combined_lower.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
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

        let net_hint = sandbox_denial_hint(
            1,
            "",
            "curl: (6) Could not resolve host: example.com",
            &active,
        )
        .expect("network denial hint");
        assert!(net_hint.contains("net=off"), "{net_hint}");
        assert!(net_hint.contains("windows-appcontainer"), "{net_hint}");

        let mut partial_net_on = active.clone();
        partial_net_on.network_isolated = false;
        partial_net_on.enforcement = SandboxEnforcementLevel::Partial;
        assert_eq!(
            sandbox_denial_hint(
                1,
                "",
                "curl: (6) Could not resolve host: example.com",
                &partial_net_on
            ),
            None,
            "network hint must not fire when network_isolated is false"
        );
    }
}
