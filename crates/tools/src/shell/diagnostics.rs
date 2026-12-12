//! Conservative signals about captured output. Never issue a verdict or retry.
use elfin_ir::TestOutputSignal::{self, FailureSummary, NoTests, TestsReported};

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
}
