//! Compare bounded, rendered tool observations. Equality of the displayed
//! lines is not byte equality, coverage or a verdict on intended behavior.
use elfin_ir::{
    ContractVerdict, TestOutputSignal, ToolExecutionOutput, ToolResultDetails, UserContent,
};
use serde_json::json;

pub(crate) fn exit(out: &ToolExecutionOutput) -> Option<i32> {
    match ToolResultDetails::from_metadata(out.metadata.as_ref())? {
        ToolResultDetails::Shell {
            exit_code,
            timed_out: false,
            ..
        } => exit_code,
        _ => None,
    }
}

fn test_signal(out: &ToolExecutionOutput) -> Option<TestOutputSignal> {
    match ToolResultDetails::from_metadata(out.metadata.as_ref())? {
        ToolResultDetails::Shell { test_signal, .. } => test_signal,
        _ => None,
    }
}

fn complete(out: &ToolExecutionOutput) -> bool {
    matches!(
        ToolResultDetails::from_metadata(out.metadata.as_ref()),
        Some(ToolResultDetails::Shell {
            exit_code: Some(_),
            timed_out: false,
            truncated: false,
            ..
        })
    )
}

pub(crate) fn classify_verdict(
    baseline: &ToolExecutionOutput,
    current: &ToolExecutionOutput,
) -> ContractVerdict {
    if !complete(baseline) || !complete(current) {
        return ContractVerdict::Inconclusive;
    }
    let (Some(base_code), Some(work_code)) = (exit(baseline), exit(current)) else {
        return ContractVerdict::Inconclusive;
    };
    let (base_sig, work_sig) = (test_signal(baseline), test_signal(current));
    if matches!(base_sig, Some(TestOutputSignal::NoTests))
        || matches!(work_sig, Some(TestOutputSignal::NoTests))
    {
        return ContractVerdict::Inconclusive;
    }
    let base_failed = base_code != 0 || matches!(base_sig, Some(TestOutputSignal::FailureSummary));
    let work_failed = work_code != 0 || matches!(work_sig, Some(TestOutputSignal::FailureSummary));
    match (base_failed, work_failed) {
        (true, false) => ContractVerdict::DiscriminatingPass,
        (false, false) => ContractVerdict::ContractPreserved,
        (false, true) => ContractVerdict::Regression,
        (true, true) => ContractVerdict::BothFailed,
    }
}

fn verdict_label(verdict: ContractVerdict) -> &'static str {
    match verdict {
        ContractVerdict::DiscriminatingPass => {
            "verdict=discriminating_pass (baseline failed, working tree passed)"
        }
        ContractVerdict::ContractPreserved => {
            "verdict=contract_preserved (both passed; confirms no regression on this scope, does not discriminate new behavior)"
        }
        ContractVerdict::Regression => {
            "verdict=regression (baseline passed, working tree failed)"
        }
        ContractVerdict::BothFailed => "verdict=both_failed",
        ContractVerdict::Inconclusive => "verdict=inconclusive",
    }
}

fn display(out: &ToolExecutionOutput) -> Option<&str> {
    match out.content.first()? {
        UserContent::Text { text } => Some(text),
        _ => None,
    }
}

fn difference(before: &str, after: &str) -> Option<String> {
    let mut a = before.lines();
    let mut b = after.lines();
    // The exit codes are already reported independently.
    if before.starts_with("exit_code: ") && after.starts_with("exit_code: ") {
        a.next();
        b.next();
    }
    loop {
        let (left, right) = (a.next(), b.next());
        if left.is_none() && right.is_none() {
            return None;
        }
        if left != right {
            let excerpt = |line: Option<&str>| {
                line.unwrap_or("<end>")
                    .chars()
                    .take(240)
                    .collect::<String>()
            };
            return Some(format!(
                "baseline {:?}, working tree {:?}",
                excerpt(left),
                excerpt(right)
            ));
        }
    }
}

pub(crate) fn attach(
    hash: &str,
    baseline: &ToolExecutionOutput,
    current: &mut ToolExecutionOutput,
) {
    if baseline.content.len() > 1 {
        current
            .content
            .extend(baseline.content.iter().skip(1).cloned());
    }
    let summary = |out: &ToolExecutionOutput| {
        display(out).and_then(crate::shell::diagnostics::summary_excerpt)
    };
    let (before_summary, after_summary) = (summary(baseline), summary(current));
    let base_code = exit(baseline);
    let current_code = exit(current);
    let verdict = classify_verdict(baseline, current);
    let (same, detail) = match (display(baseline), display(current), current_code) {
        (Some(before), Some(after), Some(_)) if complete(baseline) && complete(current) => {
            match difference(before, after) {
                Some(diff) => (Some(false), format!("first differing display line: {diff}")),
                None if base_code != current_code => (Some(false), "different exit codes".into()),
                None => (Some(true), "same displayed lines".into()),
            }
        }
        _ => (None, "comparison incomplete or clipped".into()),
    };
    current.metadata.get_or_insert_with(|| json!({}))["comparison"] = json!({
        "commit":hash,"baseline_exit":base_code,"working_exit":current_code,"same_display":same,
        "verdict":verdict,
        "baseline_summary":before_summary,"working_summary":after_summary
    });
    if let Some(UserContent::Text { text }) = current.content.first_mut() {
        let base = base_code.map_or_else(|| "unknown".to_owned(), |c| c.to_string());
        let summaries = match (before_summary, after_summary) {
            (None, None) => String::new(),
            (a, b) => format!(
                " Observed summary lines: baseline {:?}, working tree {:?}.",
                a.as_deref().unwrap_or("<unavailable>"),
                b.as_deref().unwrap_or("<unavailable>")
            ),
        };
        let note = format!(
            "[comparison with {hash}, baseline exit {base}, {}, {detail}.{summaries} Working tree result follows.]\n",
            verdict_label(verdict)
        );
        text.insert_str(0, &note);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(text: &str, code: i32) -> ToolExecutionOutput {
        ToolExecutionOutput::ok_text(text).with_details(&ToolResultDetails::Shell {
            exit_code: Some(code),
            timed_out: false,
            timeout_ms: None,
            duration_ms: 1,
            cwd: None,
            shell_program: None,
            truncated: false,
            test_signal: None,
        })
    }

    #[test]
    fn comparisons_never_promote_clipping_or_missing_exit_to_equivalence() {
        let text = "[... 10 bytes omitted (total 100 bytes) ...]";
        let mut literal = result(text, 0);
        attach("base", &result(text, 0), &mut literal);
        assert_eq!(
            literal.metadata.unwrap()["comparison"]["same_display"],
            true
        );
        let mut out = result(text, 0);
        out.metadata.as_mut().unwrap()["truncated"] = json!(true);
        attach("base", &result(text, 0), &mut out);
        assert_eq!(
            out.metadata.unwrap()["comparison"]["same_display"],
            serde_json::Value::Null
        );
        let mut out = ToolExecutionOutput::err_text("not executed");
        attach("base", &result("ok", 0), &mut out);
        assert!(out.is_error);
        assert_eq!(
            out.metadata.unwrap()["comparison"]["same_display"],
            serde_json::Value::Null
        );
    }

    #[test]
    fn test_summaries_survive_incidental_path_differences() {
        let before = result("temp/a/example.py\n2 failed, 11 passed in 2s", 1);
        let mut after = result("checkout/example.py\n1 failed, 12 passed in 1s", 1);
        attach("base", &before, &mut after);
        let text = display(&after).unwrap();
        assert!(text.contains("2 failed") && text.contains("1 failed"));
        assert_eq!(
            after.metadata.unwrap()["comparison"]["working_summary"],
            "1 failed, 12 passed in 1s"
        );
    }

    #[test]
    fn exit_differences_and_empty_lines_are_observable() {
        let mut out = result("exit_code: 0", 0);
        attach("base", &result("exit_code: 1", 1), &mut out);
        assert_eq!(out.metadata.unwrap()["comparison"]["same_display"], false);
        assert!(difference("a\nb", "a\nb\n\n").is_some());
        assert!(difference("a\nb", "a\nc")
            .unwrap()
            .contains("baseline \"b\""));
    }

    #[test]
    fn comparison_emits_structured_contract_verdicts_across_all_classes() {
        let with_signal =
            |text: &str, code: i32, sig: Option<elfin_ir::TestOutputSignal>| ToolExecutionOutput {
                content: vec![UserContent::text(text)],
                context_blocks: Vec::new(),
                is_error: code != 0,
                metadata: serde_json::to_value(ToolResultDetails::Shell {
                    exit_code: Some(code),
                    timed_out: false,
                    timeout_ms: None,
                    duration_ms: 1,
                    cwd: None,
                    shell_program: Some("direct".into()),
                    truncated: false,
                    test_signal: sig,
                })
                .ok(),
            };

        // 1. Discriminating counter-example (Kitty/Bandit class): baseline fails -> working passes.
        let base_fail = with_signal(
            "1 failed in 0.1s",
            1,
            Some(elfin_ir::TestOutputSignal::FailureSummary),
        );
        let mut work_pass = with_signal(
            "1 passed in 0.1s",
            0,
            Some(elfin_ir::TestOutputSignal::TestsReported),
        );
        attach("base", &base_fail, &mut work_pass);
        assert_eq!(
            work_pass.metadata.as_ref().unwrap()["comparison"]["verdict"],
            "discriminating_pass"
        );
        assert!(display(&work_pass)
            .unwrap()
            .contains("verdict=discriminating_pass"));

        // 2. Contract preserved (non-discriminating): both baseline and working pass cleanly.
        let base_ok = with_signal(
            "5 passed in 0.2s",
            0,
            Some(elfin_ir::TestOutputSignal::TestsReported),
        );
        let mut work_ok = with_signal(
            "5 passed in 0.2s",
            0,
            Some(elfin_ir::TestOutputSignal::TestsReported),
        );
        attach("base", &base_ok, &mut work_ok);
        assert_eq!(
            work_ok.metadata.as_ref().unwrap()["comparison"]["verdict"],
            "contract_preserved"
        );

        // 3. Baseline contract regression (Vulture/Bandit class): baseline passed -> working failed.
        let mut work_reg = with_signal(
            "1 failed, 4 passed in 0.2s",
            1,
            Some(elfin_ir::TestOutputSignal::FailureSummary),
        );
        attach("base", &base_ok, &mut work_reg);
        assert_eq!(
            work_reg.metadata.as_ref().unwrap()["comparison"]["verdict"],
            "regression"
        );

        // 4. Exit 0 with FailureSummary on candidate must NEVER pass -> Regression!
        let mut work_false_zero = with_signal(
            "1 failed in 0.1s",
            0,
            Some(elfin_ir::TestOutputSignal::FailureSummary),
        );
        attach("base", &base_ok, &mut work_false_zero);
        assert_eq!(
            work_false_zero.metadata.as_ref().unwrap()["comparison"]["verdict"],
            "regression"
        );

        // 5. Both failed -> both_failed.
        let mut work_still_fail = with_signal(
            "1 failed in 0.1s",
            1,
            Some(elfin_ir::TestOutputSignal::FailureSummary),
        );
        attach("base", &base_fail, &mut work_still_fail);
        assert_eq!(
            work_still_fail.metadata.as_ref().unwrap()["comparison"]["verdict"],
            "both_failed"
        );

        // 6. Empty (`NoTests`) or truncated must be `inconclusive` (fail-closed).
        let mut work_empty = with_signal(
            "0 passed, 1 skipped in 0.1s",
            0,
            Some(elfin_ir::TestOutputSignal::NoTests),
        );
        attach("base", &base_fail, &mut work_empty);
        assert_eq!(
            work_empty.metadata.as_ref().unwrap()["comparison"]["verdict"],
            "inconclusive"
        );
    }
}
