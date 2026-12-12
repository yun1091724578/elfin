//! Compare bounded, rendered tool observations. Equality of the displayed
//! lines is not byte equality, coverage or a verdict on intended behavior.
use elfin_ir::{ToolExecutionOutput, ToolResultDetails, UserContent};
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
            "[comparison with {hash}, baseline exit {base}, {detail}.{summaries} Working tree result follows.]\n"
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
}
