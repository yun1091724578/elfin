//! Interpret recorded evidence without influencing engine execution or acceptance.
use super::types::compact_excerpt;
use elfin_engine::{
    AssistantMessage, BudgetExceededReason, ContentBlock, RunResult, RunStatus, UserContent,
};

pub(crate) fn shell_request(args: &serde_json::Value) -> Option<(String, bool)> {
    let command = args.get("command")?.as_str()?;
    let mut display = command.to_owned();
    if let Some(argv) = args.get("argv").and_then(|v| v.as_array()) {
        for arg in argv {
            display.push(' ');
            display.push_str(arg.as_str()?);
        }
    }
    let lower = display.to_ascii_lowercase();
    let words: Vec<_> = lower.split_whitespace().collect();
    let test = words
        .iter()
        .any(|w| matches!(w.rsplit(['/', '\\']).next(), Some("pytest" | "pytest.exe")))
        || words.windows(2).any(|w| w == ["cargo", "test"]);
    Some((display, test))
}

pub(crate) fn format_run_status(res: &RunResult) -> String {
    match res.status {
        RunStatus::Completed => "completed".to_string(),
        RunStatus::Cancelled => "cancelled".to_string(),
        RunStatus::Failed => "failed".to_string(),
        RunStatus::BudgetExceeded => match res.budget_reason {
            Some(BudgetExceededReason::MaxTurns) => "budget_exceeded:max_turns".to_string(),
            Some(BudgetExceededReason::MaxToolCalls) => {
                "budget_exceeded:max_tool_calls".to_string()
            }
            Some(BudgetExceededReason::WallTime) => "budget_exceeded:wall_time".to_string(),
            Some(BudgetExceededReason::MaxCostUsd) => "budget_exceeded:max_cost_usd".to_string(),
            None => "budget_exceeded".to_string(),
        },
    }
}

pub(crate) fn extract_tool_result_excerpt(content: &[UserContent], max_chars: usize) -> String {
    let mut combined = String::new();
    for part in content {
        if let UserContent::Text { text } = part {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                if !combined.is_empty() {
                    combined.push(' ');
                }
                combined.push_str(trimmed);
            }
        }
    }
    compact_excerpt(&combined, max_chars)
}

pub(crate) fn extract_final_excerpt(
    msg: Option<&AssistantMessage>,
    max_chars: usize,
) -> Option<String> {
    let msg = msg?;
    let mut combined = String::new();
    for block in &msg.content {
        if let ContentBlock::Text { text, .. } = block {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                if !combined.is_empty() {
                    combined.push(' ');
                }
                combined.push_str(trimmed);
            }
        }
    }
    let compact = compact_excerpt(&combined, max_chars);
    if compact.is_empty() {
        None
    } else {
        Some(compact)
    }
}

pub(crate) fn classify_swe_failure(
    resolved: bool,
    run_status: &str,
    patch_bytes: usize,
    f2p_passed: usize,
    p2p_regressed: bool,
    has_error: bool,
) -> &'static str {
    if resolved {
        "resolved"
    } else if has_error {
        "runtime_error"
    } else if run_status == "budget_exceeded:max_turns" {
        "budget_exhausted_turns"
    } else if run_status == "budget_exceeded:max_tool_calls" {
        "budget_exhausted_tool_calls"
    } else if run_status == "budget_exceeded:wall_time" {
        "budget_exhausted_wall_time"
    } else if patch_bytes == 0 {
        "empty_patch"
    } else if p2p_regressed {
        "p2p_regression"
    } else if f2p_passed > 0 {
        "partial_f2p"
    } else {
        "zero_f2p"
    }
}

#[test]
fn command_requests_cover_direct_argv_and_shell_forms() {
    use serde_json::json;
    assert!(
        shell_request(&json!({"command":"python", "argv":["-m", "pytest"]}))
            .unwrap()
            .1
    );
    assert!(
        shell_request(&json!({"command":"cargo test -q"}))
            .unwrap()
            .1
    );
    assert!(
        !shell_request(&json!({"command":"cat pytest.ini"}))
            .unwrap()
            .1
    );
}

/// Observe before patch extraction adds intent-to-add entries. Do not infer
/// repository state from an agent message or a successful command alone.
pub(super) fn delivery_snapshot(
    workspace: &std::path::Path,
    base: &str,
) -> Option<super::types::DeliverySnapshot> {
    let git = |args: &[&str]| {
        let mut cmd = std::process::Command::new("git");
        cmd.current_dir(workspace).args(args);
        let result = crate::proc_exec::run_command_with_timeout(
            &mut cmd,
            std::time::Duration::from_secs(15),
            "git delivery snapshot",
        )
        .ok()?;
        if !result.status.success() {
            return None;
        }
        String::from_utf8(result.stdout).ok()
    };
    let head = git(&["rev-parse", "--verify", "HEAD"])?.trim().to_owned();
    let branch = git(&["branch", "--show-current"])?.trim().to_owned();
    let clean = git(&["status", "--porcelain", "--untracked-files=normal"])?.is_empty();
    Some(super::types::DeliverySnapshot {
        head_changed: head != base,
        head,
        branch: (!branch.is_empty()).then_some(branch),
        clean,
    })
}
