//! Edits expire test evidence. Only a new Git state warrants another delivery action.
//! This never grants permission, suppresses execution or certifies correctness.
use crate::ownership;
use corin::core::sync::Mutex;
use elfin_ir::{
    CheckObservation as C, ContractVerdict, DeliverySnapshot, TestOutputSignal as T,
    ToolExecutionOutput, ToolResultDetails, UserContent,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Normalize tool-owned facts once, before streaming and non-streaming paths
/// diverge. Successful transport alone never constitutes verification.
pub(crate) fn classify(out: &ToolExecutionOutput) -> Option<elfin_ir::CheckObservation> {
    let metadata = out.metadata.as_ref()?;
    if metadata.get("baseline_commit").is_some() {
        return Some(C::Baseline);
    }
    match metadata.get("kind")?.as_str()? {
        "shell" | "background_process" => {}
        _ => return None,
    }
    match ToolResultDetails::from_metadata(Some(metadata))? {
        ToolResultDetails::Shell {
            exit_code,
            timed_out,
            truncated,
            test_signal,
            shell_program,
            ..
        } => Some(match test_signal {
            Some(T::FailureSummary) => C::Failed,
            _ if timed_out || truncated || exit_code.is_none() => C::Incomplete,
            Some(T::NoTests) => C::Empty,
            _ if out.is_error || exit_code != Some(0) => C::Failed,
            Some(T::TestsReported) if shell_program.as_deref() == Some("direct") => C::Reported,
            Some(T::TestsReported) => C::Incomplete,
            None => C::Unverified,
        }),
        ToolResultDetails::BackgroundProcess {
            running,
            killed,
            has_more_output,
            disk_cap_exceeded,
            exit_code,
            ..
        } => Some(if running {
            C::Pending
        } else if killed || disk_cap_exceeded || has_more_output || exit_code.is_none() {
            C::Incomplete
        } else if out.is_error || exit_code != Some(0) {
            C::Failed
        } else {
            C::Unverified
        }),
        _ => None,
    }
}

/// Each invocation identifies its own check. Never persist arguments, stdin or
/// environment values in diagnostics. A collision cannot authorize an action.
pub(crate) fn scope_key(args: &Value) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut key = std::collections::hash_map::DefaultHasher::new();
    for field in ["command", "argv", "cwd", "env", "stdin"] {
        args.get(field).hash(&mut key);
    }
    key.finish()
}

const MAX_RUNS: usize = 1024;
const MAX_SCOPES: usize = 128;

#[derive(Default)]
pub(crate) struct CheckHistory(Mutex<BTreeMap<(String, String), Observation>>);

#[derive(Default)]
struct Observation {
    revision: u64,
    fresh: bool,
    unresolved: BTreeSet<u64>,
    pending: BTreeSet<String>,
    overflow: bool,
    checks_changed: bool,
    edited_check_files: BTreeSet<String>,
    discriminating_revision: Option<u64>,
    contract_preserved_revision: Option<u64>,
    regression_revision: Option<u64>,
    delivery: Option<DeliverySnapshot>,
}

// A path clue can request independent evidence but never veto a legitimate
// change. No repository-specific conventions or test language are required.
fn likely_check(path: &str) -> bool {
    path.split(['/', '\\', '.', '-', '_']).any(|part| {
        ["test", "tests", "spec", "specs", "snapshots", "fixtures"]
            .iter()
            .any(|word| part.eq_ignore_ascii_case(word))
    })
}

fn changed_check_paths(details: &ToolResultDetails) -> Vec<String> {
    use ToolResultDetails::*;
    match details {
        EditFile { path, .. } | WriteFile { path, .. } | DeleteFile { path, .. } => {
            if likely_check(path) {
                vec![path.clone()]
            } else {
                Vec::new()
            }
        }
        ApplyPatch { affected_paths, .. } => affected_paths
            .iter()
            .filter(|p| likely_check(p))
            .cloned()
            .collect(),
        _ => Vec::new(),
    }
}

fn comparison_verdict(out: &ToolExecutionOutput) -> Option<ContractVerdict> {
    let verdict = out.metadata.as_ref()?.get("comparison")?.get("verdict")?;
    serde_json::from_value(verdict.clone()).ok()
}

fn note(out: &mut ToolExecutionOutput, text: &str) {
    if let Some(UserContent::Text { text: body }) = out.content.first_mut() {
        body.insert_str(0, text);
    }
}

// A test summary never establishes coverage or ownership of pending files.
fn delivery_action(state: &DeliverySnapshot) -> Option<&'static str> {
    if state.clean && state.head_changed {
        return None;
    }
    Some(if state.head_changed {
        "[Changes remain after HEAD moved. Compare them with the requested scope and verify any later edits before reporting delivery.]\n"
    } else {
        "[Requested commit pending. Confirm the requested diff before committing scoped changes. Preserve user edits and do not create an empty commit.]\n"
    })
}

impl CheckHistory {
    pub(crate) fn release_session(&self, id: &str) {
        self.0
            .lock()
            .retain(|(owner, _), _| !ownership::belongs_to(owner, id));
    }

    pub(crate) fn observe(
        &self,
        owner: String,
        run: String,
        scope: u64,
        out: &mut ToolExecutionOutput,
    ) {
        let Some(metadata) = out.metadata.as_ref() else {
            return;
        };
        if metadata.get("baseline_commit").is_some() {
            return;
        }
        let key = (owner, run);
        if metadata["kind"] == "patch_recovery"
            && metadata["unresolved"]
                .as_array()
                .is_some_and(|v| !v.is_empty())
        {
            self.0.lock().remove(&key);
            return;
        }
        let Some(details) = ToolResultDetails::from_metadata(Some(metadata)) else {
            return;
        };
        use ToolResultDetails::*;
        let editing = matches!(
            details,
            EditFile { .. } | WriteFile { .. } | DeleteFile { .. } | ApplyPatch { .. }
        );
        if editing && out.is_error
            || !editing && !matches!(details, Shell { .. } | BackgroundProcess { .. })
        {
            return;
        }
        let observed = out.check_observation().or_else(|| classify(out));
        let mut seen = self.0.lock();
        if seen.len() >= MAX_RUNS && !seen.contains_key(&key) {
            seen.pop_first();
        }
        let state = seen.entry(key).or_default();
        if editing {
            state.revision = state.revision.saturating_add(1);
            if std::mem::take(&mut state.fresh) {
                note(out, "[workspace changed after test output. Earlier results predate this edit. Recheck affected behavior before reporting it as verified.]\n");
            }
            let check_paths = changed_check_paths(&details);
            if !check_paths.is_empty() {
                let first_time = !state.checks_changed;
                state.checks_changed = true;
                for path in check_paths {
                    if state.edited_check_files.len() < MAX_SCOPES {
                        state.edited_check_files.insert(path);
                    } else {
                        state.overflow = true;
                    }
                }
                if first_time {
                    note(out, "[Verification files changed. Preserve the original contract or explain the change. Check the public behavior independently of edited expectations.]\n");
                }
            }
        } else if let BackgroundProcess {
            proc_id,
            running,
            has_more_output,
            ..
        } = &details
        {
            state.fresh = false;
            if *running || *has_more_output {
                if state.pending.len() < MAX_SCOPES {
                    state.pending.insert(proc_id.clone());
                } else {
                    state.overflow = true;
                }
            } else {
                state.pending.remove(proc_id);
            }
        } else if let Shell { test_signal, .. } = details {
            let verdict = comparison_verdict(out);
            match verdict {
                Some(ContractVerdict::DiscriminatingPass) => {
                    state.discriminating_revision = Some(state.revision);
                }
                Some(ContractVerdict::ContractPreserved) => {
                    state.contract_preserved_revision = Some(state.revision);
                }
                Some(ContractVerdict::Regression) => {
                    state.regression_revision = Some(state.revision);
                    note(out, "[Baseline contract regression detected: this probe passed on the baseline commit and failed in the working tree. Restore compatibility or explain the contract change before reporting completion.]\n");
                }
                _ => {}
            }
            if test_signal.is_some() {
                state.fresh = true;
                if observed == Some(C::Reported) {
                    state.unresolved.remove(&scope);
                } else if state.unresolved.len() < MAX_SCOPES {
                    state.unresolved.insert(scope);
                } else {
                    state.overflow = true;
                }
            } else if std::mem::take(&mut state.fresh) {
                note(out, "[Command effects unknown. Earlier test output only applies to the state checked. Recheck if this command changed it.]\n");
            }
            if observed == Some(C::Incomplete) && test_signal.is_some() {
                note(out,"[Incomplete evidence. Use a direct, complete check before relying on this summary.]\n");
            }
            let has_unresolved =
                !state.unresolved.is_empty() || !state.pending.is_empty() || state.overflow;
            if observed == Some(C::Reported) && has_unresolved {
                out.set_check_observation(C::Partial);
                note(out, "[Other checks remain unresolved or running. Reconcile earlier failures and outstanding work before claiming completion.]\n");
            }
            if state.checks_changed
                && state.contract_preserved_revision != Some(state.revision)
                && ((observed == Some(C::Reported) && !has_unresolved)
                    || (observed == Some(C::Incomplete) && test_signal == Some(T::TestsReported)))
            {
                let edited_list = state
                    .edited_check_files
                    .iter()
                    .take(5)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                if edited_list.is_empty() {
                    note(out,"[Reported tests include only the executed scope. Edited checks alone cannot establish compatibility with previous behavior; run an unmodified baseline probe via compare_commit or baseline_commit.]\n");
                } else {
                    note(out, &format!(
                        "[Reported tests include only the executed scope. Edited verification files ({edited_list}) alone cannot establish compatibility with previous behavior; run an unmodified baseline probe via compare_commit or baseline_commit.]\n"
                    ));
                }
            }
            if observed == Some(C::Reported) {
                let delivery = out
                    .metadata
                    .as_ref()
                    .and_then(|m| m.get("delivery"))
                    .and_then(|v| serde_json::from_value(v.clone()).ok());
                if delivery.is_some() && state.delivery != delivery {
                    state.delivery = delivery;
                    if let Some(action) = state.delivery.as_ref().and_then(delivery_action) {
                        note(out, action);
                    }
                }
            }
        }
        if let Some(fields) = out.metadata.as_mut().and_then(Value::as_object_mut) {
            let edited_check_files: Vec<&str> = state
                .edited_check_files
                .iter()
                .map(String::as_str)
                .collect();
            fields.insert("evidence".into(), json!({
                "edit_revision": state.revision,
                "checks_changed": state.checks_changed,
                "edited_check_files": edited_check_files,
                "discriminating_checks_current": state.discriminating_revision == Some(state.revision),
                "contract_preserved_current": state.contract_preserved_revision == Some(state.revision),
                "regression_detected": state.regression_revision == Some(state.revision),
                "unresolved_scopes": state.unresolved.len(),
                "pending_processes": state.pending.len(),
                "tracking_incomplete": state.overflow,
            }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elfin_ir::TestOutputSignal;
    #[test]
    fn delivery_actions_follow_changes_without_treating_a_clean_tree_as_success() {
        let mut state = DeliverySnapshot {
            head: "a".repeat(40),
            branch: Some("topic".into()),
            head_changed: false,
            clean: true,
        };
        assert!(delivery_action(&state).unwrap().contains("pending"));
        state.clean = false;
        assert!(delivery_action(&state).unwrap().contains("pending"));
        state.head_changed = true;
        assert!(delivery_action(&state).unwrap().contains("HEAD moved"));
        state.clean = true;
        assert!(delivery_action(&state).is_none());
    }

    #[test]
    fn only_first_edit_in_same_scope_consumes_observation() {
        let state = CheckHistory::default();
        let check = |run: &str| {
            state.observe(
                ownership::key("s", Some(1)),
                run.into(),
                0,
                &mut ToolExecutionOutput::ok_text("result").with_details(
                    &ToolResultDetails::Shell {
                        exit_code: Some(0),
                        timed_out: false,
                        timeout_ms: None,
                        duration_ms: 1,
                        cwd: None,
                        shell_program: None,
                        truncated: false,
                        test_signal: Some(TestOutputSignal::TestsReported),
                    },
                ),
            )
        };
        let edit = |instance: u64, bad: bool| {
            let mut out = ToolExecutionOutput::ok_text("edited").with_details(
                &ToolResultDetails::DeleteFile {
                    path: "x".into(),
                    deleted_symlink: false,
                },
            );
            out.is_error = bad;
            state.observe(ownership::key("s", Some(instance)), "r".into(), 0, &mut out);
            matches!(&out.content[0],UserContent::Text{text} if text.contains("predate"))
        };
        check("r");
        assert!(!edit(2, false));
        assert!(!edit(1, true));
        assert!(edit(1, false));
        assert!(!edit(1, false));
        check("old");
        assert!(!edit(1, false));
        check("r");
        state.release_session("s");
        assert!(!edit(1, false));
    }

    #[test]
    fn check_history_tracks_edited_test_files_contract_verdicts_and_expires_on_new_edits() {
        let state = CheckHistory::default();
        let owner = ownership::key("s-vulture", Some(1));

        // 1. Edit existing test file (Vulture class).
        let mut edit_test =
            ToolExecutionOutput::ok_text("edited").with_details(&ToolResultDetails::EditFile {
                path: "tests/test_config.py".into(),
                hunks_applied: 1,
                created: false,
                overwrote: false,
                old_lines: 10,
                new_lines: 10,
                diff_lines: vec![],
            });
        state.observe(owner.clone(), "r1".into(), 0, &mut edit_test);
        let ev1 = &edit_test.metadata.as_ref().unwrap()["evidence"];
        assert_eq!(ev1["checks_changed"], true);
        assert_eq!(ev1["edited_check_files"], json!(["tests/test_config.py"]));
        assert_eq!(ev1["discriminating_checks_current"], false);
        assert_eq!(ev1["contract_preserved_current"], false);

        // 2. Self-test passes without baseline comparison -> warns about edited test file.
        let mut self_pass = ToolExecutionOutput::ok_text("1 passed in 0.1s").with_details(
            &ToolResultDetails::Shell {
                exit_code: Some(0),
                timed_out: false,
                timeout_ms: None,
                duration_ms: 10,
                cwd: None,
                shell_program: Some("direct".into()),
                truncated: false,
                test_signal: Some(TestOutputSignal::TestsReported),
            },
        );
        state.observe(owner.clone(), "r1".into(), 11, &mut self_pass);
        let body = match &self_pass.content[0] {
            UserContent::Text { text } => text.as_str(),
            _ => "",
        };
        assert!(
            body.contains("tests/test_config.py") && body.contains("compare_commit"),
            "must name edited check file and note missing baseline comparison: {body}"
        );

        // 3. Run discriminating compare_commit -> updates discriminating_checks_current=true.
        let mut disc = ToolExecutionOutput::ok_text("1 passed in 0.1s").with_details(
            &ToolResultDetails::Shell {
                exit_code: Some(0),
                timed_out: false,
                timeout_ms: None,
                duration_ms: 10,
                cwd: None,
                shell_program: Some("direct".into()),
                truncated: false,
                test_signal: Some(TestOutputSignal::TestsReported),
            },
        );
        disc.metadata.as_mut().unwrap()["comparison"] = json!({
            "commit": "a".repeat(40),
            "baseline_exit": 1,
            "working_exit": 0,
            "verdict": "discriminating_pass"
        });
        state.observe(owner.clone(), "r1".into(), 12, &mut disc);
        assert_eq!(
            disc.metadata.as_ref().unwrap()["evidence"]["discriminating_checks_current"],
            true
        );

        // 4. Subsequent code edit increments revision and expires discriminating verdict!
        let mut edit_src =
            ToolExecutionOutput::ok_text("edited").with_details(&ToolResultDetails::EditFile {
                path: "vulture/core.py".into(),
                hunks_applied: 1,
                created: false,
                overwrote: false,
                old_lines: 20,
                new_lines: 22,
                diff_lines: vec![],
            });
        state.observe(owner.clone(), "r1".into(), 0, &mut edit_src);
        assert_eq!(
            edit_src.metadata.as_ref().unwrap()["evidence"]["discriminating_checks_current"],
            false
        );

        // 5. Baseline regression verdict sets regression_detected=true and emits regression note.
        let mut reg = ToolExecutionOutput::err_text("1 failed in 0.1s").with_details(
            &ToolResultDetails::Shell {
                exit_code: Some(1),
                timed_out: false,
                timeout_ms: None,
                duration_ms: 10,
                cwd: None,
                shell_program: Some("direct".into()),
                truncated: false,
                test_signal: Some(TestOutputSignal::FailureSummary),
            },
        );
        reg.metadata.as_mut().unwrap()["comparison"] = json!({
            "commit": "a".repeat(40),
            "baseline_exit": 0,
            "working_exit": 1,
            "verdict": "regression"
        });
        state.observe(owner, "r1".into(), 13, &mut reg);
        assert_eq!(
            reg.metadata.as_ref().unwrap()["evidence"]["regression_detected"],
            true
        );
        let reg_body = match &reg.content[0] {
            UserContent::Text { text } => text.as_str(),
            _ => "",
        };
        assert!(
            reg_body.contains("Baseline contract regression"),
            "{reg_body}"
        );
    }

    #[test]
    fn shell_mode_passing_tests_still_warn_on_edited_check_files() {
        use elfin_ir::TestOutputSignal;
        let state = CheckHistory::default();
        let owner = ownership::key("s-shell", Some(1));

        let mut edit =
            ToolExecutionOutput::ok_text("edited").with_details(&ToolResultDetails::EditFile {
                path: "tests/test_config.py".into(),
                hunks_applied: 1,
                created: false,
                overwrote: false,
                old_lines: 10,
                new_lines: 12,
                diff_lines: vec![],
            });
        state.observe(owner.clone(), "r1".into(), 0, &mut edit);

        let mut shell_pass = ToolExecutionOutput::ok_text("42 passed in 0.3s").with_details(
            &ToolResultDetails::Shell {
                exit_code: Some(0),
                timed_out: false,
                timeout_ms: None,
                duration_ms: 30,
                cwd: None,
                shell_program: Some("cmd".into()),
                truncated: false,
                test_signal: Some(TestOutputSignal::TestsReported),
            },
        );
        state.observe(owner, "r1".into(), 1, &mut shell_pass);
        let body = match &shell_pass.content[0] {
            UserContent::Text { text } => text.as_str(),
            _ => "",
        };
        assert!(
            body.contains("tests/test_config.py") && body.contains("compare_commit"),
            "shell-mode passing test run must warn about edited verification files: {body}"
        );
    }
}
