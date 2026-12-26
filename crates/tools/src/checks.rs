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

pub(crate) fn historical_poll(out: &ToolExecutionOutput) -> bool {
    out.metadata
        .as_ref()
        .is_some_and(|m| m["historical_poll"] == true)
}

/// Normalize tool-owned facts once, before streaming and non-streaming paths
/// diverge. Successful transport alone never constitutes verification.
pub(crate) fn classify(out: &ToolExecutionOutput) -> Option<elfin_ir::CheckObservation> {
    if historical_poll(out) {
        return None;
    }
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
            truncated,
            disk_cap_exceeded,
            exit_code,
            test_signal,
            shell_program,
            ..
        } => Some(if running {
            C::Pending
        } else {
            match test_signal {
                Some(T::FailureSummary) => C::Failed,
                _ if killed
                    || disk_cap_exceeded
                    || has_more_output
                    || truncated
                    || exit_code.is_none() =>
                {
                    C::Incomplete
                }
                Some(T::NoTests) => C::Empty,
                _ if out.is_error || exit_code != Some(0) => C::Failed,
                Some(T::TestsReported) if shell_program.as_deref() == Some("direct") => C::Reported,
                Some(T::TestsReported) => C::Incomplete,
                None => C::Unverified,
            }
        }),
        _ => None,
    }
}

/// Each invocation identifies its own check. Never persist arguments, stdin or
/// environment values in diagnostics. A collision cannot authorize an action.
pub(crate) fn scope_key(args: &Value) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut key = std::collections::hash_map::DefaultHasher::new();
    if let Some(tokens) = simple_command(args) {
        ("simple", tokens).hash(&mut key);
    } else {
        ("raw", args.get("command"), args.get("argv")).hash(&mut key);
    }
    args.get("cwd")
        .filter(|v| !matches!(v.as_str(), Some("" | "." | "./")) && !v.is_null())
        .hash(&mut key);
    args.get("env")
        .filter(|v| !v.is_null() && !v.as_object().is_some_and(|m| m.is_empty()))
        .hash(&mut key);
    args.get("stdin").filter(|v| !v.is_null()).hash(&mut key);
    key.finish()
}

fn simple_command(args: &Value) -> Option<Vec<String>> {
    let (command, argv) = crate::shell::command::normalize_shell_command_and_argv(
        "shell",
        serde_json::from_value(args["command"].clone()).ok()?,
        serde_json::from_value(args["argv"].clone()).ok()?,
    )
    .ok()?;
    let safe = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-./:+,@".contains(&b))
    };
    let tokens = if let Some(argv) = argv {
        std::iter::once(command).chain(argv).collect::<Vec<_>>()
    } else {
        command
            .split([' ', '\t'])
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    };
    (!tokens.is_empty() && tokens.iter().all(|s| safe(s))).then_some(tokens)
}

#[test]
fn check_scope_normalizes_only_simple_invocations() {
    for command in [
        "cargo test",
        "cargo test -- --nocapture",
        "python -m pytest",
    ] {
        let tokens: Vec<_> = command.split_whitespace().collect();
        let key = scope_key(&json!({"command":command}));
        assert_eq!(
            key,
            scope_key(&json!({"command":tokens[0],"argv":tokens[1..],"cwd":"./","env":{}}))
        );
        assert_eq!(key, scope_key(&json!({"argv":tokens,"cwd":"."})));
    }
    for command in [
        "cargo test a",
        "Cargo test b",
        "cargo test | b",
        "cargo test 'b'",
        "cargo test \"b\"",
    ] {
        assert_ne!(
            scope_key(&json!({"command":command})),
            scope_key(&json!({"command":"cargo test b"}))
        );
    }
    for arg in ["|", "'b'", "$b", "b*", "--x=b"] {
        assert_ne!(
            scope_key(&json!({"command":format!("cargo test {arg}")})),
            scope_key(&json!({"command":"cargo","argv":["test",arg]}))
        );
    }
    assert_ne!(
        scope_key(&json!({"command":"cargo test"})),
        scope_key(&json!({"command":"cargo test","stdin":""}))
    );
}

const MAX_RUNS: usize = 1024;
const MAX_SCOPES: usize = 128;

#[derive(Default)]
pub(crate) struct CheckHistory(Mutex<BTreeMap<(String, String), Observation>>);

#[derive(Clone, Copy)]
struct PendingProc {
    scope: u64,
    started_revision: u64,
}

#[derive(Default)]
struct Observation {
    revision: u64,
    fresh: bool,
    unresolved: BTreeSet<u64>,
    pending: BTreeSet<String>,
    /// Maps each active `proc_id` back to its originating `shell`/`proc_start` `scope_key` and
    /// workspace `revision` so settling via `proc_poll` reconciles `unresolved` accurately and
    /// never marks pre-edit background test results as fresh after subsequent edits.
    pending_procs: BTreeMap<String, PendingProc>,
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

fn apply_completed_test_evidence_guards(
    state: &mut Observation,
    scope: u64,
    observed: Option<C>,
    test_signal: Option<T>,
    out: &mut ToolExecutionOutput,
) {
    if test_signal.is_some() {
        state.fresh = true;
        if observed == Some(C::Reported) {
            state.unresolved.remove(&scope);
        } else if state.unresolved.len() < MAX_SCOPES {
            state.unresolved.insert(scope);
        } else {
            state.overflow = true;
        }
    }
    if observed == Some(C::Incomplete) && test_signal.is_some() {
        note(
            out,
            "[Incomplete evidence. Use a direct, complete check before relying on this summary.]\n",
        );
    }
    let has_unresolved =
        !state.unresolved.is_empty() || !state.pending.is_empty() || state.overflow;
    if observed == Some(C::Reported) && has_unresolved {
        out.set_check_observation(C::Partial);
        note(
            out,
            "[Other checks remain unresolved or running. Reconcile earlier failures and outstanding work before claiming completion.]\n",
        );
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
            note(
                out,
                "[Reported tests include only the executed scope. Edited checks alone cannot establish compatibility with previous behavior; run an unmodified baseline probe via compare_commit or baseline_commit.]\n",
            );
        } else {
            note(
                out,
                &format!(
                    "[Reported tests include only the executed scope. Edited verification files ({edited_list}) alone cannot establish compatibility with previous behavior; run an unmodified baseline probe via compare_commit or baseline_commit.]\n"
                ),
            );
        }
    }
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
        if historical_poll(out) {
            return;
        }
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
            killed,
            has_more_output,
            disk_cap_exceeded,
            test_signal,
            ..
        } = &details
        {
            let still_pending = *running || (*has_more_output && !*killed && !*disk_cap_exceeded);
            if still_pending {
                state.fresh = false;
                if state.pending.contains(proc_id) {
                    state
                        .pending_procs
                        .entry(proc_id.clone())
                        .or_insert(PendingProc {
                            scope,
                            started_revision: state.revision,
                        });
                } else if state.pending.len() < MAX_SCOPES {
                    state.pending.insert(proc_id.clone());
                    state
                        .pending_procs
                        .entry(proc_id.clone())
                        .or_insert(PendingProc {
                            scope,
                            started_revision: state.revision,
                        });
                } else {
                    state.overflow = true;
                }
            } else {
                state.pending.remove(proc_id);
                let pending_meta = state.pending_procs.remove(proc_id);
                let effective_scope = pending_meta.map_or(scope, |p| p.scope);
                let started_revision = pending_meta.map_or(state.revision, |p| p.started_revision);
                if started_revision < state.revision {
                    state.fresh = false;
                    if test_signal.is_some() {
                        note(
                            out,
                            "[workspace changed while this background command was running. These results predate the latest edit. Recheck affected behavior before reporting it as verified.]\n",
                        );
                    }
                } else if test_signal.is_some() {
                    apply_completed_test_evidence_guards(
                        state,
                        effective_scope,
                        observed,
                        *test_signal,
                        out,
                    );
                } else {
                    state.fresh = false;
                }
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
            if test_signal.is_none() && std::mem::take(&mut state.fresh) {
                note(out, "[Command effects unknown. Earlier test output only applies to the state checked. Recheck if this command changed it.]\n");
            }
            apply_completed_test_evidence_guards(state, scope, observed, test_signal, out);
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

    #[test]
    fn background_direct_tests_enforce_partial_checks_changed_and_scope_reconciliation() {
        use elfin_ir::TestOutputSignal;
        let state = CheckHistory::default();
        let owner = ownership::key("s-bg-checks", Some(1));
        let test_scope = scope_key(&json!({"command": "pytest", "argv": ["tests/test_a.py"]}));
        let other_scope = scope_key(&json!({"command": "pytest", "argv": ["tests/test_b.py"]}));

        // 1. Edit verification file and record an unrelated failing foreground check.
        let mut edit =
            ToolExecutionOutput::ok_text("edited").with_details(&ToolResultDetails::EditFile {
                path: "tests/test_a.py".into(),
                hunks_applied: 1,
                created: false,
                overwrote: false,
                old_lines: 5,
                new_lines: 6,
                diff_lines: vec![],
            });
        state.observe(owner.clone(), "r1".into(), 0, &mut edit);

        let mut fail_other =
            ToolExecutionOutput::err_text("1 failed").with_details(&ToolResultDetails::Shell {
                exit_code: Some(1),
                timed_out: false,
                timeout_ms: None,
                duration_ms: 10,
                cwd: None,
                shell_program: Some("direct".into()),
                truncated: false,
                test_signal: Some(TestOutputSignal::FailureSummary),
            });
        fail_other.set_check_observation(C::Failed);
        state.observe(owner.clone(), "r1".into(), other_scope, &mut fail_other);

        // 2. Foreground test_a fails once, then is re-run and auto-promoted to background `proc_1`.
        let mut fail_a =
            ToolExecutionOutput::err_text("1 failed").with_details(&ToolResultDetails::Shell {
                exit_code: Some(1),
                timed_out: false,
                timeout_ms: None,
                duration_ms: 10,
                cwd: None,
                shell_program: Some("direct".into()),
                truncated: false,
                test_signal: Some(TestOutputSignal::FailureSummary),
            });
        fail_a.set_check_observation(C::Failed);
        state.observe(owner.clone(), "r1".into(), test_scope, &mut fail_a);

        let mut promoted = ToolExecutionOutput::ok_text("moved to background as proc_1")
            .with_details(&ToolResultDetails::BackgroundProcess {
                proc_id: "proc_1".into(),
                running: true,
                killed: false,
                was_running: None,
                exit_code: None,
                duration_ms: Some(100),
                cwd: None,
                shell_program: Some("direct".into()),
                command_preview: Some("pytest".into()),
                stdout_bytes: Some(0),
                stderr_bytes: Some(0),
                has_more_output: false,
                truncated: false,
                disk_cap_exceeded: false,
                test_signal: None,
                promoted_from_shell: true,
            });
        promoted.set_check_observation(C::Pending);
        state.observe(owner.clone(), "r1".into(), test_scope, &mut promoted);

        // 3. `proc_1` finishes cleanly via `proc_poll` (empty command/argv scope_key):
        //    - must reconcile `test_scope` out of `unresolved` (leaving only `other_scope`);
        //    - must STILL downgrade to `CheckObservation::Partial` because `other_scope` is unresolved!
        let poll_empty_scope = scope_key(&json!({"proc_id": "proc_1", "wait_for_exit": true}));
        let mut bg_pass_a = ToolExecutionOutput::ok_text("3 passed in 0.2s").with_details(
            &ToolResultDetails::BackgroundProcess {
                proc_id: "proc_1".into(),
                running: false,
                killed: false,
                was_running: Some(true),
                exit_code: Some(0),
                duration_ms: Some(200),
                cwd: None,
                shell_program: Some("direct".into()),
                command_preview: Some("pytest".into()),
                stdout_bytes: Some(16),
                stderr_bytes: Some(0),
                has_more_output: false,
                truncated: false,
                disk_cap_exceeded: false,
                test_signal: Some(TestOutputSignal::TestsReported),
                promoted_from_shell: false,
            },
        );
        bg_pass_a.set_check_observation(C::Reported);
        state.observe(owner.clone(), "r1".into(), poll_empty_scope, &mut bg_pass_a);
        assert_eq!(
            bg_pass_a.check_observation(),
            Some(C::Partial),
            "background direct pass must downgrade to Partial while another check remains unresolved"
        );
        assert_eq!(
            bg_pass_a.metadata.as_ref().unwrap()["evidence"]["unresolved_scopes"],
            1,
            "proc_poll must clear the originating test_scope from unresolved (only other_scope left)"
        );

        // 4. Now resolve `other_scope` via background `proc_2` -> must emit `checks_changed` notice!
        let mut start_b = ToolExecutionOutput::ok_text("started proc_2").with_details(
            &ToolResultDetails::BackgroundProcess {
                proc_id: "proc_2".into(),
                running: true,
                killed: false,
                was_running: None,
                exit_code: None,
                duration_ms: None,
                cwd: None,
                shell_program: Some("direct".into()),
                command_preview: Some("pytest".into()),
                stdout_bytes: None,
                stderr_bytes: None,
                has_more_output: false,
                truncated: false,
                disk_cap_exceeded: false,
                test_signal: None,
                promoted_from_shell: false,
            },
        );
        start_b.set_check_observation(C::Pending);
        state.observe(owner.clone(), "r1".into(), other_scope, &mut start_b);

        let mut bg_pass_b = ToolExecutionOutput::ok_text("2 passed in 0.1s").with_details(
            &ToolResultDetails::BackgroundProcess {
                proc_id: "proc_2".into(),
                running: false,
                killed: false,
                was_running: Some(true),
                exit_code: Some(0),
                duration_ms: Some(100),
                cwd: None,
                shell_program: Some("direct".into()),
                command_preview: Some("pytest".into()),
                stdout_bytes: Some(16),
                stderr_bytes: Some(0),
                has_more_output: false,
                truncated: false,
                disk_cap_exceeded: false,
                test_signal: Some(TestOutputSignal::TestsReported),
                promoted_from_shell: false,
            },
        );
        bg_pass_b.set_check_observation(C::Reported);
        state.observe(owner, "r1".into(), poll_empty_scope, &mut bg_pass_b);
        assert_eq!(bg_pass_b.check_observation(), Some(C::Reported));
        assert_eq!(
            bg_pass_b.metadata.as_ref().unwrap()["evidence"]["unresolved_scopes"],
            0
        );
        let body = match &bg_pass_b.content[0] {
            UserContent::Text { text } => text.as_str(),
            _ => "",
        };
        assert!(
            body.contains("tests/test_a.py") && body.contains("compare_commit"),
            "background direct pass after editing check files must still warn about baseline probe: {body}"
        );
    }

    #[test]
    fn truncated_exit_drain_killed_proc_and_pre_edit_bg_test_never_poison_check_history() {
        let state = CheckHistory::default();
        let owner = "session:s-bg-edge".to_string();
        let scope_a = scope_key(&json!({"command": "pytest", "argv": ["tests/a.py"]}));
        let scope_b = scope_key(&json!({"command": "pytest", "argv": ["tests/b.py"]}));
        let poll_scope = scope_key(&json!({"proc_id": "proc_1", "wait_for_exit": true}));

        let mk_bg = |proc_id: &str,
                     running: bool,
                     killed: bool,
                     exit_code: Option<i32>,
                     has_more_output: bool,
                     truncated: bool,
                     test_signal: Option<TestOutputSignal>| {
            ToolExecutionOutput::ok_text("bg output").with_details(
                &ToolResultDetails::BackgroundProcess {
                    proc_id: proc_id.into(),
                    running,
                    killed,
                    was_running: Some(!running),
                    exit_code,
                    duration_ms: Some(100),
                    cwd: None,
                    shell_program: Some("direct".into()),
                    command_preview: Some("pytest".into()),
                    stdout_bytes: Some(1024),
                    stderr_bytes: Some(0),
                    has_more_output,
                    truncated,
                    disk_cap_exceeded: false,
                    test_signal,
                    promoted_from_shell: false,
                },
            )
        };

        // 1. Start `proc_1`, then finish via bounded exit drain (`running=false`, `has_more_output=false`,
        //    `truncated=true`): must classify as Incomplete AND clear `proc_1` from `pending`.
        let mut start_1 = mk_bg("proc_1", true, false, None, false, false, None);
        state.observe(owner.clone(), "r1".into(), scope_a, &mut start_1);
        // A historical replay must never settle the live process or turn
        // earlier failed evidence into a reported success.
        let key = (owner.clone(), "r1".to_string());
        state
            .0
            .lock()
            .get_mut(&key)
            .unwrap()
            .unresolved
            .insert(scope_a);
        let mut history = mk_bg(
            "proc_1",
            false,
            false,
            Some(0),
            false,
            false,
            Some(TestOutputSignal::TestsReported),
        );
        history.metadata.as_mut().unwrap()["historical_poll"] = json!(true);
        assert_eq!(classify(&history), None);
        state.observe(owner.clone(), "r1".into(), poll_scope, &mut history);
        {
            let seen = state.0.lock();
            let obs = &seen[&key];
            assert!(obs.pending.contains("proc_1") && obs.pending_procs.contains_key("proc_1"));
            assert!(obs.unresolved.contains(&scope_a) && !obs.fresh);
            assert!(history.metadata.as_ref().unwrap().get("evidence").is_none());
        }
        let mut trunc_exit_1 = mk_bg(
            "proc_1",
            false,
            false,
            Some(0),
            false,
            true,
            Some(TestOutputSignal::TestsReported),
        );
        assert_eq!(classify(&trunc_exit_1), Some(C::Incomplete));
        state.observe(owner.clone(), "r1".into(), poll_scope, &mut trunc_exit_1);
        assert_eq!(
            trunc_exit_1.metadata.as_ref().unwrap()["evidence"]["pending_processes"],
            0,
            "bounded truncated exit drain must remove proc_1 from pending"
        );

        // 2. Start `proc_2` and kill it with truncated final drain (`killed=true`, `truncated=true`,
        //    `has_more_output=false`): must NEVER leave `proc_2` wedged in `pending`.
        let mut start_2 = mk_bg("proc_2", true, false, None, false, false, None);
        state.observe(owner.clone(), "r1".into(), scope_b, &mut start_2);
        let mut kill_2 = mk_bg("proc_2", false, true, None, false, true, None);
        state.observe(owner.clone(), "r1".into(), poll_scope, &mut kill_2);
        assert_eq!(
            kill_2.metadata.as_ref().unwrap()["evidence"]["pending_processes"],
            0,
            "proc_kill with truncated output must clear proc_2 from pending"
        );

        // 3. Re-polling an already-pending process at `MAX_SCOPES` must not trip `overflow`.
        for idx in 0..MAX_SCOPES {
            let mut p = mk_bg(&format!("cap_{idx}"), true, false, None, false, false, None);
            state.observe(owner.clone(), "r2".into(), scope_a, &mut p);
        }
        let mut repoll = mk_bg("cap_0", true, false, None, false, false, None);
        state.observe(owner.clone(), "r2".into(), poll_scope, &mut repoll);
        assert_eq!(
            repoll.metadata.as_ref().unwrap()["evidence"]["tracking_incomplete"],
            false,
            "re-polling an already-pending proc_id at MAX_SCOPES must not trip overflow"
        );

        // 4. Pre-edit promoted background test (`proc_3` started before an edit) exiting AFTER
        //    an edit must NOT mark `fresh = true` or resolve `unresolved`, and must warn stale.
        let mut fail_a =
            ToolExecutionOutput::err_text("1 failed").with_details(&ToolResultDetails::Shell {
                exit_code: Some(1),
                timed_out: false,
                timeout_ms: None,
                duration_ms: 10,
                cwd: None,
                shell_program: Some("direct".into()),
                truncated: false,
                test_signal: Some(TestOutputSignal::FailureSummary),
            });
        state.observe(owner.clone(), "r3".into(), scope_a, &mut fail_a);
        let mut start_3 = mk_bg("proc_3", true, false, None, false, false, None);
        state.observe(owner.clone(), "r3".into(), scope_a, &mut start_3);
        let mut edit_src = ToolExecutionOutput::ok_text("edited src/lib.rs").with_details(
            &ToolResultDetails::EditFile {
                path: "src/lib.rs".into(),
                hunks_applied: 1,
                created: false,
                overwrote: false,
                old_lines: 10,
                new_lines: 11,
                diff_lines: vec![],
            },
        );
        state.observe(owner.clone(), "r3".into(), 0, &mut edit_src);
        let mut stale_pass = mk_bg(
            "proc_3",
            false,
            false,
            Some(0),
            false,
            false,
            Some(TestOutputSignal::TestsReported),
        );
        state.observe(owner, "r3".into(), poll_scope, &mut stale_pass);
        assert_eq!(
            stale_pass.metadata.as_ref().unwrap()["evidence"]["unresolved_scopes"],
            1,
            "pre-edit background test exiting after an edit must not clear unresolved scope"
        );
        let stale_body = match &stale_pass.content[0] {
            UserContent::Text { text } => text.as_str(),
            _ => "",
        };
        assert!(
            stale_body.contains("predate the latest edit"),
            "stale pre-edit background test must warn caller: {stale_body}"
        );
    }
}
