//! Edits expire test evidence. Only a new Git state warrants another delivery action.
//! This never grants permission, suppresses execution or certifies correctness.
use crate::ownership;
use corin::core::sync::Mutex;
use elfin_ir::{CheckObservation as C, TestOutputSignal as T};
use elfin_ir::{DeliverySnapshot, ToolExecutionOutput, ToolResultDetails, UserContent};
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

fn changed_checks(details: &ToolResultDetails) -> bool {
    use ToolResultDetails::*;
    match details {
        EditFile { path, .. } | WriteFile { path, .. } | DeleteFile { path, .. } => {
            likely_check(path)
        }
        ApplyPatch { affected_paths, .. } => affected_paths.iter().any(|p| likely_check(p)),
        _ => false,
    }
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
            if !state.checks_changed && changed_checks(&details) {
                state.checks_changed = true;
                note(out, "[Verification files changed. Preserve the original contract or explain the change. Check the public behavior independently of edited expectations.]\n");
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
            if observed == Some(C::Reported) {
                if !state.unresolved.is_empty() || !state.pending.is_empty() || state.overflow {
                    out.set_check_observation(C::Partial);
                    note(out, "[Other checks remain unresolved or running. Reconcile earlier failures and outstanding work before claiming completion.]\n");
                } else if state.checks_changed {
                    note(out,"[Reported tests include only the executed scope. Edited checks alone cannot establish compatibility with previous behavior.]\n");
                }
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
            fields.insert("evidence".into(), json!({
                "edit_revision": state.revision, "checks_changed":state.checks_changed,
                "unresolved_scopes":state.unresolved.len(), "pending_processes":state.pending.len(),
                "tracking_incomplete":state.overflow,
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
}
