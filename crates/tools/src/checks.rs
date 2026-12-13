//! Edits expire test evidence. Only a new Git state warrants another delivery action.
//! This never grants permission, suppresses execution or certifies correctness.
use crate::ownership;
use corin::core::sync::Mutex;
use elfin_ir::{DeliverySnapshot, ToolExecutionOutput, ToolResultDetails, UserContent};
use std::collections::BTreeMap;

#[derive(Default)]
pub(crate) struct CheckHistory(Mutex<BTreeMap<String, Observation>>);

struct Observation {
    run: String,
    fresh: bool,
    delivery: Option<DeliverySnapshot>,
}

// A test summary never establishes coverage or ownership of pending files.
fn delivery_action(state: &DeliverySnapshot) -> Option<&'static str> {
    if state.clean {
        return None;
    }
    Some(if state.head_changed {
        "[Changes remain after HEAD moved. Compare them with the requested scope and verify any later edits before reporting delivery.]\n"
    } else {
        "[Requested commit pending. If required behavior is verified, review the diff and commit only your scoped changes before optional exploration. Preserve user edits.]\n"
    })
}

impl CheckHistory {
    pub(crate) fn release_session(&self, id: &str) {
        self.0
            .lock()
            .retain(|owner, _| !ownership::belongs_to(owner, id));
    }

    pub(crate) fn observe(&self, owner: String, run: String, out: &mut ToolExecutionOutput) {
        if out
            .metadata
            .as_ref()
            .is_some_and(|m| m.get("baseline_commit").is_some())
        {
            return;
        }
        if out.metadata.as_ref().is_some_and(|m| {
            m["kind"] == "patch_recovery"
                && m["unresolved"].as_array().is_some_and(|v| !v.is_empty())
        }) {
            self.0.lock().remove(&owner);
            return;
        }
        use ToolResultDetails::*;
        match ToolResultDetails::from_metadata(out.metadata.as_ref()) {
            Some(Shell {
                test_signal: Some(signal),
                timed_out: false,
                ..
            }) => {
                let mut seen = self.0.lock();
                if seen.len() >= 1024 && !seen.contains_key(&owner) {
                    seen.pop_first();
                }
                let delivery = out
                    .metadata
                    .as_ref()
                    .and_then(|m| m.get("delivery"))
                    .filter(|d| {
                        d.is_object()
                            && !out.is_error
                            && signal == elfin_ir::TestOutputSignal::TestsReported
                    })
                    .and_then(|v| serde_json::from_value(v.clone()).ok());
                let entry = seen.entry(owner).or_insert_with(|| Observation {
                    run: run.clone(),
                    fresh: false,
                    delivery: None,
                });
                if entry.run != run {
                    entry.run = run;
                    entry.delivery = None;
                }
                entry.fresh = true;
                if delivery.is_some() && entry.delivery != delivery {
                    entry.delivery = delivery;
                    if let (Some(action), Some(UserContent::Text { text })) = (
                        entry.delivery.as_ref().and_then(delivery_action),
                        out.content.first_mut(),
                    ) {
                        text.insert_str(0, action);
                    }
                }
            }
            Some(EditFile { .. } | WriteFile { .. } | DeleteFile { .. } | ApplyPatch { .. })
                if !out.is_error =>
            {
                let expired = self
                    .0
                    .lock()
                    .get_mut(&owner)
                    .is_some_and(|prev| prev.run == run && std::mem::take(&mut prev.fresh));
                if expired {
                    if let Some(UserContent::Text { text }) = out.content.first_mut() {
                        text.insert_str(0,"[workspace changed after test output. Earlier results predate this edit. Recheck affected behavior before reporting it as verified.]\n");
                    }
                }
            }
            _ => {}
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
        assert!(delivery_action(&state).is_none());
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
            state.observe(ownership::key("s", Some(instance)), "r".into(), &mut out);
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
