//! Present observed scope separately from the assistant's answer and run exit.
//! No extra tool invocation, side effects, or synthetic conversation turns.
use elfin_ir::{CheckObservation as C, DeliverySnapshot, ToolResultMessage};
use serde_json::Value;

#[derive(Default)]
pub(crate) struct RunEvidence {
    pub(crate) commit_expected: bool,
    edited: bool,
    last: Option<C>,
    snapshot: Option<DeliverySnapshot>,
    checks_changed: bool,
    discriminating_current: bool,
    contract_preserved_current: bool,
    regression_detected: bool,
    pending: bool,
}

impl RunEvidence {
    pub(crate) fn observe(&mut self, result: &ToolResultMessage, metadata: Option<&Value>) {
        if result.check == Some(C::Baseline) {
            return;
        }
        let data = metadata.unwrap_or(&Value::Null);
        let evidence = &data["evidence"];
        if result.check.is_none() && !evidence.is_object() {
            if result.is_error {
                // An interrupted operation can leave unknown effects.
                self.snapshot = None;
                self.last = Some(C::Incomplete);
            }
            return;
        }
        self.edited |= evidence["edit_revision"].as_u64().unwrap_or(0) > 0;
        self.checks_changed |= evidence["checks_changed"] == true;
        self.discriminating_current = evidence["discriminating_checks_current"] == true;
        self.contract_preserved_current = evidence["contract_preserved_current"] == true;
        self.regression_detected = evidence["regression_detected"] == true;
        self.pending = evidence["pending_processes"].as_u64().unwrap_or(0) > 0
            || evidence["unresolved_scopes"].as_u64().unwrap_or(0) > 0
            || evidence["tracking_incomplete"] == true;
        self.last = result.check;
        self.commit_expected |= data.get("delivery").is_some();
        self.snapshot = serde_json::from_value(data["delivery"].clone()).ok();
    }

    pub(crate) fn summary(&self) -> Option<String> {
        if !self.edited
            && !self.commit_expected
            && !self.pending
            && !self.regression_detected
            && !self.discriminating_current
            && !matches!(
                self.last,
                Some(C::Partial | C::Pending | C::Empty | C::Failed)
            )
        {
            return None;
        }
        let mut notes = Vec::new();
        if self.pending || matches!(self.last, Some(C::Partial | C::Pending)) {
            notes.push("unresolved or pending checks");
        } else {
            notes.push(match self.last {
                Some(C::Reported) => "tests reported for the observed scope only",
                Some(C::Failed) => "last execution failed",
                Some(C::Empty) => "no tests observed",
                _ => "no current direct test evidence",
            });
        }
        if self.regression_detected {
            notes.push("baseline contract regression observed");
        } else if self.discriminating_current {
            notes.push("discriminating baseline comparison passed");
        }
        if self.checks_changed {
            if self.contract_preserved_current {
                notes.push("verification files changed (baseline contract compared)");
            } else {
                notes.push("verification files changed without baseline comparison");
            }
        }
        if self.commit_expected {
            notes.push(match &self.snapshot {
                None => "final Git state unconfirmed",
                Some(d) if !d.head_changed => "requested commit not observed",
                Some(d) if !d.clean => "changes remain outside HEAD",
                Some(d) if d.branch.is_none() => "detached HEAD",
                Some(_) => "HEAD moved, attached branch, observed tree clean",
            });
        }
        Some(format!("evidence | {}", notes.join(" | ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn final_state_reflects_changes_after_check_and_ignores_disposable_baseline() {
        let mut state = RunEvidence::default();
        assert!(state.summary().is_none());
        state.commit_expected = true;
        assert!(state.summary().unwrap().contains("unconfirmed"));
        let mut result = ToolResultMessage::new("1", "example", vec![], false, 1);
        result.check = Some(C::Reported);
        let data = json!({"delivery":{"head":"f","branch":"topic","head_changed":true,"clean":true},
                          "evidence":{"edit_revision":1}});
        state.observe(&result, Some(&data));
        let summary = state.summary().unwrap();
        assert!(summary.contains("observed tree clean") && summary.contains("observed scope"));
        result.check = Some(C::Baseline);
        state.observe(&result, None);
        assert_eq!(state.summary().unwrap(), summary);
        result.check = None;
        state.observe(&result, Some(&json!({"evidence":{"edit_revision":2}})));
        let summary = state.summary().unwrap();
        assert!(summary.contains("unconfirmed") && summary.contains("no current"));
    }

    #[test]
    fn evidence_summary_surfaces_discriminating_verdict_regression_and_uncompared_test_edits() {
        let mut state = RunEvidence::default();
        let mut res = ToolResultMessage::new("1", "shell", vec![], false, 1);
        res.check = Some(C::Reported);
        state.observe(
            &res,
            Some(&json!({
                "evidence": {
                    "edit_revision": 1,
                    "checks_changed": true,
                    "discriminating_checks_current": false,
                    "contract_preserved_current": false,
                    "regression_detected": false
                }
            })),
        );
        let s1 = state.summary().unwrap();
        assert!(
            s1.contains("without baseline comparison"),
            "must flag edited verification files without baseline comparison: {s1}"
        );

        state.observe(
            &res,
            Some(&json!({
                "evidence": {
                    "edit_revision": 1,
                    "checks_changed": true,
                    "discriminating_checks_current": true,
                    "contract_preserved_current": true,
                    "regression_detected": false
                }
            })),
        );
        let s2 = state.summary().unwrap();
        assert!(
            s2.contains("discriminating baseline comparison passed"),
            "{s2}"
        );
        assert!(!s2.contains("without baseline comparison"), "{s2}");

        res.check = Some(C::Failed);
        state.observe(
            &res,
            Some(&json!({
                "evidence": {
                    "edit_revision": 1,
                    "checks_changed": true,
                    "discriminating_checks_current": false,
                    "contract_preserved_current": false,
                    "regression_detected": true
                }
            })),
        );
        let s3 = state.summary().unwrap();
        assert!(s3.contains("baseline contract regression"), "{s3}");
    }
}
