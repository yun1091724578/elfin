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
        self.notes(false)
    }
    pub(crate) fn localized_summary(&self) -> Option<String> {
        self.notes(true)
    }
    fn notes(&self, localized: bool) -> Option<String> {
        let label = |en: &'static str, zh: &'static str| {
            if localized {
                crate::ui_text::tr(en, zh)
            } else {
                en
            }
        };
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
            notes.push(label("unresolved or pending checks", "仍有检查待完成"));
        } else {
            notes.push(match self.last {
                Some(C::Reported) => label(
                    "tests reported for the observed scope only",
                    "已观察到测试通过，仅限当次范围",
                ),
                Some(C::Failed) => label("last execution failed", "上次执行失败"),
                Some(C::Empty) => label("no tests observed", "未发现测试"),
                _ => label(
                    "no current direct test evidence",
                    "未确认当前版本的测试结果",
                ),
            });
        }
        if self.regression_detected {
            notes.push(label(
                "baseline contract regression observed",
                "原有检查出现回归",
            ));
        } else if self.discriminating_current {
            notes.push(label(
                "discriminating baseline comparison passed",
                "基线对比通过",
            ));
        }
        if self.checks_changed {
            if self.contract_preserved_current {
                notes.push(label(
                    "verification files changed (baseline contract compared)",
                    "验证文件有修改，已比对基线",
                ));
            } else {
                notes.push(label(
                    "verification files changed without baseline comparison",
                    "验证文件有修改，未比对基线",
                ));
            }
        }
        if self.commit_expected {
            notes.push(match &self.snapshot {
                None => label("final Git state unconfirmed", "未确认最终 Git 状态"),
                Some(d) if !d.head_changed => {
                    label("requested commit not observed", "未观察到要求的提交")
                }
                Some(d) if !d.clean => label("changes remain outside HEAD", "仍有未提交改动"),
                Some(d) if d.branch.is_none() => label("detached HEAD", "HEAD 已分离"),
                Some(_) => label(
                    "HEAD moved, attached branch, observed tree clean",
                    "HEAD 已更新，分支工作区干净",
                ),
            });
        }
        let label_text = label("evidence | ", "验证  ");
        let mut text = format!("{label_text}{}", notes.join(label(" | ", " · ")));
        if localized
            && crate::editor::display_width(&text)
                > crossterm::terminal::size()
                    .map_or(80, |(w, _)| usize::from(w))
                    .saturating_sub(3)
        {
            text = format!("{label_text}{}", notes.join("\n    · "));
        }
        Some(text)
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
