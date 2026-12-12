//! Strongly-typed structured tool result metadata (`ToolResultDetails`).
//!
//! Built-in tools attach [`ToolResultDetails`] to [`crate::ToolExecutionOutput::metadata`] using
//! internally tagged JSON (`"kind": "..."`), preserving all flat top-level fields on the wire
//! while allowing frontends (CLI/TUI, Web UI, IDE plugins, eval harnesses) to render rich diffs,
//! search summaries, and command statuses without regex-parsing human prose.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Git observation relative to a caller-selected revision. Not a verdict on
/// the requested changes, test coverage or ownership of pending files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliverySnapshot {
    pub head: String,
    pub branch: Option<String>,
    pub head_changed: bool,
    pub clean: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// A diagnostic in captured text, independent of process status. Absence
/// never certifies success. Multiple suites can share an output stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestOutputSignal {
    FailureSummary,
    NoTests,
    /// A runner reported some passing tests. Coverage and other stages are unknown.
    TestsReported,
}

/// Strongly-typed metadata payload carried inside `ToolExecutionOutput::metadata` and
/// `AgentEvent::ToolCallFinished::metadata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolResultDetails {
    /// No mutation attempted. The model must receive the attached context first.
    ContextRequired,
    /// The batch was rejected before any call was scheduled.
    BudgetRejected,
    ReadFile {
        path: String,
        offset: usize,
        lines_returned: usize,
        #[serde(default)]
        total_lines: Option<usize>,
        #[serde(default)]
        truncated: bool,
        #[serde(default)]
        outline: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        streamed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_bytes: Option<u64>,
    },
    ListDir {
        path: String,
        entries_returned: usize,
        #[serde(default)]
        truncated: bool,
    },
    SearchFiles {
        path: String,
        hits: usize,
        #[serde(default)]
        truncated: bool,
    },
    EditFile {
        path: String,
        hunks_applied: usize,
        #[serde(default)]
        created: bool,
        #[serde(default)]
        overwrote: bool,
        #[serde(default)]
        old_lines: usize,
        #[serde(default)]
        new_lines: usize,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        diff_lines: Vec<String>,
    },
    WriteFile {
        path: String,
        #[serde(default)]
        created: bool,
        bytes: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lines: Option<usize>,
    },
    DeleteFile {
        path: String,
        #[serde(default)]
        deleted_symlink: bool,
    },
    ApplyPatch {
        #[serde(default)]
        files_added: usize,
        #[serde(default)]
        files_updated: usize,
        #[serde(default)]
        files_deleted: usize,
        #[serde(default)]
        total_hunks: usize,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        affected_paths: Vec<String>,
    },
    Shell {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default)]
        timed_out: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        #[serde(default)]
        duration_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shell_program: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        test_signal: Option<TestOutputSignal>,
        /// At least one output stream was clipped or could not be read completely.
        #[serde(default)]
        truncated: bool,
    },
    BackgroundProcess {
        proc_id: String,
        #[serde(default)]
        running: bool,
        #[serde(default)]
        killed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        was_running: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shell_program: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stdout_bytes: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stderr_bytes: Option<usize>,
        #[serde(default, skip_serializing_if = "is_false")]
        has_more_output: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        disk_cap_exceeded: bool,
    },
    ReadArtifact {
        artifact_id: String,
        found: bool,
        #[serde(default)]
        offset_bytes: usize,
        #[serde(default)]
        total_bytes: usize,
        #[serde(default)]
        truncated: bool,
    },
}

impl ToolResultDetails {
    /// Serialize into a JSON `Value` suitable for `ToolExecutionOutput::metadata`.
    pub fn to_value(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    /// Decode a recognized [`ToolResultDetails`] from an optional JSON metadata object.
    ///
    /// Returns `None` if `metadata` is absent or belongs to an unrecognized/custom tool schema.
    pub fn from_metadata(metadata: Option<&Value>) -> Option<Self> {
        let value = metadata?;
        serde_json::from_value(value.clone()).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_preserves_flat_fields_and_kind_tag() {
        let details = ToolResultDetails::EditFile {
            path: "src/lib.rs".to_string(),
            hunks_applied: 2,
            created: false,
            overwrote: false,
            old_lines: 10,
            new_lines: 12,
            diff_lines: vec!["-old".to_string(), "+new".to_string()],
        };
        let val = details.to_value();
        assert_eq!(val["kind"], "edit_file");
        assert_eq!(val["path"], "src/lib.rs");
        assert_eq!(val["hunks_applied"], 2);
        assert_eq!(ToolResultDetails::from_metadata(Some(&val)), Some(details));
        assert_eq!(
            ToolResultDetails::from_metadata(Some(&serde_json::json!({"custom": 1}))),
            None
        );
    }
}
