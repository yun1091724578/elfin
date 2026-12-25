//! Strongly-typed structured tool result metadata (`ToolResultDetails`).
//!
//! Built-in tools attach [`ToolResultDetails`] to [`crate::ToolExecutionOutput::metadata`] using
//! internally tagged JSON (`"kind": "..."`), preserving all flat top-level fields on the wire
//! while allowing frontends (CLI/TUI, Web UI, IDE plugins, eval harnesses) to render rich diffs,
//! search summaries, and command statuses without regex-parsing human prose.

use crate::error::ToolErrorKind;
use crate::file_reads::{FileReadFingerprint, FileReadReceipt};
use crate::sandbox_types::SandboxBlockInfo;
use crate::types::{CheckObservation, Message, UserContent};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum number of folded file-read fingerprints carried per mutating tool call scope.
pub const MAX_SCOPE_READ_FINGERPRINTS: usize = 512;
/// Maximum UTF-8 byte length accepted for any single persisted `FileReadFingerprint::path`.
pub const MAX_SCOPE_READ_PATH_BYTES: usize = 4096;
/// Maximum combined UTF-8 byte length across all projected `FileReadFingerprint::path` entries,
/// keeping mutating tool scopes strictly bounded well below T3 wire `max_frame_bytes`.
pub const MAX_SCOPE_READ_TOTAL_PATH_BYTES: usize = 64 * 1024;

/// Fingerprints of intact typed `context_blocks` present in the actual provider projection.
/// These identify observations, never capabilities or authorization.
///
/// Security invariant: [`ToolExecutionScope::projected`] inspects ONLY the typed
/// [`crate::types::ToolResultMessage::context_blocks`] field — NEVER untrusted `content` text —
/// so tool stdout, repository files, or MCP responses can never spoof guidance receipts or bypass
/// redaction, spill-to-disk, or output truncation budgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ToolExecutionScope {
    pub instance: Option<u64>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub visible: std::collections::BTreeSet<u64>,
    /// Persisted file-read fingerprints folded from trusted `ToolResultMessage::file_reads`
    /// receipts in session history, forwarded exclusively on built-in file mutation calls so
    /// cold `--resume` / `/fork` runs can verify disk freshness without a stateful hydration RPC.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_fingerprints: Vec<FileReadFingerprint>,
}

impl ToolExecutionScope {
    /// Split guidance text into small intact pages that fit minimum tool output budgets with room
    /// for status lines. Multi-page payloads bind every page to the source revision fingerprint so
    /// a changed file invalidates all prior receipts.
    pub fn pages(text: &str) -> Vec<String> {
        const PAGE: usize = 704;
        if text.len() <= PAGE {
            return vec![text.to_string()];
        }
        let revision = Self::fingerprint(text);
        let mut pages = Vec::new();
        let mut offset = 0;
        while offset < text.len() {
            let end = text.floor_char_boundary((offset + PAGE).min(text.len()));
            pages.push(format!(
                "[{revision:016x} bytes {offset}..{end}/{}]\n{}",
                text.len(),
                &text[offset..end]
            ));
            offset = end;
        }
        pages
    }

    pub fn fingerprint(text: &str) -> u64 {
        text.as_bytes()
            .iter()
            .fold(0xcbf29ce484222325u64, |acc, b| {
                (acc ^ u64::from(*b)).wrapping_mul(0x100000001b3)
            })
    }

    /// Project visible guidance-page fingerprints exclusively from typed
    /// [`crate::types::ToolResultMessage::context_blocks`]. Untrusted `content` blocks and `User`
    /// messages are ignored by construction.
    pub fn projected(instance: Option<u64>, messages: &[Message]) -> Self {
        let mut scope = Self {
            instance,
            ..Self::default()
        };
        for msg in messages.iter().rev() {
            if let Message::ToolResult(result) = msg {
                for block in &result.context_blocks {
                    scope.visible.insert(Self::fingerprint(block));
                    if scope.visible.len() >= 512 {
                        return scope;
                    }
                }
            }
        }
        scope
    }

    /// Fold typed control-plane [`FileReadReceipt`]s from authoritative session `messages` in
    /// chronological order and attach the latest surviving fingerprints (oldest -> newest, bounded
    /// by both [`MAX_SCOPE_READ_FINGERPRINTS`] and [`MAX_SCOPE_READ_TOTAL_PATH_BYTES`]).
    pub fn with_read_fingerprints(mut self, messages: &[Message]) -> Self {
        let mut seq: u64 = 0;
        let mut latest: std::collections::HashMap<String, (u64, FileReadFingerprint)> =
            std::collections::HashMap::new();
        for msg in messages {
            let Message::ToolResult(tr) = msg else {
                continue;
            };
            if tr.is_error || tr.file_reads.is_empty() {
                continue;
            }
            for receipt in &tr.file_reads {
                match receipt {
                    FileReadReceipt::Stamp(fp) => {
                        if fp.path.is_empty() || fp.path.len() > MAX_SCOPE_READ_PATH_BYTES {
                            continue;
                        }
                        seq = seq.wrapping_add(1);
                        latest.insert(fp.path.clone(), (seq, fp.clone()));
                    }
                    FileReadReceipt::Deleted { path } => {
                        latest.remove(path);
                    }
                }
            }
        }
        let mut ordered: Vec<(u64, FileReadFingerprint)> = latest.into_values().collect();
        ordered.sort_by_key(|(order, _)| *order);
        if ordered.len() > MAX_SCOPE_READ_FINGERPRINTS {
            let drop_n = ordered.len() - MAX_SCOPE_READ_FINGERPRINTS;
            ordered.drain(..drop_n);
        }
        let mut kept_rev = Vec::with_capacity(ordered.len());
        let mut total_path_bytes = 0usize;
        for (_, fp) in ordered.into_iter().rev() {
            let next_bytes = total_path_bytes.saturating_add(fp.path.len());
            if next_bytes > MAX_SCOPE_READ_TOTAL_PATH_BYTES {
                break;
            }
            total_path_bytes = next_bytes;
            kept_rev.push(fp);
        }
        kept_rev.reverse();
        self.read_fingerprints = kept_rev;
        self
    }
}

/// Response payload returned by `tools@1::execute`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolExecutionOutput {
    pub content: Vec<UserContent>,
    /// Trusted out-of-band context/guidance blocks (e.g. directory-scoped `AGENTS.md` pages).
    /// Always kept separate from untrusted `content` across redaction, spill-to-disk, truncation,
    /// and receipt projection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_blocks: Vec<String>,
    #[serde(default)]
    pub is_error: bool,
    /// Optional structured tool metadata (e.g. `exit_code`, `duration_ms`, `timed_out`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolOutputStreamKind {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolStreamFrame {
    Delta {
        stream: ToolOutputStreamKind,
        delta: String,
    },
    Final {
        output: ToolExecutionOutput,
    },
}

impl ToolExecutionOutput {
    pub fn check_observation(&self) -> Option<CheckObservation> {
        let value = self.metadata.as_ref()?.get("check_observation")?;
        serde_json::from_value(value.clone()).ok()
    }

    pub fn set_check_observation(&mut self, observation: CheckObservation) {
        if let Some(fields) = self.metadata.as_mut().and_then(Value::as_object_mut) {
            fields.insert("check_observation".into(), serde_json::json!(observation));
        }
    }

    pub fn skill_load_receipt(&self) -> Option<crate::skills::SkillLoadReceipt> {
        match ToolResultDetails::from_metadata(self.metadata.as_ref())? {
            ToolResultDetails::SkillLoaded {
                skill_id,
                name,
                scope,
                content_sha256,
                ..
            } => Some(crate::skills::SkillLoadReceipt {
                skill_id,
                name,
                scope,
                content_sha256,
            }),
            _ => None,
        }
    }

    pub fn sandbox_blocked(&self) -> Option<SandboxBlockInfo> {
        let value = self.metadata.as_ref()?.get("sandbox_blocked")?;
        serde_json::from_value(value.clone()).ok()
    }

    pub fn set_sandbox_blocked(&mut self, info: SandboxBlockInfo) {
        let serialized = serde_json::json!(info);
        match self.metadata.as_mut().and_then(Value::as_object_mut) {
            Some(fields) => {
                fields.insert("sandbox_blocked".into(), serialized);
            }
            None => {
                self.metadata = Some(serde_json::json!({ "sandbox_blocked": serialized }));
            }
        }
    }

    /// Attach internal control-plane file-read receipts onto `metadata` without expanding the
    /// user-facing [`ToolResultDetails`] enum.
    pub fn set_file_read_receipts(&mut self, receipts: Vec<FileReadReceipt>) {
        if receipts.is_empty() {
            return;
        }
        let serialized = serde_json::json!(receipts);
        match self.metadata.as_mut().and_then(Value::as_object_mut) {
            Some(fields) => {
                fields.insert("file_reads".into(), serialized);
            }
            None => {
                self.metadata = Some(serde_json::json!({ "file_reads": serialized }));
            }
        }
    }

    pub fn with_file_read_receipts(mut self, receipts: Vec<FileReadReceipt>) -> Self {
        self.set_file_read_receipts(receipts);
        self
    }

    /// Extract and strip internal `file_reads` receipts from `metadata` so internal content hashes
    /// are persisted onto [`crate::types::ToolResultMessage::file_reads`] without leaking into
    /// frontend `ToolCallFinished` or `--json` event streams.
    pub fn take_file_read_receipts(&mut self) -> Vec<FileReadReceipt> {
        let Some(fields) = self.metadata.as_mut().and_then(Value::as_object_mut) else {
            return Vec::new();
        };
        let Some(value) = fields.remove("file_reads") else {
            return Vec::new();
        };
        serde_json::from_value(value).unwrap_or_default()
    }

    pub fn new(content: Vec<UserContent>, is_error: bool) -> Self {
        Self {
            content,
            context_blocks: Vec::new(),
            is_error,
            metadata: None,
        }
    }

    pub fn ok_text(text: impl Into<String>) -> Self {
        Self::new(vec![UserContent::text(text)], false)
    }

    pub fn err_text(text: impl Into<String>) -> Self {
        Self::new(vec![UserContent::text(text)], true)
    }

    /// Construct a structured schema/argument validation failure output (`is_error = true`,
    /// `metadata = {"kind": "invalid_arguments"}`).
    pub fn invalid_args_text(text: impl Into<String>) -> Self {
        Self::err_text(text).with_details(&ToolResultDetails::InvalidArguments)
    }

    /// Structured error classification carried inside `metadata`, if any.
    pub fn error_kind(&self) -> Option<ToolErrorKind> {
        if !self.is_error {
            return None;
        }
        match ToolResultDetails::from_metadata(self.metadata.as_ref())? {
            ToolResultDetails::InvalidArguments => Some(ToolErrorKind::InvalidArguments),
            _ => None,
        }
    }

    pub fn with_metadata(mut self, metadata: Value) -> Self {
        self.metadata = Some(metadata);
        self
    }

    pub fn with_details(mut self, details: &ToolResultDetails) -> Self {
        self.metadata = serde_json::to_value(details).ok();
        self
    }

    pub fn with_context_blocks(mut self, blocks: Vec<String>) -> Self {
        self.context_blocks = blocks;
        self
    }

    pub fn push_context_block(&mut self, block: impl Into<String>) {
        self.context_blocks.push(block.into());
    }

    pub fn has_context_blocks(&self) -> bool {
        !self.context_blocks.is_empty()
    }

    /// Iterate over all text payloads (`content` text blocks followed by typed `context_blocks`).
    pub fn all_text_blocks(&self) -> impl Iterator<Item = &str> {
        self.content
            .iter()
            .filter_map(|c| match c {
                UserContent::Text { text } => Some(text.as_str()),
                UserContent::Image(_) => None,
            })
            .chain(self.context_blocks.iter().map(String::as_str))
    }
}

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

fn is_zero(v: &usize) -> bool {
    *v == 0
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

/// Structured behavioral outcome of comparing an unmodified baseline commit against the live
/// working tree using the same repeatable direct probe (`compare_commit`).
///
/// Strictly describes observed baseline-vs-candidate discrimination for that probe; never
/// certifies coverage or correctness beyond the executed scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContractVerdict {
    /// Baseline failed and working tree passed cleanly: probe discriminates new/fixed behavior.
    DiscriminatingPass,
    /// Both baseline and working tree passed cleanly: confirms existing contract preserved on this
    /// scope, without discriminating new behavior.
    ContractPreserved,
    /// Baseline passed and working tree failed: baseline contract regression detected.
    Regression,
    /// Both baseline and working tree failed.
    BothFailed,
    /// Clipped, timed out, empty (`NoTests`), or missing exit code.
    Inconclusive,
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
    /// Tool arguments failed JSON parsing, duplicate-key checking, or schema/shape validation.
    InvalidArguments,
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
        command_preview: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stdout_bytes: Option<usize>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stderr_bytes: Option<usize>,
        /// True ONLY when unread output bytes remain buffered and can be read via another
        /// `proc_poll` call (never true after a terminal `proc_kill` or one-shot bounded exit drain).
        #[serde(default, skip_serializing_if = "is_false")]
        has_more_output: bool,
        /// True when the returned output payload was head+tail clipped to fit `max_output_bytes`.
        #[serde(default, skip_serializing_if = "is_false")]
        truncated: bool,
        #[serde(default, skip_serializing_if = "is_false")]
        disk_cap_exceeded: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        test_signal: Option<TestOutputSignal>,
        #[serde(default, skip_serializing_if = "is_false")]
        promoted_from_shell: bool,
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
    WebSearch {
        provider: String,
        query: String,
        hits: usize,
        #[serde(default, skip_serializing_if = "is_zero")]
        filtered_out: usize,
        #[serde(default)]
        truncated: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        results: Vec<crate::web::WebSearchResultRef>,
    },
    WebFetch {
        url: String,
        final_url: String,
        status: u16,
        content_type: String,
        bytes: usize,
        #[serde(default)]
        truncated: bool,
        #[serde(default)]
        cache_hit: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        redirect_to: Option<String>,
    },
    SkillLoaded {
        skill_id: String,
        name: String,
        scope: crate::skills::SkillScope,
        content_sha256: String,
        body_bytes: usize,
        #[serde(default)]
        resource_count: usize,
        #[serde(default)]
        truncated: bool,
    },
    SkillResourceRead {
        skill_id: String,
        name: String,
        relative_path: String,
        bytes: usize,
        #[serde(default)]
        truncated: bool,
    },
    SkillSearch {
        query: String,
        hits: usize,
        total_available: usize,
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

    #[test]
    fn context_blocks_roundtrip_backward_compatibly_and_cannot_be_spoofed_via_content() {
        // Legacy wire payloads without `context_blocks` deserialize cleanly.
        let legacy_output: ToolExecutionOutput =
            serde_json::from_str(r#"{"content":[{"type":"text","text":"ok"}],"is_error":false}"#)
                .unwrap();
        assert!(legacy_output.context_blocks.is_empty());
        assert!(!legacy_output.has_context_blocks());
        let reencoded = serde_json::to_string(&legacy_output).unwrap();
        assert!(!reencoded.contains("context_blocks"), "{reencoded}");

        let legacy_msg: crate::types::ToolResultMessage = serde_json::from_str(
            r#"{"tool_call_id":"c1","tool_name":"read_file","content":[{"type":"text","text":"hi"}],"is_error":false,"timestamp":1}"#,
        )
        .unwrap();
        assert!(legacy_msg.context_blocks.is_empty());
        assert!(!legacy_msg.has_context_blocks());

        // Typed context_blocks serialize & project into ToolExecutionScope::visible;
        // untrusted content blocks (even with spoofed `[tool context] ` prefix) NEVER do.
        let pages = ToolExecutionScope::pages("[project guidance: AGENTS.md]\nUse elfin-ir.");
        assert_eq!(pages.len(), 1);
        let page = &pages[0];
        let digest = ToolExecutionScope::fingerprint(page);

        let spoofed_only = ToolExecutionScope::projected(
            Some(7),
            &[
                Message::user_text(page),
                Message::ToolResult(crate::types::ToolResultMessage::new(
                    "c1",
                    "read_file",
                    vec![
                        UserContent::text(page),
                        UserContent::text(format!("[tool context] {page}")),
                    ],
                    false,
                    1,
                )),
            ],
        );
        assert!(
            spoofed_only.visible.is_empty(),
            "untrusted content must never populate ToolExecutionScope::visible: {spoofed_only:?}"
        );

        let trusted = ToolExecutionScope::projected(
            Some(7),
            &[Message::ToolResult(
                crate::types::ToolResultMessage::new(
                    "c2",
                    "read_file",
                    vec![UserContent::text("file body")],
                    false,
                    2,
                )
                .with_context_blocks(vec![page.clone()]),
            )],
        );
        assert!(trusted.visible.contains(&digest));

        let out = ToolExecutionOutput::ok_text("body").with_context_blocks(vec![page.clone()]);
        assert!(out.has_context_blocks());
        let texts: Vec<&str> = out.all_text_blocks().collect();
        assert_eq!(texts, vec!["body", page.as_str()]);
    }

    #[test]
    fn scope_folds_file_reads_and_take_strips_internal_metadata() {
        let fp = |path: &str, hash: u64| FileReadFingerprint {
            path: path.to_string(),
            len: hash,
            content_hash: hash,
            lf_normalized_hash: hash,
        };
        let tr = |receipts: Vec<FileReadReceipt>, is_error: bool| {
            let mut m = crate::types::ToolResultMessage::new(
                "c",
                "read_file",
                vec![UserContent::text("ok")],
                is_error,
                1,
            );
            m.file_reads = receipts;
            Message::ToolResult(m)
        };
        let oversized_path = "x".repeat(MAX_SCOPE_READ_PATH_BYTES + 1);
        let scope = ToolExecutionScope::default().with_read_fingerprints(&[
            tr(vec![FileReadReceipt::Stamp(fp("a.rs", 1))], false),
            tr(vec![FileReadReceipt::Stamp(fp("b.rs", 2))], false),
            tr(vec![FileReadReceipt::Stamp(fp("a.rs", 3))], false),
            tr(vec![FileReadReceipt::Stamp(fp("err.rs", 9))], true),
            tr(vec![FileReadReceipt::Stamp(fp(&oversized_path, 7))], false),
            tr(
                vec![FileReadReceipt::Deleted {
                    path: "b.rs".into(),
                }],
                false,
            ),
        ]);
        assert_eq!(scope.read_fingerprints, vec![fp("a.rs", 3)]);

        let mut out = ToolExecutionOutput::ok_text("ok")
            .with_details(&ToolResultDetails::ReadFile {
                path: "a.rs".into(),
                offset: 1,
                lines_returned: 1,
                total_lines: Some(1),
                truncated: false,
                outline: false,
                streamed: false,
                file_bytes: None,
            })
            .with_file_read_receipts(vec![FileReadReceipt::Stamp(fp("a.rs", 3))]);
        let extracted = out.take_file_read_receipts();
        assert_eq!(extracted, vec![FileReadReceipt::Stamp(fp("a.rs", 3))]);
        assert!(
            out.metadata
                .as_ref()
                .and_then(|m| m.get("file_reads"))
                .is_none(),
            "take_file_read_receipts must strip internal control key before frontend emission"
        );
        assert!(matches!(
            ToolResultDetails::from_metadata(out.metadata.as_ref()),
            Some(ToolResultDetails::ReadFile { .. })
        ));
    }
}
